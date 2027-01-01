package cert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// Domain sentinel errors returned by ZoneCertService.
// None of them ever expose private key material or passphrases.
var (
	ErrZoneNotFound             = errors.New("cert: zone not found")
	ErrZoneNotEligible          = errors.New("cert: zone is not eligible for certificates (must be an active direct primary zone)")
	ErrManagedKeyNotFound       = errors.New("cert: managed key not found")
	ErrManagedKeyExists         = errors.New("cert: managed key already exists")
	ErrManagedKeyInUse          = errors.New("cert: managed key is bound to an active certificate")
	ErrZoneCertNotFound         = errors.New("cert: zone certificate not found")
	ErrZoneCertExists           = errors.New("cert: zone certificate already exists")
	ErrZoneCertVersionNotFound  = errors.New("cert: zone certificate version not found")
	ErrSANOutsideZone           = errors.New("cert: SAN does not belong to zone")
	ErrInvalidSAN               = errors.New("cert: invalid SAN DNS name")
	ErrSANLimitExceeded         = errors.New("cert: certificate exceeds max_sans_per_cert")
	ErrZoneCertLimitExceeded    = errors.New("cert: zone exceeds max_certs_per_zone")
	ErrTenantCertQuotaExceeded  = errors.New("cert: tenant exceeds max_zone_certificates quota")
	ErrPrivateKeyMissing        = errors.New("cert: private key material has not arrived on this node yet")
	ErrInvalidFileName          = errors.New("cert: unknown certificate artifact file name")
	ErrCertificateNoMatchingKey = errors.New("cert: no managed key matches the uploaded certificate's public key")
	ErrPassphraseTooShort       = errors.New("cert: export passphrase must be at least 12 bytes")
	ErrInvalidProfile           = errors.New("cert: unknown ACME profile")
	ErrForbidden                = errors.New("cert: operation is forbidden for this record owner")
)

const (
	minExportPassphraseLen = 12
	maxManagedCertChainLen = 16
)

// EditActor identifies the actor and source recorded in store commits.
// When Source is empty, commits use store.SourceServer with empty Author.
type EditActor struct {
	Author string
	Source store.Source
}

func (a EditActor) normalized() (string, store.Source) {
	if a.Source == "" || a.Source == store.SourceServer {
		return "", store.SourceServer
	}
	return a.Author, a.Source
}

// ZoneCertServiceConfig configures ZoneCertService.
type ZoneCertServiceConfig struct {
	Store                 *store.Store
	Config                func() config.ZoneCertificatesConfig
	AllowRSA16384Generate func() bool
	Now                   func() time.Time
}

// ZoneCertService implements domain operations over ManagedKey and ZoneCertificate items
// backed by *store.Store and the classical+PQC asymmetric suite (specs/025 §§1-3, §7).
type ZoneCertService struct {
	store                 *store.Store
	configFn              func() config.ZoneCertificatesConfig
	allowRSA16384Generate func() bool
	nowFn                 func() time.Time
}

// NewZoneCertService constructs a ZoneCertService.
func NewZoneCertService(cfg ZoneCertServiceConfig) (*ZoneCertService, error) {
	if cfg.Store == nil {
		return nil, errors.New("cert: ZoneCertService requires a non-nil store")
	}
	return &ZoneCertService{
		store:                 cfg.Store,
		configFn:              cfg.Config,
		allowRSA16384Generate: cfg.AllowRSA16384Generate,
		nowFn:                 cfg.Now,
	}, nil
}

func (s *ZoneCertService) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (s *ZoneCertService) cfg() config.ZoneCertificatesConfig {
	if s.configFn != nil {
		return s.configFn()
	}
	return config.ZoneCertificatesConfig{
		DefaultProfile:         config.DefaultZoneCertProfile,
		DefaultIncludeApex:     true,
		DefaultIncludeWildcard: true,
		DefaultKeyAlgorithm:    "auto",
		RenewBeforeFraction:    config.DefaultZoneCertRenewBeforeFraction,
		MaxSANsPerCert:         config.DefaultZoneCertMaxSANsPerCert,
		MaxCertsPerZone:        config.DefaultZoneCertMaxCertsPerZone,
		RequireQuorum:          true,
	}
}

func (s *ZoneCertService) allowRSA16384() bool {
	if s.allowRSA16384Generate != nil {
		return s.allowRSA16384Generate()
	}
	return false
}

// --- Hashes & Artifact Formatting ---

// ComputeZoneCertHashes calculates all six SHA-256 digests for a certificate bundle
// (private_key, public_key, certificate, intermediate, fullchain, and canonical bundle_sha256).
func ComputeZoneCertHashes(privPEM, pubPEM, certPEM, chainPEM, fullchainPEM []byte) store.ZoneCertHashes {
	hashHex := func(b []byte) string {
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}
	h := store.ZoneCertHashes{
		PublicKeySHA256:    hashHex(pubPEM),
		CertificateSHA256:  hashHex(certPEM),
		IntermediateSHA256: hashHex(chainPEM),
		FullchainSHA256:    hashHex(fullchainPEM),
	}
	if len(privPEM) > 0 {
		h.PrivateKeySHA256 = hashHex(privPEM)
	}
	sums := FormatSHA256SUMS(h)
	h.BundleSHA256 = hashHex([]byte(sums))
	return h
}

// FormatSHA256SUMS formats the standard sha256sum manifest for a certificate bundle's artifacts
// in canonical deterministic filename order.
func FormatSHA256SUMS(h store.ZoneCertHashes) string {
	var b strings.Builder
	writeLine := func(digest, name string) {
		if digest == "" {
			return
		}
		b.WriteString(digest)
		b.WriteString("  ")
		b.WriteString(name)
		b.WriteByte('\n')
	}
	writeLine(h.CertificateSHA256, "cert.pem")
	writeLine(h.IntermediateSHA256, "chain.pem")
	writeLine(h.FullchainSHA256, "fullchain.pem")
	writeLine(h.PrivateKeySHA256, "privkey.pem")
	writeLine(h.PublicKeySHA256, "pubkey.pem")
	return b.String()
}

// FormatETag formats a strong HTTP ETag from bundleSHA256.
func FormatETag(bundleSHA256 string) string {
	if bundleSHA256 == "" {
		return ""
	}
	return `"` + bundleSHA256 + `"`
}

// --- Zone Eligibility & SAN Validation ---

// IsReverseZone reports whether zone is a reverse DNS zone (in-addr.arpa or ip6.arpa).
func IsReverseZone(zone dns.Name) bool {
	if zone.IsRoot() {
		return false
	}
	s := strings.ToLower(strings.TrimSuffix(zone.String(), "."))
	return s == "in-addr.arpa" || strings.HasSuffix(s, ".in-addr.arpa") ||
		s == "ip6.arpa" || strings.HasSuffix(s, ".ip6.arpa")
}

// CheckZoneEligible verifies that zone exists and is an active, direct (non-reverse) primary zone.
func (s *ZoneCertService) CheckZoneEligible(zone dns.Name) (store.ZoneInfo, error) {
	if zone.IsRoot() {
		return store.ZoneInfo{}, ErrZoneNotEligible
	}
	info, ok := s.store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return store.ZoneInfo{}, ErrZoneNotFound
	}
	if store.NormalizeZoneKind(info.Kind) != store.ZoneKindPrimary || info.Disabled || IsReverseZone(zone) {
		return info, ErrZoneNotEligible
	}
	return info, nil
}

// ValidateSANForZone validates and normalizes a DNS SAN (FQDN or single-label wildcard
// such as "*.example.com") and verifies that it belongs to zone.
func ValidateSANForZone(zone dns.Name, raw string) (string, error) {
	if zone.IsRoot() {
		return "", ErrZoneNotEligible
	}
	if raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("%w: leading or trailing whitespace", ErrInvalidSAN)
	}
	s := strings.ToLower(strings.TrimSuffix(raw, "."))
	if s == "" || len(s) > 253 {
		return "", ErrInvalidSAN
	}
	isWildcard := false
	base := s
	if strings.HasPrefix(s, "*.") {
		isWildcard = true
		base = s[2:]
	}
	if base == "" || strings.Contains(base, "*") {
		return "", fmt.Errorf("%w: invalid wildcard syntax", ErrInvalidSAN)
	}
	if _, err := netip.ParseAddr(base); err == nil {
		return "", fmt.Errorf("%w: IP addresses are not valid DNS SANs", ErrInvalidSAN)
	}
	labels := strings.Split(base, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: must be a fully qualified domain name", ErrInvalidSAN)
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", fmt.Errorf("%w: invalid label length", ErrInvalidSAN)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", fmt.Errorf("%w: label must not start or end with hyphen", ErrInvalidSAN)
		}
		for i := range len(lbl) {
			c := lbl[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return "", fmt.Errorf("%w: invalid character in label", ErrInvalidSAN)
			}
		}
	}

	baseName, err := dns.ParseName(base + ".")
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidSAN, err)
	}
	if !baseName.Lower().IsSubdomainOf(zone.Lower()) {
		return "", fmt.Errorf("%w: %q is outside %s", ErrSANOutsideZone, s, zone.Lower())
	}
	if isWildcard {
		return "*." + base, nil
	}
	return base, nil
}

// ComputeDesiredSANs builds the validated, deduplicated SAN list for a ZoneCertificateData.
func ComputeDesiredSANs(zone dns.Name, data store.ZoneCertificateData, maxSANs int) ([]string, error) {
	if maxSANs <= 0 {
		maxSANs = config.DefaultZoneCertMaxSANsPerCert
	}
	zoneFQDN := strings.ToLower(strings.TrimSuffix(zone.Lower().String(), "."))
	var out []string
	add := func(raw string) error {
		norm, err := ValidateSANForZone(zone, raw)
		if err != nil {
			return err
		}
		if !slices.Contains(out, norm) {
			out = append(out, norm)
		}
		return nil
	}

	if data.Scope == store.ZoneCertScopeRecord {
		if strings.TrimSpace(data.RecordName) == "" {
			return nil, fmt.Errorf("%w: record_name is required for record-scoped certificates", ErrInvalidSAN)
		}
		if err := add(data.RecordName); err != nil {
			return nil, err
		}
	} else {
		if data.EffectiveIncludeApex() {
			if err := add(zoneFQDN); err != nil {
				return nil, err
			}
		}
		if data.EffectiveIncludeWildcard() {
			if err := add("*." + zoneFQDN); err != nil {
				return nil, err
			}
		}
	}
	for _, extra := range data.ExtraSANs {
		if strings.TrimSpace(extra) == "" {
			continue
		}
		if err := add(extra); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: certificate must include at least one SAN", ErrInvalidSAN)
	}
	if len(out) > maxSANs {
		return nil, fmt.Errorf("%w: requested %d SANs (max %d)", ErrSANLimitExceeded, len(out), maxSANs)
	}
	return out, nil
}

// --- ManagedKey CRUD ---

// CreateManagedKeyRequest configures ZoneCertService.CreateManagedKey.
type CreateManagedKeyRequest struct {
	Zone          dns.Name // empty for global key
	KeyID         string
	Algorithm     string // e.g. "ecdsa-p384", "rsa-4096", "ml-dsa-65", "auto"
	Usage         string // e.g. "tls" (default), "pqc", "general"
	Description   string
	RotateOnRenew bool
	OwnerRecord   string
	Actor         EditActor
}

// ImportManagedKeyRequest configures ZoneCertService.ImportManagedKey.
type ImportManagedKeyRequest struct {
	Zone          dns.Name // empty for global key
	KeyID         string
	PrivateKeyPEM []byte
	Passphrase    []byte
	Usage         string
	Description   string
	RotateOnRenew bool
	OwnerRecord   string
	Actor         EditActor
}

// RotateManagedKeyRequest configures ZoneCertService.RotateManagedKey.
type RotateManagedKeyRequest struct {
	// Algorithm selects the algorithm for generating vN+1 (defaults to the key's current algorithm).
	// Ignored when PrivateKeyPEM is provided.
	Algorithm string
	// PrivateKeyPEM optionally imports an existing private key as vN+1 instead of generating one.
	PrivateKeyPEM []byte
	Passphrase    []byte
	// Reason is recorded in audit/version metadata (e.g. "manual", "keyCompromise").
	Reason string
	// MarkPreviousCompromised marks the previous official version as "compromised" instead of "retired".
	MarkPreviousCompromised bool
	Actor                   EditActor
}

// ManagedKeyPolicyPatch updates mutable policy fields of an existing ManagedKey.
type ManagedKeyPolicyPatch struct {
	RotateOnRenew   *bool
	Algorithm       *string
	Description     *string
	ExpectedVersion *store.Version
	Actor           EditActor
}

func ensureSigningAlgorithm(alg AsymmetricAlgorithm) error {
	info, ok := LookupAlgorithm(alg)
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, alg)
	}
	if !info.CanSign {
		return fmt.Errorf("%w: algorithm %s cannot sign TLS certificates or CSRs", ErrUnsupportedAlgorithm, alg)
	}
	return nil
}

func certSANsCoverName(sans []string, target string) bool {
	want := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	if want == "" {
		return false
	}
	for _, san := range sans {
		s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(san), "."))
		if s == want {
			return true
		}
		if strings.HasPrefix(s, "*.") {
			suffix := s[1:] // ".example.com"
			if strings.HasSuffix(want, suffix) {
				prefix := strings.TrimSuffix(want, suffix)
				if prefix != "" && !strings.Contains(prefix, ".") {
					return true
				}
			}
		}
	}
	return false
}

// GenerateManagedKeyCSRRequest configures ZoneCertService.GenerateManagedKeyCSR.
type GenerateManagedKeyCSRRequest struct {
	CommonName     string
	SANs           []string
	EmailAddresses []string
	Organization   string
	Country        string
}

func (s *ZoneCertService) resolveAlgorithmForKey(raw string, profilePQC bool) (AsymmetricAlgorithm, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "auto") {
		def := strings.TrimSpace(s.cfg().DefaultKeyAlgorithm)
		if def != "" && !strings.EqualFold(def, "auto") {
			return NormalizeAlgorithmName(def)
		}
		return ResolveAutoLeafAlgorithm(profilePQC), nil
	}
	return NormalizeAlgorithmName(trimmed)
}

func (s *ZoneCertService) validateKeyZoneExists(zone dns.Name) error {
	if zone.IsRoot() {
		return nil // global key
	}
	if _, ok := s.store.ZoneInfo(store.ZoneKey(zone)); !ok {
		return ErrZoneNotFound
	}
	return nil
}

func keyStoragePQCFormat(k *AsymmetricKey) PQCKeyFormat {
	if k == nil {
		return PQCFormatSeed
	}
	switch k.info.Family {
	case "ml-dsa":
		if len(k.mldsaSeed) == 0 {
			return PQCFormatExpanded
		}
		return PQCFormatSeed
	case "ml-kem":
		if len(k.mlkemSeed) == 0 {
			return PQCFormatExpanded
		}
		return PQCFormatSeed
	default:
		return ""
	}
}

func buildManagedKeyVersionPayloads(
	keyID string,
	version uint64,
	key *AsymmetricKey,
	status store.ManagedKeyVersionStatus,
	imported bool,
	reason string,
	now time.Time,
) (store.ManagedKeyVersionData, store.ManagedKeyVersionPrivate, error) {
	pqcFmt := keyStoragePQCFormat(key)
	pkcs8DER, err := marshalPrivateKeyPKCS8DER(key, pqcFmt)
	if err != nil {
		return store.ManagedKeyVersionData{}, store.ManagedKeyVersionPrivate{}, err
	}
	pkcs8PEM, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{PQCFormat: pqcFmt})
	if err != nil {
		clear(pkcs8DER)
		return store.ManagedKeyVersionData{}, store.ManagedKeyVersionPrivate{}, err
	}
	pubPEM, err := MarshalPublicKeyPEM(key)
	if err != nil {
		clear(pkcs8DER)
		clear(pkcs8PEM)
		return store.ManagedKeyVersionData{}, store.ManagedKeyVersionPrivate{}, err
	}

	privSum := sha256.Sum256(pkcs8PEM)
	pubSum := sha256.Sum256(pubPEM)
	ts := now.UTC()
	data := store.ManagedKeyVersionData{
		KeyID:            keyID,
		Version:          version,
		Algorithm:        string(key.Algorithm),
		KeyBits:          key.info.KeyBits,
		Status:           status,
		PublicKeyPEM:     string(pubPEM),
		PublicKeySHA256:  hex.EncodeToString(pubSum[:]),
		PrivateKeySHA256: hex.EncodeToString(privSum[:]),
		Imported:         imported,
		RotationReason:   reason,
		CreatedAt:        &ts,
	}
	if status == store.ManagedKeyStatusActive {
		data.ActivatedAt = &ts
	}
	priv := store.ManagedKeyVersionPrivate{
		PKCS8DER:  pkcs8DER,
		PKCS8PEM:  pkcs8PEM,
		PQCFormat: string(pqcFmt),
	}
	return data, priv, nil
}

// CreateManagedKey generates a new classical or PQC asymmetric key pair and persists
// KindManagedKey + KindManagedKeyVersion v1 (encrypted) in a single atomic SQLite commit.
func (s *ZoneCertService) CreateManagedKey(ctx context.Context, req CreateManagedKeyRequest) (store.ManagedKeyRecord, store.ManagedKeyVersionRecord, error) {
	zone := req.Zone.Lower()
	if err := s.validateKeyZoneExists(zone); err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	if !store.ValidManagedKeyID(req.KeyID) {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, fmt.Errorf("cert: invalid key_id %q: %w", req.KeyID, store.ErrInvalidInput)
	}
	if _, err := s.store.GetManagedKey(ctx, zone, req.KeyID); err == nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, ErrManagedKeyExists
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}

	alg, err := s.resolveAlgorithmForKey(req.Algorithm, false)
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	key, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{AllowRSA16384Generate: s.allowRSA16384()})
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	defer key.Clear()

	return s.commitNewManagedKey(ctx, zone, req.KeyID, key, req.Usage, req.Description, req.RotateOnRenew, req.OwnerRecord, false, req.Actor)
}

// ImportManagedKey imports an existing private key (PKCS#8 plaintext/encrypted, PKCS#1,
// SEC1, BIND v1.3, PQC seed/expanded/both) and persists KindManagedKey + v1 atomically.
func (s *ZoneCertService) ImportManagedKey(ctx context.Context, req ImportManagedKeyRequest) (store.ManagedKeyRecord, store.ManagedKeyVersionRecord, error) {
	zone := req.Zone.Lower()
	if err := s.validateKeyZoneExists(zone); err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	if !store.ValidManagedKeyID(req.KeyID) {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, fmt.Errorf("cert: invalid key_id %q: %w", req.KeyID, store.ErrInvalidInput)
	}
	if _, err := s.store.GetManagedKey(ctx, zone, req.KeyID); err == nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, ErrManagedKeyExists
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}

	key, err := ParseAsymmetricPrivateKey(req.PrivateKeyPEM, req.Passphrase)
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	defer key.Clear()

	return s.commitNewManagedKey(ctx, zone, req.KeyID, key, req.Usage, req.Description, req.RotateOnRenew, req.OwnerRecord, true, req.Actor)
}

func maxExistingCertVersion(ctx context.Context, st *store.Store, zone dns.Name, certID string) (uint64, error) {
	versions, err := st.ListZoneCertificateVersions(ctx, zone, certID)
	if err != nil {
		return 0, err
	}
	var maxVer uint64
	for _, v := range versions {
		if v.CertVersion > maxVer {
			maxVer = v.CertVersion
		}
	}
	return maxVer, nil
}

func maxExistingManagedKeyVersion(ctx context.Context, st *store.Store, keyZone dns.Name, keyID string) (uint64, error) {
	versions, err := st.ListManagedKeyVersions(ctx, keyZone, keyID)
	if err != nil {
		return 0, err
	}
	var maxVer uint64
	for _, v := range versions {
		if v.KeyVersion > maxVer {
			maxVer = v.KeyVersion
		}
	}
	return maxVer, nil
}

func computeNextVersion(storedNext, current, maxExisting uint64) uint64 {
	return max(storedNext, current+1, maxExisting+1)
}

func (s *ZoneCertService) commitNewManagedKey(
	ctx context.Context,
	zone dns.Name,
	keyID string,
	key *AsymmetricKey,
	usage, description string,
	rotateOnRenew bool,
	ownerRecord string,
	imported bool,
	actor EditActor,
) (store.ManagedKeyRecord, store.ManagedKeyVersionRecord, error) {
	now := s.now()
	if strings.TrimSpace(usage) == "" {
		usage = "tls"
	}
	maxExistingKey, err := maxExistingManagedKeyVersion(ctx, s.store, zone, keyID)
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	initialVer := maxExistingKey + 1

	verData, verPriv, err := buildManagedKeyVersionPayloads(keyID, initialVer, key, store.ManagedKeyStatusActive, imported, "initial", now)
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	defer verPriv.Clear()

	mkData := store.ManagedKeyData{
		Algorithm:      string(key.Algorithm),
		KeyBits:        key.info.KeyBits,
		Usage:          usage,
		Description:    strings.TrimSpace(description),
		CurrentVersion: initialVer,
		NextVersion:    initialVer + 1,
		RotateOnRenew:  rotateOnRenew,
		OwnerRecord:    strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ownerRecord), ".")),
		CreatedAt:      &now,
		UpdatedAt:      &now,
	}

	mkItem, err := store.ManagedKeyEditItem(zone, keyID, mkData, store.Version{})
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	verItem, err := store.ManagedKeyVersionEditItem(zone, keyID, initialVer, verData, &verPriv, store.Version{})
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	defer clear(verItem.Private.Reveal())

	author, source := actor.normalized()
	if _, err := s.store.Commit(ctx, store.Edit{
		Author: author,
		Source: source,
		Items:  []store.EditItem{mkItem, verItem},
	}); err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}

	mkRec, err := s.store.GetManagedKey(ctx, zone, keyID)
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	verRec, err := s.store.GetManagedKeyVersion(ctx, zone, keyID, initialVer)
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	return mkRec, verRec, nil
}

// RotateManagedKey generates (or imports) version vN+1 of an existing ManagedKey,
// promotes it to official (active), and retires the previous version atomically.
func (s *ZoneCertService) RotateManagedKey(ctx context.Context, zone dns.Name, keyID string, req RotateManagedKeyRequest) (store.ManagedKeyRecord, store.ManagedKeyVersionRecord, error) {
	zone = zone.Lower()
	mkRec, err := s.store.GetManagedKey(ctx, zone, keyID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, ErrManagedKeyNotFound
		}
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}

	var (
		newKey   *AsymmetricKey
		imported bool
	)
	requiresSigning := mkRec.Data.Usage == "" || strings.EqualFold(mkRec.Data.Usage, "tls") || len(mkRec.Data.Bindings) > 0
	if len(bytes.TrimSpace(req.PrivateKeyPEM)) > 0 {
		newKey, err = ParseAsymmetricPrivateKey(req.PrivateKeyPEM, req.Passphrase)
		if err != nil {
			return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
		}
		if requiresSigning {
			if err := ensureSigningAlgorithm(newKey.Algorithm); err != nil {
				newKey.Clear()
				return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
			}
		}
		imported = true
	} else {
		algName := strings.TrimSpace(req.Algorithm)
		if algName == "" {
			algName = mkRec.Data.Algorithm
		}
		alg, err := s.resolveAlgorithmForKey(algName, false)
		if err != nil {
			return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
		}
		if requiresSigning {
			if err := ensureSigningAlgorithm(alg); err != nil {
				return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
			}
		}
		newKey, err = GenerateAsymmetricKey(alg, GenerateKeyOptions{AllowRSA16384Generate: s.allowRSA16384()})
		if err != nil {
			return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
		}
	}
	defer newKey.Clear()

	now := s.now()
	maxExistingKey, err := maxExistingManagedKeyVersion(ctx, s.store, zone, keyID)
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	nextVer := computeNextVersion(mkRec.Data.NextVersion, mkRec.Data.CurrentVersion, maxExistingKey)
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "manual"
	}

	verData, verPriv, err := buildManagedKeyVersionPayloads(keyID, nextVer, newKey, store.ManagedKeyStatusActive, imported, reason, now)
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	defer verPriv.Clear()

	var items []store.EditItem
	// Retire or mark compromised the previous official version if present.
	if mkRec.Data.CurrentVersion > 0 {
		if prevVer, err := s.store.GetManagedKeyVersion(ctx, zone, keyID, mkRec.Data.CurrentVersion); err == nil {
			prevData := prevVer.Data
			if req.MarkPreviousCompromised {
				prevData.Status = store.ManagedKeyStatusCompromised
				prevData.CompromisedAt = &now
			} else if prevData.Status == store.ManagedKeyStatusActive {
				prevData.Status = store.ManagedKeyStatusRetired
				prevData.ReplacedAt = &now
			}
			prevItem, err := store.ManagedKeyVersionEditItem(zone, keyID, prevVer.KeyVersion, prevData, nil, prevVer.Version)
			if err != nil {
				return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
			}
			items = append(items, prevItem)
		}
	}

	newVerItem, err := store.ManagedKeyVersionEditItem(zone, keyID, nextVer, verData, &verPriv, store.Version{})
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	defer clear(newVerItem.Private.Reveal())

	mkData := mkRec.Data
	mkData.Algorithm = string(newKey.Algorithm)
	mkData.KeyBits = newKey.info.KeyBits
	mkData.CurrentVersion = nextVer
	mkData.NextVersion = nextVer + 1
	mkData.UpdatedAt = &now
	mkData.LastRotatedAt = &now
	mkData.LastRotationReason = reason

	mkItem, err := store.ManagedKeyEditItem(zone, keyID, mkData, mkRec.Version)
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	items = append(items, newVerItem, mkItem)

	author, source := req.Actor.normalized()
	if _, err := s.store.Commit(ctx, store.Edit{
		Author: author,
		Source: source,
		Items:  items,
	}); err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}

	updatedKey, err := s.store.GetManagedKey(ctx, zone, keyID)
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	updatedVer, err := s.store.GetManagedKeyVersion(ctx, zone, keyID, nextVer)
	if err != nil {
		return store.ManagedKeyRecord{}, store.ManagedKeyVersionRecord{}, err
	}
	return updatedKey, updatedVer, nil
}

// UpdateManagedKeyPolicy updates rotate_on_renew, default next-rotation algorithm, and/or description.
func (s *ZoneCertService) UpdateManagedKeyPolicy(ctx context.Context, zone dns.Name, keyID string, patch ManagedKeyPolicyPatch) (store.ManagedKeyRecord, error) {
	zone = zone.Lower()
	mkRec, err := s.store.GetManagedKey(ctx, zone, keyID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.ManagedKeyRecord{}, ErrManagedKeyNotFound
		}
		return store.ManagedKeyRecord{}, err
	}
	data := mkRec.Data
	if patch.RotateOnRenew != nil {
		data.RotateOnRenew = *patch.RotateOnRenew
	}
	if patch.Algorithm != nil {
		alg, err := s.resolveAlgorithmForKey(*patch.Algorithm, false)
		if err != nil {
			return store.ManagedKeyRecord{}, err
		}
		if mkRec.Data.Usage == "" || strings.EqualFold(mkRec.Data.Usage, "tls") || len(mkRec.Data.Bindings) > 0 {
			if err := ensureSigningAlgorithm(alg); err != nil {
				return store.ManagedKeyRecord{}, err
			}
		}
		info, _ := LookupAlgorithm(alg)
		data.Algorithm = string(alg)
		data.KeyBits = info.KeyBits
	}
	if patch.Description != nil {
		data.Description = strings.TrimSpace(*patch.Description)
	}
	now := s.now()
	data.UpdatedAt = &now

	base := mkRec.Version
	if patch.ExpectedVersion != nil {
		base = *patch.ExpectedVersion
	}
	item, err := store.ManagedKeyEditItem(zone, keyID, data, base)
	if err != nil {
		return store.ManagedKeyRecord{}, err
	}
	author, source := patch.Actor.normalized()
	if _, err := s.store.Commit(ctx, store.Edit{
		Author: author,
		Source: source,
		Items:  []store.EditItem{item},
	}); err != nil {
		return store.ManagedKeyRecord{}, err
	}
	return s.store.GetManagedKey(ctx, zone, keyID)
}

func (s *ZoneCertService) loadManagedKeyAsymmetric(ctx context.Context, zone dns.Name, keyID string, version uint64) (*AsymmetricKey, store.ManagedKeyVersionRecord, error) {
	zone = zone.Lower()
	if version == 0 {
		mkRec, err := s.store.GetManagedKey(ctx, zone, keyID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, store.ManagedKeyVersionRecord{}, ErrManagedKeyNotFound
			}
			return nil, store.ManagedKeyVersionRecord{}, err
		}
		version = mkRec.Data.CurrentVersion
	}
	verRec, err := s.store.GetManagedKeyVersion(ctx, zone, keyID, version)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, store.ManagedKeyVersionRecord{}, ErrManagedKeyNotFound
		}
		return nil, store.ManagedKeyVersionRecord{}, err
	}
	if verRec.PrivateMissing {
		return nil, verRec, ErrPrivateKeyMissing
	}
	priv, err := s.store.GetManagedKeyVersionPrivate(ctx, zone, keyID, version)
	if err != nil {
		if errors.Is(err, store.ErrPrivateMissing) {
			return nil, verRec, ErrPrivateKeyMissing
		}
		return nil, verRec, err
	}
	defer priv.Clear()

	var key *AsymmetricKey
	switch {
	case len(priv.PKCS8PEM) > 0:
		key, err = ParseAsymmetricPrivateKey(priv.PKCS8PEM, nil)
	case len(priv.PKCS8DER) > 0:
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv.PKCS8DER})
		defer clear(pemBytes)
		key, err = ParseAsymmetricPrivateKey(pemBytes, nil)
	default:
		return nil, verRec, ErrInvalidKey
	}
	if err != nil {
		return nil, verRec, err
	}
	return key, verRec, nil
}

// GenerateManagedKeyCSR signs a PKCS#10 CSR PEM using the specified ManagedKey version
// (or the official current version when version == 0).
func (s *ZoneCertService) GenerateManagedKeyCSR(ctx context.Context, zone dns.Name, keyID string, version uint64, req GenerateManagedKeyCSRRequest) ([]byte, error) {
	cn, dnsNames, ipAddrs, _, err := normalizeCSRSubjectAndSANs(req.CommonName, req.SANs)
	if err != nil {
		return nil, err
	}
	key, _, err := s.loadManagedKeyAsymmetric(ctx, zone, keyID, version)
	if err != nil {
		return nil, err
	}
	defer key.Clear()

	subj := pkix.Name{CommonName: cn}
	if org := strings.TrimSpace(req.Organization); org != "" {
		subj.Organization = []string{org}
	}
	if country := strings.TrimSpace(req.Country); country != "" {
		subj.Country = []string{country}
	}

	return CreateAsymmetricCSRPEM(key, CSRRequest{
		Subject:        subj,
		DNSNames:       dnsNames,
		IPAddresses:    ipAddrs,
		EmailAddresses: req.EmailAddresses,
	})
}

// ExportManagedKeyPrivate exports the private key of (zone, keyID, version) in plaintext PKCS#8
// PEM by default (seed-only for PQC), or encrypted PBES2 PKCS#8 PEM when opts.Encrypted or
// opts.Passphrase is set (requiring passphrase >= 12 bytes). Callers should clear() the returned
// slice after writing it out (D-0064).
func (s *ZoneCertService) ExportManagedKeyPrivate(ctx context.Context, zone dns.Name, keyID string, version uint64, opts ExportKeyOptions) ([]byte, store.ManagedKeyVersionRecord, error) {
	if opts.Encrypted || len(opts.Passphrase) > 0 {
		if len(opts.Passphrase) < minExportPassphraseLen {
			return nil, store.ManagedKeyVersionRecord{}, ErrPassphraseTooShort
		}
		opts.Encrypted = true
	}
	key, verRec, err := s.loadManagedKeyAsymmetric(ctx, zone, keyID, version)
	if err != nil {
		return nil, store.ManagedKeyVersionRecord{}, err
	}
	defer key.Clear()

	if opts.PQCFormat == "" {
		opts.PQCFormat = keyStoragePQCFormat(key)
	}
	out, err := MarshalPrivateKeyPEM(key, opts)
	if err != nil {
		return nil, verRec, err
	}
	return out, verRec, nil
}

// DeleteManagedKey deletes a ManagedKey and all its versions if and only if no certificate
// (active or disabled) and no retained certificate version references it.
func (s *ZoneCertService) DeleteManagedKey(ctx context.Context, zone dns.Name, keyID string, actor EditActor) error {
	zone = zone.Lower()
	mkRec, err := s.store.GetManagedKey(ctx, zone, keyID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrManagedKeyNotFound
		}
		return err
	}

	matchesKey := func(certZone dns.Name, keyZoneStr string, keyIsGlobal bool, refKeyID string) bool {
		if refKeyID != keyID {
			return false
		}
		if zone.IsRoot() {
			return keyIsGlobal
		}
		if keyIsGlobal {
			return false
		}
		boundZone := certZone.Lower()
		if keyZoneStr != "" {
			if parsed, perr := dns.ParseName(keyZoneStr); perr == nil {
				boundZone = parsed.Lower()
			}
		}
		return boundZone.Equal(zone)
	}

	// Refuse deletion if any certificate (active or disabled) or any retained certificate
	// version references this key. For global keys, scan across all live zones.
	var listZone *dns.Name
	if !zone.IsRoot() {
		z := zone
		listZone = &z
	}
	certs, err := s.store.ListZoneCertificates(ctx, listZone)
	if err != nil {
		return err
	}
	for _, c := range certs {
		if matchesKey(c.Zone, c.Data.KeyZone, c.Data.KeyIsGlobal, c.Data.KeyID) {
			return fmt.Errorf("%w: certificate %s in zone %s references key %q", ErrManagedKeyInUse, c.CertID, c.Zone, keyID)
		}
	}

	verItems, err := s.store.Items(ctx, store.Query{
		Kind: store.KindZoneCertificateVersion,
		Zone: listZone,
	})
	if err != nil {
		return err
	}
	for _, it := range verItems {
		vd, perr := store.ParseZoneCertificateVersionData(it.Value.Data)
		if perr != nil {
			return perr
		}
		if matchesKey(it.Key.Zone, vd.KeyZone, vd.KeyIsGlobal, vd.KeyID) {
			return fmt.Errorf("%w: retained certificate version %s v%d in zone %s references key %q", ErrManagedKeyInUse, vd.CertID, vd.Version, it.Key.Zone, keyID)
		}
	}

	versions, err := s.store.ListManagedKeyVersions(ctx, zone, keyID)
	if err != nil {
		return err
	}
	items := make([]store.EditItem, 0, len(versions)+1)
	for _, v := range versions {
		items = append(items, store.EditItem{Key: v.Key, Base: v.Version})
	}
	items = append(items, store.EditItem{Key: mkRec.Key, Base: mkRec.Version})

	author, source := actor.normalized()
	_, err = s.store.Commit(ctx, store.Edit{
		Author: author,
		Source: source,
		Items:  items,
	})
	return err
}

// --- ZoneCertificate CRUD ---

// ConfigureZoneCertRequest configures the primary ("default") or specified zone certificate.
type ConfigureZoneCertRequest struct {
	CertID                   string // defaults to "default"
	Enabled                  bool
	DNS01Enabled             *bool
	Profile                  string
	ACMEProfile              string
	IncludeApex              *bool
	IncludeWildcard          *bool
	ExtraSANs                []string
	KeyID                    string
	KeyIsGlobal              bool
	KeyAlgorithm             string
	RotateOnRenew            *bool
	RestrictKeyToOwnerRecord string // when non-empty (self-service), restricts key binding/creation strictly to non-default zone keys owned by this record
	ExpectedVersion          *store.Version
	Actor                    EditActor
}

// CreateRecordCertRequest creates a dedicated certificate scoped to one DNS record.
type CreateRecordCertRequest struct {
	CertID                   string // optional; defaults to normalized record_name
	RecordName               string // required (e.g. "mail.example.com")
	Mode                     store.ZoneCertMode
	Enabled                  bool
	Profile                  string
	ACMEProfile              string
	ExtraSANs                []string
	KeyID                    string
	KeyIsGlobal              bool
	KeyAlgorithm             string
	RotateOnRenew            *bool
	RestrictKeyToOwnerRecord string // when non-empty (self-service), restricts key binding/creation strictly to non-default zone keys owned by this record
	Actor                    EditActor
}

// UploadManualCertRequest uploads a manually obtained certificate chain (short or 1+ year).
type UploadManualCertRequest struct {
	CertPEM                       []byte // leaf + optional intermediates
	PrivateKeyPEM                 []byte // optional; if omitted, matches an existing key in vault
	Passphrase                    []byte
	KeyID                         string // optional target key_id (created or rotated if PrivateKeyPEM given)
	KeyIsGlobal                   bool
	RecordName                    string // optional if creating a new record-scoped manual cert
	RestrictKeyMatchToOwnerRecord string // when non-empty (self-service), restricts key creation/rotation/matching strictly to non-default zone keys owned by this record
	DisallowGlobalKeyMatch        bool   // when true (self-service), forbids global keys and global vault matching
	AllowExpired                  bool
	ExpectedVersion               *store.Version
	Actor                         EditActor
}

// CertificateBundle holds all five PEM artifacts atomically bound to a single (key_id, key_version)
// plus SHA-256 hashes, SHA256SUMS, and ETag. Call Clear() when done to zero PrivateKeyPEM (D-0064).
type CertificateBundle struct {
	Zone          string               `json:"zone"`
	CertID        string               `json:"cert_id"`
	CertVersion   uint64               `json:"cert_version"`
	Mode          store.ZoneCertMode   `json:"mode"`
	KeyID         string               `json:"key_id"`
	KeyVersion    uint64               `json:"key_version"`
	KeyAlgorithm  string               `json:"key_algorithm"`
	SANs          []string             `json:"sans"`
	Issuer        string               `json:"issuer"`
	Serial        string               `json:"serial"`
	NotBefore     *time.Time           `json:"not_before,omitempty"`
	NotAfter      *time.Time           `json:"not_after,omitempty"`
	PrivateKeyPEM []byte               `json:"-"`
	PublicKey     string               `json:"public_key"`
	Certificate   string               `json:"certificate"`
	Intermediate  string               `json:"intermediate"`
	Fullchain     string               `json:"fullchain"`
	Hashes        store.ZoneCertHashes `json:"hashes"`
	SHA256SUMS    string               `json:"sha256sums"`
	ETag          string               `json:"etag"`
}

// Clear zeroes PrivateKeyPEM in place to avoid retaining private key bytes in memory (D-0064).
func (b *CertificateBundle) Clear() {
	if b == nil {
		return
	}
	clear(b.PrivateKeyPEM)
	b.PrivateKeyPEM = nil
}

// MarshalJSON encodes CertificateBundle to JSON including "private_key" as a PEM string when
// PrivateKeyPEM is populated.
func (b CertificateBundle) MarshalJSON() ([]byte, error) {
	type alias CertificateBundle
	return json.Marshal(struct {
		alias
		PrivateKey string `json:"private_key,omitempty"`
	}{
		alias:      alias(b),
		PrivateKey: string(b.PrivateKeyPEM),
	})
}

// CertificateFile represents one downloadable artifact file from GetCertificateFile.
type CertificateFile struct {
	FileName    string
	ContentType string
	Content     []byte
	ETag        string
	CertVersion uint64
	KeyID       string
	KeyVersion  uint64
	IsPrivate   bool
}

// Clear zeroes Content when the file holds private key material (D-0064).
func (f *CertificateFile) Clear() {
	if f != nil && f.IsPrivate {
		clear(f.Content)
		f.Content = nil
	}
}

func (s *ZoneCertService) checkCertQuotas(ctx context.Context, zone dns.Name, zoneInfo store.ZoneInfo, checkZoneLimit bool) error {
	if checkZoneLimit {
		cfg := s.cfg()
		maxPerZone := cfg.MaxCertsPerZone
		if maxPerZone <= 0 {
			maxPerZone = config.DefaultZoneCertMaxCertsPerZone
		}
		count, err := s.store.CountZoneCertificates(ctx, zone, false)
		if err != nil {
			return err
		}
		if count >= maxPerZone {
			return fmt.Errorf("%w: zone %s already has %d certificates (max %d)", ErrZoneCertLimitExceeded, zone, count, maxPerZone)
		}
	}
	if zoneInfo.TenantID != "" {
		maxTenant, err := s.tenantMaxZoneCertificates(ctx, zoneInfo.TenantID)
		if err != nil {
			return err
		}
		if maxTenant > 0 {
			tCount, err := s.store.CountTenantZoneCertificates(ctx, zoneInfo.TenantID, true)
			if err != nil {
				return err
			}
			if tCount >= maxTenant {
				return fmt.Errorf("%w: tenant %q has %d active certificates (max %d)", ErrTenantCertQuotaExceeded, zoneInfo.TenantID, tCount, maxTenant)
			}
		}
	}
	return nil
}

func (s *ZoneCertService) tenantMaxZoneCertificates(ctx context.Context, tenantSlug string) (int, error) {
	it, err := s.store.Item(ctx, store.TenantKey(tenantSlug))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return 0, nil
		}
		return 0, err
	}
	var payload struct {
		Quotas struct {
			MaxZoneCertificates int `json:"max_zone_certificates"`
		} `json:"quotas"`
	}
	if err := json.Unmarshal(it.Value.Data, &payload); err != nil {
		return 0, fmt.Errorf("cert: decode tenant %q quotas: %w", tenantSlug, err)
	}
	return payload.Quotas.MaxZoneCertificates, nil
}

func (s *ZoneCertService) resolveProfile(name string) (string, config.ZoneCertProfileConfig, bool) {
	cfg := s.cfg()
	pName := strings.TrimSpace(name)
	if pName == "" {
		pName = cfg.DefaultProfile
	}
	if pName == "" {
		pName = config.DefaultZoneCertProfile
	}
	if cfg.Profiles != nil {
		if p, ok := cfg.Profiles[pName]; ok {
			return pName, p, true
		}
	}
	return pName, config.ZoneCertProfileConfig{}, false
}

// ConfigureZoneCertificate creates or updates the zone's primary certificate (defaulting to
// cert_id="default", SANs [zone, *.zone]), auto-creating the "default" ManagedKey in the same
// atomic commit when no key_id is provided or when "default" does not yet exist.
func (s *ZoneCertService) ConfigureZoneCertificate(ctx context.Context, zone dns.Name, req ConfigureZoneCertRequest) (store.ZoneCertificateRecord, error) {
	zone = zone.Lower()
	zoneInfo, err := s.CheckZoneEligible(zone)
	if err != nil {
		return store.ZoneCertificateRecord{}, err
	}
	certID := strings.TrimSpace(req.CertID)
	if certID == "" {
		certID = store.DefaultZoneCertID
	}
	if !store.ValidZoneCertID(certID) {
		return store.ZoneCertificateRecord{}, fmt.Errorf("cert: invalid cert_id %q: %w", certID, store.ErrInvalidInput)
	}
	restrictOwner := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.RestrictKeyToOwnerRecord), "."))
	if restrictOwner != "" {
		if certID == store.DefaultZoneCertID || req.KeyIsGlobal {
			return store.ZoneCertificateRecord{}, ErrForbidden
		}
	}

	existing, existsErr := s.store.GetZoneCertificate(ctx, zone, certID)
	isNew := errors.Is(existsErr, store.ErrNotFound)
	if existsErr != nil && !isNew {
		return store.ZoneCertificateRecord{}, existsErr
	}
	if restrictOwner != "" && !isNew {
		if existing.Data.Scope != store.ZoneCertScopeRecord ||
			!strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(existing.Data.RecordName), "."), restrictOwner) {
			return store.ZoneCertificateRecord{}, ErrForbidden
		}
	}
	if isNew {
		if err := s.checkCertQuotas(ctx, zone, zoneInfo, true); err != nil {
			return store.ZoneCertificateRecord{}, err
		}
	} else if req.Enabled && !store.IsActiveZoneCert(existing.Data) {
		if err := s.checkCertQuotas(ctx, zone, zoneInfo, false); err != nil {
			return store.ZoneCertificateRecord{}, err
		}
	}

	cfg := s.cfg()
	profileName, profileCfg, profileFound := s.resolveProfile(req.Profile)
	if req.Enabled && len(cfg.Profiles) > 0 && !profileFound {
		return store.ZoneCertificateRecord{}, fmt.Errorf("%w: %q", ErrInvalidProfile, profileName)
	}

	maxExistingCert, err := maxExistingCertVersion(ctx, s.store, zone, certID)
	if err != nil {
		return store.ZoneCertificateRecord{}, err
	}

	now := s.now()
	var data store.ZoneCertificateData
	var base store.Version
	if isNew {
		apex := cfg.DefaultIncludeApex
		wild := cfg.DefaultIncludeWildcard
		if !apex && !wild && req.IncludeApex == nil && req.IncludeWildcard == nil {
			apex, wild = true, true
		}
		data = store.ZoneCertificateData{
			CertID:          certID,
			Scope:           store.ZoneCertScopeZone,
			Mode:            store.ZoneCertModeACME,
			NextVersion:     maxExistingCert + 1,
			IncludeApex:     &apex,
			IncludeWildcard: &wild,
			CreatedAt:       &now,
		}
	} else {
		data = existing.Data
		base = existing.Version
		data.NextVersion = computeNextVersion(data.NextVersion, data.CurrentVersion, maxExistingCert)
	}
	if req.ExpectedVersion != nil {
		base = *req.ExpectedVersion
	}

	data.Enabled = req.Enabled
	if req.Enabled {
		data.Mode = store.ZoneCertModeACME
	}
	if req.DNS01Enabled != nil {
		data.DNS01Enabled = *req.DNS01Enabled
	} else if req.Enabled {
		data.DNS01Enabled = true
	}
	data.Profile = profileName
	if req.ACMEProfile != "" {
		data.ACMEProfile = strings.TrimSpace(req.ACMEProfile)
	}
	if req.IncludeApex != nil {
		b := *req.IncludeApex
		data.IncludeApex = &b
	}
	if req.IncludeWildcard != nil {
		b := *req.IncludeWildcard
		data.IncludeWildcard = &b
	}
	if req.ExtraSANs != nil {
		data.ExtraSANs = slices.Clone(req.ExtraSANs)
	}
	if req.RotateOnRenew != nil {
		b := *req.RotateOnRenew
		data.RotateOnRenew = &b
	} else if isNew && cfg.DefaultRotateOnRenew {
		b := true
		data.RotateOnRenew = &b
	}

	sans, err := ComputeDesiredSANs(zone, data, cfg.MaxSANsPerCert)
	if err != nil {
		return store.ZoneCertificateRecord{}, err
	}
	data.SANs = sans

	// Resolve or auto-create bound ManagedKey.
	keyID := strings.TrimSpace(req.KeyID)
	if keyID == "" {
		switch {
		case data.KeyID != "":
			keyID = data.KeyID
		case data.Scope == store.ZoneCertScopeRecord:
			keyID = makeManagedKeySlug(certID)
		default:
			keyID = store.DefaultManagedKeyID
		}
	}
	if !store.ValidManagedKeyID(keyID) {
		return store.ZoneCertificateRecord{}, fmt.Errorf("cert: invalid key_id %q: %w", keyID, store.ErrInvalidInput)
	}
	if restrictOwner != "" {
		if req.KeyIsGlobal || strings.EqualFold(keyID, store.DefaultManagedKeyID) {
			return store.ZoneCertificateRecord{}, ErrForbidden
		}
	}
	keyZone := zone
	if req.KeyIsGlobal {
		keyZone = dns.Name{}
	}

	var items []store.EditItem
	var privateSlicesToClear [][]byte
	defer func() {
		for _, b := range privateSlicesToClear {
			clear(b)
		}
	}()

	keySwitched := isNew || data.KeyID != keyID || data.KeyIsGlobal != req.KeyIsGlobal
	mkRec, mkErr := s.store.GetManagedKey(ctx, keyZone, keyID)
	switch {
	case errors.Is(mkErr, store.ErrNotFound):
		if req.KeyIsGlobal {
			return store.ZoneCertificateRecord{}, ErrManagedKeyNotFound
		}
		algHint := strings.TrimSpace(req.KeyAlgorithm)
		if algHint == "" {
			algHint = profileCfg.DefaultKeyAlgorithm
		}
		alg, err := s.resolveAlgorithmForKey(algHint, profileCfg.PQCLeafSupported)
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		if err := ensureSigningAlgorithm(alg); err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		genKey, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{AllowRSA16384Generate: s.allowRSA16384()})
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		defer genKey.Clear()

		maxExistingKey, err := maxExistingManagedKeyVersion(ctx, s.store, keyZone, keyID)
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		initialKeyVer := maxExistingKey + 1

		verData, verPriv, err := buildManagedKeyVersionPayloads(keyID, initialKeyVer, genKey, store.ManagedKeyStatusActive, false, "auto_default", now)
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		defer verPriv.Clear()

		ownerRec := restrictOwner
		if ownerRec == "" && data.Scope == store.ZoneCertScopeRecord && data.RecordName != "" && !req.KeyIsGlobal && keyID != store.DefaultManagedKeyID {
			ownerRec = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(data.RecordName), "."))
		}
		mkData := store.ManagedKeyData{
			Algorithm:      string(genKey.Algorithm),
			KeyBits:        genKey.info.KeyBits,
			Usage:          "tls",
			Description:    fmt.Sprintf("Managed key for %s (%s)", zone.String(), certID),
			CurrentVersion: initialKeyVer,
			NextVersion:    initialKeyVer + 1,
			RotateOnRenew:  data.EffectiveRotateOnRenew(),
			Bindings:       []string{certID},
			OwnerRecord:    ownerRec,
			CreatedAt:      &now,
			UpdatedAt:      &now,
		}
		mkItem, err := store.ManagedKeyEditItem(keyZone, keyID, mkData, store.Version{})
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		verItem, err := store.ManagedKeyVersionEditItem(keyZone, keyID, initialKeyVer, verData, &verPriv, store.Version{})
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		privateSlicesToClear = append(privateSlicesToClear, verItem.Private.Reveal())
		items = append(items, mkItem, verItem)

		data.KeyAlgorithm = string(genKey.Algorithm)
		data.KeyVersion = initialKeyVer
	case mkErr != nil:
		return store.ZoneCertificateRecord{}, mkErr
	default:
		if restrictOwner != "" && !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(mkRec.Data.OwnerRecord), "."), restrictOwner) {
			return store.ZoneCertificateRecord{}, ErrForbidden
		}
		mkAlg, err := NormalizeAlgorithmName(mkRec.Data.Algorithm)
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		if err := ensureSigningAlgorithm(mkAlg); err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		if trimmedAlg := strings.TrimSpace(req.KeyAlgorithm); trimmedAlg != "" && !strings.EqualFold(trimmedAlg, "auto") {
			reqAlg, err := s.resolveAlgorithmForKey(trimmedAlg, profileCfg.PQCLeafSupported)
			if err != nil {
				return store.ZoneCertificateRecord{}, err
			}
			if err := ensureSigningAlgorithm(reqAlg); err != nil {
				return store.ZoneCertificateRecord{}, err
			}
			if reqAlg != mkAlg {
				return store.ZoneCertificateRecord{}, fmt.Errorf("cert: requested key_algorithm %s conflicts with existing managed key %q (%s); rotate the key to change algorithm: %w", reqAlg, keyID, mkAlg, store.ErrInvalidInput)
			}
		}
		data.KeyAlgorithm = string(mkAlg)
		if keySwitched || data.KeyVersion == 0 {
			data.KeyVersion = mkRec.Data.CurrentVersion
		}
		if !slices.Contains(mkRec.Data.Bindings, certID) {
			mkData := mkRec.Data
			mkData.Bindings = append(slices.Clone(mkData.Bindings), certID)
			mkData.UpdatedAt = &now
			mkItem, err := store.ManagedKeyEditItem(keyZone, keyID, mkData, mkRec.Version)
			if err != nil {
				return store.ZoneCertificateRecord{}, err
			}
			items = append(items, mkItem)
		}
	}

	data.KeyID = keyID
	data.KeyIsGlobal = req.KeyIsGlobal
	if !req.KeyIsGlobal {
		data.KeyZone = zone.String()
	} else {
		data.KeyZone = ""
	}
	if keySwitched {
		data.PendingOrderURL = ""
		data.PendingOrderPhase = ""
		data.PendingOrderExpiresAt = nil
		data.PendingKeyVersion = 0
	}

	switch {
	case !data.Enabled && data.CurrentVersion == 0:
		data.Status = store.ZoneCertStatusDisabled
	case !data.Enabled && data.Mode == store.ZoneCertModeACME:
		data.Status = store.ZoneCertStatusDisabled
	case data.CurrentVersion > 0 && data.Status == store.ZoneCertStatusActive:
		// Keep active until next renewal.
	case data.Enabled:
		data.Status = store.ZoneCertStatusWaitingDelegation
		data.NextAttemptAt = nil
		data.LastError = ""
		data.LastErrorCode = ""
	}
	data.UpdatedAt = &now

	certItem, err := store.ZoneCertificateEditItem(zone, certID, data, base)
	if err != nil {
		return store.ZoneCertificateRecord{}, err
	}
	items = append(items, certItem)

	author, source := req.Actor.normalized()
	if _, err := s.store.Commit(ctx, store.Edit{
		Author: author,
		Source: source,
		Items:  items,
	}); err != nil {
		return store.ZoneCertificateRecord{}, err
	}
	return s.store.GetZoneCertificate(ctx, zone, certID)
}

// CreateRecordCertificate creates a dedicated certificate scoped to one DNS record inside zone,
// enforcing max_certs_per_zone and the tenant's max_zone_certificates quota.
func (s *ZoneCertService) CreateRecordCertificate(ctx context.Context, zone dns.Name, req CreateRecordCertRequest) (store.ZoneCertificateRecord, error) {
	zone = zone.Lower()
	zoneInfo, err := s.CheckZoneEligible(zone)
	if err != nil {
		return store.ZoneCertificateRecord{}, err
	}
	recNorm, err := ValidateSANForZone(zone, req.RecordName)
	if err != nil {
		return store.ZoneCertificateRecord{}, err
	}
	if strings.HasPrefix(recNorm, "*.") {
		return store.ZoneCertificateRecord{}, fmt.Errorf("%w: record-scoped certificate cannot target a wildcard", ErrInvalidSAN)
	}
	restrictOwner := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.RestrictKeyToOwnerRecord), "."))
	if restrictOwner != "" {
		if !strings.EqualFold(recNorm, restrictOwner) || req.KeyIsGlobal {
			return store.ZoneCertificateRecord{}, ErrForbidden
		}
	}

	certID := strings.TrimSpace(req.CertID)
	if certID == "" {
		certID = recNorm
	}
	if !store.ValidZoneCertID(certID) {
		return store.ZoneCertificateRecord{}, fmt.Errorf("cert: invalid cert_id %q: %w", certID, store.ErrInvalidInput)
	}
	if restrictOwner != "" && !strings.EqualFold(certID, recNorm) {
		return store.ZoneCertificateRecord{}, ErrForbidden
	}
	if strings.EqualFold(certID, store.DefaultZoneCertID) {
		return store.ZoneCertificateRecord{}, fmt.Errorf("cert: cert_id %q is reserved for zone-scoped certificates: %w", store.DefaultZoneCertID, store.ErrInvalidInput)
	}
	if _, err := s.store.GetZoneCertificate(ctx, zone, certID); err == nil {
		return store.ZoneCertificateRecord{}, ErrZoneCertExists
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.ZoneCertificateRecord{}, err
	}
	if err := s.checkCertQuotas(ctx, zone, zoneInfo, true); err != nil {
		return store.ZoneCertificateRecord{}, err
	}

	cfg := s.cfg()
	mode := req.Mode
	if mode == "" {
		mode = store.ZoneCertModeACME
	}
	if !mode.Valid() {
		return store.ZoneCertificateRecord{}, fmt.Errorf("cert: invalid certificate mode %q", mode)
	}

	profileName, profileCfg, profileFound := s.resolveProfile(req.Profile)
	if mode == store.ZoneCertModeACME && req.Enabled && len(cfg.Profiles) > 0 && !profileFound {
		return store.ZoneCertificateRecord{}, fmt.Errorf("%w: %q", ErrInvalidProfile, profileName)
	}

	maxExistingCert, err := maxExistingCertVersion(ctx, s.store, zone, certID)
	if err != nil {
		return store.ZoneCertificateRecord{}, err
	}

	now := s.now()
	data := store.ZoneCertificateData{
		CertID:        certID,
		Scope:         store.ZoneCertScopeRecord,
		RecordName:    recNorm,
		Mode:          mode,
		Enabled:       req.Enabled,
		Profile:       profileName,
		ACMEProfile:   strings.TrimSpace(req.ACMEProfile),
		ExtraSANs:     slices.Clone(req.ExtraSANs),
		RotateOnRenew: req.RotateOnRenew,
		NextVersion:   maxExistingCert + 1,
		CreatedAt:     &now,
		UpdatedAt:     &now,
	}
	if data.RotateOnRenew == nil && cfg.DefaultRotateOnRenew {
		b := true
		data.RotateOnRenew = &b
	}

	sans, err := ComputeDesiredSANs(zone, data, cfg.MaxSANsPerCert)
	if err != nil {
		return store.ZoneCertificateRecord{}, err
	}
	data.SANs = sans

	keyID := strings.TrimSpace(req.KeyID)
	if keyID == "" {
		keyID = makeManagedKeySlug(certID)
	}
	if !store.ValidManagedKeyID(keyID) {
		return store.ZoneCertificateRecord{}, fmt.Errorf("cert: invalid key_id %q: %w", keyID, store.ErrInvalidInput)
	}
	if restrictOwner != "" {
		if req.KeyIsGlobal || strings.EqualFold(keyID, store.DefaultManagedKeyID) {
			return store.ZoneCertificateRecord{}, ErrForbidden
		}
	}
	keyZone := zone
	if req.KeyIsGlobal {
		keyZone = dns.Name{}
	}

	var items []store.EditItem
	var privateSlicesToClear [][]byte
	defer func() {
		for _, b := range privateSlicesToClear {
			clear(b)
		}
	}()

	mkRec, mkErr := s.store.GetManagedKey(ctx, keyZone, keyID)
	switch {
	case errors.Is(mkErr, store.ErrNotFound):
		if req.KeyIsGlobal {
			return store.ZoneCertificateRecord{}, ErrManagedKeyNotFound
		}
		algHint := strings.TrimSpace(req.KeyAlgorithm)
		if algHint == "" {
			algHint = profileCfg.DefaultKeyAlgorithm
		}
		alg, err := s.resolveAlgorithmForKey(algHint, profileCfg.PQCLeafSupported)
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		if err := ensureSigningAlgorithm(alg); err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		genKey, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{AllowRSA16384Generate: s.allowRSA16384()})
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		defer genKey.Clear()

		maxExistingKey, err := maxExistingManagedKeyVersion(ctx, s.store, keyZone, keyID)
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		initialKeyVer := maxExistingKey + 1

		verData, verPriv, err := buildManagedKeyVersionPayloads(keyID, initialKeyVer, genKey, store.ManagedKeyStatusActive, false, "record_cert", now)
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		defer verPriv.Clear()

		mkData := store.ManagedKeyData{
			Algorithm:      string(genKey.Algorithm),
			KeyBits:        genKey.info.KeyBits,
			Usage:          "tls",
			Description:    fmt.Sprintf("Managed key for record %s", recNorm),
			CurrentVersion: initialKeyVer,
			NextVersion:    initialKeyVer + 1,
			RotateOnRenew:  data.EffectiveRotateOnRenew(),
			Bindings:       []string{certID},
			OwnerRecord:    recNorm,
			CreatedAt:      &now,
			UpdatedAt:      &now,
		}
		mkItem, err := store.ManagedKeyEditItem(keyZone, keyID, mkData, store.Version{})
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		verItem, err := store.ManagedKeyVersionEditItem(keyZone, keyID, initialKeyVer, verData, &verPriv, store.Version{})
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		privateSlicesToClear = append(privateSlicesToClear, verItem.Private.Reveal())
		items = append(items, mkItem, verItem)

		data.KeyAlgorithm = string(genKey.Algorithm)
		data.KeyVersion = initialKeyVer
	case mkErr != nil:
		return store.ZoneCertificateRecord{}, mkErr
	default:
		if restrictOwner != "" && !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(mkRec.Data.OwnerRecord), "."), restrictOwner) {
			return store.ZoneCertificateRecord{}, ErrForbidden
		}
		mkAlg, err := NormalizeAlgorithmName(mkRec.Data.Algorithm)
		if err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		if err := ensureSigningAlgorithm(mkAlg); err != nil {
			return store.ZoneCertificateRecord{}, err
		}
		if trimmedAlg := strings.TrimSpace(req.KeyAlgorithm); trimmedAlg != "" && !strings.EqualFold(trimmedAlg, "auto") {
			reqAlg, err := s.resolveAlgorithmForKey(trimmedAlg, profileCfg.PQCLeafSupported)
			if err != nil {
				return store.ZoneCertificateRecord{}, err
			}
			if err := ensureSigningAlgorithm(reqAlg); err != nil {
				return store.ZoneCertificateRecord{}, err
			}
			if reqAlg != mkAlg {
				return store.ZoneCertificateRecord{}, fmt.Errorf("cert: requested key_algorithm %s conflicts with existing managed key %q (%s); rotate the key to change algorithm: %w", reqAlg, keyID, mkAlg, store.ErrInvalidInput)
			}
		}
		data.KeyAlgorithm = string(mkAlg)
		data.KeyVersion = mkRec.Data.CurrentVersion
		if !slices.Contains(mkRec.Data.Bindings, certID) {
			mkData := mkRec.Data
			mkData.Bindings = append(slices.Clone(mkData.Bindings), certID)
			mkData.UpdatedAt = &now
			mkItem, err := store.ManagedKeyEditItem(keyZone, keyID, mkData, mkRec.Version)
			if err != nil {
				return store.ZoneCertificateRecord{}, err
			}
			items = append(items, mkItem)
		}
	}

	data.KeyID = keyID
	data.KeyIsGlobal = req.KeyIsGlobal
	if !req.KeyIsGlobal {
		data.KeyZone = zone.String()
	}
	if data.Enabled && mode == store.ZoneCertModeACME {
		data.Status = store.ZoneCertStatusWaitingDelegation
	} else {
		data.Status = store.ZoneCertStatusDisabled
	}

	certItem, err := store.ZoneCertificateEditItem(zone, certID, data, store.Version{})
	if err != nil {
		return store.ZoneCertificateRecord{}, err
	}
	items = append(items, certItem)

	author, source := req.Actor.normalized()
	if _, err := s.store.Commit(ctx, store.Edit{
		Author: author,
		Source: source,
		Items:  items,
	}); err != nil {
		return store.ZoneCertificateRecord{}, err
	}
	return s.store.GetZoneCertificate(ctx, zone, certID)
}

func makeManagedKeySlug(certID string) string {
	var b strings.Builder
	for i := 0; i < len(certID) && b.Len() < 60; i++ {
		c := certID[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-':
			b.WriteByte(c)
		case c == '.':
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-_")
	if s == "" || !store.ValidManagedKeyID(s) {
		sum := sha256.Sum256([]byte(certID))
		return "key-" + hex.EncodeToString(sum[:8])
	}
	return s
}

// parsedZoneCertChain holds validated leaf + intermediate PEMs and metadata extracted
// from an X.509 certificate chain (classical or PQC).
type parsedZoneCertChain struct {
	leaf         *x509.Certificate
	leafSPKIDER  []byte
	certPEM      []byte
	chainPEM     []byte
	fullchainPEM []byte
	sans         []string
	serialHex    string
	ariCertID    string
}

func parseAndValidateZoneCertChain(pemBytes []byte, zone dns.Name, now time.Time, allowExpired bool) (parsedZoneCertChain, error) {
	trimmed := bytes.TrimSpace(pemBytes)
	if len(trimmed) == 0 {
		return parsedZoneCertChain{}, fmt.Errorf("%w: certificate PEM is empty", ErrInvalidCertChain)
	}
	var blocks []*pem.Block
	rest := trimmed
	for len(bytes.TrimSpace(rest)) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return parsedZoneCertChain{}, fmt.Errorf("%w: malformed PEM block", ErrInvalidCertChain)
		}
		if blk.Type != "CERTIFICATE" {
			return parsedZoneCertChain{}, fmt.Errorf("%w: unexpected PEM block type %q", ErrInvalidCertChain, blk.Type)
		}
		blocks = append(blocks, blk)
		if len(blocks) > maxManagedCertChainLen {
			return parsedZoneCertChain{}, fmt.Errorf("%w: certificate chain exceeds %d certificates", ErrInvalidCertChain, maxManagedCertChainLen)
		}
	}
	if len(blocks) == 0 {
		return parsedZoneCertChain{}, fmt.Errorf("%w: no CERTIFICATE blocks found", ErrInvalidCertChain)
	}

	certs := make([]*x509.Certificate, len(blocks))
	for i, blk := range blocks {
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return parsedZoneCertChain{}, fmt.Errorf("%w: certificate %d: %w", ErrInvalidCertChain, i, err)
		}
		certs[i] = c
	}

	leaf := certs[0]
	if leaf.IsCA {
		return parsedZoneCertChain{}, fmt.Errorf("%w: leaf certificate must not be a CA", ErrInvalidCertChain)
	}
	if !leaf.NotAfter.After(leaf.NotBefore) {
		return parsedZoneCertChain{}, fmt.Errorf("%w: certificate validity window is invalid", ErrInvalidCertChain)
	}
	if !allowExpired && now.After(leaf.NotAfter) {
		return parsedZoneCertChain{}, ErrCertificateExpired
	}

	// Validate Issuer/Subject chaining across leaf -> intermediates (and verify cryptographic
	// signature whenever supported by crypto/x509, tolerating ErrUnsupportedAlgorithm for PQC).
	for i := 0; i < len(certs)-1; i++ {
		child := certs[i]
		parent := certs[i+1]
		if !bytes.Equal(child.RawIssuer, parent.RawSubject) {
			return parsedZoneCertChain{}, fmt.Errorf("%w: certificate %d issuer does not match certificate %d subject", ErrInvalidCertChain, i, i+1)
		}
		if err := child.CheckSignatureFrom(parent); err != nil && !errors.Is(err, x509.ErrUnsupportedAlgorithm) {
			return parsedZoneCertChain{}, fmt.Errorf("%w: certificate %d signature verification failed against certificate %d: %w", ErrInvalidCertChain, i, i+1, err)
		}
	}

	leafSPKI, err := ExtractCertSPKIDER(leaf.Raw)
	if err != nil {
		return parsedZoneCertChain{}, fmt.Errorf("%w: %w", ErrInvalidCertChain, err)
	}

	// Validate SANs belong to zone.
	rawSANs := slices.Clone(leaf.DNSNames)
	if len(rawSANs) == 0 && leaf.Subject.CommonName != "" {
		rawSANs = []string{leaf.Subject.CommonName}
	}
	var sans []string
	for _, raw := range rawSANs {
		norm, err := ValidateSANForZone(zone, raw)
		if err != nil {
			return parsedZoneCertChain{}, err
		}
		if !slices.Contains(sans, norm) {
			sans = append(sans, norm)
		}
	}
	if len(sans) == 0 {
		return parsedZoneCertChain{}, fmt.Errorf("%w: leaf certificate has no DNS SANs", ErrInvalidCertChain)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blocks[0].Bytes})
	var chainBuf bytes.Buffer
	for _, blk := range blocks[1:] {
		chainBuf.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes}))
	}
	chainPEM := chainBuf.Bytes()

	var fullBuf bytes.Buffer
	fullBuf.Write(certPEM)
	fullBuf.Write(chainPEM)

	ariID, _ := ComputeARICertID(leaf.Raw)

	return parsedZoneCertChain{
		leaf:         leaf,
		leafSPKIDER:  leafSPKI,
		certPEM:      certPEM,
		chainPEM:     chainPEM,
		fullchainPEM: fullBuf.Bytes(),
		sans:         sans,
		serialHex:    strings.ToLower(leaf.SerialNumber.Text(16)),
		ariCertID:    ariID,
	}, nil
}

// UploadManualCertificate imports a manually obtained certificate chain (short or 1+ year,
// classical or PQC), either matching an existing ManagedKey in the vault by PublicKeysMatch
// or importing the provided PrivateKeyPEM, computes all 6 SHA-256 hashes + ETag, and promotes
// the certificate and key version atomically in a single SQLite commit preserving history.
func (s *ZoneCertService) UploadManualCertificate(
	ctx context.Context,
	zone dns.Name,
	certID string,
	req UploadManualCertRequest,
) (store.ZoneCertificateRecord, store.ZoneCertificateVersionRecord, error) {
	zone = zone.Lower()
	zoneInfo, err := s.CheckZoneEligible(zone)
	if err != nil {
		return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
	}
	if certID == "" {
		certID = store.DefaultZoneCertID
	}
	if !store.ValidZoneCertID(certID) {
		return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, fmt.Errorf("cert: invalid cert_id %q: %w", certID, store.ErrInvalidInput)
	}
	restrictOwner := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.RestrictKeyMatchToOwnerRecord), "."))
	disallowGlobal := req.DisallowGlobalKeyMatch || restrictOwner != ""
	if disallowGlobal && req.KeyIsGlobal {
		return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, ErrForbidden
	}
	if restrictOwner != "" {
		if certID == store.DefaultZoneCertID || strings.EqualFold(strings.TrimSpace(req.KeyID), store.DefaultManagedKeyID) {
			return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, ErrForbidden
		}
	}

	now := s.now()
	parsed, err := parseAndValidateZoneCertChain(req.CertPEM, zone, now, req.AllowExpired)
	if err != nil {
		return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
	}

	existing, existsErr := s.store.GetZoneCertificate(ctx, zone, certID)
	isNew := errors.Is(existsErr, store.ErrNotFound)
	if existsErr != nil && !isNew {
		return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, existsErr
	}
	if isNew {
		if err := s.checkCertQuotas(ctx, zone, zoneInfo, true); err != nil {
			return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
		}
		if restrictOwner != "" {
			if rawRN := strings.TrimSpace(req.RecordName); rawRN != "" &&
				!strings.EqualFold(strings.TrimSuffix(rawRN, "."), restrictOwner) {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, ErrForbidden
			}
			req.RecordName = restrictOwner
		}
		if strings.TrimSpace(req.RecordName) != "" {
			recNorm, err := ValidateSANForZone(zone, req.RecordName)
			if err != nil {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
			}
			if strings.HasPrefix(recNorm, "*.") {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, fmt.Errorf("%w: record-scoped certificate cannot target a wildcard", ErrInvalidSAN)
			}
			if !certSANsCoverName(parsed.sans, recNorm) {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, fmt.Errorf("%w: uploaded certificate SANs %v do not cover record %q", ErrInvalidSAN, parsed.sans, recNorm)
			}
		}
	} else {
		if restrictOwner != "" && (existing.Data.Scope != store.ZoneCertScopeRecord ||
			!strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(existing.Data.RecordName), "."), restrictOwner)) {
			return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, ErrForbidden
		}
		if !store.IsActiveZoneCert(existing.Data) {
			if err := s.checkCertQuotas(ctx, zone, zoneInfo, false); err != nil {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
			}
		}
		if existing.Data.Scope == store.ZoneCertScopeRecord && existing.Data.RecordName != "" {
			if !certSANsCoverName(parsed.sans, existing.Data.RecordName) {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, fmt.Errorf("%w: uploaded certificate SANs %v do not cover record %q", ErrInvalidSAN, parsed.sans, existing.Data.RecordName)
			}
		}
	}

	var items []store.EditItem
	var privateSlicesToClear [][]byte
	defer func() {
		for _, b := range privateSlicesToClear {
			clear(b)
		}
	}()

	var (
		boundKeyZone    dns.Name
		boundKeyGlobal  bool
		boundKeyID      string
		boundKeyVersion uint64
		boundKeyAlg     string
		boundPrivPEM    []byte
		boundPubPEM     []byte
	)
	defer func() { clear(boundPrivPEM) }()

	if len(bytes.TrimSpace(req.PrivateKeyPEM)) > 0 {
		privKey, err := ParseAsymmetricPrivateKey(req.PrivateKeyPEM, req.Passphrase)
		if err != nil {
			return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
		}
		defer privKey.Clear()

		if !privKey.Info().CanSign {
			return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, fmt.Errorf("%w: algorithm %s cannot sign TLS certificates", ErrUnsupportedAlgorithm, privKey.Algorithm)
		}

		if !PublicKeysMatch(parsed.leafSPKIDER, privKey.SPKIDER()) {
			return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, ErrKeyMismatch
		}

		targetKeyID := strings.TrimSpace(req.KeyID)
		targetKeyIsGlobal := req.KeyIsGlobal
		if targetKeyID == "" && !isNew && existing.Data.KeyID != "" {
			targetKeyID = existing.Data.KeyID
			if !targetKeyIsGlobal && existing.Data.KeyIsGlobal {
				targetKeyIsGlobal = true
			}
		}
		if targetKeyID == "" {
			if certID == store.DefaultZoneCertID {
				targetKeyID = store.DefaultManagedKeyID
			} else {
				targetKeyID = makeManagedKeySlug(certID)
			}
		}
		if !store.ValidManagedKeyID(targetKeyID) {
			return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, fmt.Errorf("cert: invalid key_id %q: %w", targetKeyID, store.ErrInvalidInput)
		}
		if disallowGlobal && targetKeyIsGlobal {
			return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, ErrForbidden
		}
		if restrictOwner != "" && (targetKeyIsGlobal || strings.EqualFold(targetKeyID, store.DefaultManagedKeyID)) {
			return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, ErrForbidden
		}

		targetKeyZone := zone
		if targetKeyIsGlobal {
			targetKeyZone = dns.Name{}
		}

		mkRec, mkErr := s.store.GetManagedKey(ctx, targetKeyZone, targetKeyID)
		switch {
		case errors.Is(mkErr, store.ErrNotFound):
			maxExistingKey, err := maxExistingManagedKeyVersion(ctx, s.store, targetKeyZone, targetKeyID)
			if err != nil {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
			}
			initialKeyVer := maxExistingKey + 1

			verData, verPriv, err := buildManagedKeyVersionPayloads(targetKeyID, initialKeyVer, privKey, store.ManagedKeyStatusActive, true, "manual_upload", now)
			if err != nil {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
			}
			boundPrivPEM = bytes.Clone(verPriv.PKCS8PEM)
			boundPubPEM = []byte(verData.PublicKeyPEM)

			ownerRec := restrictOwner
			if ownerRec == "" && !targetKeyIsGlobal && targetKeyID != store.DefaultManagedKeyID {
				if !isNew && existing.Data.Scope == store.ZoneCertScopeRecord && existing.Data.RecordName != "" {
					ownerRec = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(existing.Data.RecordName), "."))
				} else if isNew && strings.TrimSpace(req.RecordName) != "" {
					ownerRec = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.RecordName), "."))
				}
			}
			mkData := store.ManagedKeyData{
				Algorithm:      string(privKey.Algorithm),
				KeyBits:        privKey.info.KeyBits,
				Usage:          "tls",
				CurrentVersion: initialKeyVer,
				NextVersion:    initialKeyVer + 1,
				Bindings:       []string{certID},
				OwnerRecord:    ownerRec,
				CreatedAt:      &now,
				UpdatedAt:      &now,
			}
			mkItem, err := store.ManagedKeyEditItem(targetKeyZone, targetKeyID, mkData, store.Version{})
			if err != nil {
				verPriv.Clear()
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
			}
			verItem, err := store.ManagedKeyVersionEditItem(targetKeyZone, targetKeyID, initialKeyVer, verData, &verPriv, store.Version{})
			verPriv.Clear()
			if err != nil {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
			}
			privateSlicesToClear = append(privateSlicesToClear, verItem.Private.Reveal())
			items = append(items, mkItem, verItem)

			boundKeyVersion = initialKeyVer
		case mkErr != nil:
			return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, mkErr
		default:
			if restrictOwner != "" && !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(mkRec.Data.OwnerRecord), "."), restrictOwner) {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, ErrForbidden
			}
			// Create vN+1 on existing key and retire vN.
			maxExistingKey, err := maxExistingManagedKeyVersion(ctx, s.store, targetKeyZone, targetKeyID)
			if err != nil {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
			}
			nextKeyVer := computeNextVersion(mkRec.Data.NextVersion, mkRec.Data.CurrentVersion, maxExistingKey)
			verData, verPriv, err := buildManagedKeyVersionPayloads(targetKeyID, nextKeyVer, privKey, store.ManagedKeyStatusActive, true, "manual_upload", now)
			if err != nil {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
			}
			boundPrivPEM = bytes.Clone(verPriv.PKCS8PEM)
			boundPubPEM = []byte(verData.PublicKeyPEM)

			if mkRec.Data.CurrentVersion > 0 {
				if prevVer, perr := s.store.GetManagedKeyVersion(ctx, targetKeyZone, targetKeyID, mkRec.Data.CurrentVersion); perr == nil && prevVer.Data.Status == store.ManagedKeyStatusActive {
					prevData := prevVer.Data
					prevData.Status = store.ManagedKeyStatusRetired
					prevData.ReplacedAt = &now
					prevItem, err := store.ManagedKeyVersionEditItem(targetKeyZone, targetKeyID, prevVer.KeyVersion, prevData, nil, prevVer.Version)
					if err != nil {
						verPriv.Clear()
						return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
					}
					items = append(items, prevItem)
				}
			}

			verItem, err := store.ManagedKeyVersionEditItem(targetKeyZone, targetKeyID, nextKeyVer, verData, &verPriv, store.Version{})
			verPriv.Clear()
			if err != nil {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
			}
			privateSlicesToClear = append(privateSlicesToClear, verItem.Private.Reveal())

			mkData := mkRec.Data
			mkData.Algorithm = string(privKey.Algorithm)
			mkData.KeyBits = privKey.info.KeyBits
			mkData.CurrentVersion = nextKeyVer
			mkData.NextVersion = nextKeyVer + 1
			mkData.UpdatedAt = &now
			mkData.LastRotatedAt = &now
			mkData.LastRotationReason = "manual_upload"
			if !slices.Contains(mkData.Bindings, certID) {
				mkData.Bindings = append(slices.Clone(mkData.Bindings), certID)
			}
			mkItem, err := store.ManagedKeyEditItem(targetKeyZone, targetKeyID, mkData, mkRec.Version)
			if err != nil {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
			}
			items = append(items, verItem, mkItem)
			boundKeyVersion = nextKeyVer
		}

		boundKeyZone = targetKeyZone
		boundKeyGlobal = targetKeyIsGlobal
		boundKeyID = targetKeyID
		boundKeyAlg = string(privKey.Algorithm)
	} else {
		// Match against existing managed keys in zone (and global vault when allowed).
		matchedZone, matchedGlobal, matchedVer, err := s.findMatchingManagedKeyVersion(ctx, zone, req.KeyID, req.KeyIsGlobal, restrictOwner, disallowGlobal, parsed.leafSPKIDER)
		if err != nil {
			return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
		}
		if matchedVer.Data.Algorithm != "" {
			if mAlg, aerr := NormalizeAlgorithmName(matchedVer.Data.Algorithm); aerr == nil {
				if err := ensureSigningAlgorithm(mAlg); err != nil {
					return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
				}
			}
		}
		privPayload, err := s.store.GetManagedKeyVersionPrivate(ctx, matchedZone, matchedVer.KeyID, matchedVer.KeyVersion)
		if err != nil {
			if errors.Is(err, store.ErrPrivateMissing) {
				return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, ErrPrivateKeyMissing
			}
			return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
		}
		if len(privPayload.PKCS8PEM) > 0 {
			boundPrivPEM = bytes.Clone(privPayload.PKCS8PEM)
		} else if len(privPayload.PKCS8DER) > 0 {
			boundPrivPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privPayload.PKCS8DER})
		}
		privPayload.Clear()

		// Ensure the matched ManagedKey tracks this certificate in its Bindings list.
		if mkRec, mkErr := s.store.GetManagedKey(ctx, matchedZone, matchedVer.KeyID); mkErr == nil {
			if !slices.Contains(mkRec.Data.Bindings, certID) {
				mkData := mkRec.Data
				mkData.Bindings = append(slices.Clone(mkData.Bindings), certID)
				mkData.UpdatedAt = &now
				mkItem, err := store.ManagedKeyEditItem(matchedZone, matchedVer.KeyID, mkData, mkRec.Version)
				if err != nil {
					return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
				}
				items = append(items, mkItem)
			}
		}

		boundPubPEM = []byte(matchedVer.Data.PublicKeyPEM)
		boundKeyZone = matchedZone
		boundKeyGlobal = matchedGlobal
		boundKeyID = matchedVer.KeyID
		boundKeyVersion = matchedVer.KeyVersion
		boundKeyAlg = matchedVer.Data.Algorithm
	}

	hashes := ComputeZoneCertHashes(boundPrivPEM, boundPubPEM, parsed.certPEM, parsed.chainPEM, parsed.fullchainPEM)
	etag := FormatETag(hashes.BundleSHA256)

	maxExistingCert, err := maxExistingCertVersion(ctx, s.store, zone, certID)
	if err != nil {
		return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
	}

	var certData store.ZoneCertificateData
	var certBase store.Version
	nextCertVer := computeNextVersion(0, 0, maxExistingCert)
	if isNew {
		scope := store.ZoneCertScopeZone
		if certID != store.DefaultZoneCertID || strings.TrimSpace(req.RecordName) != "" {
			scope = store.ZoneCertScopeRecord
		}
		recName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.RecordName), "."))
		if scope == store.ZoneCertScopeRecord && recName == "" {
			for _, san := range parsed.sans {
				if !strings.HasPrefix(san, "*.") {
					recName = san
					break
				}
			}
		}
		certData = store.ZoneCertificateData{
			CertID:     certID,
			Scope:      scope,
			RecordName: recName,
			CreatedAt:  &now,
		}
	} else {
		certData = existing.Data
		certBase = existing.Version
		nextCertVer = computeNextVersion(existing.Data.NextVersion, existing.Data.CurrentVersion, maxExistingCert)
		// Mark previous official certificate version as replaced.
		if existing.Data.CurrentVersion > 0 {
			if prevCertVer, perr := s.store.GetZoneCertificateVersion(ctx, zone, certID, existing.Data.CurrentVersion); perr == nil {
				prevData := prevCertVer.Data
				prevData.ReplacedAt = &now
				prevItem, err := store.ZoneCertificateVersionEditItem(zone, certID, prevCertVer.CertVersion, prevData, prevCertVer.Version)
				if err != nil {
					return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
				}
				items = append(items, prevItem)
			}
		}
	}
	if req.ExpectedVersion != nil {
		certBase = *req.ExpectedVersion
	}

	nb := parsed.leaf.NotBefore.UTC()
	na := parsed.leaf.NotAfter.UTC()
	keyZoneStr := ""
	if !boundKeyGlobal {
		keyZoneStr = boundKeyZone.String()
	}

	verData := store.ZoneCertificateVersionData{
		CertID:       certID,
		Version:      nextCertVer,
		Mode:         store.ZoneCertModeManual,
		KeyZone:      keyZoneStr,
		KeyIsGlobal:  boundKeyGlobal,
		KeyID:        boundKeyID,
		KeyVersion:   boundKeyVersion,
		KeyAlgorithm: boundKeyAlg,
		SANs:         parsed.sans,
		Issuer:       parsed.leaf.Issuer.String(),
		Subject:      parsed.leaf.Subject.String(),
		Serial:       parsed.serialHex,
		NotBefore:    &nb,
		NotAfter:     &na,
		CertPEM:      string(parsed.certPEM),
		ChainPEM:     string(parsed.chainPEM),
		FullchainPEM: string(parsed.fullchainPEM),
		PublicKeyPEM: string(boundPubPEM),
		Hashes:       hashes,
		ETag:         etag,
		ARICertID:    parsed.ariCertID,
		IssuedAt:     &now,
	}
	verItem, err := store.ZoneCertificateVersionEditItem(zone, certID, nextCertVer, verData, store.Version{})
	if err != nil {
		return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
	}

	certData.Mode = store.ZoneCertModeManual
	certData.Enabled = false
	certData.KeyZone = keyZoneStr
	certData.KeyIsGlobal = boundKeyGlobal
	certData.KeyID = boundKeyID
	certData.KeyVersion = boundKeyVersion
	certData.KeyAlgorithm = boundKeyAlg
	certData.Status = store.ZoneCertStatusActive
	certData.CurrentVersion = nextCertVer
	certData.NextVersion = nextCertVer + 1
	certData.SANs = parsed.sans
	certData.Issuer = parsed.leaf.Issuer.String()
	certData.Serial = parsed.serialHex
	certData.NotBefore = &nb
	certData.NotAfter = &na
	certData.Hashes = &hashes
	certData.ETag = etag
	certData.LastError = ""
	certData.LastErrorCode = ""
	certData.FailureCount = 0
	certData.NextAttemptAt = nil
	certData.ARIWindow = nil
	certData.NextARICheckAt = nil
	certData.PendingOrderURL = ""
	certData.PendingOrderPhase = ""
	certData.PendingOrderExpiresAt = nil
	certData.PendingKeyVersion = 0
	certData.UpdatedAt = &now

	certItem, err := store.ZoneCertificateEditItem(zone, certID, certData, certBase)
	if err != nil {
		return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
	}
	items = append(items, verItem, certItem)

	author, source := req.Actor.normalized()
	if _, err := s.store.Commit(ctx, store.Edit{
		Author: author,
		Source: source,
		Items:  items,
	}); err != nil {
		return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
	}

	outCert, err := s.store.GetZoneCertificate(ctx, zone, certID)
	if err != nil {
		return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
	}
	outVer, err := s.store.GetZoneCertificateVersion(ctx, zone, certID, nextCertVer)
	if err != nil {
		return store.ZoneCertificateRecord{}, store.ZoneCertificateVersionRecord{}, err
	}
	return outCert, outVer, nil
}

func (s *ZoneCertService) findMatchingManagedKeyVersion(
	ctx context.Context,
	zone dns.Name,
	preferredKeyID string,
	preferredGlobal bool,
	restrictOwner string,
	disallowGlobal bool,
	leafSPKIDER []byte,
) (dns.Name, bool, store.ManagedKeyVersionRecord, error) {
	checkVersions := func(keyZone dns.Name, keyID string) (store.ManagedKeyVersionRecord, bool, error) {
		versions, err := s.store.ListManagedKeyVersions(ctx, keyZone, keyID)
		if err != nil {
			return store.ManagedKeyVersionRecord{}, false, err
		}
		// Check newest versions first.
		for i := len(versions) - 1; i >= 0; i-- {
			v := versions[i]
			blk, _ := pem.Decode([]byte(v.Data.PublicKeyPEM))
			if blk == nil {
				continue
			}
			if PublicKeysMatch(leafSPKIDER, blk.Bytes) {
				return v, true, nil
			}
		}
		return store.ManagedKeyVersionRecord{}, false, nil
	}

	ownerAllowed := func(k store.ManagedKeyRecord) bool {
		if k.Zone.IsRoot() && (disallowGlobal || restrictOwner != "") {
			return false
		}
		if restrictOwner == "" {
			return true
		}
		if strings.EqualFold(k.KeyID, store.DefaultManagedKeyID) {
			return false
		}
		return strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(k.Data.OwnerRecord), "."), restrictOwner)
	}

	if preferredKeyID != "" {
		if (disallowGlobal || restrictOwner != "") && preferredGlobal {
			return dns.Name{}, false, store.ManagedKeyVersionRecord{}, ErrForbidden
		}
		if restrictOwner != "" {
			if strings.EqualFold(preferredKeyID, store.DefaultManagedKeyID) {
				return dns.Name{}, false, store.ManagedKeyVersionRecord{}, ErrForbidden
			}
			mkRec, mkErr := s.store.GetManagedKey(ctx, zone, preferredKeyID)
			if mkErr == nil && !ownerAllowed(mkRec) {
				return dns.Name{}, false, store.ManagedKeyVersionRecord{}, ErrForbidden
			}
			if mkErr != nil && !errors.Is(mkErr, store.ErrNotFound) {
				return dns.Name{}, false, store.ManagedKeyVersionRecord{}, mkErr
			}
		}
		kz := zone
		if preferredGlobal {
			kz = dns.Name{}
		}
		v, ok, err := checkVersions(kz, preferredKeyID)
		if err != nil {
			return dns.Name{}, false, store.ManagedKeyVersionRecord{}, err
		}
		if ok {
			return kz, preferredGlobal, v, nil
		}
		return dns.Name{}, false, store.ManagedKeyVersionRecord{}, ErrCertificateNoMatchingKey
	}

	// Scan allowed zone keys first.
	z := zone.Lower()
	zoneKeys, zErr := s.store.ListManagedKeys(ctx, &z)
	if zErr == nil {
		for _, k := range zoneKeys {
			if !ownerAllowed(k) {
				continue
			}
			if v, ok, err := checkVersions(z, k.KeyID); err == nil && ok {
				return z, false, v, nil
			}
		}
	}
	empty := dns.Name{}
	if !disallowGlobal && restrictOwner == "" {
		if globalKeys, err := s.store.ListManagedKeys(ctx, &empty); err == nil {
			for _, k := range globalKeys {
				if v, ok, err := checkVersions(empty, k.KeyID); err == nil && ok {
					return empty, true, v, nil
				}
			}
		}
		return dns.Name{}, false, store.ManagedKeyVersionRecord{}, ErrCertificateNoMatchingKey
	}
	// Self-service caller: never bind to a disallowed zone key or global key; if the uploaded
	// certificate's public key matches one of those forbidden keys, return ErrForbidden explicitly.
	if zErr == nil {
		for _, k := range zoneKeys {
			if ownerAllowed(k) {
				continue
			}
			if _, ok, err := checkVersions(z, k.KeyID); err == nil && ok {
				return dns.Name{}, false, store.ManagedKeyVersionRecord{}, ErrForbidden
			}
		}
	}
	if globalKeys, err := s.store.ListManagedKeys(ctx, &empty); err == nil {
		for _, k := range globalKeys {
			if _, ok, err := checkVersions(empty, k.KeyID); err == nil && ok {
				return dns.Name{}, false, store.ManagedKeyVersionRecord{}, ErrForbidden
			}
		}
	}
	return dns.Name{}, false, store.ManagedKeyVersionRecord{}, ErrCertificateNoMatchingKey
}

// BuildCertificateBundle assembles a complete CertificateBundle atomically bound to the
// exact (key_id, key_version) of the requested certificate version (or CurrentVersion when
// version == 0). Private key material is included only when includePrivate is true.
func (s *ZoneCertService) BuildCertificateBundle(
	ctx context.Context,
	zone dns.Name,
	certID string,
	version uint64,
	includePrivate bool,
	exportOpts ExportKeyOptions,
) (*CertificateBundle, error) {
	zone = zone.Lower()
	if certID == "" {
		certID = store.DefaultZoneCertID
	}
	if version == 0 {
		rec, err := s.store.GetZoneCertificate(ctx, zone, certID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, ErrZoneCertNotFound
			}
			return nil, err
		}
		if rec.Data.CurrentVersion == 0 {
			return nil, ErrZoneCertVersionNotFound
		}
		version = rec.Data.CurrentVersion
	}

	verRec, err := s.store.GetZoneCertificateVersion(ctx, zone, certID, version)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrZoneCertVersionNotFound
		}
		return nil, err
	}
	vd := verRec.Data

	var privPEM []byte
	if includePrivate {
		keyZone := zone
		if vd.KeyIsGlobal {
			keyZone = dns.Name{}
		} else if vd.KeyZone != "" {
			if parsed, perr := dns.ParseName(vd.KeyZone); perr == nil {
				keyZone = parsed.Lower()
			}
		}
		privPEM, _, err = s.ExportManagedKeyPrivate(ctx, keyZone, vd.KeyID, vd.KeyVersion, exportOpts)
		if err != nil {
			return nil, err
		}
		defer clear(privPEM)
	}

	etag := vd.ETag
	if etag == "" && vd.Hashes.BundleSHA256 != "" {
		etag = FormatETag(vd.Hashes.BundleSHA256)
	}
	return &CertificateBundle{
		Zone:          zone.String(),
		CertID:        certID,
		CertVersion:   verRec.CertVersion,
		Mode:          vd.Mode,
		KeyID:         vd.KeyID,
		KeyVersion:    vd.KeyVersion,
		KeyAlgorithm:  vd.KeyAlgorithm,
		SANs:          slices.Clone(vd.SANs),
		Issuer:        vd.Issuer,
		Serial:        vd.Serial,
		NotBefore:     vd.NotBefore,
		NotAfter:      vd.NotAfter,
		PrivateKeyPEM: bytes.Clone(privPEM),
		PublicKey:     vd.PublicKeyPEM,
		Certificate:   vd.CertPEM,
		Intermediate:  vd.ChainPEM,
		Fullchain:     vd.FullchainPEM,
		Hashes:        vd.Hashes,
		SHA256SUMS:    FormatSHA256SUMS(vd.Hashes),
		ETag:          etag,
	}, nil
}

// GetCertificateFile returns a single downloadable artifact file ("privkey.pem", "pubkey.pem",
// "cert.pem", "chain.pem", "fullchain.pem", or "SHA256SUMS") atomically bound to the same
// (key_id, key_version) and sharing the canonical bundle ETag.
func (s *ZoneCertService) GetCertificateFile(
	ctx context.Context,
	zone dns.Name,
	certID string,
	version uint64,
	fileName string,
	exportOpts ExportKeyOptions,
) (*CertificateFile, error) {
	includePrivate := fileName == "privkey.pem"
	switch fileName {
	case "privkey.pem", "pubkey.pem", "cert.pem", "chain.pem", "fullchain.pem", "SHA256SUMS":
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidFileName, fileName)
	}

	bundle, err := s.BuildCertificateBundle(ctx, zone, certID, version, includePrivate, exportOpts)
	if err != nil {
		return nil, err
	}
	defer bundle.Clear()

	file := &CertificateFile{
		FileName:    fileName,
		ETag:        bundle.ETag,
		CertVersion: bundle.CertVersion,
		KeyID:       bundle.KeyID,
		KeyVersion:  bundle.KeyVersion,
		IsPrivate:   includePrivate,
	}
	switch fileName {
	case "privkey.pem":
		file.ContentType = "application/x-pem-file"
		file.Content = bytes.Clone(bundle.PrivateKeyPEM)
	case "pubkey.pem":
		file.ContentType = "application/x-pem-file"
		file.Content = []byte(bundle.PublicKey)
	case "cert.pem":
		file.ContentType = "application/x-pem-file"
		file.Content = []byte(bundle.Certificate)
	case "chain.pem":
		file.ContentType = "application/x-pem-file"
		file.Content = []byte(bundle.Intermediate)
	case "fullchain.pem":
		file.ContentType = "application/x-pem-file"
		file.Content = []byte(bundle.Fullchain)
	case "SHA256SUMS":
		file.ContentType = "text/plain; charset=utf-8"
		file.Content = []byte(bundle.SHA256SUMS)
	}
	return file, nil
}

// DeleteZoneCertificate removes a ZoneCertificate. When keepHistory is true, historical
// KindZoneCertificateVersion items are retained for audit/retention; when false, all
// versions are deleted together in the same atomic SQLite commit.
func (s *ZoneCertService) DeleteZoneCertificate(ctx context.Context, zone dns.Name, certID string, keepHistory bool, actor EditActor) error {
	zone = zone.Lower()
	if certID == "" {
		certID = store.DefaultZoneCertID
	}
	rec, err := s.store.GetZoneCertificate(ctx, zone, certID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrZoneCertNotFound
		}
		return err
	}

	versions, err := s.store.ListZoneCertificateVersions(ctx, zone, certID)
	if err != nil {
		return err
	}

	type keyRef struct {
		zone  dns.Name
		keyID string
	}
	candidateKeys := make(map[string]keyRef)
	var candidateOrder []string
	addCandidate := func(kzStr string, isGlobal bool, keyID string) {
		if keyID == "" {
			return
		}
		kz := resolveKeyZone(zone, kzStr, isGlobal).Lower()
		k := kz.String() + "\x00" + keyID
		if _, exists := candidateKeys[k]; !exists {
			candidateKeys[k] = keyRef{zone: kz, keyID: keyID}
			candidateOrder = append(candidateOrder, k)
		}
	}
	addCandidate(rec.Data.KeyZone, rec.Data.KeyIsGlobal, rec.Data.KeyID)

	items := []store.EditItem{{Key: rec.Key, Base: rec.Version}}
	retainedKeys := make(map[string]struct{})
	if !keepHistory {
		for _, v := range versions {
			addCandidate(v.Data.KeyZone, v.Data.KeyIsGlobal, v.Data.KeyID)
			items = append(items, store.EditItem{Key: v.Key, Base: v.Version})
		}
	} else {
		for _, v := range versions {
			if v.Data.KeyID == "" {
				continue
			}
			kz := resolveKeyZone(zone, v.Data.KeyZone, v.Data.KeyIsGlobal).Lower()
			retainedKeys[kz.String()+"\x00"+v.Data.KeyID] = struct{}{}
		}
	}

	now := s.now()
	for _, k := range candidateOrder {
		if _, retained := retainedKeys[k]; retained {
			continue
		}
		ref := candidateKeys[k]
		mkRec, mkErr := s.store.GetManagedKey(ctx, ref.zone, ref.keyID)
		if mkErr != nil {
			if errors.Is(mkErr, store.ErrNotFound) {
				continue
			}
			return mkErr
		}
		if !slices.Contains(mkRec.Data.Bindings, certID) {
			continue
		}
		mkData := mkRec.Data
		newBindings := make([]string, 0, len(mkData.Bindings))
		for _, b := range mkData.Bindings {
			if b != certID {
				newBindings = append(newBindings, b)
			}
		}
		mkData.Bindings = newBindings
		mkData.UpdatedAt = &now
		mkItem, err := store.ManagedKeyEditItem(ref.zone, ref.keyID, mkData, mkRec.Version)
		if err != nil {
			return err
		}
		items = append(items, mkItem)
	}

	author, source := actor.normalized()
	_, err = s.store.Commit(ctx, store.Edit{
		Author: author,
		Source: source,
		Items:  items,
	})
	return err
}

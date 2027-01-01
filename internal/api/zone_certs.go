package api

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	maxManagedKeyPEMLen = 262144
	maxZoneCertPEMLen   = 524288
)

// --- Public Policy & Summary Views (F23) ---

type keyPolicyPublicView struct {
	RequireReauthForDownload       bool `json:"require_reauth_for_download"`
	RequireEncryptedExport         bool `json:"require_encrypted_export"`
	ZoneCertificatesEnabled        bool `json:"zone_certificates_enabled"`
	ZoneCertificatesDefaultEnabled bool `json:"zone_certificates_default_enabled"`
	AllowRSA16384Generate          bool `json:"allow_rsa_16384_generate"`
}

type zoneCertificatesSummaryView struct {
	Total   int `json:"total"`
	Active  int `json:"active"`
	Pending int `json:"pending"`
	Error   int `json:"error"`
	Zones   int `json:"zones"`
}

type managedKeysSummaryView struct {
	Total       int `json:"total"`
	Global      int `json:"global"`
	Zone        int `json:"zone"`
	PostQuantum int `json:"post_quantum"`
}

func (a *API) zoneCertConfig() config.ZoneCertificatesConfig {
	if a.ZoneCertConfig != nil {
		return a.ZoneCertConfig()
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

func (a *API) keysConfig() config.KeysConfig {
	if a.KeysConfig != nil {
		return a.KeysConfig()
	}
	var kc config.KeysConfig
	if a.Auth != nil {
		p := a.Auth.KeyPolicy()
		kc.RequireReauthForDownload = p.RequireReauthForDownload
		kc.RequireEncryptedExport = p.RequireEncryptedExport
		kc.ZoneCertRequireSpecialCapability = p.ZoneCertRequireSpecialCapability
		kc.RequireSpecialTokenCapability = p.RequireSpecialTokenCapability
	}
	return kc
}

func (a *API) publicKeyPolicy() keyPolicyPublicView {
	zc := a.zoneCertConfig()
	kc := a.keysConfig()
	reqReauth := kc.RequireReauthForDownload
	reqEnc := kc.RequireEncryptedExport
	if a.Auth != nil {
		p := a.Auth.KeyPolicy()
		reqReauth = p.RequireReauthForDownload
		reqEnc = p.RequireEncryptedExport
	}
	return keyPolicyPublicView{
		RequireReauthForDownload:       reqReauth,
		RequireEncryptedExport:         reqEnc,
		ZoneCertificatesEnabled:        zc.Enabled,
		ZoneCertificatesDefaultEnabled: zc.DefaultEnabled,
		AllowRSA16384Generate:          kc.AllowRSA16384Generate,
	}
}

func unwrapConcreteStore(s Store) *store.Store {
	if s == nil {
		return nil
	}
	if st, ok := s.(*store.Store); ok {
		return st
	}
	if u, ok := s.(interface{ UnwrapStore() *store.Store }); ok {
		return u.UnwrapStore()
	}
	return nil
}

func (a *API) zoneCertService() (*cert.ZoneCertService, error) {
	if a.ZoneCertService != nil {
		return a.ZoneCertService, nil
	}
	if a.ZoneCerts != nil && a.ZoneCerts.Service() != nil {
		return a.ZoneCerts.Service(), nil
	}
	a.zoneCertOnce.Do(func() {
		if st := unwrapConcreteStore(a.Store); st != nil {
			svc, err := cert.NewZoneCertService(cert.ZoneCertServiceConfig{
				Store:                 st,
				Config:                a.zoneCertConfig,
				AllowRSA16384Generate: func() bool { return a.keysConfig().AllowRSA16384Generate },
				Now:                   a.now,
			})
			if err == nil {
				a.zoneCertSvc = svc
			}
		}
	})
	if a.zoneCertSvc == nil {
		return nil, newProblem("internal_error", "Zone certificate service is not initialized.")
	}
	return a.zoneCertSvc, nil
}

func (a *API) zoneCertAndManagedKeySummary(r *request, visZones map[string]bool) (zoneCertificatesSummaryView, managedKeysSummaryView, error) {
	var zcSum zoneCertificatesSummaryView
	certs, err := a.Store.ListZoneCertificates(r, nil)
	if err != nil {
		return zcSum, managedKeysSummaryView{}, err
	}
	zonesWithCerts := make(map[string]bool)
	for _, c := range certs {
		zk := c.Zone.Lower().String()
		if !visZones[zk] {
			continue
		}
		zonesWithCerts[zk] = true
		zcSum.Total++
		switch c.Data.Status {
		case store.ZoneCertStatusActive:
			zcSum.Active++
		case store.ZoneCertStatusWaitingDelegation, store.ZoneCertStatusIssuing, store.ZoneCertStatusRenewing:
			zcSum.Pending++
		case store.ZoneCertStatusError, store.ZoneCertStatusCAABlocked:
			zcSum.Error++
		}
	}
	zcSum.Zones = len(zonesWithCerts)

	var mkSum managedKeysSummaryView
	isGlobalAdmin := r.caller.Check(r, auth.Request{Action: auth.ManageZoneCertAccounts}) == nil
	keys, err := a.Store.ListManagedKeys(r, nil)
	if err != nil {
		return zcSum, mkSum, err
	}
	for _, k := range keys {
		if k.Zone.IsRoot() {
			if !isGlobalAdmin {
				continue
			}
			mkSum.Global++
		} else {
			if !visZones[k.Zone.Lower().String()] {
				continue
			}
			mkSum.Zone++
		}
		mkSum.Total++
		if alg, aerr := cert.NormalizeAlgorithmName(k.Data.Algorithm); aerr == nil {
			if info, ok := cert.LookupAlgorithm(alg); ok && info.PostQuantum {
				mkSum.PostQuantum++
			}
		}
	}
	return zcSum, mkSum, nil
}

// --- DTOs & Conversions ---

type zoneCertView struct {
	Zone            string                   `json:"zone"`
	CertID          string                   `json:"cert_id"`
	Scope           string                   `json:"scope"`
	RecordName      *string                  `json:"record_name"`
	Mode            string                   `json:"mode"`
	Enabled         bool                     `json:"enabled"`
	DNS01Enabled    bool                     `json:"dns01_enabled"`
	Profile         *string                  `json:"profile"`
	ACMEProfile     *string                  `json:"acme_profile"`
	IncludeApex     bool                     `json:"include_apex"`
	IncludeWildcard bool                     `json:"include_wildcard"`
	ExtraSANs       []string                 `json:"extra_sans,omitempty"`
	KeyID           *string                  `json:"key_id"`
	KeyIsGlobal     bool                     `json:"key_is_global"`
	KeyVersion      uint64                   `json:"key_version"`
	KeyAlgorithm    *string                  `json:"key_algorithm"`
	RotateOnRenew   bool                     `json:"rotate_on_renew"`
	Status          string                   `json:"status"`
	CurrentVersion  uint64                   `json:"current_version"`
	SANs            []string                 `json:"sans"`
	Issuer          *string                  `json:"issuer"`
	Serial          *string                  `json:"serial"`
	NotBefore       *time.Time               `json:"not_before"`
	NotAfter        *time.Time               `json:"not_after"`
	Hashes          *store.ZoneCertHashes    `json:"hashes"`
	ETag            *string                  `json:"etag"`
	LastError       *string                  `json:"last_error"`
	LastErrorCode   *string                  `json:"last_error_code"`
	FailureCount    int                      `json:"failure_count"`
	LastAttemptAt   *time.Time               `json:"last_attempt_at"`
	NextAttemptAt   *time.Time               `json:"next_attempt_at"`
	ARIWindow       *store.ZoneCertARIWindow `json:"ari_window"`
	CreatedAt       *time.Time               `json:"created_at"`
	UpdatedAt       *time.Time               `json:"updated_at"`
	Version         *string                  `json:"version"`
}

func viewZoneCert(rec store.ZoneCertificateRecord) zoneCertView {
	d := rec.Data
	scope := string(d.Scope)
	if scope == "" {
		scope = string(store.ZoneCertScopeZone)
	}
	mode := string(d.Mode)
	if mode == "" {
		mode = string(store.ZoneCertModeACME)
	}
	status := string(d.Status)
	if status == "" {
		status = string(store.ZoneCertStatusDisabled)
	}
	var verPtr *string
	if !rec.Version.IsZero() {
		vs := rec.Version.String()
		verPtr = &vs
	}
	return zoneCertView{
		Zone:            nameText(rec.Zone),
		CertID:          rec.CertID,
		Scope:           scope,
		RecordName:      orNull(d.RecordName),
		Mode:            mode,
		Enabled:         d.Enabled,
		DNS01Enabled:    d.DNS01Enabled,
		Profile:         orNull(d.Profile),
		ACMEProfile:     orNull(d.ACMEProfile),
		IncludeApex:     d.EffectiveIncludeApex(),
		IncludeWildcard: d.EffectiveIncludeWildcard(),
		ExtraSANs:       slices.Clone(d.ExtraSANs),
		KeyID:           orNull(d.KeyID),
		KeyIsGlobal:     d.KeyIsGlobal,
		KeyVersion:      d.KeyVersion,
		KeyAlgorithm:    orNull(d.KeyAlgorithm),
		RotateOnRenew:   d.EffectiveRotateOnRenew(),
		Status:          status,
		CurrentVersion:  d.CurrentVersion,
		SANs:            cloneOrEmpty(d.SANs),
		Issuer:          orNull(d.Issuer),
		Serial:          orNull(d.Serial),
		NotBefore:       d.NotBefore,
		NotAfter:        d.NotAfter,
		Hashes:          d.Hashes,
		ETag:            orNull(d.ETag),
		LastError:       orNull(d.LastError),
		LastErrorCode:   orNull(d.LastErrorCode),
		FailureCount:    d.FailureCount,
		LastAttemptAt:   d.LastAttemptAt,
		NextAttemptAt:   d.NextAttemptAt,
		ARIWindow:       d.ARIWindow,
		CreatedAt:       d.CreatedAt,
		UpdatedAt:       d.UpdatedAt,
		Version:         verPtr,
	}
}

func defaultDisabledZoneCertView(zone dns.Name, cfg config.ZoneCertificatesConfig) zoneCertView {
	zText := nameText(zone)
	apex := cfg.DefaultIncludeApex
	wild := cfg.DefaultIncludeWildcard
	if !apex && !wild {
		apex, wild = true, true
	}
	var sans []string
	if apex {
		sans = append(sans, zText)
	}
	if wild {
		sans = append(sans, "*."+zText)
	}
	prof := cfg.DefaultProfile
	if prof == "" {
		prof = config.DefaultZoneCertProfile
	}
	return zoneCertView{
		Zone:            zText,
		CertID:          store.DefaultZoneCertID,
		Scope:           string(store.ZoneCertScopeZone),
		Mode:            string(store.ZoneCertModeACME),
		Enabled:         false,
		DNS01Enabled:    false,
		Profile:         orNull(prof),
		IncludeApex:     apex,
		IncludeWildcard: wild,
		RotateOnRenew:   cfg.DefaultRotateOnRenew,
		Status:          string(store.ZoneCertStatusDisabled),
		CurrentVersion:  0,
		SANs:            cloneOrEmpty(sans),
	}
}

type zoneCertVersionSummaryView struct {
	Zone             string               `json:"zone"`
	CertID           string               `json:"cert_id"`
	Version          uint64               `json:"version"`
	Mode             string               `json:"mode"`
	Profile          *string              `json:"profile"`
	ACMEProfile      *string              `json:"acme_profile"`
	KeyID            string               `json:"key_id"`
	KeyIsGlobal      bool                 `json:"key_is_global"`
	KeyVersion       uint64               `json:"key_version"`
	KeyAlgorithm     string               `json:"key_algorithm"`
	SANs             []string             `json:"sans"`
	Issuer           string               `json:"issuer"`
	Serial           string               `json:"serial"`
	NotBefore        *time.Time           `json:"not_before"`
	NotAfter         *time.Time           `json:"not_after"`
	IssuedAt         *time.Time           `json:"issued_at"`
	ReplacedAt       *time.Time           `json:"replaced_at"`
	RevokedAt        *time.Time           `json:"revoked_at"`
	RevocationReason *string              `json:"revocation_reason"`
	Hashes           store.ZoneCertHashes `json:"hashes"`
	ETag             string               `json:"etag"`
}

func viewZoneCertVersionSummary(rec store.ZoneCertificateVersionRecord) zoneCertVersionSummaryView {
	d := rec.Data
	mode := string(d.Mode)
	if mode == "" {
		mode = string(store.ZoneCertModeACME)
	}
	etag := d.ETag
	if etag == "" && d.Hashes.BundleSHA256 != "" {
		etag = cert.FormatETag(d.Hashes.BundleSHA256)
	}
	return zoneCertVersionSummaryView{
		Zone:             nameText(rec.Zone),
		CertID:           rec.CertID,
		Version:          rec.CertVersion,
		Mode:             mode,
		Profile:          orNull(d.Profile),
		ACMEProfile:      orNull(d.ACMEProfile),
		KeyID:            d.KeyID,
		KeyIsGlobal:      d.KeyIsGlobal,
		KeyVersion:       d.KeyVersion,
		KeyAlgorithm:     d.KeyAlgorithm,
		SANs:             cloneOrEmpty(d.SANs),
		Issuer:           d.Issuer,
		Serial:           d.Serial,
		NotBefore:        d.NotBefore,
		NotAfter:         d.NotAfter,
		IssuedAt:         d.IssuedAt,
		ReplacedAt:       d.ReplacedAt,
		RevokedAt:        d.RevokedAt,
		RevocationReason: orNull(d.RevocationReason),
		Hashes:           d.Hashes,
		ETag:             etag,
	}
}

type zoneCertVersionDetailView struct {
	zoneCertVersionSummaryView
	PrivateKey   *string `json:"private_key"`
	PublicKey    string  `json:"public_key"`
	Certificate  string  `json:"certificate"`
	Intermediate string  `json:"intermediate"`
	Fullchain    string  `json:"fullchain"`
	SHA256SUMS   string  `json:"sha256sums"`
}

type managedKeyView struct {
	Zone               *string    `json:"zone"`
	KeyID              string     `json:"key_id"`
	Global             bool       `json:"global"`
	Algorithm          string     `json:"algorithm"`
	KeyBits            int        `json:"key_bits"`
	Usage              string     `json:"usage"`
	Description        string     `json:"description"`
	CurrentVersion     uint64     `json:"current_version"`
	RotateOnRenew      bool       `json:"rotate_on_renew"`
	Bindings           []string   `json:"bindings"`
	OwnerRecord        *string    `json:"owner_record"`
	PublicKeyPEM       *string    `json:"public_key_pem"`
	PublicKeySHA256    *string    `json:"public_key_sha256"`
	CreatedAt          *time.Time `json:"created_at"`
	UpdatedAt          *time.Time `json:"updated_at"`
	LastRotatedAt      *time.Time `json:"last_rotated_at"`
	LastRotationReason *string    `json:"last_rotation_reason"`
	Version            string     `json:"version"`
}

type managedKeyVersionView struct {
	KeyID            string     `json:"key_id"`
	Version          uint64     `json:"version"`
	Algorithm        string     `json:"algorithm"`
	KeyBits          int        `json:"key_bits"`
	Status           string     `json:"status"`
	PublicKeyPEM     string     `json:"public_key_pem"`
	PublicKeySHA256  string     `json:"public_key_sha256"`
	PrivateKeySHA256 string     `json:"private_key_sha256"`
	Imported         bool       `json:"imported"`
	PrivateMissing   bool       `json:"private_missing"`
	RotationReason   *string    `json:"rotation_reason"`
	CreatedAt        *time.Time `json:"created_at"`
	ActivatedAt      *time.Time `json:"activated_at"`
	ReplacedAt       *time.Time `json:"replaced_at"`
	CompromisedAt    *time.Time `json:"compromised_at"`
}

type managedKeyDetailView struct {
	managedKeyView
	Versions []managedKeyVersionView `json:"versions"`
}

type managedKeyPrivateView struct {
	Zone             *string `json:"zone"`
	KeyID            string  `json:"key_id"`
	Version          uint64  `json:"version"`
	Algorithm        string  `json:"algorithm"`
	Format           string  `json:"format"`
	PQCFormat        *string `json:"pqc_format"`
	PrivateKeyPEM    string  `json:"private_key_pem"`
	PublicKeyPEM     string  `json:"public_key_pem"`
	PublicKeySHA256  string  `json:"public_key_sha256"`
	PrivateKeySHA256 string  `json:"private_key_sha256"`
}

type managedKeyCSRView struct {
	Zone      *string `json:"zone"`
	KeyID     string  `json:"key_id"`
	Version   uint64  `json:"version"`
	Algorithm string  `json:"algorithm"`
	CSRPEM    string  `json:"csr_pem"`
}

type asymmetricAlgorithmView struct {
	Algorithm   string `json:"algorithm"`
	Family      string `json:"family"`
	KeyBits     int    `json:"key_bits"`
	CanSign     bool   `json:"can_sign"`
	PostQuantum bool   `json:"post_quantum"`
	Hybrid      bool   `json:"hybrid"`
	RFC         string `json:"rfc"`
}

type zoneCertAcmeAccountView struct {
	Profile        string     `json:"profile"`
	Directory      string     `json:"directory"`
	AccountURL     *string    `json:"account_url"`
	Email          *string    `json:"email"`
	Algorithm      string     `json:"algorithm"`
	Thumbprint     *string    `json:"thumbprint"`
	KeyVersion     uint64     `json:"key_version"`
	PrivateMissing bool       `json:"private_missing"`
	CreatedAt      *time.Time `json:"created_at"`
	UpdatedAt      *time.Time `json:"updated_at"`
	KeyRolledAt    *time.Time `json:"key_rolled_at"`
}

type zoneCertProfileView struct {
	Name                 string                   `json:"name"`
	Directory            string                   `json:"directory"`
	Email                *string                  `json:"email"`
	AcceptTerms          bool                     `json:"accept_terms"`
	ACMEProfile          *string                  `json:"acme_profile"`
	PreferredChain       *string                  `json:"preferred_chain"`
	ChallengeType        string                   `json:"challenge_type"`
	CAAIdentities        []string                 `json:"caa_identities"`
	AccountKeyAlgorithm  string                   `json:"account_key_algorithm"`
	DefaultKeyAlgorithm  *string                  `json:"default_key_algorithm"`
	PQCLeafSupported     bool                     `json:"pqc_leaf_supported"`
	AutoRotateOnCAReject bool                     `json:"auto_rotate_on_ca_reject"`
	ARIEnabled           bool                     `json:"ari_enabled"`
	EABConfigured        bool                     `json:"eab_configured"`
	Account              *zoneCertAcmeAccountView `json:"account"`
}

type zoneCertProfilesResponseView struct {
	Enabled        bool                      `json:"enabled"`
	DefaultEnabled bool                      `json:"default_enabled"`
	DefaultProfile string                    `json:"default_profile"`
	Profiles       []zoneCertProfileView     `json:"profiles"`
	Algorithms     []asymmetricAlgorithmView `json:"algorithms"`
	Policy         keyPolicyPublicView       `json:"policy"`
}

type zoneCertInventoryPageView struct {
	Items      []json.RawMessage         `json:"items"`
	NextCursor *string                   `json:"next_cursor"`
	TotalCount int                       `json:"total_count"`
	Page       *int                      `json:"page,omitempty"`
	PerPage    *int                      `json:"per_page,omitempty"`
	TotalPages *int                      `json:"total_pages,omitempty"`
	Truncated  bool                      `json:"truncated"`
	Accounts   []zoneCertAcmeAccountView `json:"accounts"`
}

type rollZoneAcmeAccountKeyView struct {
	Profile    string                  `json:"profile"`
	Thumbprint string                  `json:"thumbprint"`
	Account    zoneCertAcmeAccountView `json:"account"`
}

func viewZoneCertAcmeAccount(rec store.ZoneCertAccountRecord) zoneCertAcmeAccountView {
	d := rec.Data
	return zoneCertAcmeAccountView{
		Profile:        rec.Profile,
		Directory:      d.Directory,
		AccountURL:     orNull(d.AccountURL),
		Email:          orNull(d.Email),
		Algorithm:      d.Algorithm,
		Thumbprint:     orNull(d.Thumbprint),
		KeyVersion:     d.KeyVersion,
		PrivateMissing: rec.PrivateMissing,
		CreatedAt:      d.CreatedAt,
		UpdatedAt:      d.UpdatedAt,
		KeyRolledAt:    d.KeyRolledAt,
	}
}

func viewManagedKeyVersion(rec store.ManagedKeyVersionRecord) managedKeyVersionView {
	d := rec.Data
	return managedKeyVersionView{
		KeyID:            rec.KeyID,
		Version:          rec.KeyVersion,
		Algorithm:        d.Algorithm,
		KeyBits:          d.KeyBits,
		Status:           string(d.Status),
		PublicKeyPEM:     d.PublicKeyPEM,
		PublicKeySHA256:  d.PublicKeySHA256,
		PrivateKeySHA256: d.PrivateKeySHA256,
		Imported:         d.Imported,
		PrivateMissing:   rec.PrivateMissing,
		RotationReason:   orNull(d.RotationReason),
		CreatedAt:        d.CreatedAt,
		ActivatedAt:      d.ActivatedAt,
		ReplacedAt:       d.ReplacedAt,
		CompromisedAt:    d.CompromisedAt,
	}
}

func viewManagedKey(rec store.ManagedKeyRecord, curVer *store.ManagedKeyVersionRecord) managedKeyView {
	var zPtr *string
	if !rec.Zone.IsRoot() {
		z := nameText(rec.Zone)
		zPtr = &z
	}
	v := managedKeyView{
		Zone:               zPtr,
		KeyID:              rec.KeyID,
		Global:             rec.Zone.IsRoot(),
		Algorithm:          rec.Data.Algorithm,
		KeyBits:            rec.Data.KeyBits,
		Usage:              rec.Data.Usage,
		Description:        rec.Data.Description,
		CurrentVersion:     rec.Data.CurrentVersion,
		RotateOnRenew:      rec.Data.RotateOnRenew,
		Bindings:           cloneOrEmpty(rec.Data.Bindings),
		OwnerRecord:        orNull(rec.Data.OwnerRecord),
		CreatedAt:          rec.Data.CreatedAt,
		UpdatedAt:          rec.Data.UpdatedAt,
		LastRotatedAt:      rec.Data.LastRotatedAt,
		LastRotationReason: orNull(rec.Data.LastRotationReason),
		Version:            rec.Version.String(),
	}
	if curVer != nil {
		v.PublicKeyPEM = orNull(curVer.Data.PublicKeyPEM)
		v.PublicKeySHA256 = orNull(curVer.Data.PublicKeySHA256)
	}
	return v
}

func (a *API) buildManagedKeyDetail(r *request, rec store.ManagedKeyRecord) (managedKeyDetailView, error) {
	versions, err := a.Store.ListManagedKeyVersions(r, rec.Zone, rec.KeyID)
	if err != nil {
		return managedKeyDetailView{}, err
	}
	var curVer *store.ManagedKeyVersionRecord
	vViews := make([]managedKeyVersionView, 0, len(versions))
	for i := range versions {
		vViews = append(vViews, viewManagedKeyVersion(versions[i]))
		if versions[i].KeyVersion == rec.Data.CurrentVersion {
			curVer = &versions[i]
		}
	}
	return managedKeyDetailView{
		managedKeyView: viewManagedKey(rec, curVer),
		Versions:       vViews,
	}, nil
}

// --- Helpers for ETag, Actor, Errors, Export Options, Auth ---

func stripETagQuotes(etag string) string {
	s := strings.TrimSpace(etag)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// etagMatchesIfNoneMatch reports whether the HTTP If-None-Match header matches etag (quoted or unquoted).
func etagMatchesIfNoneMatch(h http.Header, etag string) bool {
	if etag == "" {
		return false
	}
	want := stripETagQuotes(etag)
	for _, raw := range h.Values("If-None-Match") {
		for _, part := range strings.Split(raw, ",") {
			tok := strings.TrimSpace(part)
			if tok == "" {
				continue
			}
			if tok == "*" {
				return true
			}
			tok = strings.TrimPrefix(tok, "W/")
			tok = strings.TrimPrefix(tok, "w/")
			if stripETagQuotes(tok) == want {
				return true
			}
		}
	}
	return false
}

func callerEditActor(r *request) cert.EditActor {
	return cert.EditActor{
		Author: r.identity.Account.Name,
		Source: store.SourceAPI,
	}
}

func (a *API) isZoneDNS01Enabled(r *request, zone dns.Name) bool {
	rec, err := a.Store.GetZoneCertificate(r, zone, store.DefaultZoneCertID)
	if err != nil {
		return false
	}
	return rec.Data.DNS01Enabled || (rec.Data.Enabled && rec.Data.Mode == store.ZoneCertModeACME)
}

func parseOwnerFQDN(raw string) dns.Name {
	if strings.TrimSpace(raw) == "" {
		return dns.Name{}
	}
	n, err := dns.ParseName(raw)
	if err != nil {
		return dns.Name{}
	}
	return n.Lower()
}

func (a *API) checkCanReadCert(r *request, zone dns.Name, rec store.ZoneCertificateRecord) error {
	// Always enforce token Scope.Certificates allowlist first when present (specs/025 §8.B).
	if r.identity.HasCertificates {
		allowed, err := r.caller.CanReadCertificateScope(r, rec.CertID, parseOwnerFQDN(rec.Data.RecordName))
		if err != nil {
			return err
		}
		if !allowed {
			return auth.ErrForbidden
		}
	}
	// Unrestricted zone readers (without record_rules and without token rules)
	// can read all certs of the zone (subject to Scope.Certificates checked above).
	if !r.identity.HasRules {
		hasAcctRules, err := r.caller.HasRecordRules(r, zone)
		if err != nil {
			return err
		}
		if !hasAcctRules {
			if vr, verr := r.caller.ViewRole(r, zone, ""); verr != nil {
				return verr
			} else if vr.AtLeast(auth.Viewer) {
				return nil
			}
			return auth.ErrViewAccessDenied
		}
	}
	if rec.Data.Scope == store.ZoneCertScopeRecord {
		recFQDN := parseOwnerFQDN(rec.Data.RecordName)
		if !recFQDN.IsRoot() {
			if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: zone, Name: recFQDN, Type: dns.TypeA}); err == nil {
				return nil
			}
			if err := r.caller.CanManageRecordCertificate(r, zone, recFQDN, a.isZoneDNS01Enabled(r, zone)); err == nil {
				return nil
			}
			if err := r.caller.CanDownloadRecordCertificate(r, zone, recFQDN, rec.CertID, a.isZoneDNS01Enabled(r, zone)); err == nil || errors.Is(err, auth.ErrReauthRequired) {
				return nil
			}
		}
		return auth.ErrForbidden
	}
	// Zone-wide cert ("default"): requires default-view access and no record_rules restriction
	// (or explicit download/manage permission on this cert).
	if err := r.caller.CanManageZoneCertificate(r, zone); err == nil {
		return nil
	}
	if err := r.caller.CanDownloadZoneCertificate(r, zone, rec.CertID); err == nil || errors.Is(err, auth.ErrReauthRequired) {
		return nil
	}
	return auth.ErrForbidden
}

// deriveDeletedCertScope infers a synthetic ZoneCertificateRecord for a deleted certificate
// (retained history) so authorization applies the exact same rules as live certificates.
func deriveDeletedCertRecord(zone dns.Name, certID string, sans []string) store.ZoneCertificateRecord {
	rec := store.ZoneCertificateRecord{
		Zone:   zone,
		CertID: certID,
		Data: store.ZoneCertificateData{
			CertID: certID,
			Scope:  store.ZoneCertScopeZone,
		},
	}
	if certID == store.DefaultZoneCertID {
		return rec
	}
	zLower := zone.Lower()
	if candidate := parseOwnerFQDN(certID); !candidate.IsRoot() && candidate.IsSubdomainOf(zLower) && !candidate.Equal(zLower) && !strings.HasPrefix(candidate.String(), "*.") {
		rec.Data.Scope = store.ZoneCertScopeRecord
		rec.Data.RecordName = strings.TrimSuffix(candidate.String(), ".")
		return rec
	}
	for _, san := range sans {
		s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(san), "."))
		if s == "" || strings.HasPrefix(s, "*.") {
			continue
		}
		if candidate := parseOwnerFQDN(s); !candidate.IsRoot() && candidate.IsSubdomainOf(zLower) && !candidate.Equal(zLower) {
			rec.Data.Scope = store.ZoneCertScopeRecord
			rec.Data.RecordName = s
			return rec
		}
	}
	return rec
}

func (a *API) checkCanReadDeletedCertHistory(r *request, zone dns.Name, certID string, sans []string) error {
	return a.checkCanReadCert(r, zone, deriveDeletedCertRecord(zone, certID, sans))
}

func (a *API) checkCanDownloadDeletedCertHistory(r *request, zone dns.Name, certID string, sans []string) error {
	return a.checkCanDownloadCert(r, zone, deriveDeletedCertRecord(zone, certID, sans))
}

func (a *API) validateSelfServiceExtraSANs(r *request, zone dns.Name, extraSANs []string, dns01 bool) error {
	for _, raw := range extraSANs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if err := r.caller.CanManageRecordCertificate(r, zone, parseOwnerFQDN(raw), dns01); err != nil {
			return err
		}
	}
	return nil
}

func (a *API) checkSelfServiceKeyBinding(r *request, zone dns.Name, recordName, keyID string, keyIsGlobal bool) error {
	if keyIsGlobal {
		return auth.ErrForbidden
	}
	normOwner := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(recordName), "."))
	normKey := strings.ToLower(strings.TrimSpace(keyID))
	if normKey == "" {
		return nil
	}
	if normKey == store.DefaultManagedKeyID {
		return auth.ErrForbidden
	}
	mk, err := a.Store.GetManagedKey(r, zone, normKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if normOwner == "" || !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(mk.Data.OwnerRecord), "."), normOwner) {
		return auth.ErrForbidden
	}
	return nil
}

func (a *API) checkCanManageCert(r *request, zone dns.Name, rec store.ZoneCertificateRecord) error {
	if rec.Data.Scope == store.ZoneCertScopeRecord {
		return r.caller.CanManageRecordCertificate(r, zone, parseOwnerFQDN(rec.Data.RecordName), a.isZoneDNS01Enabled(r, zone))
	}
	return r.caller.CanManageZoneCertificate(r, zone)
}

func (a *API) checkCanDownloadCert(r *request, zone dns.Name, rec store.ZoneCertificateRecord) error {
	if rec.Data.Scope == store.ZoneCertScopeRecord {
		return r.caller.CanDownloadRecordCertificate(r, zone, parseOwnerFQDN(rec.Data.RecordName), rec.CertID, a.isZoneDNS01Enabled(r, zone))
	}
	return r.caller.CanDownloadZoneCertificate(r, zone, rec.CertID)
}

func (a *API) readDownloadExportOptions(r *request) (cert.ExportKeyOptions, string, error) {
	var opts cert.ExportKeyOptions
	pqcRaw := strings.TrimSpace(r.query.Get("pqc_format"))
	if pqcRaw != "" {
		switch cert.PQCKeyFormat(strings.ToLower(pqcRaw)) {
		case cert.PQCFormatSeed, cert.PQCFormatExpanded, cert.PQCFormatBoth:
			opts.PQCFormat = cert.PQCKeyFormat(strings.ToLower(pqcRaw))
		default:
			return opts, "", malformed("pqc_format must be seed, expanded, or both.")
		}
	}
	encFlag, err := r.flag("encrypted")
	if err != nil {
		return opts, "", err
	}
	requireEnc := a.Auth != nil && a.Auth.RequiresEncryptedExport()
	passHeader := r.http.Header.Get("X-UDNS-Export-Passphrase")
	wantEnc := requireEnc || (encFlag != nil && *encFlag) || passHeader != ""
	format := "pkcs8_pem"
	if wantEnc {
		format = "pkcs8_encrypted_pem"
		if len(passHeader) < 12 {
			if requireEnc {
				return opts, format, invalid("invalid_request", fieldFinding("passphrase", "Server policy requires encrypted export; send a passphrase of at least 12 bytes in X-UDNS-Export-Passphrase."))
			}
			return opts, format, invalid("invalid_request", fieldFinding("passphrase", "Encrypted export requires a passphrase of at least 12 bytes in X-UDNS-Export-Passphrase."))
		}
		opts.Encrypted = true
		opts.Passphrase = []byte(passHeader)
	}
	return opts, format, nil
}

func mapZoneCertServiceError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, cert.ErrInvalidSAN), errors.Is(err, cert.ErrSANOutsideZone), errors.Is(err, cert.ErrSANLimitExceeded):
		return invalid("invalid_request", fieldFinding("sans", sentence(err)))
	case errors.Is(err, cert.ErrInvalidProfile):
		return invalid("invalid_request", fieldFinding("profile", sentence(err)))
	case errors.Is(err, cert.ErrUnsupportedAlgorithm), errors.Is(err, cert.ErrCannotSign), errors.Is(err, cert.ErrRSA16384Disallowed):
		return invalid("invalid_request", fieldFinding("algorithm", sentence(err)))
	case errors.Is(err, cert.ErrInvalidKey), errors.Is(err, cert.ErrPQCSeedExpandedDiverg), errors.Is(err, cert.ErrPQCSeedMissing), errors.Is(err, cert.ErrKeyMismatch):
		return invalid("invalid_request", fieldFinding("private_key_pem", sentence(err)))
	case errors.Is(err, cert.ErrInvalidPQCFormat):
		return invalid("invalid_request", fieldFinding("pqc_format", sentence(err)))
	case errors.Is(err, cert.ErrInvalidCSR):
		return invalid("invalid_request", fieldFinding("sans", sentence(err)))
	case errors.Is(err, cert.ErrInvalidCertChain), errors.Is(err, cert.ErrCertificateExpired), errors.Is(err, cert.ErrCertificateNoMatchingKey):
		return invalid("invalid_request", fieldFinding("cert_pem", sentence(err)))
	case errors.Is(err, cert.ErrPassphraseTooShort):
		return invalid("invalid_request", fieldFinding("passphrase", sentence(err)))
	case errors.Is(err, cert.ErrForbidden):
		return auth.ErrForbidden
	case errors.Is(err, cert.ErrInvalidFileName):
		return notFound()
	case errors.Is(err, store.ErrInvalidInput):
		return invalid("invalid_request", finding{Detail: sentence(err)})
	default:
		return err
	}
}

func (a *API) changedZoneCert(r *request, zone dns.Name, certID string, err error) error {
	if _, ok := errors.AsType[*store.ConflictError](err); !ok {
		return mapZoneCertServiceError(err)
	}
	cur, gerr := a.Store.GetZoneCertificate(r, zone, certID)
	if errors.Is(gerr, store.ErrNotFound) {
		return conflict("certificate", nil)
	}
	if gerr != nil {
		return gerr
	}
	return conflict("certificate", viewZoneCert(cur))
}

func (a *API) changedManagedKey(r *request, zone dns.Name, keyID string, err error) error {
	if _, ok := errors.AsType[*store.ConflictError](err); !ok {
		return mapZoneCertServiceError(err)
	}
	cur, gerr := a.Store.GetManagedKey(r, zone, keyID)
	if errors.Is(gerr, store.ErrNotFound) {
		return conflict("managed key", nil)
	}
	if gerr != nil {
		return gerr
	}
	var curVer *store.ManagedKeyVersionRecord
	if cur.Data.CurrentVersion > 0 {
		if v, verr := a.Store.GetManagedKeyVersion(r, zone, keyID, cur.Data.CurrentVersion); verr == nil {
			curVer = &v
		}
	}
	return conflict("managed key", viewManagedKey(cur, curVer))
}

// --- Hooks from POST /zones and PUT/POST RRsets ---

func (a *API) checkTenantCertQuota(r *request, zone dns.Name) error {
	zi, ok := a.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok || zi.TenantID == "" {
		return nil
	}
	cur, err := a.Store.CountTenantZoneCertificates(r, zi.TenantID, true)
	if err != nil {
		return err
	}
	if err := r.caller.CheckTenantZoneCertificateQuota(r, zone, cur); err != nil {
		return err
	}
	if it, terr := a.Store.Item(r, store.TenantKey(zi.TenantID)); terr == nil {
		var payload struct {
			Quotas struct {
				MaxZoneCertificates int `json:"max_zone_certificates"`
			} `json:"quotas"`
		}
		if json.Unmarshal(it.Value.Data, &payload) == nil && payload.Quotas.MaxZoneCertificates > 0 && cur >= payload.Quotas.MaxZoneCertificates {
			return mapZoneCertServiceError(fmt.Errorf("%w: tenant %q has %d active certificates (max %d)", cert.ErrTenantCertQuotaExceeded, zi.TenantID, cur, payload.Quotas.MaxZoneCertificates))
		}
	}
	return nil
}

func (a *API) autoEnableDefaultZoneCerts(r *request, zones []dns.Name) {
	if !a.zoneCertConfig().Enabled {
		return
	}
	svc, err := a.zoneCertService()
	if err != nil {
		if a.Logger != nil {
			a.Logger.Warn("failed to initialize zone certificate service for auto-enable", ulog.Err(err))
		}
		return
	}
	actor := callerEditActor(r)
	for _, z := range zones {
		if cert.IsReverseZone(z) {
			continue
		}
		if err := r.caller.CanManageZoneCertificate(r, z); err != nil {
			if a.Logger != nil {
				a.Logger.Warn("skipping auto-enable zone certificate: caller lacks manage_certificates",
					ulog.String("zone", nameText(z)), ulog.Err(err))
			}
			continue
		}
		if _, err := svc.ConfigureZoneCertificate(r, z, cert.ConfigureZoneCertRequest{
			CertID:  store.DefaultZoneCertID,
			Enabled: true,
			Actor:   actor,
		}); err != nil && a.Logger != nil {
			a.Logger.Warn("failed to auto-enable zone certificate",
				ulog.String("zone", nameText(z)), ulog.Err(err))
		}
	}
}

// prevalidateRRsetAutoCertificates validates permissions, self-service key/SAN restrictions,
// zone eligibility, profile, SAN limits, and per-zone/tenant certificate quotas BEFORE
// committing RRsets so rejected auto_certificate edits never leave partial DNS state.
func (a *API) prevalidateRRsetAutoCertificates(r *request, view string, edits []store.RRsetEdit) error {
	if view != "" {
		return nil
	}
	zone := r.zone
	var (
		checkedZone       bool
		zoneInfo          store.ZoneInfo
		isZoneManager     bool
		dns01             bool
		cfg               config.ZoneCertificatesConfig
		svc               *cert.ZoneCertService
		loadedZoneCount   bool
		existingCount     int
		loadedTenantQuota bool
		tenantLimit       int
		tenantCount       int
		newCertIDs        map[string]bool
		activatingCertIDs map[string]bool
	)
	for _, it := range edits {
		meta := it.Meta
		if meta == nil || !meta.SetAutoCertificate {
			continue
		}
		recFQDN := it.Key.Name.Lower()
		if recFQDN.Equal(zone) || strings.HasPrefix(recFQDN.String(), "*.") {
			continue
		}
		if !checkedZone {
			dns01 = a.isZoneDNS01Enabled(r, zone)
			isZoneManager = r.caller.CanManageZoneCertificate(r, zone) == nil
			cfg = a.zoneCertConfig()
			var err error
			svc, err = a.zoneCertService()
			if err != nil {
				return err
			}
			checkedZone = true
		}
		certID := nameText(recFQDN)
		existing, gerr := a.Store.GetZoneCertificate(r, zone, certID)
		if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
			return gerr
		}
		if !meta.AutoCertificate {
			// Disabling only requires permission if an enabled cert actually exists.
			if gerr == nil && existing.Data.Enabled {
				if err := r.caller.CanManageRecordCertificate(r, zone, recFQDN, dns01); err != nil {
					return err
				}
			}
			continue
		}

		// AutoCertificate == true: validate authorization, self-service constraints, SANs, profile, and quotas.
		if err := r.caller.CanManageRecordCertificate(r, zone, recFQDN, dns01); err != nil {
			return err
		}
		var err error
		zoneInfo, err = svc.CheckZoneEligible(zone)
		if err != nil {
			return mapZoneCertServiceError(err)
		}
		if gerr == nil && !isZoneManager && existing.Data.Scope != store.ZoneCertScopeRecord {
			return auth.ErrForbidden
		}

		effectiveKeyID := meta.CertificateKeyID
		if effectiveKeyID == "" && gerr == nil {
			effectiveKeyID = existing.Data.KeyID
		}
		if !isZoneManager {
			if err := a.checkSelfServiceKeyBinding(r, zone, certID, effectiveKeyID, false); err != nil {
				return err
			}
			if err := a.validateSelfServiceExtraSANs(r, zone, meta.CertificateExtraSANs, dns01); err != nil {
				return err
			}
		}
		if effectiveKeyID != "" {
			if !store.ValidManagedKeyID(effectiveKeyID) {
				return invalid("invalid_request", fieldFinding("certificate_key_id", "Must be a valid managed key identifier."))
			}
			if mkRec, mkErr := a.Store.GetManagedKey(r, zone, effectiveKeyID); mkErr == nil {
				alg, aerr := cert.NormalizeAlgorithmName(mkRec.Data.Algorithm)
				if aerr != nil {
					return mapZoneCertServiceError(aerr)
				}
				if info, ok := cert.LookupAlgorithm(alg); !ok || !info.CanSign {
					return mapZoneCertServiceError(fmt.Errorf("%w: algorithm %s cannot sign TLS certificates", cert.ErrUnsupportedAlgorithm, alg))
				}
			}
		}

		profileName := strings.TrimSpace(meta.CertificateProfile)
		if profileName == "" && gerr == nil {
			profileName = existing.Data.Profile
		}
		if profileName == "" {
			profileName = cfg.DefaultProfile
		}
		if profileName == "" {
			profileName = config.DefaultZoneCertProfile
		}
		if len(cfg.Profiles) > 0 {
			if _, ok := cfg.Profiles[profileName]; !ok {
				return mapZoneCertServiceError(fmt.Errorf("%w: %q", cert.ErrInvalidProfile, profileName))
			}
		}

		desiredData := store.ZoneCertificateData{
			CertID:     certID,
			Scope:      store.ZoneCertScopeRecord,
			RecordName: certID,
			ExtraSANs:  meta.CertificateExtraSANs,
		}
		if gerr == nil && !meta.SetCertificateExtraSANs {
			desiredData.ExtraSANs = existing.Data.ExtraSANs
		}
		if _, err := cert.ComputeDesiredSANs(zone, desiredData, cfg.MaxSANsPerCert); err != nil {
			return mapZoneCertServiceError(err)
		}

		isNewCert := errors.Is(gerr, store.ErrNotFound)
		becomesActive := isNewCert || !store.IsActiveZoneCert(existing.Data)

		if isNewCert {
			if !loadedZoneCount {
				existingCount, err = a.Store.CountZoneCertificates(r, zone, false)
				if err != nil {
					return err
				}
				newCertIDs = make(map[string]bool)
				loadedZoneCount = true
			}
			if !newCertIDs[certID] {
				newCertIDs[certID] = true
				maxPerZone := cfg.MaxCertsPerZone
				if maxPerZone <= 0 {
					maxPerZone = config.DefaultZoneCertMaxCertsPerZone
				}
				if existingCount+len(newCertIDs) > maxPerZone {
					return mapZoneCertServiceError(fmt.Errorf("%w: zone %s already has %d certificates (max %d)", cert.ErrZoneCertLimitExceeded, zone, existingCount, maxPerZone))
				}
			}
		}

		if becomesActive && zoneInfo.TenantID != "" {
			if !loadedTenantQuota {
				activatingCertIDs = make(map[string]bool)
				if it, terr := a.Store.Item(r, store.TenantKey(zoneInfo.TenantID)); terr == nil {
					var payload struct {
						Quotas struct {
							MaxZoneCertificates int `json:"max_zone_certificates"`
						} `json:"quotas"`
					}
					if json.Unmarshal(it.Value.Data, &payload) == nil && payload.Quotas.MaxZoneCertificates > 0 {
						tenantLimit = payload.Quotas.MaxZoneCertificates
						tenantCount, err = a.Store.CountTenantZoneCertificates(r, zoneInfo.TenantID, true)
						if err != nil {
							return err
						}
					}
				}
				loadedTenantQuota = true
			}
			if !activatingCertIDs[certID] {
				activatingCertIDs[certID] = true
				if tenantLimit > 0 && tenantCount+len(activatingCertIDs) > tenantLimit {
					return mapZoneCertServiceError(fmt.Errorf("%w: tenant %q has %d active certificates (max %d)", cert.ErrTenantCertQuotaExceeded, zoneInfo.TenantID, tenantCount, tenantLimit))
				}
			}
		}
	}
	return nil
}

func (a *API) syncRecordCertFromRRset(r *request, owner dns.Name, meta *store.RRsetMetaPatch) error {
	if meta == nil || !meta.SetAutoCertificate {
		return nil
	}
	zone := r.zone
	recFQDN := owner.Lower()
	if recFQDN.Equal(zone) || strings.HasPrefix(recFQDN.String(), "*.") {
		return nil
	}
	dns01 := a.isZoneDNS01Enabled(r, zone)
	if err := r.caller.CanManageRecordCertificate(r, zone, recFQDN, dns01); err != nil {
		if meta.AutoCertificate {
			return err
		}
		return nil
	}
	isZoneManager := r.caller.CanManageZoneCertificate(r, zone) == nil
	svc, err := a.zoneCertService()
	if err != nil {
		return err
	}
	certID := nameText(recFQDN)
	actor := callerEditActor(r)
	restrictOwner := ""
	if !isZoneManager {
		restrictOwner = certID
	}

	existing, gerr := a.Store.GetZoneCertificate(r, zone, certID)
	if meta.AutoCertificate {
		if !isZoneManager {
			if err := a.validateSelfServiceExtraSANs(r, zone, meta.CertificateExtraSANs, dns01); err != nil {
				return err
			}
			keyToCheck := meta.CertificateKeyID
			if keyToCheck == "" && gerr == nil {
				keyToCheck = existing.Data.KeyID
			}
			if err := a.checkSelfServiceKeyBinding(r, zone, certID, keyToCheck, false); err != nil {
				return err
			}
		}
		if errors.Is(gerr, store.ErrNotFound) {
			_, err := svc.CreateRecordCertificate(r, zone, cert.CreateRecordCertRequest{
				CertID:                   certID,
				RecordName:               certID,
				Mode:                     store.ZoneCertModeACME,
				Enabled:                  true,
				Profile:                  meta.CertificateProfile,
				ExtraSANs:                meta.CertificateExtraSANs,
				KeyID:                    meta.CertificateKeyID,
				RestrictKeyToOwnerRecord: restrictOwner,
				Actor:                    actor,
			})
			return mapZoneCertServiceError(err)
		}
		if gerr != nil {
			return gerr
		}
		req := cert.ConfigureZoneCertRequest{
			CertID:                   certID,
			Enabled:                  true,
			Profile:                  existing.Data.Profile,
			KeyID:                    existing.Data.KeyID,
			RestrictKeyToOwnerRecord: restrictOwner,
			Actor:                    actor,
		}
		if meta.SetCertificateProfile && meta.CertificateProfile != "" {
			req.Profile = meta.CertificateProfile
		}
		if meta.SetCertificateKeyID && meta.CertificateKeyID != "" {
			req.KeyID = meta.CertificateKeyID
		}
		if meta.SetCertificateExtraSANs {
			req.ExtraSANs = meta.CertificateExtraSANs
		}
		_, err := svc.ConfigureZoneCertificate(r, zone, req)
		return mapZoneCertServiceError(err)
	}

	// AutoCertificate == false: disable existing record cert if present.
	if gerr == nil && existing.Data.Enabled {
		_, err := svc.ConfigureZoneCertificate(r, zone, cert.ConfigureZoneCertRequest{
			CertID:                   certID,
			Enabled:                  false,
			Profile:                  existing.Data.Profile,
			KeyID:                    existing.Data.KeyID,
			RestrictKeyToOwnerRecord: restrictOwner,
			Actor:                    actor,
		})
		return mapZoneCertServiceError(err)
	}
	return nil
}

// --- Zone Certificate Handlers (Primary Shortcut + Full Collection) ---

func (a *API) getZoneCertificate(r *request) (reply, error) {
	return a.handleGetZoneCert(r, store.DefaultZoneCertID, true)
}

func (a *API) getZoneCertificateById(r *request) (reply, error) {
	certID := strings.ToLower(strings.TrimSuffix(r.params[1], "."))
	if !store.ValidZoneCertID(certID) {
		return reply{}, notFound()
	}
	return a.handleGetZoneCert(r, certID, false)
}

func (a *API) handleGetZoneCert(r *request, certID string, fallbackDisabled bool) (reply, error) {
	rec, err := a.Store.GetZoneCertificate(r, r.zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		if fallbackDisabled {
			if cerr := a.checkCanReadCert(r, r.zone, store.ZoneCertificateRecord{
				Zone: r.zone, CertID: store.DefaultZoneCertID, Data: store.ZoneCertificateData{Scope: store.ZoneCertScopeZone},
			}); cerr != nil {
				return reply{}, cerr
			}
			return reply{body: defaultDisabledZoneCertView(r.zone, a.zoneCertConfig())}, nil
		}
		if cerr := a.checkCanReadCert(r, r.zone, deriveDeletedCertRecord(r.zone, certID, nil)); cerr != nil {
			return reply{}, cerr
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	if err := a.checkCanReadCert(r, r.zone, rec); err != nil {
		return reply{}, err
	}
	etagRaw := stripETagQuotes(rec.Data.ETag)
	if etagRaw == "" && !rec.Version.IsZero() {
		etagRaw = rec.Version.String()
	}
	if etagRaw != "" && etagMatchesIfNoneMatch(r.http.Header, etagRaw) {
		return reply{status: http.StatusNotModified, etag: etagRaw}, nil
	}
	return reply{body: viewZoneCert(rec), etag: etagRaw}, nil
}

func (a *API) getZoneCertificateBundle(r *request) (reply, error) {
	return a.handleGetZoneCertBundle(r, store.DefaultZoneCertID)
}

func (a *API) getZoneCertificateBundleById(r *request) (reply, error) {
	certID := strings.ToLower(strings.TrimSuffix(r.params[1], "."))
	if !store.ValidZoneCertID(certID) {
		return reply{}, notFound()
	}
	return a.handleGetZoneCertBundle(r, certID)
}

func (a *API) handleGetZoneCertBundle(r *request, certID string) (reply, error) {
	rec, err := a.Store.GetZoneCertificate(r, r.zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		// Enforce download permission before returning 404 so unauthorized actors never get a 403-vs-404 existence oracle.
		if cerr := a.checkCanDownloadCert(r, r.zone, deriveDeletedCertRecord(r.zone, certID, nil)); cerr != nil {
			return reply{}, cerr
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	if err := a.checkCanDownloadCert(r, r.zone, rec); err != nil {
		return reply{}, err
	}
	exportOpts, format, err := a.readDownloadExportOptions(r)
	if err != nil {
		return reply{}, err
	}
	defer clear(exportOpts.Passphrase)

	if rec.Data.CurrentVersion == 0 {
		return reply{}, notFound()
	}
	etagRaw := stripETagQuotes(rec.Data.ETag)
	if etagRaw != "" && !exportOpts.Encrypted && etagMatchesIfNoneMatch(r.http.Header, etagRaw) {
		a.ZoneCertMetrics.RecordDownload("bundle", http.StatusNotModified)
		return reply{status: http.StatusNotModified, etag: etagRaw}, nil
	}

	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	bundle, err := svc.BuildCertificateBundle(r, r.zone, certID, 0, true, exportOpts)
	if err != nil {
		a.ZoneCertMetrics.RecordDownload("bundle", statuses[problemOf(mapZoneCertServiceError(err), false).code])
		return reply{}, mapZoneCertServiceError(err)
	}
	defer bundle.Clear()

	rawJSON, err := json.Marshal(bundle)
	if err != nil {
		return reply{}, err
	}

	bundleETag := stripETagQuotes(bundle.ETag)
	a.ZoneCertMetrics.RecordDownload("bundle", http.StatusOK)
	zoneName := nameText(r.zone)
	a.keySecurityAudit(r, "Zone certificate bundle downloaded", "zone_cert", "zone_cert.download_bundle", zoneName+"/"+certID, "ok",
		[]ulog.Field{
			ulog.String("zone", zoneName),
			ulog.String("cert_id", certID),
			ulog.Uint64("cert_version", bundle.CertVersion),
			ulog.String("key_id", bundle.KeyID),
			ulog.Uint64("key_version", bundle.KeyVersion),
			ulog.String("format", format),
		},
		[]string{
			"zone=" + zoneName,
			"cert_id=" + certID,
			fmt.Sprintf("cert_version=%d", bundle.CertVersion),
			"key_id=" + bundle.KeyID,
			fmt.Sprintf("key_version=%d", bundle.KeyVersion),
			"format=" + format,
		},
	)
	return reply{body: rawJSON, etag: bundleETag, noCache: true}, nil
}

func (a *API) getZoneCertificateFile(r *request) (reply, error) {
	return a.handleGetZoneCertFile(r, store.DefaultZoneCertID, r.params[1])
}

func (a *API) getZoneCertificateFileById(r *request) (reply, error) {
	certID := strings.ToLower(strings.TrimSuffix(r.params[1], "."))
	if !store.ValidZoneCertID(certID) {
		return reply{}, notFound()
	}
	return a.handleGetZoneCertFile(r, certID, r.params[2])
}

func (a *API) handleGetZoneCertFile(r *request, certID, fileName string) (reply, error) {
	switch fileName {
	case "privkey.pem", "pubkey.pem", "cert.pem", "chain.pem", "fullchain.pem", "SHA256SUMS":
	default:
		return reply{}, notFound()
	}

	rec, err := a.Store.GetZoneCertificate(r, r.zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		derived := deriveDeletedCertRecord(r.zone, certID, nil)
		if fileName == "privkey.pem" {
			if cerr := a.checkCanDownloadCert(r, r.zone, derived); cerr != nil {
				return reply{}, cerr
			}
		} else {
			if cerr := a.checkCanReadCert(r, r.zone, derived); cerr != nil {
				return reply{}, cerr
			}
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}

	var exportOpts cert.ExportKeyOptions
	var format string
	if fileName == "privkey.pem" {
		if err := a.checkCanDownloadCert(r, r.zone, rec); err != nil {
			return reply{}, err
		}
		exportOpts, format, err = a.readDownloadExportOptions(r)
		if err != nil {
			return reply{}, err
		}
		defer clear(exportOpts.Passphrase)
	} else {
		if err := a.checkCanReadCert(r, r.zone, rec); err != nil {
			return reply{}, err
		}
	}

	if rec.Data.CurrentVersion == 0 {
		return reply{}, notFound()
	}
	etagRaw := stripETagQuotes(rec.Data.ETag)
	if etagRaw != "" && !exportOpts.Encrypted && etagMatchesIfNoneMatch(r.http.Header, etagRaw) {
		a.ZoneCertMetrics.RecordDownload(fileName, http.StatusNotModified)
		return reply{status: http.StatusNotModified, etag: etagRaw}, nil
	}

	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	file, err := svc.GetCertificateFile(r, r.zone, certID, 0, fileName, exportOpts)
	if err != nil {
		a.ZoneCertMetrics.RecordDownload(fileName, statuses[problemOf(mapZoneCertServiceError(err), false).code])
		return reply{}, mapZoneCertServiceError(err)
	}
	defer file.Clear()

	content := bytes.Clone(file.Content)
	a.ZoneCertMetrics.RecordDownload(fileName, http.StatusOK)
	if file.IsPrivate {
		zoneName := nameText(r.zone)
		a.keySecurityAudit(r, "Zone certificate private key downloaded", "zone_cert", "zone_cert.download_private_key", zoneName+"/"+certID, "ok",
			[]ulog.Field{
				ulog.String("zone", zoneName),
				ulog.String("cert_id", certID),
				ulog.Uint64("cert_version", file.CertVersion),
				ulog.String("key_id", file.KeyID),
				ulog.Uint64("key_version", file.KeyVersion),
				ulog.String("format", format),
			},
			[]string{
				"zone=" + zoneName,
				"cert_id=" + certID,
				fmt.Sprintf("cert_version=%d", file.CertVersion),
				"key_id=" + file.KeyID,
				fmt.Sprintf("key_version=%d", file.KeyVersion),
				"format=" + format,
			},
		)
	}
	return reply{
		body:        content,
		contentType: file.ContentType,
		etag:        stripETagQuotes(file.ETag),
		noCache:     file.IsPrivate,
	}, nil
}

func readConfigureZoneCertForm(f *form) cert.ConfigureZoneCertRequest {
	var req cert.ConfigureZoneCertRequest
	req.Enabled = f.boolean("enabled")
	if f.has("dns01_enabled") {
		b := f.boolean("dns01_enabled")
		req.DNS01Enabled = &b
	}
	if f.has("profile") && f.fields["profile"].Kind() != 'n' {
		req.Profile = strings.TrimSpace(f.text("profile", 63))
	}
	if f.has("acme_profile") && f.fields["acme_profile"].Kind() != 'n' {
		req.ACMEProfile = strings.TrimSpace(f.text("acme_profile", 128))
	}
	if f.has("include_apex") {
		b := f.boolean("include_apex")
		req.IncludeApex = &b
	}
	if f.has("include_wildcard") {
		b := f.boolean("include_wildcard")
		req.IncludeWildcard = &b
	}
	if f.has("extra_sans") && f.fields["extra_sans"].Kind() != 'n' {
		req.ExtraSANs = readOptionalStringList(f, "extra_sans", 100, 255)
	}
	if f.has("key_id") && f.fields["key_id"].Kind() != 'n' {
		req.KeyID = strings.TrimSpace(f.text("key_id", 63))
	}
	if f.has("key_is_global") {
		req.KeyIsGlobal = f.boolean("key_is_global")
	}
	if f.has("key_algorithm") && f.fields["key_algorithm"].Kind() != 'n' {
		req.KeyAlgorithm = strings.TrimSpace(f.text("key_algorithm", 64))
	}
	if f.has("rotate_on_renew") {
		b := f.boolean("rotate_on_renew")
		req.RotateOnRenew = &b
	}
	return req
}

func (a *API) configureZoneCertificate(r *request) (reply, error) {
	if err := r.caller.CanManageZoneCertificate(r, r.zone); err != nil {
		return reply{}, err
	}
	return a.handleConfigureZoneCert(r, store.DefaultZoneCertID)
}

func (a *API) updateZoneCertificateById(r *request) (reply, error) {
	certID := strings.ToLower(strings.TrimSuffix(r.params[1], "."))
	if !store.ValidZoneCertID(certID) {
		return reply{}, notFound()
	}
	existing, err := a.Store.GetZoneCertificate(r, r.zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		if certID == store.DefaultZoneCertID {
			if cerr := r.caller.CanManageZoneCertificate(r, r.zone); cerr != nil {
				return reply{}, cerr
			}
			return a.handleConfigureZoneCert(r, certID)
		}
		if cerr := a.checkCanManageCert(r, r.zone, deriveDeletedCertRecord(r.zone, certID, nil)); cerr != nil {
			return reply{}, cerr
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	if err := a.checkCanManageCert(r, r.zone, existing); err != nil {
		return reply{}, err
	}
	return a.handleConfigureZoneCert(r, certID)
}

func (a *API) handleConfigureZoneCert(r *request, certID string) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	req := readConfigureZoneCertForm(f)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	existing, existErr := a.Store.GetZoneCertificate(r, r.zone, certID)
	if existErr != nil && !errors.Is(existErr, store.ErrNotFound) {
		return reply{}, existErr
	}
	isRecordScope := certID != store.DefaultZoneCertID || (existErr == nil && existing.Data.Scope == store.ZoneCertScopeRecord)
	if isRecordScope && req.DNS01Enabled != nil {
		return reply{}, invalid("invalid_request", finding{Detail: "dns01_enabled can only be set on the default zone certificate."})
	}
	if r.caller.CanManageZoneCertificate(r, r.zone) != nil {
		if existErr != nil || existing.Data.Scope != store.ZoneCertScopeRecord || strings.TrimSpace(existing.Data.RecordName) == "" {
			return reply{}, auth.ErrForbidden
		}
		dns01 := a.isZoneDNS01Enabled(r, r.zone)
		if err := a.validateSelfServiceExtraSANs(r, r.zone, req.ExtraSANs, dns01); err != nil {
			return reply{}, err
		}
		if err := a.checkSelfServiceKeyBinding(r, r.zone, existing.Data.RecordName, req.KeyID, req.KeyIsGlobal); err != nil {
			return reply{}, err
		}
		req.RestrictKeyToOwnerRecord = existing.Data.RecordName
	} else if req.KeyIsGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return reply{}, err
		}
	}
	if req.Enabled && (errors.Is(existErr, store.ErrNotFound) || !store.IsActiveZoneCert(existing.Data)) {
		if qerr := a.checkTenantCertQuota(r, r.zone); qerr != nil {
			return reply{}, qerr
		}
	}
	req.CertID = certID
	req.Actor = callerEditActor(r)
	if !r.base.IsZero() {
		v := r.base
		req.ExpectedVersion = &v
	}

	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	rec, err := svc.ConfigureZoneCertificate(r, r.zone, req)
	if err != nil {
		return reply{}, a.changedZoneCert(r, r.zone, certID, err)
	}
	zoneName := nameText(r.zone)
	a.audit(r, "zone_cert.configure", zoneName+"/"+certID, fmt.Sprintf("enabled=%t dns01_enabled=%t profile=%s key_id=%s",
		rec.Data.Enabled, rec.Data.DNS01Enabled, rec.Data.Profile, rec.Data.KeyID))
	return reply{body: viewZoneCert(rec), version: rec.Version}, nil
}

func (a *API) createRecordCertificate(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	var req cert.CreateRecordCertRequest
	if f.has("cert_id") && f.fields["cert_id"].Kind() != 'n' {
		req.CertID = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.text("cert_id", 128)), "."))
	}
	req.RecordName = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.text("record_name", 255)), "."))
	if f.has("mode") {
		req.Mode = store.ZoneCertMode(f.word("mode", string(store.ZoneCertModeACME), string(store.ZoneCertModeManual)))
	}
	if f.has("enabled") {
		req.Enabled = f.boolean("enabled")
	} else {
		req.Enabled = req.Mode == "" || req.Mode == store.ZoneCertModeACME
	}
	if f.has("profile") && f.fields["profile"].Kind() != 'n' {
		req.Profile = strings.TrimSpace(f.text("profile", 63))
	}
	if f.has("acme_profile") && f.fields["acme_profile"].Kind() != 'n' {
		req.ACMEProfile = strings.TrimSpace(f.text("acme_profile", 128))
	}
	if f.has("extra_sans") && f.fields["extra_sans"].Kind() != 'n' {
		req.ExtraSANs = readOptionalStringList(f, "extra_sans", 100, 255)
	}
	if f.has("key_id") && f.fields["key_id"].Kind() != 'n' {
		req.KeyID = strings.TrimSpace(f.text("key_id", 63))
	}
	if f.has("key_is_global") {
		req.KeyIsGlobal = f.boolean("key_is_global")
	}
	if f.has("key_algorithm") && f.fields["key_algorithm"].Kind() != 'n' {
		req.KeyAlgorithm = strings.TrimSpace(f.text("key_algorithm", 64))
	}
	if f.has("rotate_on_renew") {
		b := f.boolean("rotate_on_renew")
		req.RotateOnRenew = &b
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	recFQDN := parseOwnerFQDN(req.RecordName)
	dns01 := a.isZoneDNS01Enabled(r, r.zone)
	if err := r.caller.CanManageRecordCertificate(r, r.zone, recFQDN, dns01); err != nil {
		return reply{}, err
	}
	// If self-service editor specifies extra_sans or key_id, enforce strict per-record ownership!
	if err := r.caller.CanManageZoneCertificate(r, r.zone); err != nil {
		if serr := a.validateSelfServiceExtraSANs(r, r.zone, req.ExtraSANs, dns01); serr != nil {
			return reply{}, serr
		}
		if kerr := a.checkSelfServiceKeyBinding(r, r.zone, req.RecordName, req.KeyID, req.KeyIsGlobal); kerr != nil {
			return reply{}, kerr
		}
		req.RestrictKeyToOwnerRecord = req.RecordName
	} else if req.KeyIsGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return reply{}, err
		}
	}
	req.Actor = callerEditActor(r)

	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	rec, err := svc.CreateRecordCertificate(r, r.zone, req)
	if err != nil {
		return reply{}, mapZoneCertServiceError(err)
	}
	zoneName := nameText(r.zone)
	a.audit(r, "zone_cert.create_record", zoneName+"/"+rec.CertID, fmt.Sprintf("record=%s mode=%s enabled=%t",
		rec.Data.RecordName, rec.Data.Mode, rec.Data.Enabled))
	return reply{status: http.StatusCreated, body: viewZoneCert(rec), version: rec.Version}, nil
}

func (a *API) listZoneCertificates(r *request) (reply, error) {
	z := r.zone
	certs, err := a.Store.ListZoneCertificates(r, &z)
	if err != nil {
		return reply{}, err
	}
	visible := make([]store.ZoneCertificateRecord, 0, len(certs))
	for _, c := range certs {
		if a.checkCanReadCert(r, r.zone, c) == nil {
			visible = append(visible, c)
		}
	}
	slices.SortFunc(visible, func(x, y store.ZoneCertificateRecord) int {
		if x.CertID == store.DefaultZoneCertID && y.CertID != store.DefaultZoneCertID {
			return -1
		}
		if y.CertID == store.DefaultZoneCertID && x.CertID != store.DefaultZoneCertID {
			return 1
		}
		return cmp.Compare(x.CertID, y.CertID)
	})
	return listPaginated(a, r, visible,
		func(c store.ZoneCertificateRecord) string { return c.CertID },
		func(c store.ZoneCertificateRecord) any { return viewZoneCert(c) },
	)
}

func (a *API) renewZoneCertificate(r *request) (reply, error) {
	return a.handleRenewZoneCert(r, store.DefaultZoneCertID)
}

func (a *API) renewZoneCertificateById(r *request) (reply, error) {
	certID := strings.ToLower(strings.TrimSuffix(r.params[1], "."))
	if !store.ValidZoneCertID(certID) {
		return reply{}, notFound()
	}
	return a.handleRenewZoneCert(r, certID)
}

func (a *API) handleRenewZoneCert(r *request, certID string) (reply, error) {
	rec, err := a.Store.GetZoneCertificate(r, r.zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		if cerr := a.checkCanManageCert(r, r.zone, deriveDeletedCertRecord(r.zone, certID, nil)); cerr != nil {
			return reply{}, cerr
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	if err := a.checkCanManageCert(r, r.zone, rec); err != nil {
		return reply{}, err
	}
	if a.ZoneCerts == nil {
		return reply{}, cert.ErrACMEProfileNotActive
	}
	if err := a.ZoneCerts.RenewNow(r, r.zone, certID); err != nil {
		return reply{}, mapZoneCertServiceError(err)
	}
	updated, err := a.Store.GetZoneCertificate(r, r.zone, certID)
	if err != nil {
		return reply{}, err
	}
	a.audit(r, "zone_cert.renew", nameText(r.zone)+"/"+certID, "status="+string(updated.Data.Status))
	return reply{body: viewZoneCert(updated)}, nil
}

func (a *API) revokeZoneCertificate(r *request) (reply, error) {
	return a.handleRevokeZoneCert(r, store.DefaultZoneCertID)
}

func (a *API) revokeZoneCertificateById(r *request) (reply, error) {
	certID := strings.ToLower(strings.TrimSuffix(r.params[1], "."))
	if !store.ValidZoneCertID(certID) {
		return reply{}, notFound()
	}
	return a.handleRevokeZoneCert(r, certID)
}

func (a *API) handleRevokeZoneCert(r *request, certID string) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	reason := string(cert.RevocationUnspecified)
	if f.has("reason") {
		reason = f.word("reason",
			string(cert.RevocationUnspecified),
			string(cert.RevocationKeyCompromise),
			string(cert.RevocationAffiliationChanged),
			string(cert.RevocationSuperseded),
			string(cert.RevocationCessationOfOperation),
		)
	}
	reissue := false
	if f.has("reissue") {
		reissue = f.boolean("reissue")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	rec, err := a.Store.GetZoneCertificate(r, r.zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		if cerr := a.checkCanManageCert(r, r.zone, deriveDeletedCertRecord(r.zone, certID, nil)); cerr != nil {
			return reply{}, cerr
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	if err := a.checkCanManageCert(r, r.zone, rec); err != nil {
		return reply{}, err
	}
	if a.ZoneCerts == nil {
		return reply{}, cert.ErrACMEProfileNotActive
	}
	if err := a.ZoneCerts.Revoke(r, r.zone, certID, cert.RevokeZoneCertRequest{
		Reason:  reason,
		Reissue: reissue,
		Actor:   callerEditActor(r),
	}); err != nil {
		return reply{}, mapZoneCertServiceError(err)
	}
	updated, err := a.Store.GetZoneCertificate(r, r.zone, certID)
	if err != nil {
		return reply{}, err
	}
	zoneName := nameText(r.zone)
	a.keySecurityAudit(r, "Zone certificate revoked", "zone_cert", "zone_cert.revoke", zoneName+"/"+certID, "ok",
		[]ulog.Field{
			ulog.String("zone", zoneName),
			ulog.String("cert_id", certID),
			ulog.String("reason", reason),
			ulog.Bool("reissue", reissue),
		},
		[]string{
			"zone=" + zoneName,
			"cert_id=" + certID,
			"reason=" + reason,
			fmt.Sprintf("reissue=%t", reissue),
		},
	)
	return reply{body: viewZoneCert(updated)}, nil
}

func (a *API) uploadZoneCertificate(r *request) (reply, error) {
	if err := r.caller.CanManageZoneCertificate(r, r.zone); err != nil {
		return reply{}, err
	}
	return a.handleUploadZoneCert(r, store.DefaultZoneCertID)
}

func (a *API) uploadZoneCertificateById(r *request) (reply, error) {
	certID := strings.ToLower(strings.TrimSuffix(r.params[1], "."))
	if !store.ValidZoneCertID(certID) {
		return reply{}, notFound()
	}
	if existing, err := a.Store.GetZoneCertificate(r, r.zone, certID); err == nil {
		if cerr := a.checkCanManageCert(r, r.zone, existing); cerr != nil {
			return reply{}, cerr
		}
	} else if errors.Is(err, store.ErrNotFound) {
		if certID == store.DefaultZoneCertID {
			if cerr := r.caller.CanManageZoneCertificate(r, r.zone); cerr != nil {
				return reply{}, cerr
			}
		} else {
			if cerr := r.caller.CanManageRecordCertificate(r, r.zone, parseOwnerFQDN(certID), a.isZoneDNS01Enabled(r, r.zone)); cerr != nil {
				return reply{}, cerr
			}
		}
	} else {
		return reply{}, err
	}
	return a.handleUploadZoneCert(r, certID)
}

func (a *API) handleUploadZoneCert(r *request, certID string) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	beforeCert := len(f.findings)
	certPEMText := f.text("cert_pem", maxZoneCertPEMLen)
	if len(f.findings) == beforeCert && strings.TrimSpace(certPEMText) == "" {
		f.fail("cert_pem", "Must not be empty.")
	}
	var privKeyText string
	if f.has("private_key_pem") && f.fields["private_key_pem"].Kind() != 'n' {
		privKeyText = f.text("private_key_pem", maxManagedKeyPEMLen)
	}
	var passText string
	if f.has("passphrase") && f.fields["passphrase"].Kind() != 'n' {
		passText = f.text("passphrase", maxPassphraseLen)
	}
	var keyID string
	if f.has("key_id") && f.fields["key_id"].Kind() != 'n' {
		keyID = strings.TrimSpace(f.text("key_id", 63))
	}
	keyIsGlobal := false
	if f.has("key_is_global") {
		keyIsGlobal = f.boolean("key_is_global")
	}
	var recordName string
	if f.has("record_name") && f.fields["record_name"].Kind() != 'n' {
		recordName = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.text("record_name", 255)), "."))
	}
	allowExpired := false
	if f.has("allow_expired") {
		allowExpired = f.boolean("allow_expired")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	var restrictOwner string
	var disallowGlobal bool
	if r.caller.CanManageZoneCertificate(r, r.zone) != nil {
		if certID == store.DefaultZoneCertID {
			return reply{}, auth.ErrForbidden
		}
		existing, existErr := a.Store.GetZoneCertificate(r, r.zone, certID)
		switch {
		case existErr == nil:
			if existing.Data.Scope != store.ZoneCertScopeRecord || strings.TrimSpace(existing.Data.RecordName) == "" {
				return reply{}, auth.ErrForbidden
			}
			restrictOwner = existing.Data.RecordName
			if recordName != "" && !strings.EqualFold(recordName, restrictOwner) {
				return reply{}, auth.ErrForbidden
			}
		case errors.Is(existErr, store.ErrNotFound):
			targetRec := certID
			if recordName != "" {
				if err := r.caller.CanManageRecordCertificate(r, r.zone, parseOwnerFQDN(recordName), a.isZoneDNS01Enabled(r, r.zone)); err != nil {
					return reply{}, err
				}
				targetRec = recordName
			}
			restrictOwner = targetRec
		default:
			return reply{}, existErr
		}
		if err := a.checkSelfServiceKeyBinding(r, r.zone, restrictOwner, keyID, keyIsGlobal); err != nil {
			return reply{}, err
		}
		disallowGlobal = true
	} else if keyIsGlobal {
		if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
			return reply{}, err
		}
	}

	existingBeforeUpload, existBeforeUploadErr := a.Store.GetZoneCertificate(r, r.zone, certID)
	if existBeforeUploadErr != nil && !errors.Is(existBeforeUploadErr, store.ErrNotFound) {
		return reply{}, existBeforeUploadErr
	}
	if errors.Is(existBeforeUploadErr, store.ErrNotFound) || !store.IsActiveZoneCert(existingBeforeUpload.Data) {
		if qerr := a.checkTenantCertQuota(r, r.zone); qerr != nil {
			return reply{}, qerr
		}
	}

	privBuf := []byte(privKeyText)
	defer clear(privBuf)
	passBuf := []byte(passText)
	defer clear(passBuf)

	req := cert.UploadManualCertRequest{
		CertPEM:                       []byte(certPEMText),
		PrivateKeyPEM:                 privBuf,
		Passphrase:                    passBuf,
		KeyID:                         keyID,
		KeyIsGlobal:                   keyIsGlobal,
		RecordName:                    recordName,
		RestrictKeyMatchToOwnerRecord: restrictOwner,
		DisallowGlobalKeyMatch:        disallowGlobal,
		AllowExpired:                  allowExpired,
		Actor:                         callerEditActor(r),
	}
	if !r.base.IsZero() {
		v := r.base
		req.ExpectedVersion = &v
	}

	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	rec, verRec, err := svc.UploadManualCertificate(r, r.zone, certID, req)
	if err != nil {
		return reply{}, a.changedZoneCert(r, r.zone, certID, err)
	}
	zoneName := nameText(r.zone)
	a.keySecurityAudit(r, "Manual zone certificate uploaded", "zone_cert", "zone_cert.upload", zoneName+"/"+certID, "ok",
		[]ulog.Field{
			ulog.String("zone", zoneName),
			ulog.String("cert_id", certID),
			ulog.Uint64("cert_version", verRec.CertVersion),
			ulog.String("key_id", verRec.Data.KeyID),
			ulog.Uint64("key_version", verRec.Data.KeyVersion),
			ulog.String("algorithm", verRec.Data.KeyAlgorithm),
		},
		[]string{
			"zone=" + zoneName,
			"cert_id=" + certID,
			fmt.Sprintf("cert_version=%d", verRec.CertVersion),
			"key_id=" + verRec.Data.KeyID,
			fmt.Sprintf("key_version=%d", verRec.Data.KeyVersion),
		},
	)
	return reply{body: viewZoneCert(rec), version: rec.Version}, nil
}

func (a *API) deleteZoneCertificate(r *request) (reply, error) {
	return a.handleDeleteZoneCert(r, store.DefaultZoneCertID)
}

func (a *API) deleteZoneCertificateById(r *request) (reply, error) {
	certID := strings.ToLower(strings.TrimSuffix(r.params[1], "."))
	if !store.ValidZoneCertID(certID) {
		return reply{}, notFound()
	}
	return a.handleDeleteZoneCert(r, certID)
}

func (a *API) handleDeleteZoneCert(r *request, certID string) (reply, error) {
	keepFlag, err := r.flag("keep_history")
	if err != nil {
		return reply{}, err
	}
	keepHistory := keepFlag != nil && *keepFlag

	rec, err := a.Store.GetZoneCertificate(r, r.zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		if cerr := a.checkCanManageCert(r, r.zone, deriveDeletedCertRecord(r.zone, certID, nil)); cerr != nil {
			return reply{}, cerr
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	if err := a.checkCanManageCert(r, r.zone, rec); err != nil {
		return reply{}, err
	}
	if !r.base.IsZero() && rec.Version != r.base {
		return reply{}, conflict("certificate", viewZoneCert(rec))
	}

	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	if err := svc.DeleteZoneCertificate(r, r.zone, certID, keepHistory, callerEditActor(r)); err != nil {
		return reply{}, a.changedZoneCert(r, r.zone, certID, err)
	}
	a.audit(r, "zone_cert.delete", nameText(r.zone)+"/"+certID, fmt.Sprintf("keep_history=%t", keepHistory))
	return reply{status: http.StatusNoContent}, nil
}

func (a *API) listZoneCertificateHistory(r *request) (reply, error) {
	return a.handleListZoneCertHistory(r, store.DefaultZoneCertID)
}

func (a *API) listZoneCertificateHistoryById(r *request) (reply, error) {
	certID := strings.ToLower(strings.TrimSuffix(r.params[1], "."))
	if !store.ValidZoneCertID(certID) {
		return reply{}, notFound()
	}
	return a.handleListZoneCertHistory(r, certID)
}

func (a *API) handleListZoneCertHistory(r *request, certID string) (reply, error) {
	versions, err := a.Store.ListZoneCertificateVersions(r, r.zone, certID)
	if err != nil {
		return reply{}, err
	}
	if rec, gerr := a.Store.GetZoneCertificate(r, r.zone, certID); gerr == nil {
		if cerr := a.checkCanReadCert(r, r.zone, rec); cerr != nil {
			return reply{}, cerr
		}
	} else if !errors.Is(gerr, store.ErrNotFound) {
		return reply{}, gerr
	} else {
		var sans []string
		if len(versions) > 0 {
			sans = versions[len(versions)-1].Data.SANs
		}
		if cerr := a.checkCanReadDeletedCertHistory(r, r.zone, certID, sans); cerr != nil {
			return reply{}, cerr
		}
	}
	// Present newest version first.
	slices.SortFunc(versions, func(x, y store.ZoneCertificateVersionRecord) int {
		return cmp.Compare(y.CertVersion, x.CertVersion)
	})
	return listPaginated(a, r, versions,
		func(v store.ZoneCertificateVersionRecord) string { return fmt.Sprintf("%020d", ^v.CertVersion) },
		func(v store.ZoneCertificateVersionRecord) any { return viewZoneCertVersionSummary(v) },
	)
}

func (a *API) getZoneCertificateVersion(r *request) (reply, error) {
	return a.handleGetZoneCertVersion(r, store.DefaultZoneCertID, r.params[1])
}

func (a *API) getZoneCertificateVersionById(r *request) (reply, error) {
	certID := strings.ToLower(strings.TrimSuffix(r.params[1], "."))
	if !store.ValidZoneCertID(certID) {
		return reply{}, notFound()
	}
	return a.handleGetZoneCertVersion(r, certID, r.params[2])
}

func (a *API) handleGetZoneCertVersion(r *request, certID, verStr string) (reply, error) {
	verNum, err := strconv.ParseUint(verStr, 10, 64)
	if err != nil || verNum == 0 {
		return reply{}, notFound()
	}
	incPrivFlag, err := r.flag("include_private")
	if err != nil {
		return reply{}, err
	}
	includePrivate := incPrivFlag != nil && *incPrivFlag

	var certRec store.ZoneCertificateRecord
	hasCertRec := false
	if cr, cerr := a.Store.GetZoneCertificate(r, r.zone, certID); cerr == nil {
		certRec = cr
		hasCertRec = true
	} else if !errors.Is(cerr, store.ErrNotFound) {
		return reply{}, cerr
	}

	verRec, verErr := a.Store.GetZoneCertificateVersion(r, r.zone, certID, verNum)
	if verErr != nil && !errors.Is(verErr, store.ErrNotFound) {
		return reply{}, verErr
	}
	var verSANs []string
	if verErr == nil {
		verSANs = verRec.Data.SANs
	}

	switch {
	case includePrivate && hasCertRec:
		if cerr := a.checkCanDownloadCert(r, r.zone, certRec); cerr != nil {
			return reply{}, cerr
		}
	case includePrivate:
		if cerr := a.checkCanDownloadDeletedCertHistory(r, r.zone, certID, verSANs); cerr != nil {
			return reply{}, cerr
		}
	case hasCertRec:
		if cerr := a.checkCanReadCert(r, r.zone, certRec); cerr != nil {
			return reply{}, cerr
		}
	default:
		if cerr := a.checkCanReadDeletedCertHistory(r, r.zone, certID, verSANs); cerr != nil {
			return reply{}, cerr
		}
	}

	var exportOpts cert.ExportKeyOptions
	var format string
	if includePrivate {
		exportOpts, format, err = a.readDownloadExportOptions(r)
		if err != nil {
			return reply{}, err
		}
		defer clear(exportOpts.Passphrase)
	}

	if errors.Is(verErr, store.ErrNotFound) {
		return reply{}, notFound()
	}

	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	bundle, err := svc.BuildCertificateBundle(r, r.zone, certID, verNum, includePrivate, exportOpts)
	if err != nil {
		if includePrivate {
			a.ZoneCertMetrics.RecordDownload("bundle", statuses[problemOf(mapZoneCertServiceError(err), false).code])
		}
		return reply{}, mapZoneCertServiceError(err)
	}
	defer bundle.Clear()

	var privPtr *string
	if includePrivate {
		s := string(bundle.PrivateKeyPEM)
		privPtr = &s
	}

	detail := zoneCertVersionDetailView{
		zoneCertVersionSummaryView: viewZoneCertVersionSummary(verRec),
		PrivateKey:                 privPtr,
		PublicKey:                  bundle.PublicKey,
		Certificate:                bundle.Certificate,
		Intermediate:               bundle.Intermediate,
		Fullchain:                  bundle.Fullchain,
		SHA256SUMS:                 bundle.SHA256SUMS,
	}
	rawJSON, err := json.Marshal(detail) //nolint:gosec // G117: intentional authenticated private-key response when include_private=true
	if err != nil {
		return reply{}, err
	}

	if includePrivate {
		a.ZoneCertMetrics.RecordDownload("bundle", http.StatusOK)
		zoneName := nameText(r.zone)
		a.keySecurityAudit(r, "Historical zone certificate private key downloaded", "zone_cert", "zone_cert.download_history_private_key", zoneName+"/"+certID, "ok",
			[]ulog.Field{
				ulog.String("zone", zoneName),
				ulog.String("cert_id", certID),
				ulog.Uint64("cert_version", verNum),
				ulog.String("key_id", verRec.Data.KeyID),
				ulog.Uint64("key_version", verRec.Data.KeyVersion),
				ulog.String("format", format),
			},
			[]string{
				"zone=" + zoneName,
				"cert_id=" + certID,
				fmt.Sprintf("cert_version=%d", verNum),
				"key_id=" + verRec.Data.KeyID,
				fmt.Sprintf("key_version=%d", verRec.Data.KeyVersion),
				"format=" + format,
			},
		)
	}
	return reply{body: rawJSON, noCache: includePrivate}, nil
}

// --- Managed Keys Handlers (Zone + Global Vault) ---

func (a *API) canReadZoneManagedKey(r *request, zone dns.Name, rec store.ManagedKeyRecord) error {
	if r.identity.HasCertificates {
		allowed := false
		if ok, err := r.caller.CanReadCertificateScope(r, rec.KeyID, dns.Name{}); err != nil {
			return err
		} else if ok {
			allowed = true
		}
		if !allowed {
			if ownerFQDN := parseOwnerFQDN(rec.Data.OwnerRecord); !ownerFQDN.IsRoot() {
				if ok, err := r.caller.CanReadCertificateScope(r, "", ownerFQDN); err != nil {
					return err
				} else if ok {
					allowed = true
				}
			}
		}
		if !allowed {
			for _, b := range rec.Data.Bindings {
				if ok, err := r.caller.CanReadCertificateScope(r, b, dns.Name{}); err != nil {
					return err
				} else if ok {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			return auth.ErrForbidden
		}
	}
	if !r.identity.HasRules {
		hasAcctRules, err := r.caller.HasRecordRules(r, zone)
		if err != nil {
			return err
		}
		if !hasAcctRules {
			if vr, verr := r.caller.ViewRole(r, zone, ""); verr != nil {
				return verr
			} else if vr.AtLeast(auth.Viewer) {
				return nil
			}
			return auth.ErrViewAccessDenied
		}
	}
	ownerFQDN := parseOwnerFQDN(rec.Data.OwnerRecord)
	if !ownerFQDN.IsRoot() {
		if err := r.caller.CanManageZoneManagedKey(r, zone, rec.KeyID, ownerFQDN, a.isZoneDNS01Enabled(r, zone)); err == nil {
			return nil
		}
		if err := r.caller.CanDownloadZoneManagedKey(r, zone, rec.KeyID, ownerFQDN, a.isZoneDNS01Enabled(r, zone)); err == nil || errors.Is(err, auth.ErrReauthRequired) {
			return nil
		}
	}
	return auth.ErrForbidden
}

func (a *API) listZoneManagedKeys(r *request) (reply, error) {
	z := r.zone
	keys, err := a.Store.ListManagedKeys(r, &z)
	if err != nil {
		return reply{}, err
	}
	visible := make([]store.ManagedKeyRecord, 0, len(keys))
	for _, k := range keys {
		if a.canReadZoneManagedKey(r, r.zone, k) == nil {
			visible = append(visible, k)
		}
	}
	slices.SortFunc(visible, func(x, y store.ManagedKeyRecord) int {
		return cmp.Compare(x.KeyID, y.KeyID)
	})
	return listPaginated(a, r, visible,
		func(k store.ManagedKeyRecord) string { return k.KeyID },
		func(k store.ManagedKeyRecord) any {
			var curVer *store.ManagedKeyVersionRecord
			if k.Data.CurrentVersion > 0 {
				if v, verr := a.Store.GetManagedKeyVersion(r, k.Zone, k.KeyID, k.Data.CurrentVersion); verr == nil {
					curVer = &v
				}
			}
			return viewManagedKey(k, curVer)
		},
	)
}

func (a *API) createZoneManagedKey(r *request) (reply, error) {
	return a.handleCreateManagedKey(r, r.zone)
}

func (a *API) createGlobalManagedKey(r *request) (reply, error) {
	if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
		return reply{}, err
	}
	return a.handleCreateManagedKey(r, dns.Name{})
}

func (a *API) handleCreateManagedKey(r *request, zone dns.Name) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	keyID := strings.ToLower(strings.TrimSpace(f.text("key_id", 63)))
	var algorithm, privKeyText, passText, usage, description, ownerRecord string
	if f.has("algorithm") && f.fields["algorithm"].Kind() != 'n' {
		algorithm = strings.TrimSpace(f.text("algorithm", 64))
	}
	if f.has("private_key_pem") && f.fields["private_key_pem"].Kind() != 'n' {
		privKeyText = f.text("private_key_pem", maxManagedKeyPEMLen)
	}
	if f.has("passphrase") && f.fields["passphrase"].Kind() != 'n' {
		passText = f.text("passphrase", maxPassphraseLen)
	}
	if f.has("usage") && f.fields["usage"].Kind() != 'n' {
		usage = strings.TrimSpace(f.text("usage", 32))
	}
	if f.has("description") && f.fields["description"].Kind() != 'n' {
		description = f.text("description", 500)
	}
	rotateOnRenew := false
	if f.has("rotate_on_renew") {
		rotateOnRenew = f.boolean("rotate_on_renew")
	}
	if f.has("owner_record") && f.fields["owner_record"].Kind() != 'n' {
		ownerRecord = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.text("owner_record", 255)), "."))
	}
	if !store.ValidManagedKeyID(keyID) {
		f.fail("key_id", "Must be 1 to 63 lowercase letters, digits, hyphens, or underscores, starting with a letter or digit.")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	if !zone.IsRoot() {
		if err := r.caller.CanManageZoneManagedKey(r, zone, keyID, parseOwnerFQDN(ownerRecord), a.isZoneDNS01Enabled(r, zone)); err != nil {
			return reply{}, err
		}
	}

	privBuf := []byte(privKeyText)
	defer clear(privBuf)
	passBuf := []byte(passText)
	defer clear(passBuf)

	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	var (
		mkRec    store.ManagedKeyRecord
		imported bool
	)
	if len(bytes.TrimSpace(privBuf)) > 0 {
		imported = true
		mkRec, _, err = svc.ImportManagedKey(r, cert.ImportManagedKeyRequest{
			Zone:          zone,
			KeyID:         keyID,
			PrivateKeyPEM: privBuf,
			Passphrase:    passBuf,
			Usage:         usage,
			Description:   description,
			RotateOnRenew: rotateOnRenew,
			OwnerRecord:   ownerRecord,
			Actor:         callerEditActor(r),
		})
	} else {
		mkRec, _, err = svc.CreateManagedKey(r, cert.CreateManagedKeyRequest{
			Zone:          zone,
			KeyID:         keyID,
			Algorithm:     algorithm,
			Usage:         usage,
			Description:   description,
			RotateOnRenew: rotateOnRenew,
			OwnerRecord:   ownerRecord,
			Actor:         callerEditActor(r),
		})
	}
	if err != nil {
		return reply{}, mapZoneCertServiceError(err)
	}
	detail, err := a.buildManagedKeyDetail(r, mkRec)
	if err != nil {
		return reply{}, err
	}

	target := "global/" + keyID
	if !zone.IsRoot() {
		target = nameText(zone) + "/" + keyID
	}
	action := "managed_key.create"
	msg := "Managed key created"
	if imported {
		action = "managed_key.import"
		msg = "Managed key imported"
	}
	a.keySecurityAudit(r, msg, "managed_key", action, target, "ok",
		[]ulog.Field{
			ulog.String("key_id", keyID),
			ulog.String("algorithm", mkRec.Data.Algorithm),
			ulog.Bool("global", zone.IsRoot()),
			ulog.Bool("imported", imported),
		},
		[]string{
			"key_id=" + keyID,
			"algorithm=" + mkRec.Data.Algorithm,
			fmt.Sprintf("imported=%t", imported),
		},
	)
	return reply{status: http.StatusCreated, body: detail, version: mkRec.Version}, nil
}

func (a *API) getZoneManagedKey(r *request) (reply, error) {
	return a.handleGetManagedKey(r, r.zone, r.params[1])
}

func (a *API) getGlobalManagedKey(r *request) (reply, error) {
	if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
		return reply{}, err
	}
	return a.handleGetManagedKey(r, dns.Name{}, r.params[0])
}

func (a *API) handleGetManagedKey(r *request, zone dns.Name, keyID string) (reply, error) {
	keyID = strings.ToLower(keyID)
	if !store.ValidManagedKeyID(keyID) {
		return reply{}, notFound()
	}
	rec, err := a.Store.GetManagedKey(r, zone, keyID)
	if errors.Is(err, store.ErrNotFound) {
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	if !zone.IsRoot() {
		if err := a.canReadZoneManagedKey(r, zone, rec); err != nil {
			return reply{}, err
		}
	}
	detail, err := a.buildManagedKeyDetail(r, rec)
	if err != nil {
		return reply{}, err
	}
	return reply{body: detail, version: rec.Version}, nil
}

func (a *API) updateZoneManagedKey(r *request) (reply, error) {
	return a.handleUpdateManagedKey(r, r.zone, r.params[1])
}

func (a *API) updateGlobalManagedKey(r *request) (reply, error) {
	if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
		return reply{}, err
	}
	return a.handleUpdateManagedKey(r, dns.Name{}, r.params[0])
}

func (a *API) handleUpdateManagedKey(r *request, zone dns.Name, keyID string) (reply, error) {
	keyID = strings.ToLower(keyID)
	if !store.ValidManagedKeyID(keyID) {
		return reply{}, notFound()
	}
	existing, err := a.Store.GetManagedKey(r, zone, keyID)
	if errors.Is(err, store.ErrNotFound) {
		if !zone.IsRoot() {
			if cerr := r.caller.CanManageZoneCertificate(r, zone); cerr != nil {
				return reply{}, cerr
			}
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	if !zone.IsRoot() {
		if err := r.caller.CanManageZoneManagedKey(r, zone, keyID, parseOwnerFQDN(existing.Data.OwnerRecord), a.isZoneDNS01Enabled(r, zone)); err != nil {
			return reply{}, err
		}
	}

	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	var patch cert.ManagedKeyPolicyPatch
	hasAny := false
	if f.has("rotate_on_renew") {
		b := f.boolean("rotate_on_renew")
		patch.RotateOnRenew = &b
		hasAny = true
	}
	if f.has("algorithm") && f.fields["algorithm"].Kind() != 'n' {
		alg := strings.TrimSpace(f.text("algorithm", 64))
		patch.Algorithm = &alg
		hasAny = true
	}
	if f.has("description") && f.fields["description"].Kind() != 'n' {
		desc := f.text("description", 500)
		patch.Description = &desc
		hasAny = true
	}
	if !hasAny && len(f.findings) == 0 {
		f.fail("rotate_on_renew", "Provide at least one field to update.")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	patch.Actor = callerEditActor(r)
	if !r.base.IsZero() {
		v := r.base
		patch.ExpectedVersion = &v
	}

	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	updated, err := svc.UpdateManagedKeyPolicy(r, zone, keyID, patch)
	if err != nil {
		return reply{}, a.changedManagedKey(r, zone, keyID, err)
	}
	var curVer *store.ManagedKeyVersionRecord
	if updated.Data.CurrentVersion > 0 {
		if v, verr := a.Store.GetManagedKeyVersion(r, zone, keyID, updated.Data.CurrentVersion); verr == nil {
			curVer = &v
		}
	}
	target := "global/" + keyID
	if !zone.IsRoot() {
		target = nameText(zone) + "/" + keyID
	}
	a.audit(r, "managed_key.update", target, fmt.Sprintf("rotate_on_renew=%t algorithm=%s", updated.Data.RotateOnRenew, updated.Data.Algorithm))
	return reply{body: viewManagedKey(updated, curVer), version: updated.Version}, nil
}

func (a *API) deleteZoneManagedKey(r *request) (reply, error) {
	return a.handleDeleteManagedKey(r, r.zone, r.params[1])
}

func (a *API) deleteGlobalManagedKey(r *request) (reply, error) {
	if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
		return reply{}, err
	}
	return a.handleDeleteManagedKey(r, dns.Name{}, r.params[0])
}

func (a *API) handleDeleteManagedKey(r *request, zone dns.Name, keyID string) (reply, error) {
	keyID = strings.ToLower(keyID)
	if !store.ValidManagedKeyID(keyID) {
		return reply{}, notFound()
	}
	existing, err := a.Store.GetManagedKey(r, zone, keyID)
	if errors.Is(err, store.ErrNotFound) {
		if !zone.IsRoot() {
			if cerr := r.caller.CanManageZoneCertificate(r, zone); cerr != nil {
				return reply{}, cerr
			}
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	if !zone.IsRoot() {
		if err := r.caller.CanManageZoneManagedKey(r, zone, keyID, parseOwnerFQDN(existing.Data.OwnerRecord), a.isZoneDNS01Enabled(r, zone)); err != nil {
			return reply{}, err
		}
	}
	if !r.base.IsZero() && existing.Version != r.base {
		return reply{}, conflict("managed key", viewManagedKey(existing, nil))
	}

	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	if err := svc.DeleteManagedKey(r, zone, keyID, callerEditActor(r)); err != nil {
		return reply{}, a.changedManagedKey(r, zone, keyID, err)
	}
	target := "global/" + keyID
	if !zone.IsRoot() {
		target = nameText(zone) + "/" + keyID
	}
	a.keySecurityAudit(r, "Managed key deleted", "managed_key", "managed_key.delete", target, "ok",
		[]ulog.Field{ulog.String("key_id", keyID), ulog.Bool("global", zone.IsRoot())},
		[]string{"key_id=" + keyID},
	)
	return reply{status: http.StatusNoContent}, nil
}

func (a *API) rotateZoneManagedKey(r *request) (reply, error) {
	return a.handleRotateManagedKey(r, r.zone, r.params[1])
}

func (a *API) rotateGlobalManagedKey(r *request) (reply, error) {
	if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
		return reply{}, err
	}
	return a.handleRotateManagedKey(r, dns.Name{}, r.params[0])
}

func (a *API) handleRotateManagedKey(r *request, zone dns.Name, keyID string) (reply, error) {
	keyID = strings.ToLower(keyID)
	if !store.ValidManagedKeyID(keyID) {
		return reply{}, notFound()
	}
	existing, err := a.Store.GetManagedKey(r, zone, keyID)
	if errors.Is(err, store.ErrNotFound) {
		if !zone.IsRoot() {
			if cerr := r.caller.CanManageZoneCertificate(r, zone); cerr != nil {
				return reply{}, cerr
			}
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	if !zone.IsRoot() {
		if err := r.caller.CanManageZoneManagedKey(r, zone, keyID, parseOwnerFQDN(existing.Data.OwnerRecord), a.isZoneDNS01Enabled(r, zone)); err != nil {
			return reply{}, err
		}
	}

	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	var req cert.RotateManagedKeyRequest
	var privKeyText, passText string
	if f.has("algorithm") && f.fields["algorithm"].Kind() != 'n' {
		req.Algorithm = strings.TrimSpace(f.text("algorithm", 64))
	}
	if f.has("private_key_pem") && f.fields["private_key_pem"].Kind() != 'n' {
		privKeyText = f.text("private_key_pem", maxManagedKeyPEMLen)
	}
	if f.has("passphrase") && f.fields["passphrase"].Kind() != 'n' {
		passText = f.text("passphrase", maxPassphraseLen)
	}
	if f.has("reason") && f.fields["reason"].Kind() != 'n' {
		req.Reason = strings.TrimSpace(f.text("reason", 128))
	}
	if f.has("mark_previous_compromised") {
		req.MarkPreviousCompromised = f.boolean("mark_previous_compromised")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	privBuf := []byte(privKeyText)
	defer clear(privBuf)
	passBuf := []byte(passText)
	defer clear(passBuf)
	req.PrivateKeyPEM = privBuf
	req.Passphrase = passBuf
	req.Actor = callerEditActor(r)

	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	updated, newVer, err := svc.RotateManagedKey(r, zone, keyID, req)
	if err != nil {
		return reply{}, mapZoneCertServiceError(err)
	}
	detail, err := a.buildManagedKeyDetail(r, updated)
	if err != nil {
		return reply{}, err
	}
	target := "global/" + keyID
	if !zone.IsRoot() {
		target = nameText(zone) + "/" + keyID
	}
	a.keySecurityAudit(r, "Managed key rotated", "managed_key", "managed_key.rotate", target, "ok",
		[]ulog.Field{
			ulog.String("key_id", keyID),
			ulog.Uint64("version", newVer.KeyVersion),
			ulog.String("algorithm", newVer.Data.Algorithm),
		},
		[]string{
			"key_id=" + keyID,
			fmt.Sprintf("version=%d", newVer.KeyVersion),
			"algorithm=" + newVer.Data.Algorithm,
		},
	)
	return reply{body: detail}, nil
}

func (a *API) listZoneManagedKeyVersions(r *request) (reply, error) {
	return a.handleListManagedKeyVersions(r, r.zone, r.params[1])
}

func (a *API) listGlobalManagedKeyVersions(r *request) (reply, error) {
	if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
		return reply{}, err
	}
	return a.handleListManagedKeyVersions(r, dns.Name{}, r.params[0])
}

func (a *API) handleListManagedKeyVersions(r *request, zone dns.Name, keyID string) (reply, error) {
	keyID = strings.ToLower(keyID)
	if !store.ValidManagedKeyID(keyID) {
		return reply{}, notFound()
	}
	rec, err := a.Store.GetManagedKey(r, zone, keyID)
	if errors.Is(err, store.ErrNotFound) {
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	if !zone.IsRoot() {
		if err := a.canReadZoneManagedKey(r, zone, rec); err != nil {
			return reply{}, err
		}
	}
	versions, err := a.Store.ListManagedKeyVersions(r, zone, keyID)
	if err != nil {
		return reply{}, err
	}
	slices.SortFunc(versions, func(x, y store.ManagedKeyVersionRecord) int {
		return cmp.Compare(y.KeyVersion, x.KeyVersion)
	})
	return listPaginated(a, r, versions,
		func(v store.ManagedKeyVersionRecord) string { return fmt.Sprintf("%020d", ^v.KeyVersion) },
		func(v store.ManagedKeyVersionRecord) any { return viewManagedKeyVersion(v) },
	)
}

func parseManagedKeyVersionParam(raw string) (uint64, bool) {
	if strings.EqualFold(raw, "latest") {
		return 0, true
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	return n, true
}

func (a *API) getZoneManagedKeyPrivate(r *request) (reply, error) {
	return a.handleGetManagedKeyPrivate(r, r.zone, r.params[1], r.params[2])
}

func (a *API) getGlobalManagedKeyPrivate(r *request) (reply, error) {
	if err := r.caller.CanDownloadGlobalManagedKey(r); err != nil {
		return reply{}, err
	}
	return a.handleGetManagedKeyPrivate(r, dns.Name{}, r.params[0], r.params[1])
}

func (a *API) handleGetManagedKeyPrivate(r *request, zone dns.Name, keyID, verStr string) (reply, error) {
	keyID = strings.ToLower(keyID)
	if !store.ValidManagedKeyID(keyID) {
		return reply{}, notFound()
	}
	verNum, ok := parseManagedKeyVersionParam(verStr)
	if !ok {
		return reply{}, notFound()
	}

	if !zone.IsRoot() {
		rec, err := a.Store.GetManagedKey(r, zone, keyID)
		if errors.Is(err, store.ErrNotFound) {
			if cerr := r.caller.CanDownloadZoneCertificate(r, zone, keyID); cerr != nil {
				return reply{}, cerr
			}
			return reply{}, notFound()
		}
		if err != nil {
			return reply{}, err
		}
		if err := r.caller.CanDownloadZoneManagedKey(r, zone, keyID, parseOwnerFQDN(rec.Data.OwnerRecord), a.isZoneDNS01Enabled(r, zone)); err != nil {
			return reply{}, err
		}
	}

	exportOpts, format, err := a.readDownloadExportOptions(r)
	if err != nil {
		return reply{}, err
	}
	defer clear(exportOpts.Passphrase)

	return a.deliverManagedKeyPrivate(r, zone, keyID, verNum, exportOpts, format)
}

func (a *API) exportZoneManagedKey(r *request) (reply, error) {
	return a.handleExportManagedKey(r, r.zone, r.params[1], r.params[2])
}

func (a *API) exportGlobalManagedKey(r *request) (reply, error) {
	if err := r.caller.CanDownloadGlobalManagedKey(r); err != nil {
		return reply{}, err
	}
	return a.handleExportManagedKey(r, dns.Name{}, r.params[0], r.params[1])
}

func (a *API) handleExportManagedKey(r *request, zone dns.Name, keyID, verStr string) (reply, error) {
	keyID = strings.ToLower(keyID)
	if !store.ValidManagedKeyID(keyID) {
		return reply{}, notFound()
	}
	verNum, ok := parseManagedKeyVersionParam(verStr)
	if !ok {
		return reply{}, notFound()
	}

	if !zone.IsRoot() {
		rec, err := a.Store.GetManagedKey(r, zone, keyID)
		if errors.Is(err, store.ErrNotFound) {
			if cerr := r.caller.CanDownloadZoneCertificate(r, zone, keyID); cerr != nil {
				return reply{}, cerr
			}
			return reply{}, notFound()
		}
		if err != nil {
			return reply{}, err
		}
		if err := r.caller.CanDownloadZoneManagedKey(r, zone, keyID, parseOwnerFQDN(rec.Data.OwnerRecord), a.isZoneDNS01Enabled(r, zone)); err != nil {
			return reply{}, err
		}
	}

	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	requireEnc := a.Auth != nil && a.Auth.RequiresEncryptedExport()
	format := "pkcs8_pem"
	if requireEnc {
		format = "pkcs8_encrypted_pem"
	}
	if f.has("format") {
		format = f.word("format", "pkcs8_pem", "pkcs8_encrypted_pem")
	}
	var passText string
	hasPass := false
	if f.has("passphrase") && f.fields["passphrase"].Kind() != 'n' {
		before := len(f.findings)
		passText = f.text("passphrase", maxPassphraseLen)
		hasPass = len(f.findings) == before && passText != ""
	}
	var pqcFmt cert.PQCKeyFormat
	if f.has("pqc_format") {
		pqcFmt = cert.PQCKeyFormat(f.word("pqc_format", "seed", "expanded", "both"))
	}
	if len(f.findings) == 0 {
		switch {
		case requireEnc && format != "pkcs8_encrypted_pem":
			f.fail("format", "Server policy requires pkcs8_encrypted_pem with a passphrase of at least 12 characters.")
		case format == "pkcs8_encrypted_pem":
			if len(passText) < 12 {
				f.fail("passphrase", "Passphrase of at least 12 characters is required for pkcs8_encrypted_pem.")
			}
		case hasPass:
			f.fail("passphrase", "Only applies when format is pkcs8_encrypted_pem.")
		}
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	passBuf := []byte(passText)
	defer clear(passBuf)
	exportOpts := cert.ExportKeyOptions{
		Encrypted:  format == "pkcs8_encrypted_pem",
		Passphrase: passBuf,
		PQCFormat:  pqcFmt,
	}
	return a.deliverManagedKeyPrivate(r, zone, keyID, verNum, exportOpts, format)
}

func (a *API) deliverManagedKeyPrivate(r *request, zone dns.Name, keyID string, verNum uint64, exportOpts cert.ExportKeyOptions, format string) (reply, error) {
	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	privPEM, verRec, err := svc.ExportManagedKeyPrivate(r, zone, keyID, verNum, exportOpts)
	defer clear(privPEM)
	if err != nil {
		a.ZoneCertMetrics.RecordDownload("managed_key", statuses[problemOf(mapZoneCertServiceError(err), false).code])
		return reply{}, mapZoneCertServiceError(err)
	}

	var zPtr *string
	target := "global/" + keyID
	if !zone.IsRoot() {
		z := nameText(zone)
		zPtr = &z
		target = z + "/" + keyID
	}
	var pqcPtr *string
	if exportOpts.PQCFormat != "" {
		s := string(exportOpts.PQCFormat)
		pqcPtr = &s
	}

	resp := managedKeyPrivateView{
		Zone:             zPtr,
		KeyID:            keyID,
		Version:          verRec.KeyVersion,
		Algorithm:        verRec.Data.Algorithm,
		Format:           format,
		PQCFormat:        pqcPtr,
		PrivateKeyPEM:    string(privPEM),
		PublicKeyPEM:     verRec.Data.PublicKeyPEM,
		PublicKeySHA256:  verRec.Data.PublicKeySHA256,
		PrivateKeySHA256: verRec.Data.PrivateKeySHA256,
	}
	rawJSON, err := json.Marshal(resp)
	if err != nil {
		return reply{}, err
	}

	a.ZoneCertMetrics.RecordDownload("managed_key", http.StatusOK)
	a.keySecurityAudit(r, "Managed private key downloaded", "managed_key", "managed_key.download_private", target, "ok",
		[]ulog.Field{
			ulog.String("key_id", keyID),
			ulog.Uint64("version", verRec.KeyVersion),
			ulog.String("algorithm", verRec.Data.Algorithm),
			ulog.String("format", format),
			ulog.Bool("global", zone.IsRoot()),
		},
		[]string{
			"key_id=" + keyID,
			fmt.Sprintf("version=%d", verRec.KeyVersion),
			"algorithm=" + verRec.Data.Algorithm,
			"format=" + format,
		},
	)
	return reply{body: rawJSON, noCache: true}, nil
}

func (a *API) generateZoneManagedKeyCsr(r *request) (reply, error) {
	return a.handleGenerateManagedKeyCSR(r, r.zone, r.params[1])
}

func (a *API) generateGlobalManagedKeyCsr(r *request) (reply, error) {
	if err := r.caller.CanManageGlobalManagedKey(r); err != nil {
		return reply{}, err
	}
	return a.handleGenerateManagedKeyCSR(r, dns.Name{}, r.params[0])
}

func (a *API) handleGenerateManagedKeyCSR(r *request, zone dns.Name, keyID string) (reply, error) {
	keyID = strings.ToLower(keyID)
	if !store.ValidManagedKeyID(keyID) {
		return reply{}, notFound()
	}
	existing, err := a.Store.GetManagedKey(r, zone, keyID)
	if errors.Is(err, store.ErrNotFound) {
		if !zone.IsRoot() {
			if cerr := r.caller.CanManageZoneCertificate(r, zone); cerr != nil {
				return reply{}, cerr
			}
		}
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	if !zone.IsRoot() {
		if err := r.caller.CanManageZoneManagedKey(r, zone, keyID, parseOwnerFQDN(existing.Data.OwnerRecord), a.isZoneDNS01Enabled(r, zone)); err != nil {
			return reply{}, err
		}
	}

	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	var commonName string
	if f.has("common_name") && f.fields["common_name"].Kind() != 'n' {
		commonName = strings.TrimSpace(f.text("common_name", maxCSRNameLen))
	}
	var sans []string
	if f.has("sans") && f.fields["sans"].Kind() != 'n' {
		sans = readOptionalStringList(f, "sans", maxCSRSANs, maxCSRNameLen)
	}
	var emails []string
	if f.has("email_addresses") && f.fields["email_addresses"].Kind() != 'n' {
		emails = readOptionalStringList(f, "email_addresses", 16, 320)
	}
	var verNum uint64
	if f.has("version") && f.fields["version"].Kind() != 'n' {
		var n int64
		if err := json.Unmarshal(f.fields["version"], &n); err != nil || n < 1 {
			f.fail("version", "Must be a positive integer.")
		} else {
			verNum = uint64(n)
		}
	}
	if len(f.findings) == 0 && commonName == "" && len(sans) == 0 {
		f.fail("common_name", "Provide common_name or at least one entry in sans.")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	svc, err := a.zoneCertService()
	if err != nil {
		return reply{}, err
	}
	csrPEM, err := svc.GenerateManagedKeyCSR(r, zone, keyID, verNum, cert.GenerateManagedKeyCSRRequest{
		CommonName:     commonName,
		SANs:           sans,
		EmailAddresses: emails,
	})
	if err != nil {
		return reply{}, mapZoneCertServiceError(err)
	}
	usedVer := verNum
	if usedVer == 0 {
		usedVer = existing.Data.CurrentVersion
	}
	var zPtr *string
	if !zone.IsRoot() {
		z := nameText(zone)
		zPtr = &z
	}
	return reply{body: managedKeyCSRView{
		Zone:      zPtr,
		KeyID:     keyID,
		Version:   usedVer,
		Algorithm: existing.Data.Algorithm,
		CSRPEM:    string(csrPEM),
	}}, nil
}

// --- Global Inventory, ACME Profiles & Account Key Roll ---

func (a *API) listAllZoneCertificates(r *request) (reply, error) {
	zoneFilter, hasZone, err := a.readOptionalZoneFilter(r)
	if err != nil {
		return reply{}, err
	}
	statusFilter := ""
	if r.query.Has("status") {
		statusFilter = r.query.Get("status")
		if !store.ZoneCertStatus(statusFilter).Valid() {
			return reply{}, malformed("status must be a valid certificate status.")
		}
	}

	visZones, err := a.visibleZonesForKeys(r)
	if err != nil {
		return reply{}, err
	}
	visMap := make(map[string]bool, len(visZones))
	for _, z := range visZones {
		visMap[z.Zone.Lower().String()] = true
	}

	var listZone *dns.Name
	if hasZone {
		listZone = &zoneFilter
	}
	certs, err := a.Store.ListZoneCertificates(r, listZone)
	if err != nil {
		return reply{}, err
	}
	filtered := make([]store.ZoneCertificateRecord, 0, len(certs))
	for _, c := range certs {
		if !visMap[c.Zone.Lower().String()] {
			continue
		}
		if statusFilter != "" && string(c.Data.Status) != statusFilter {
			continue
		}
		if a.checkCanReadCert(r, c.Zone, c) == nil {
			filtered = append(filtered, c)
		}
	}
	slices.SortFunc(filtered, func(x, y store.ZoneCertificateRecord) int {
		return cmp.Or(strings.Compare(nameKey(x.Zone), nameKey(y.Zone)), cmp.Compare(x.CertID, y.CertID))
	})

	rep, err := listPaginated(a, r, filtered,
		func(c store.ZoneCertificateRecord) string { return nameKey(c.Zone) + "\x00" + c.CertID },
		func(c store.ZoneCertificateRecord) any { return viewZoneCert(c) },
	)
	if err != nil {
		return reply{}, err
	}
	pg, _ := rep.body.(paginatedPage)
	accounts := []zoneCertAcmeAccountView{}
	if r.caller.Check(r, auth.Request{Action: auth.ManageZoneCertAccounts}) == nil {
		if accs, aerr := a.Store.ListZoneCertAccounts(r); aerr == nil {
			for _, acc := range accs {
				accounts = append(accounts, viewZoneCertAcmeAccount(acc))
			}
		}
	}
	return reply{body: zoneCertInventoryPageView{
		Items:      pg.Items,
		NextCursor: pg.NextCursor,
		TotalCount: pg.TotalCount,
		Page:       pg.Page,
		PerPage:    pg.PerPage,
		TotalPages: pg.TotalPages,
		Truncated:  pg.Truncated,
		Accounts:   accounts,
	}}, nil
}

func (a *API) listAllManagedKeys(r *request) (reply, error) {
	zoneFilter, hasZone, err := a.readOptionalZoneFilter(r)
	if err != nil {
		return reply{}, err
	}
	scopeFilter := "all"
	if r.query.Has("scope") {
		scopeFilter = r.query.Get("scope")
		switch scopeFilter {
		case "all", "zone", "global":
		default:
			return reply{}, malformed("scope must be all, zone, or global.")
		}
	}

	visZones, err := a.visibleZonesForKeys(r)
	if err != nil {
		return reply{}, err
	}
	visMap := make(map[string]bool, len(visZones))
	for _, z := range visZones {
		visMap[z.Zone.Lower().String()] = true
	}
	isGlobalAdmin := r.caller.Check(r, auth.Request{Action: auth.ManageZoneCertAccounts}) == nil

	var listZone *dns.Name
	if hasZone {
		listZone = &zoneFilter
	} else if scopeFilter == "global" {
		empty := dns.Name{}
		listZone = &empty
	}
	keys, err := a.Store.ListManagedKeys(r, listZone)
	if err != nil {
		return reply{}, err
	}

	filtered := make([]store.ManagedKeyRecord, 0, len(keys))
	for _, k := range keys {
		if k.Zone.IsRoot() {
			if scopeFilter == "zone" || hasZone || !isGlobalAdmin {
				continue
			}
		} else {
			if scopeFilter == "global" || !visMap[k.Zone.Lower().String()] {
				continue
			}
			if a.canReadZoneManagedKey(r, k.Zone, k) != nil {
				continue
			}
		}
		filtered = append(filtered, k)
	}
	slices.SortFunc(filtered, func(x, y store.ManagedKeyRecord) int {
		if x.Zone.IsRoot() != y.Zone.IsRoot() {
			if x.Zone.IsRoot() {
				return -1
			}
			return 1
		}
		return cmp.Or(strings.Compare(nameKey(x.Zone), nameKey(y.Zone)), cmp.Compare(x.KeyID, y.KeyID))
	})

	return listPaginated(a, r, filtered,
		func(k store.ManagedKeyRecord) string {
			if k.Zone.IsRoot() {
				return "\x00" + k.KeyID
			}
			return "1\x00" + nameKey(k.Zone) + "\x00" + k.KeyID
		},
		func(k store.ManagedKeyRecord) any {
			var curVer *store.ManagedKeyVersionRecord
			if k.Data.CurrentVersion > 0 {
				if v, verr := a.Store.GetManagedKeyVersion(r, k.Zone, k.KeyID, k.Data.CurrentVersion); verr == nil {
					curVer = &v
				}
			}
			return viewManagedKey(k, curVer)
		},
	)
}

func (a *API) listZoneCertProfiles(r *request) (reply, error) {
	cfg := a.zoneCertConfig()
	isGlobalAdmin := r.caller.Check(r, auth.Request{Action: auth.ManageZoneCertAccounts}) == nil

	accMap := make(map[string]store.ZoneCertAccountRecord)
	if isGlobalAdmin {
		if accs, err := a.Store.ListZoneCertAccounts(r); err == nil {
			for _, acc := range accs {
				accMap[acc.Profile] = acc
			}
		}
	}

	names := make([]string, 0, len(cfg.Profiles))
	for name := range cfg.Profiles {
		names = append(names, name)
	}
	slices.Sort(names)

	profiles := make([]zoneCertProfileView, 0, len(names))
	for _, name := range names {
		p := cfg.Profiles[name]
		chType := p.ChallengeType
		if chType == "" {
			chType = config.ACMEChallengeDNS01
		}
		accAlg := p.AccountKeyAlgorithm
		if accAlg == "" {
			accAlg = "auto"
		}
		pv := zoneCertProfileView{
			Name:                 name,
			Directory:            p.Directory,
			Email:                orNull(p.Email),
			AcceptTerms:          p.AcceptTerms,
			ACMEProfile:          orNull(p.ACMEProfile),
			PreferredChain:       orNull(p.PreferredChain),
			ChallengeType:        chType,
			CAAIdentities:        cloneOrEmpty(p.CAAIdentities),
			AccountKeyAlgorithm:  accAlg,
			DefaultKeyAlgorithm:  orNull(p.DefaultKeyAlgorithm),
			PQCLeafSupported:     p.PQCLeafSupported,
			AutoRotateOnCAReject: p.EffectiveAutoRotateOnCAReject(),
			ARIEnabled:           p.EffectiveARIEnabled(),
			EABConfigured:        p.EABKID != "" && p.EABHMACKey.IsSet(),
		}
		if acc, ok := accMap[name]; ok {
			av := viewZoneCertAcmeAccount(acc)
			pv.Account = &av
		}
		profiles = append(profiles, pv)
	}

	rawAlgs := cert.ListAlgorithms()
	algs := make([]asymmetricAlgorithmView, 0, len(rawAlgs))
	for _, info := range rawAlgs {
		algs = append(algs, asymmetricAlgorithmView{
			Algorithm:   string(info.Algorithm),
			Family:      info.Family,
			KeyBits:     info.KeyBits,
			CanSign:     info.CanSign,
			PostQuantum: info.PostQuantum,
			Hybrid:      info.Hybrid,
			RFC:         info.RFC,
		})
	}

	defProf := cfg.DefaultProfile
	if defProf == "" {
		defProf = config.DefaultZoneCertProfile
	}
	return reply{body: zoneCertProfilesResponseView{
		Enabled:        cfg.Enabled,
		DefaultEnabled: cfg.DefaultEnabled,
		DefaultProfile: defProf,
		Profiles:       profiles,
		Algorithms:     algs,
		Policy:         a.publicKeyPolicy(),
	}}, nil
}

func (a *API) rollZoneAcmeAccountKey(r *request) (reply, error) {
	profile := strings.ToLower(r.params[0])
	if !store.ValidZoneCertProfileName(profile) {
		return reply{}, notFound()
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	var newAlg string
	if f.has("algorithm") && f.fields["algorithm"].Kind() != 'n' {
		newAlg = strings.TrimSpace(f.text("algorithm", 64))
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	if a.ZoneCerts == nil {
		return reply{}, cert.ErrACMENotConfigured
	}
	thumb, err := a.ZoneCerts.RollAccountKey(r, profile, newAlg)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return reply{}, cert.ErrNoACMEAccount
		}
		return reply{}, mapZoneCertServiceError(err)
	}
	accRec, err := a.Store.GetZoneCertAccount(r, profile)
	if err != nil {
		return reply{}, err
	}
	a.keySecurityAudit(r, "Zone certificate ACME account key rolled", "zone_cert", "zone_cert.acme_roll_account_key", profile, "ok",
		[]ulog.Field{
			ulog.String("profile", profile),
			ulog.String("thumbprint", thumb),
			ulog.String("algorithm", accRec.Data.Algorithm),
		},
		[]string{
			"profile=" + profile,
			"thumbprint=" + thumb,
			"algorithm=" + accRec.Data.Algorithm,
		},
	)
	return reply{body: rollZoneAcmeAccountKeyView{
		Profile:    profile,
		Thumbprint: thumb,
		Account:    viewZoneCertAcmeAccount(accRec),
	}}, nil
}

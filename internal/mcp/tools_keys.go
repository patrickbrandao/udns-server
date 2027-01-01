package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	maxDNSSECPrivateKeyLen = 65536
	maxDNSSECPublicKeyLen  = 8192
	maxPassphraseLen       = 1024
	maxDSTTL               = 30 * 24 * 60 * 60

	maxTSIGKeys         = 100
	maxTSIGLabel        = 63
	maxTSIGSecretB64Len = 2048
	maxTSIGBindConfLen  = 8192
	maxTSIGRules        = 64

	maxTLSCertPEMLen = 524288
	maxTLSKeyPEMLen  = 65536
	maxCSRSANs       = 100
	maxCSRNameLen    = 255

	tsigAlgoSHA256 = "hmac-sha256"
	tsigAlgoSHA512 = "hmac-sha512"
)

var tsigLabelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

var dnssecActions = map[store.DNSSECAction][]string{
	store.EnableDNSSEC:     {"denial", "algorithm", "key_bits"},
	store.ConfirmDS:        {"ds_ttl", "lost_private"},
	store.RollDNSSECKey:    {"algorithm", "key_bits"},
	store.CancelDNSSEC:     nil,
	store.DisableDNSSEC:    nil,
	store.ConfirmDSRemoved: {"ds_ttl", "lost_private"},
	store.SetDenial:        {"denial"},
}

type dnssecKeyInventoryView struct {
	ID            string    `json:"id"`
	Zone          string    `json:"zone"`
	KeyTag        uint16    `json:"key_tag"`
	Algorithm     uint8     `json:"algorithm"`
	KeyBits       int       `json:"key_bits"`
	Role          string    `json:"role"`
	DSState       string    `json:"ds_state"`
	DSRecords     []dsView  `json:"ds_records"`
	DNSKEY        string    `json:"dnskey"`
	PrivateStatus string    `json:"private_status"`
	CreatedAt     time.Time `json:"created_at"`
}

type dnssecExportView struct {
	ID           string  `json:"id"`
	Zone         string  `json:"zone"`
	KeyTag       uint16  `json:"key_tag"`
	Algorithm    uint8   `json:"algorithm"`
	KeyBits      int     `json:"key_bits"`
	Format       string  `json:"format"`
	FilenameBase string  `json:"filename_base"`
	PrivateKey   string  `json:"private_key"`
	PublicKey    *string `json:"public_key"`
}

type tsigRuleView struct {
	Pattern string   `json:"pattern"`
	Types   []string `json:"types"`
}

type tsigKeyView struct {
	ID                    string         `json:"id"`
	Name                  string         `json:"name"`
	KeyName               string         `json:"key_name"`
	Zone                  string         `json:"zone"`
	Algorithm             string         `json:"algorithm"`
	Owner                 string         `json:"owner"`
	ACMEOnly              bool           `json:"acme_only"`
	ACMEName              *string        `json:"acme_name"`
	Rules                 []tsigRuleView `json:"rules,omitempty"`
	AllowTransferEligible bool           `json:"allow_transfer_eligible"`
	PrivateStatus         string         `json:"private_status"`
	CreatedAt             time.Time      `json:"created_at"`
	ExpiresAt             *time.Time     `json:"expires_at"`
	Version               string         `json:"version"`
}

type tsigExportView struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	KeyName   string  `json:"key_name"`
	Zone      string  `json:"zone"`
	Algorithm string  `json:"algorithm"`
	Format    string  `json:"format"`
	Secret    *string `json:"secret"`
	BindConf  *string `json:"bind_conf"`
}

type pendingCSRView struct {
	CommonName   string    `json:"common_name"`
	SANs         []string  `json:"sans"`
	KeyAlgorithm string    `json:"key_algorithm"`
	KeyBits      int       `json:"key_bits"`
	CreatedAt    time.Time `json:"created_at"`
	CSRPEM       string    `json:"csr_pem"`
}

type acmeAccountStatusView struct {
	Enabled              bool    `json:"enabled"`
	Directory            string  `json:"directory"`
	AccountURL           *string `json:"account_url"`
	Email                *string `json:"email"`
	AccountKeyThumbprint *string `json:"account_key_thumbprint"`
}

type tlsStatusView struct {
	Present           bool                   `json:"present"`
	Source            string                 `json:"source"`
	Subject           *string                `json:"subject"`
	SANs              []string               `json:"sans"`
	Issuer            *string                `json:"issuer"`
	NotBefore         *time.Time             `json:"not_before"`
	NotAfter          *time.Time             `json:"not_after"`
	KeyAlgorithm      *string                `json:"key_algorithm"`
	KeyBits           *int                   `json:"key_bits"`
	SHA256Fingerprint *string                `json:"sha256_fingerprint"`
	ChainPEM          *string                `json:"chain_pem"`
	RenewalFailing    bool                   `json:"renewal_failing"`
	LastError         *string                `json:"last_error"`
	LastAttempt       *time.Time             `json:"last_attempt"`
	PendingCSR        *pendingCSRView        `json:"pending_csr"`
	ACME              *acmeAccountStatusView `json:"acme"`
}

type tlsKeyExportView struct {
	Target        string  `json:"target"`
	Format        string  `json:"format"`
	PrivateKeyPEM string  `json:"private_key_pem"`
	ChainPEM      *string `json:"chain_pem"`
}

type systemKeysStatusView struct {
	MasterKey   masterKeyStatusView   `json:"master_key"`
	BackupKey   backupKeyStatusView   `json:"backup_key"`
	GroupSecret groupSecretStatusView `json:"group_secret"`
}

type masterKeyStatusView struct {
	Fingerprint      string     `json:"fingerprint"`
	RotatedAt        time.Time  `json:"rotated_at"`
	EncryptedSecrets int        `json:"encrypted_secrets"`
	RecentBackup     bool       `json:"recent_backup"`
	LastBackupAt     *time.Time `json:"last_backup_at"`
}

type backupKeyStatusView struct {
	Configured  bool    `json:"configured"`
	Source      string  `json:"source"`
	Fingerprint *string `json:"fingerprint"`
}

type groupSecretStatusView struct {
	Configured    bool   `json:"configured"`
	Source        string `json:"source"`
	HasPrevious   bool   `json:"has_previous"`
	PeersCurrent  int    `json:"peers_current"`
	PeersPrevious int    `json:"peers_previous"`
	Writable      bool   `json:"writable"`
}

func (s *Server) notifyTSIGChange(ctx context.Context) {
	if s.OnTSIGChange != nil {
		s.OnTSIGChange(ctx)
	}
}

func (s *Server) visibleZonesForKeys(r *request) ([]store.ZoneInfo, error) {
	all := s.Store.ZoneInfos()
	out := make([]store.ZoneInfo, 0, len(all))
	for _, z := range all {
		role, err := r.caller.Role(r, z.Zone)
		if err != nil {
			return nil, err
		}
		if role == "" {
			continue
		}
		if role != auth.Administrator {
			views, err := s.Store.ListViews(r, z.Zone)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			names := make([]string, len(views))
			for i, v := range views {
				names[i] = v.View
			}
			visible, _, _, _, err := r.caller.ZoneSummary(r, z.Zone, names)
			if err != nil {
				return nil, err
			}
			if !visible {
				continue
			}
		}
		out = append(out, z)
	}
	return out, nil
}

// findZoneAction resolves a zone with anti-oracle 404 visibility checks before verifying action.
func (s *Server) findZoneAction(r *request, rawZone string, action auth.Action) (dns.Name, error) {
	zone, err := dns.ParseName(rawZone)
	if err != nil {
		return dns.Name{}, notFound()
	}
	zone = zone.Lower()
	if !zone.IsRoot() {
		r.keyTarget = nameText(zone)
	}
	role, err := r.caller.Role(r, zone)
	if err != nil {
		return dns.Name{}, err
	}
	if role == "" {
		return dns.Name{}, notFound()
	}
	if _, err := s.Store.Item(r, store.ZoneKey(zone)); err != nil {
		return dns.Name{}, err
	}
	if role != auth.Administrator {
		views, err := s.Store.ListViews(r, zone)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return dns.Name{}, err
		}
		names := make([]string, len(views))
		for i, v := range views {
			names[i] = v.View
		}
		visible, _, _, _, err := r.caller.ZoneSummary(r, zone, names)
		if err != nil {
			return dns.Name{}, err
		}
		if !visible {
			return dns.Name{}, notFound()
		}
	}
	if err := r.caller.Check(r, auth.Request{Action: action, Zone: zone}); err != nil {
		return dns.Name{}, err
	}
	return zone.Lower(), nil
}

func confirmZoneTarget(confirmTarget string, zone dns.Name) error {
	want := nameText(zone)
	got := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(confirmTarget)), ".")
	if got != want {
		return invalid("invalid_request", fieldFinding("confirm_target", fmt.Sprintf("Must match the zone name %q.", want)))
	}
	return nil
}

func confirmExactTarget(confirmTarget, want string) error {
	if strings.TrimSpace(confirmTarget) != want {
		return invalid("invalid_request", fieldFinding("confirm_target", fmt.Sprintf("Must match %q to confirm this operation.", want)))
	}
	return nil
}

// --- DNSSEC MCP tools -------------------------------------------------------------------------------

func (s *Server) toolListDNSSECKeys(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	zoneArg, hasZoneArg := f.optionalText("zone", maxNameText)
	cursorStr, _ := f.optionalText("cursor", 1024)
	limit := f.optionalIntRange("limit", 1, maxPage, defaultPage)
	var zoneFilter dns.Name
	if hasZoneArg {
		n, ok := readName(zoneArg)
		if !ok {
			f.fail("zone", "Must be a valid DNS zone name.")
		} else {
			zoneFilter = n.Lower()
		}
	}
	if err := f.done(); err != nil {
		return nil, err
	}

	mark := listMark("list_dnssec_keys", nameText(zoneFilter))
	last, err := decodeCursor(mark, cursorStr)
	if err != nil {
		return nil, err
	}

	visZones, err := s.visibleZonesForKeys(r)
	if err != nil {
		return nil, err
	}
	visMap := make(map[string]bool, len(visZones))
	for _, z := range visZones {
		visMap[z.Zone.Lower().String()] = true
	}

	type row struct {
		sortKey string
		view    dnssecKeyInventoryView
	}
	var rows []row
	for _, zd := range s.Store.AllDNSSEC() {
		zNorm := zd.Zone.Zone.Lower()
		if !visMap[zNorm.String()] {
			continue
		}
		if hasZoneArg && !zNorm.Equal(zoneFilter) {
			continue
		}
		zName := nameText(zNorm)
		zKey := nameKey(zNorm)
		for _, k := range zd.DNSSEC.Keys {
			pub, perr := dnssec.ParsePublicKey(k.PublicKey)
			if perr != nil {
				continue
			}
			use := "current"
			if k.Role == store.KeyIncoming {
				use = "new"
			}
			rawDS := pub.DSRecords(zNorm)
			dsRecords := make([]dsView, 0, len(rawDS))
			for _, dsData := range rawDS {
				dsRecords = append(dsRecords, dsView{
					Tag:        pub.Tag(),
					Algorithm:  dsData[2],
					DigestType: dsData[3],
					Digest:     hex.EncodeToString(dsData[4:]),
					Use:        use,
					Record:     string(dns.AppendData(nil, dns.TypeDS, dsData)),
				})
			}
			rows = append(rows, row{
				sortKey: zKey + "\x00" + k.ID,
				view: dnssecKeyInventoryView{
					ID:            k.ID,
					Zone:          zName,
					KeyTag:        pub.Tag(),
					Algorithm:     pub.Algorithm(),
					KeyBits:       pub.KeyBits(),
					Role:          string(k.Role),
					DSState:       dnssecDSState(k.DS.State),
					DSRecords:     dsRecords,
					DNSKEY:        string(dns.AppendData(nil, dns.TypeDNSKEY, k.PublicKey)),
					PrivateStatus: dnssecPrivateStatus(k.PrivateMissing, k.PrivateLost),
					CreatedAt:     k.Created.UTC(),
				},
			})
		}
	}
	slices.SortFunc(rows, func(x, y row) int { return strings.Compare(x.sortKey, y.sortKey) })
	return listPage(rows, limit, mark, last, func(item row) string { return item.sortKey }, func(item row) any { return item.view })
}

func mapDNSSECCodecError(err error) error {
	switch {
	case errors.Is(err, dnssec.ErrPassphraseRequired):
		return invalid("invalid_request", fieldFinding("passphrase", "Passphrase is required to decrypt an encrypted private key."))
	case errors.Is(err, dnssec.ErrPassphraseTooShort):
		return invalid("invalid_request", fieldFinding("passphrase", "Passphrase must be at least 12 characters."))
	case errors.Is(err, dnssec.ErrDecryptFailed):
		return invalid("invalid_request", fieldFinding("passphrase", "Could not decrypt the private key with the supplied passphrase."))
	case errors.Is(err, dnssec.ErrAlgorithmRequired):
		return invalid("invalid_request", fieldFinding("algorithm", "Explicit DNSSEC algorithm (8 or 10) is required for RSA PEM keys."))
	case errors.Is(err, dnssec.ErrAlgorithmMismatch):
		return invalid("invalid_request", fieldFinding("algorithm", "Requested algorithm does not match the private key type."))
	case errors.Is(err, dnssec.ErrUnsupportedAlgorithm):
		return invalid("invalid_request", fieldFinding("algorithm", "Unsupported or obsolete DNSSEC algorithm; use 8, 10, 13, 14, 15, or 16."))
	case errors.Is(err, dnssec.ErrWeakKeySize):
		return invalid("invalid_request", fieldFinding("private_key", "RSA key size must be 2048, 3072, or 4096 bits."))
	case errors.Is(err, dnssec.ErrPublicKeyMismatch):
		return invalid("invalid_request", fieldFinding("public_key", "Public key does not match the supplied private key."))
	case errors.Is(err, dnssec.ErrPublicKeyZoneMismatch):
		return invalid("invalid_request", fieldFinding("public_key", "Public key owner name does not match this zone."))
	case errors.Is(err, dnssec.ErrPublicKey):
		return invalid("invalid_request", fieldFinding("public_key", "Malformed DNSKEY or BIND .key public key."))
	case errors.Is(err, dnssec.ErrUnsupportedFormat):
		return invalid("invalid_request", fieldFinding("format", "Unsupported export format."))
	case errors.Is(err, dnssec.ErrInvalidKeyFormat), errors.Is(err, dnssec.ErrPrivateKey):
		return invalid("invalid_request", fieldFinding("private_key", "Invalid or unsupported private key format."))
	default:
		return err
	}
}

func (s *Server) dnssecProblem(zone dns.Name, action store.DNSSECAction, err error) error {
	if e, ok := errors.AsType[*server.WaitError](err); ok {
		detail := "Resolvers may still have what the zone answered before its new key, and would refuse the zone with the new DS."
		if e.Until.IsZero() {
			detail = "The answers do not have the new key yet: the zone is still being signed with it. The wait begins when that ends."
		}
		p := newProblem("dnssec_waiting", detail)
		p.extra = map[string]any{"available_at": wholeSecond(e.Until)}
		return p
	}
	if errors.Is(err, dnssec.ErrUnsupportedAlgorithm) {
		return invalid("invalid_request", fieldFinding("algorithm", "Must be one of 8, 10, 13, 14, 15, or 16."))
	}
	if errors.Is(err, dnssec.ErrWeakKeySize) {
		return invalid("invalid_request", fieldFinding("key_bits", "Must be 2048, 3072, or 4096."))
	}
	if errors.Is(err, store.ErrKeyTagCollision) {
		return newProblem("key_tag_collision", sentence(store.ErrKeyTagCollision))
	}
	if errors.Is(err, store.ErrTooManyKeys) {
		return newProblem("dnssec_wrong_state", sentence(store.ErrTooManyKeys))
	}
	if errors.Is(err, store.ErrPrivateMissing) && !errors.Is(err, store.ErrNotSigned) {
		return newProblem("secret_missing", "The private part of a key of the zone has not arrived from the other servers yet. Wait for it.")
	}
	_, changed := errors.AsType[*store.ConflictError](err)
	if !changed && !errors.Is(err, store.ErrDNSSECState) {
		return err
	}
	st, serr := s.Signer.Status(store.ZoneKey(zone))
	if serr != nil {
		return serr
	}
	if changed {
		return conflict("state", viewDNSSEC(zone, &st))
	}
	if (st.Step == server.StepWaitDS || st.Step == server.StepWaitAlgRetire) && appliesAfterWait(st.DNSSEC.State, action) {
		p := newProblem("dnssec_waiting", "Resolvers may still have the DS or old-algorithm DNSKEY that was taken out. The zone keeps its keys until they forget it.")
		p.extra = map[string]any{"available_at": wholeSecond(st.Until)}
		return p
	}
	return newProblem("dnssec_wrong_state", fmt.Sprintf("Action %q does not apply in state %q.", action, st.DNSSEC.State))
}

func appliesAfterWait(state store.DNSSECState, action store.DNSSECAction) bool {
	if state == store.DNSSECDisabling {
		return action == store.EnableDNSSEC || action == store.ImportDNSSEC
	}
	return slices.Contains([]store.DNSSECAction{store.RollDNSSECKey, store.RollImportDNSSEC, store.DisableDNSSEC, store.SetDenial}, action)
}

func (s *Server) toolManageDNSSEC(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	action := store.DNSSECAction(f.word("action",
		string(store.EnableDNSSEC), string(store.ConfirmDS), string(store.RollDNSSECKey),
		string(store.CancelDNSSEC), string(store.DisableDNSSEC), string(store.ConfirmDSRemoved),
		string(store.SetDenial),
	))
	base := f.version("version")
	confirmTarget := f.text("confirm_target", maxNameText)

	takes := dnssecActions[action]
	for _, opt := range []string{"denial", "algorithm", "key_bits", "ds_ttl", "lost_private"} {
		if f.has(opt) && !slices.Contains(takes, opt) {
			f.fail(opt, "The action %s does not take it.", action)
		}
	}
	var denial store.Denial
	var algorithm uint8
	var keyBits int
	var dsTTL uint32
	var lostPrivate bool
	if len(f.findings) == 0 {
		if action == store.SetDenial || f.has("denial") {
			denial = store.Denial(f.word("denial", string(store.DenialNSEC3), string(store.DenialNSEC)))
		}
		if f.has("algorithm") {
			algVal := f.integer("algorithm", 255, 0)
			if len(f.findings) == 0 {
				alg := byte(algVal & 0xff)
				if !dnssec.SupportedAlgorithm(alg) {
					f.fail("algorithm", "Must be one of 8, 10, 13, 14, 15, or 16.")
				} else {
					algorithm = alg
				}
			}
		}
		if f.has("key_bits") {
			bitsVal := int(f.integer("key_bits", dnssec.MaxRSABits, 0))
			if len(f.findings) == 0 {
				switch {
				case bitsVal != 2048 && bitsVal != 3072 && bitsVal != 4096:
					f.fail("key_bits", "Must be 2048, 3072, or 4096.")
				case algorithm != 0 && !dnssec.IsRSA(algorithm):
					f.fail("key_bits", "Only applies to RSA algorithms (8 and 10).")
				default:
					keyBits = bitsVal
				}
			}
		}
		if f.has("ds_ttl") {
			if dsTTL = f.integer("ds_ttl", maxDSTTL, 0); dsTTL == 0 && len(f.findings) == 0 {
				f.fail("ds_ttl", "Must be at least 1.")
			}
		}
		if lp := f.optionalBool("lost_private"); lp != nil {
			lostPrivate = *lp
		}
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	r.keyAction = "dnssec." + strings.ReplaceAll(string(action), "-", "_")

	zone, err := s.findZoneAction(r, rawZone, auth.ManageDNSSECKeys)
	if err != nil {
		return nil, err
	}
	if err := confirmZoneTarget(confirmTarget, zone); err != nil {
		return nil, err
	}
	if z, ok := s.Store.ZoneInfo(store.ZoneKey(zone)); ok && store.NormalizeZoneKind(z.Kind) != store.ZoneKindPrimary {
		isCleanup := action == store.DisableDNSSEC || action == store.CancelDNSSEC || action == store.ConfirmDSRemoved
		if !isCleanup || z.DNSSEC == store.DNSSECUnsigned {
			return nil, zoneReadOnlyProblem(z.Kind)
		}
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	if s.Signer == nil {
		return nil, newProblem("internal_error", "DNSSEC signer is not available.")
	}

	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageDNSSECKeys, Zone: zone})
	}
	by, zk := r.caller.Edit(), store.ZoneKey(zone)
	result, err := s.Signer.Change(r, store.DNSSECChange{
		Author:      by.Author,
		Source:      by.Source,
		Zone:        zk,
		Base:        base,
		Action:      action,
		Denial:      denial,
		Algorithm:   algorithm,
		KeyBits:     keyBits,
		DSTTL:       dsTTL,
		LostPrivate: lostPrivate,
		Allowed:     allowed,
	})
	if err != nil {
		return nil, s.dnssecProblem(zone, action, err)
	}

	zoneName := nameText(zone)
	s.keySecurityAudit(r, "DNSSEC of a zone changed", "dnssec", "dnssec."+strings.ReplaceAll(string(action), "-", "_"), zoneName, "ok",
		[]ulog.Field{ulog.String("zone", zoneName), ulog.String("action", string(action))},
		[]string{"action=" + string(action)},
	)
	st, err := s.Signer.Status(zk)
	if errors.Is(err, store.ErrNotFound) {
		st, err = server.DNSSECStatus{DNSSEC: store.DNSSEC{State: store.DNSSECUnsigned, Version: result.Version}}, nil
	}
	if err != nil {
		return nil, err
	}
	return viewDNSSEC(zone, &st), nil
}

func (s *Server) toolImportDNSSECKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	beforePriv := len(f.findings)
	privText := f.text("private_key", maxDNSSECPrivateKeyLen)
	if len(f.findings) == beforePriv && strings.TrimSpace(privText) == "" {
		f.fail("private_key", "Must not be empty.")
	}
	pubText, _ := f.optionalText("public_key", maxDNSSECPublicKeyLen)
	passText, _ := f.optionalText("passphrase", maxPassphraseLen)
	var algorithm uint8
	if f.has("algorithm") && f.fields["algorithm"].Kind() != 'n' {
		beforeAlg := len(f.findings)
		algVal := f.integer("algorithm", 255, 0)
		if len(f.findings) == beforeAlg {
			alg := byte(algVal & 0xff)
			if !dnssec.SupportedAlgorithm(alg) {
				f.fail("algorithm", "Must be one of 8, 10, 13, 14, 15, or 16.")
			} else {
				algorithm = alg
			}
		}
	}
	mode := "import"
	if f.has("mode") {
		mode = f.word("mode", "import", "roll_import")
	}
	dsAlreadyPublished := false
	if b := f.optionalBool("ds_already_published"); b != nil {
		dsAlreadyPublished = *b
	}
	var denial store.Denial
	if f.has("denial") {
		denial = store.Denial(f.word("denial", string(store.DenialNSEC3), string(store.DenialNSEC)))
	}
	base := f.version("version")
	confirmTarget := f.text("confirm_target", maxNameText)
	if mode == "roll_import" {
		if dsAlreadyPublished {
			f.fail("ds_already_published", "Only applies when mode is import.")
		}
		if denial != "" {
			f.fail("denial", "Only applies when mode is import.")
		}
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	r.keyMode = mode
	if mode == "roll_import" {
		r.keyAction = "dnssec.roll_import"
	}

	privBuf := []byte(privText)
	defer clear(privBuf)
	passBuf := []byte(passText)
	defer clear(passBuf)

	zone, err := s.findZoneAction(r, rawZone, auth.ManageDNSSECKeys)
	if err != nil {
		return nil, err
	}
	if err := confirmZoneTarget(confirmTarget, zone); err != nil {
		return nil, err
	}
	if z, ok := s.Store.ZoneInfo(store.ZoneKey(zone)); ok && store.NormalizeZoneKind(z.Kind) != store.ZoneKindPrimary {
		return nil, zoneReadOnlyProblem(z.Kind)
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	if s.Signer == nil {
		return nil, newProblem("internal_error", "DNSSEC signer is not available.")
	}

	var pubBuf []byte
	if pubText != "" {
		pubBuf = []byte(pubText)
	}
	imported, err := dnssec.ImportPrivateKey(privBuf, dnssec.ImportKeyOptions{
		Algorithm:  algorithm,
		Passphrase: passBuf,
		PublicKey:  pubBuf,
		Zone:       zone,
	})
	if err != nil {
		return nil, mapDNSSECCodecError(err)
	}
	defer imported.Clear()

	action := store.ImportDNSSEC
	if mode == "roll_import" {
		action = store.RollImportDNSSEC
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageDNSSECKeys, Zone: zone})
	}
	by, zk := r.caller.Edit(), store.ZoneKey(zone)
	result, err := s.Signer.Change(r, store.DNSSECChange{
		Author:             by.Author,
		Source:             by.Source,
		Zone:               zk,
		Base:               base,
		Action:             action,
		ImportedKey:        imported,
		DSAlreadyPublished: dsAlreadyPublished,
		Denial:             denial,
		Allowed:            allowed,
	})
	if err != nil {
		return nil, s.dnssecProblem(zone, action, err)
	}

	pub := imported.Public()
	zoneName := nameText(zone)
	auditAction := "dnssec.import"
	if mode == "roll_import" {
		auditAction = "dnssec.roll_import"
	}
	s.keySecurityAudit(r, "DNSSEC private key imported", "dnssec", auditAction, zoneName, "ok",
		[]ulog.Field{
			ulog.String("zone", zoneName),
			ulog.String("mode", mode),
			ulog.Int("algorithm", int(pub.Algorithm())),
			ulog.Int("key_tag", int(pub.Tag())),
		},
		[]string{
			"mode=" + mode,
			fmt.Sprintf("algorithm=%d", pub.Algorithm()),
			fmt.Sprintf("key_tag=%d", pub.Tag()),
		},
	)
	st, err := s.Signer.Status(zk)
	if errors.Is(err, store.ErrNotFound) {
		st, err = server.DNSSECStatus{DNSSEC: store.DNSSEC{State: store.DNSSECUnsigned, Version: result.Version}}, nil
	}
	if err != nil {
		return nil, err
	}
	return viewDNSSEC(zone, &st), nil
}

func (s *Server) toolExportDNSSECKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	beforeZone := len(f.findings)
	rawZone := f.text("zone", maxNameText)
	var zone dns.Name
	if len(f.findings) == beforeZone {
		var zerr error
		zone, zerr = s.findZoneAction(r, rawZone, auth.ExportDNSSECKey)
		if zerr != nil {
			return nil, zerr
		}
	}
	keyID := f.text("key_id", 64)
	requireEnc := s.Auth != nil && s.Auth.RequiresEncryptedExport()
	format := dnssec.ExportPKCS8PEM
	if requireEnc {
		format = dnssec.ExportPKCS8EncryptedPEM
	}
	if f.has("format") {
		format = dnssec.ExportFormat(f.word("format",
			string(dnssec.ExportPKCS8EncryptedPEM),
			string(dnssec.ExportPKCS8PEM),
			string(dnssec.ExportBINDPrivate),
		))
	}
	passText, hasPass := f.optionalText("passphrase", maxPassphraseLen)
	confirmTarget := f.text("confirm_target", maxNameText)
	if len(f.findings) == 0 {
		if requireEnc && format != dnssec.ExportPKCS8EncryptedPEM {
			f.fail("format", "Server policy requires encrypted private key export (pkcs8_encrypted_pem).")
		} else {
			switch format {
			case dnssec.ExportPKCS8EncryptedPEM:
				if len(passText) < dnssec.MinExportPassphraseLen {
					f.fail("passphrase", "Passphrase of at least 12 characters is required for pkcs8_encrypted_pem.")
				}
			default:
				if hasPass && passText != "" {
					f.fail("passphrase", "Only applies when format is pkcs8_encrypted_pem.")
				}
			}
		}
	}
	if err := f.done(); err != nil {
		return nil, err
	}

	passBuf := []byte(passText)
	defer clear(passBuf)

	if !isVersion(keyID) {
		return nil, notFound()
	}
	r.keyID = keyID
	r.keyFormat = string(format)
	if err := confirmZoneTarget(confirmTarget, zone); err != nil {
		return nil, err
	}

	meta, priv, err := s.Store.DNSSECKeyPrivate(r, store.ZoneKey(zone), keyID)
	defer clear(priv)
	if err != nil {
		return nil, err
	}
	pk, err := dnssec.ParsePrivateKeyWithAlgorithm(meta.Algorithm, priv.Reveal())
	if err != nil {
		return nil, err
	}
	defer pk.Clear()

	exported, err := dnssec.ExportPrivateKey(pk, zone, format, passBuf)
	if err != nil {
		return nil, mapDNSSECCodecError(err)
	}
	defer exported.Clear()

	zoneName := nameText(zone)
	var pubKey *string
	if len(exported.PublicPEM) > 0 {
		v := string(exported.PublicPEM)
		pubKey = &v
	}

	s.keySecurityAudit(r, "DNSSEC private key exported", "dnssec", "dnssec.export", zoneName, "ok",
		[]ulog.Field{
			ulog.String("zone", zoneName),
			ulog.String("id", meta.ID),
			ulog.Int("key_tag", int(exported.KeyTag)),
			ulog.String("format", string(exported.Format)),
		},
		[]string{
			"id=" + meta.ID,
			fmt.Sprintf("key_tag=%d", exported.KeyTag),
			"format=" + string(exported.Format),
		},
	)
	return dnssecExportView{
		ID:           meta.ID,
		Zone:         zoneName,
		KeyTag:       exported.KeyTag,
		Algorithm:    exported.Algorithm,
		KeyBits:      exported.KeyBits,
		Format:       string(exported.Format),
		FilenameBase: exported.FilenameBase,
		PrivateKey:   string(exported.PrivatePEM),
		PublicKey:    pubKey,
	}, nil
}

// --- TSIG MCP tools ---------------------------------------------------------------------------------

func decodeTSIGKeyData(raw json.RawMessage) api.TSIGKeyData {
	var d api.TSIGKeyData
	_ = json.Unmarshal(raw, &d)
	return d
}

func viewTSIGKey(zone dns.Name, item store.Item, now time.Time) tsigKeyView {
	d := decodeTSIGKeyData(item.Value.Data)
	created := d.CreatedAt
	if created.IsZero() {
		created = instantOf(item.Version)
	}
	privStatus := "present"
	if item.PrivateMissing {
		privStatus = "missing"
	}
	eligible := !d.ACMEOnly && len(d.Rules) == 0 && (d.ExpiresAt == nil || now.Before(*d.ExpiresAt))
	zName := nameText(zone)
	v := tsigKeyView{
		ID:                    item.Key.ID,
		Name:                  d.Name,
		KeyName:               d.Name + "." + zName,
		Zone:                  zName,
		Algorithm:             d.Algorithm,
		Owner:                 item.Key.Account,
		ACMEOnly:              d.ACMEOnly,
		AllowTransferEligible: eligible,
		PrivateStatus:         privStatus,
		CreatedAt:             created.UTC(),
		Version:               item.Version.String(),
	}
	if d.ACMEOnly && d.ACMEName != "" {
		if parsed, err := dns.ParseName(d.ACMEName); err == nil && !parsed.IsRoot() {
			t := nameText(parsed)
			v.ACMEName = &t
		}
	}
	if len(d.Rules) > 0 {
		v.Rules = make([]tsigRuleView, len(d.Rules))
		for i, r := range d.Rules {
			v.Rules[i] = tsigRuleView{Pattern: r.Pattern, Types: slices.Clone(r.Types)}
		}
	}
	if d.ExpiresAt != nil {
		v.ExpiresAt = instantOrNull(*d.ExpiresAt)
	}
	return v
}

func newTSIGKeyID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func newTSIGSecret(algorithm string) []byte {
	size := 32
	if algorithm == tsigAlgoSHA512 {
		size = 64
	}
	b := make([]byte, size)
	_, _ = rand.Read(b)
	return b
}

func readTSIGRules(f *form, acmeOnly bool, zone dns.Name) []api.TSIGRuleData {
	if !f.has("rules") {
		return nil
	}
	v := f.fields["rules"]
	if v == nil || v.Kind() == 'n' {
		return nil
	}
	if acmeOnly {
		f.fail("rules", "Cannot be combined with acme_only.")
		return nil
	}
	objs := f.objects("rules", maxTSIGRules)
	if len(objs) == 0 {
		return nil
	}
	out := make([]api.TSIGRuleData, 0, len(objs))
	for i, item := range objs {
		pat := item.text("pattern", maxNameText)
		rawTypes := item.texts("types", auth.MaxRuleTypes)
		if err := item.done(); err != nil {
			f.item("rules", i, "Each rule must specify pattern and types.")
			continue
		}
		canon, base, _, perr := auth.ParseRulePattern(pat)
		if perr != nil {
			f.item("rules", i, "Must be a complete DNS name or a wildcard such as *.sub.example.com.")
			continue
		}
		if !base.IsSubdomainOf(zone) {
			f.item("rules", i, "The pattern is not in this zone.")
			continue
		}
		var canonicalTypes []string
		badType := false
		for _, ts := range rawTypes {
			dt, err := dns.ParseType(ts)
			if err != nil || !auth.ValidRuleType(dt) {
				f.item("rules", i, "Must be a valid DNS record type, not a meta-type.")
				badType = true
				break
			}
			tstr := dt.String()
			if !slices.Contains(canonicalTypes, tstr) {
				canonicalTypes = append(canonicalTypes, tstr)
			}
		}
		if badType {
			continue
		}
		out = append(out, api.TSIGRuleData{Pattern: canon, Types: canonicalTypes})
	}
	return out
}

func readTSIGOptionalScope(f *form, zone dns.Name, now time.Time, requireACMEOnly bool) (acmeOnly bool, acmeName string, rules []api.TSIGRuleData, expiresAt *time.Time) {
	if requireACMEOnly {
		v := f.value("acme_only")
		if v != nil {
			if v.Kind() != 't' && v.Kind() != 'f' {
				f.fail("acme_only", "Must be true or false.")
			} else {
				acmeOnly = v.Kind() == 't'
			}
		}
	} else if b := f.optionalBool("acme_only"); b != nil {
		acmeOnly = *b
	}
	if rawACME, ok := f.optionalText("acme_name", maxNameText); ok && rawACME != "" {
		n, valid := readName(rawACME)
		switch {
		case !valid:
			f.fail("acme_name", "Must be a complete DNS name, or null.")
		case !acmeOnly:
			f.fail("acme_name", "Only goes with acme_only.")
		case !n.IsSubdomainOf(zone):
			f.fail("acme_name", "The name is not in this zone.")
		default:
			acmeName = n.Lower().String()
		}
	}
	rules = readTSIGRules(f, acmeOnly, zone)
	if rawExp, ok := f.optionalText("expires_at", 40); ok {
		t, err := time.Parse(time.RFC3339, rawExp)
		if rawExp == "" || err != nil || !strings.HasSuffix(rawExp, "Z") {
			f.fail("expires_at", "Must be an instant in UTC, such as 2026-01-31T12:00:00Z.")
		} else {
			t = t.UTC().Truncate(time.Millisecond)
			if !now.Before(t) {
				f.fail("expires_at", "The expiration is in the past.")
			} else {
				expiresAt = &t
			}
		}
	}
	return acmeOnly, acmeName, rules, expiresAt
}

func (s *Server) toolListTSIGKeys(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	zoneArg, hasZoneArg := f.optionalText("zone", maxNameText)
	cursorStr, _ := f.optionalText("cursor", 1024)
	limit := f.optionalIntRange("limit", 1, maxPage, defaultPage)
	var zoneFilter dns.Name
	if hasZoneArg {
		n, ok := readName(zoneArg)
		if !ok {
			f.fail("zone", "Must be a valid DNS zone name.")
		} else {
			zoneFilter = n.Lower()
		}
	}
	if err := f.done(); err != nil {
		return nil, err
	}

	mark := listMark("list_tsig_keys", nameText(zoneFilter))
	last, err := decodeCursor(mark, cursorStr)
	if err != nil {
		return nil, err
	}

	visZones, err := s.visibleZonesForKeys(r)
	if err != nil {
		return nil, err
	}
	allowedZones := make(map[string]dns.Name, len(visZones))
	for _, z := range visZones {
		zNorm := z.Zone.Lower()
		if hasZoneArg && !zNorm.Equal(zoneFilter) {
			continue
		}
		if err := r.caller.Check(r, auth.Request{Action: auth.ReadTSIGKeys, Zone: zNorm}); err == nil {
			allowedZones[zNorm.String()] = zNorm
		} else if !errors.Is(err, auth.ErrForbidden) && !errors.Is(err, auth.ErrNotFound) && !errors.Is(err, auth.ErrViewAccessDenied) {
			return nil, err
		}
	}

	type row struct {
		sortKey string
		view    tsigKeyView
	}
	var rows []row
	if len(allowedZones) > 0 {
		q := store.Query{Kind: store.KindTSIGKey}
		if hasZoneArg {
			q.Zone = &zoneFilter
		}
		items, err := s.Store.Items(r, q)
		if err != nil {
			return nil, err
		}
		now := s.now().UTC()
		for _, item := range items {
			zNorm, ok := allowedZones[item.Key.Zone.Lower().String()]
			if !ok {
				continue
			}
			v := viewTSIGKey(zNorm, item, now)
			rows = append(rows, row{
				sortKey: nameKey(zNorm) + "\x00" + v.Name + "\x00" + v.ID,
				view:    v,
			})
		}
	}
	slices.SortFunc(rows, func(x, y row) int { return strings.Compare(x.sortKey, y.sortKey) })
	return listPage(rows, limit, mark, last, func(item row) string { return item.sortKey }, func(item row) any { return item.view })
}

func (s *Server) commitNewTSIGKey(r *request, zone dns.Name, name, algorithm string, secret []byte, acmeOnly bool, acmeName string, rules []api.TSIGRuleData, expiresAt *time.Time, imported bool) (any, error) {
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	data := api.TSIGKeyData{
		Name:      name,
		Algorithm: algorithm,
		ACMEOnly:  acmeOnly,
		ACMEName:  acmeName,
		Rules:     rules,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}
	encodedData, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	id := newTSIGKeyID()
	key := store.Key{
		Kind:    store.KindTSIGKey,
		Zone:    zone,
		Account: r.identity.Account.Name,
		ID:      id,
	}
	edit := r.caller.Edit(store.EditItem{
		Key:     key,
		Value:   store.Value{Data: encodedData},
		Private: store.Private(secret),
	})
	checkAccess := edit.Allowed
	edit.Allowed = func(ctx context.Context) error {
		if err := checkAccess(ctx); err != nil {
			return err
		}
		existing, err := s.Store.Items(ctx, store.Query{Kind: store.KindTSIGKey, Zone: &zone})
		if err != nil {
			return err
		}
		if len(existing) >= maxTSIGKeys {
			return invalid("limit_reached", finding{Detail: "A zone can have at most 100 TSIG keys."})
		}
		for _, item := range existing {
			if decodeTSIGKeyData(item.Value.Data).Name == name {
				return invalid("name_in_use", fieldFinding("name", "This name is already in use."))
			}
		}
		return nil
	}
	result, err := s.Store.Commit(r, edit)
	if errors.Is(err, store.ErrNoOwner) {
		return nil, notFound()
	}
	if err != nil {
		return nil, err
	}
	s.notifyTSIGChange(r)

	view := viewTSIGKey(zone, store.Item{
		Key:     key,
		Version: result.Version,
		Value:   store.Value{Data: encodedData},
	}, now)
	action := "tsig_key.create"
	msg := "TSIG key created"
	if imported {
		action = "tsig_key.import"
		msg = "TSIG key imported"
	}
	s.keySecurityAudit(r, msg, "tsig", action, view.KeyName, "ok",
		[]ulog.Field{
			ulog.String("zone", nameText(zone)),
			ulog.String("id", id),
			ulog.String("label", name),
			ulog.String("algorithm", algorithm),
			ulog.Bool("imported", imported),
		},
		[]string{"id=" + id, "algorithm=" + algorithm, fmt.Sprintf("imported=%t", imported)},
	)
	return map[string]any{
		"tsig_key": view,
		"secret":   base64.StdEncoding.EncodeToString(secret),
	}, nil
}

func (s *Server) toolCreateTSIGKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	beforeName := len(f.findings)
	name := f.text("name", maxTSIGLabel)
	if len(f.findings) == beforeName && !tsigLabelPattern.MatchString(name) {
		f.fail("name", "Must be a DNS label of lowercase letters, digits and hyphens, without leading or trailing hyphen.")
	}
	algorithm := f.word("algorithm", tsigAlgoSHA256, tsigAlgoSHA512)
	confirmTarget := f.text("confirm_target", maxNameText)

	zone, zerr := s.findZoneAction(r, rawZone, auth.ManageTSIGKeys)
	if zerr != nil {
		return nil, zerr
	}
	if len(f.findings) == beforeName {
		if _, perr := dns.ParseName(name + "." + zone.String()); perr != nil {
			f.fail("name", "The full key name is too long for DNS.")
		}
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	acmeOnly, acmeName, rules, expiresAt := readTSIGOptionalScope(f, zone, now, false)
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := confirmZoneTarget(confirmTarget, zone); err != nil {
		return nil, err
	}

	secret := newTSIGSecret(algorithm)
	defer clear(secret)
	return s.commitNewTSIGKey(r, zone, name, algorithm, secret, acmeOnly, acmeName, rules, expiresAt, false)
}

func (s *Server) toolImportTSIGKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	confirmTarget := f.text("confirm_target", maxNameText)
	secretText, hasSecret := f.optionalText("secret", maxTSIGSecretB64Len)
	bindConfText, hasBindConf := f.optionalText("bind_conf", maxTSIGBindConfLen)
	hasSecret = hasSecret && strings.TrimSpace(secretText) != ""
	hasBindConf = hasBindConf && strings.TrimSpace(bindConfText) != ""
	if hasSecret && hasBindConf {
		f.fail("bind_conf", "Cannot be combined with secret.")
	} else if !hasSecret && !hasBindConf {
		f.fail("secret", "Provide either secret or bind_conf.")
	}

	name, hasName := f.optionalText("name", maxTSIGLabel)
	hasName = hasName && name != ""
	if hasName && !tsigLabelPattern.MatchString(name) {
		f.fail("name", "Must be a DNS label of lowercase letters, digits and hyphens, without leading or trailing hyphen.")
	} else if !hasName && hasSecret {
		f.fail("name", "Is required when importing with secret.")
	}
	var algorithm string
	hasAlg := false
	if f.has("algorithm") && f.fields["algorithm"].Kind() != 'n' {
		algorithm = f.word("algorithm", tsigAlgoSHA256, tsigAlgoSHA512)
		hasAlg = true
	} else if hasSecret {
		f.fail("algorithm", "Is required when importing with secret.")
	}

	zone, zerr := s.findZoneAction(r, rawZone, auth.ManageTSIGKeys)
	if zerr != nil {
		return nil, zerr
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	acmeOnly, acmeName, rules, expiresAt := readTSIGOptionalScope(f, zone, now, false)
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := confirmZoneTarget(confirmTarget, zone); err != nil {
		return nil, err
	}

	var secret []byte
	if hasBindConf {
		bindBuf := []byte(bindConfText)
		defer clear(bindBuf)
		parsedLabel, parsedAlg, parsedSecret, perr := api.ParseTSIGBindConf(bindBuf, zone)
		if perr != nil {
			return nil, invalid("invalid_request", fieldFinding("bind_conf", sentence(perr)))
		}
		if hasName && name != parsedLabel {
			clear(parsedSecret)
			return nil, invalid("invalid_request", fieldFinding("bind_conf", "Key name in bind_conf does not match name."))
		}
		if hasAlg && algorithm != parsedAlg {
			clear(parsedSecret)
			return nil, invalid("invalid_request", fieldFinding("bind_conf", "Algorithm in bind_conf does not match algorithm."))
		}
		name, algorithm, secret = parsedLabel, parsedAlg, parsedSecret
	} else {
		if _, perr := dns.ParseName(name + "." + zone.String()); perr != nil {
			return nil, invalid("invalid_request", fieldFinding("name", "The full key name is too long for DNS."))
		}
		decoded, derr := api.DecodeTSIGSecretBase64(algorithm, secretText)
		if derr != nil {
			return nil, invalid("invalid_request", fieldFinding("secret", sentence(derr)))
		}
		secret = decoded
	}
	defer clear(secret)
	return s.commitNewTSIGKey(r, zone, name, algorithm, secret, acmeOnly, acmeName, rules, expiresAt, true)
}

func (s *Server) toolUpdateTSIGKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	keyID := f.text("key_id", 64)
	base := f.version("version")
	confirmTarget := f.text("confirm_target", 64)

	zone, zerr := s.findZoneAction(r, rawZone, auth.ManageTSIGKeys)
	if zerr != nil {
		return nil, zerr
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	acmeOnly, acmeName, rules, expiresAt := readTSIGOptionalScope(f, zone, now, true)
	if err := f.done(); err != nil {
		return nil, err
	}
	if !isVersion(keyID) {
		return nil, notFound()
	}
	r.keyID = keyID
	if err := confirmExactTarget(confirmTarget, keyID); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}

	items, err := s.Store.Items(r, store.Query{Kind: store.KindTSIGKey, Zone: &zone, ID: keyID})
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, notFound()
	}
	item := items[0]
	prev := decodeTSIGKeyData(item.Value.Data)
	updated := api.TSIGKeyData{
		Name:      prev.Name,
		Algorithm: prev.Algorithm,
		ACMEOnly:  acmeOnly,
		ACMEName:  acmeName,
		Rules:     rules,
		CreatedAt: prev.CreatedAt,
		ExpiresAt: expiresAt,
	}
	if updated.CreatedAt.IsZero() {
		updated.CreatedAt = instantOf(item.Version)
	}
	encodedData, err := json.Marshal(updated)
	if err != nil {
		return nil, err
	}
	result, err := s.Store.Commit(r, r.caller.Edit(store.EditItem{
		Key:   item.Key,
		Base:  base,
		Value: store.Value{Data: encodedData},
	}))
	if changed, ok := errors.AsType[*store.ConflictError](err); ok {
		if len(changed.Items) == 0 || changed.Items[0].Current == nil {
			return nil, notFound()
		}
		return nil, conflict("key", viewTSIGKey(zone, *changed.Items[0].Current, now))
	}
	if errors.Is(err, store.ErrNotExist) {
		return nil, notFound()
	}
	if err != nil {
		return nil, err
	}
	s.notifyTSIGChange(r)

	view := viewTSIGKey(zone, store.Item{
		Key:     item.Key,
		Version: result.Version,
		Value:   store.Value{Data: encodedData},
	}, now)
	s.keySecurityAudit(r, "TSIG key updated", "tsig", "tsig_key.update", view.KeyName, "ok",
		[]ulog.Field{
			ulog.String("zone", nameText(zone)),
			ulog.String("id", keyID),
			ulog.Bool("acme_only", acmeOnly),
		},
		[]string{"id=" + keyID, fmt.Sprintf("acme_only=%t", acmeOnly)},
	)
	return view, nil
}

func (s *Server) toolRotateTSIGKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	beforeZone := len(f.findings)
	rawZone := f.text("zone", maxNameText)
	var zone dns.Name
	if len(f.findings) == beforeZone {
		var zerr error
		zone, zerr = s.findZoneAction(r, rawZone, auth.ManageTSIGKeys)
		if zerr != nil {
			return nil, zerr
		}
	}
	keyID := f.text("key_id", 64)
	base := f.version("version")
	secretText, hasSecret := f.optionalText("secret", maxTSIGSecretB64Len)
	bindConfText, hasBindConf := f.optionalText("bind_conf", maxTSIGBindConfLen)
	hasSecret = hasSecret && strings.TrimSpace(secretText) != ""
	hasBindConf = hasBindConf && strings.TrimSpace(bindConfText) != ""
	if hasSecret && hasBindConf {
		f.fail("bind_conf", "Cannot be combined with secret.")
	}
	confirmTarget := f.text("confirm_target", 64)
	if err := f.done(); err != nil {
		return nil, err
	}

	if !isVersion(keyID) {
		return nil, notFound()
	}
	r.keyID = keyID
	if err := confirmExactTarget(confirmTarget, keyID); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}

	items, err := s.Store.Items(r, store.Query{Kind: store.KindTSIGKey, Zone: &zone, ID: keyID})
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, notFound()
	}
	item := items[0]
	meta := decodeTSIGKeyData(item.Value.Data)

	var newSecret []byte
	imported := false
	switch {
	case hasBindConf:
		bindBuf := []byte(bindConfText)
		defer clear(bindBuf)
		parsedLabel, parsedAlg, parsedSecret, perr := api.ParseTSIGBindConf(bindBuf, zone)
		if perr != nil {
			return nil, invalid("invalid_request", fieldFinding("bind_conf", sentence(perr)))
		}
		if parsedLabel != meta.Name {
			clear(parsedSecret)
			return nil, invalid("invalid_request", fieldFinding("bind_conf", "Key name in bind_conf does not match this TSIG key."))
		}
		if parsedAlg != meta.Algorithm {
			clear(parsedSecret)
			return nil, invalid("invalid_request", fieldFinding("bind_conf", "Algorithm in bind_conf does not match this TSIG key."))
		}
		newSecret = parsedSecret
		imported = true
	case hasSecret:
		decoded, derr := api.DecodeTSIGSecretBase64(meta.Algorithm, secretText)
		if derr != nil {
			return nil, invalid("invalid_request", fieldFinding("secret", sentence(derr)))
		}
		newSecret = decoded
		imported = true
	default:
		newSecret = newTSIGSecret(meta.Algorithm)
	}
	defer clear(newSecret)

	now := s.now().UTC().Truncate(time.Millisecond)
	result, err := s.Store.Commit(r, r.caller.Edit(store.EditItem{
		Key:     item.Key,
		Base:    base,
		Value:   item.Value,
		Private: store.Private(newSecret),
	}))
	if changed, ok := errors.AsType[*store.ConflictError](err); ok {
		if len(changed.Items) == 0 || changed.Items[0].Current == nil {
			return nil, notFound()
		}
		return nil, conflict("key", viewTSIGKey(zone, *changed.Items[0].Current, now))
	}
	if errors.Is(err, store.ErrNotExist) {
		return nil, notFound()
	}
	if err != nil {
		return nil, err
	}
	s.notifyTSIGChange(r)

	view := viewTSIGKey(zone, store.Item{
		Key:     item.Key,
		Version: result.Version,
		Value:   item.Value,
	}, now)
	s.keySecurityAudit(r, "TSIG key rotated", "tsig", "tsig_key.rotate", view.KeyName, "ok",
		[]ulog.Field{
			ulog.String("zone", nameText(zone)),
			ulog.String("id", keyID),
			ulog.Bool("imported", imported),
		},
		[]string{"id=" + keyID, fmt.Sprintf("imported=%t", imported)},
	)
	return map[string]any{
		"tsig_key": view,
		"secret":   base64.StdEncoding.EncodeToString(newSecret),
	}, nil
}

func (s *Server) toolDeleteTSIGKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	keyID := f.text("key_id", 64)
	base := f.version("version")
	confirmTarget := f.text("confirm_target", 64)
	if err := f.done(); err != nil {
		return nil, err
	}

	zone, err := s.findZoneAction(r, rawZone, auth.ManageTSIGKeys)
	if err != nil {
		return nil, err
	}
	if !isVersion(keyID) {
		return nil, notFound()
	}
	r.keyID = keyID
	if err := confirmExactTarget(confirmTarget, keyID); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}

	items, err := s.Store.Items(r, store.Query{Kind: store.KindTSIGKey, Zone: &zone, ID: keyID})
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, notFound()
	}
	item := items[0]
	label := decodeTSIGKeyData(item.Value.Data).Name
	now := s.now().UTC()
	_, err = s.Store.Commit(r, r.caller.Edit(store.EditItem{Key: item.Key, Base: base}))
	if changed, ok := errors.AsType[*store.ConflictError](err); ok {
		if len(changed.Items) == 0 || changed.Items[0].Current == nil {
			return nil, notFound()
		}
		return nil, conflict("key", viewTSIGKey(zone, *changed.Items[0].Current, now))
	}
	if errors.Is(err, store.ErrNotExist) {
		return nil, notFound()
	}
	if err != nil {
		return nil, err
	}
	s.notifyTSIGChange(r)

	s.keySecurityAudit(r, "TSIG key deleted", "tsig", "tsig_key.delete", label+"."+nameText(zone), "ok",
		[]ulog.Field{ulog.String("zone", nameText(zone)), ulog.String("id", keyID), ulog.String("label", label)},
		[]string{"id=" + keyID},
	)
	return map[string]any{"deleted": true, "id": keyID, "zone": nameText(zone)}, nil
}

func (s *Server) toolExportTSIGKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	beforeZone := len(f.findings)
	rawZone := f.text("zone", maxNameText)
	var zone dns.Name
	if len(f.findings) == beforeZone {
		var zerr error
		zone, zerr = s.findZoneAction(r, rawZone, auth.ExportTSIGKey)
		if zerr != nil {
			return nil, zerr
		}
	}
	keyID := f.text("key_id", 64)
	format := "base64"
	if f.has("format") {
		format = f.word("format", "base64", "bind_conf")
	}
	confirmTarget := f.text("confirm_target", 64)
	if err := f.done(); err != nil {
		return nil, err
	}
	r.keyFormat = format

	if !isVersion(keyID) {
		return nil, notFound()
	}
	r.keyID = keyID
	if err := confirmExactTarget(confirmTarget, keyID); err != nil {
		return nil, err
	}

	items, err := s.Store.Items(r, store.Query{Kind: store.KindTSIGKey, Zone: &zone, ID: keyID})
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, notFound()
	}
	item := items[0]
	if item.PrivateMissing {
		return nil, store.ErrPrivateMissing
	}
	meta := decodeTSIGKeyData(item.Value.Data)

	priv, err := s.Store.Private(r, item.Key)
	defer clear(priv)
	if err != nil {
		return nil, err
	}
	rawSecret := priv.Reveal()
	keyName := meta.Name + "." + nameText(zone)
	out := tsigExportView{
		ID:        item.Key.ID,
		Name:      meta.Name,
		KeyName:   keyName,
		Zone:      nameText(zone),
		Algorithm: meta.Algorithm,
		Format:    format,
	}
	if format == "bind_conf" {
		conf := api.FormatTSIGBindConf(keyName, meta.Algorithm, rawSecret)
		out.BindConf = &conf
	} else {
		b64 := base64.StdEncoding.EncodeToString(rawSecret)
		out.Secret = &b64
	}

	s.keySecurityAudit(r, "TSIG key exported", "tsig", "tsig_key.export", keyName, "ok",
		[]ulog.Field{
			ulog.String("zone", nameText(zone)),
			ulog.String("id", keyID),
			ulog.String("format", format),
		},
		[]string{"id=" + keyID, "format=" + format},
	)
	return out, nil
}

// --- TLS / ACME MCP tools ---------------------------------------------------------------------------

func viewTLSStatus(insp cert.TLSInspect) tlsStatusView {
	source := insp.Source
	if source == "" {
		source = cert.SourceNone
	}
	sans := insp.SANs
	if sans == nil {
		sans = []string{}
	}
	v := tlsStatusView{
		Present:           insp.Present,
		Source:            source,
		Subject:           nonEmptyStrPtr(insp.Subject),
		SANs:              sans,
		Issuer:            nonEmptyStrPtr(insp.Issuer),
		NotBefore:         insp.NotBefore,
		NotAfter:          insp.NotAfter,
		KeyAlgorithm:      nonEmptyStrPtr(insp.KeyAlgorithm),
		SHA256Fingerprint: nonEmptyStrPtr(insp.SHA256Fingerprint),
		ChainPEM:          nonEmptyStrPtr(insp.ChainPEM),
		RenewalFailing:    insp.RenewalFailing,
		LastError:         nonEmptyStrPtr(insp.LastError),
		LastAttempt:       insp.LastAttempt,
	}
	if insp.Present || insp.KeyBits > 0 {
		bits := insp.KeyBits
		v.KeyBits = &bits
	}
	if insp.PendingCSR != nil {
		v.PendingCSR = viewPendingCSR(*insp.PendingCSR)
	}
	if insp.ACME != nil {
		v.ACME = &acmeAccountStatusView{
			Enabled:              insp.ACME.Enabled,
			Directory:            insp.ACME.Directory,
			AccountURL:           nonEmptyStrPtr(insp.ACME.AccountURL),
			Email:                nonEmptyStrPtr(insp.ACME.Email),
			AccountKeyThumbprint: nonEmptyStrPtr(insp.ACME.AccountKeyThumbprint),
		}
	}
	return v
}

func viewPendingCSR(p cert.PendingCSRInfo) *pendingCSRView {
	sans := p.SANs
	if sans == nil {
		sans = []string{}
	}
	return &pendingCSRView{
		CommonName:   p.CommonName,
		SANs:         sans,
		KeyAlgorithm: p.KeyAlgorithm,
		KeyBits:      p.KeyBits,
		CreatedAt:    p.CreatedAt.UTC(),
		CSRPEM:       p.CSRPEM,
	}
}

func mapTLSManagerError(err error) error {
	switch {
	case errors.Is(err, cert.ErrInvalidCertChain), errors.Is(err, cert.ErrCertificateExpired):
		return invalid("invalid_request", fieldFinding("cert_pem", sentence(err)))
	case errors.Is(err, cert.ErrKeyMismatch), errors.Is(err, cert.ErrUnsupportedKeyType):
		return invalid("invalid_request", fieldFinding("key_pem", sentence(err)))
	case errors.Is(err, cert.ErrInvalidCSRRequest):
		return invalid("invalid_request", fieldFinding("common_name", sentence(err)))
	case errors.Is(err, cert.ErrInvalidExportTarget):
		return invalid("invalid_request", fieldFinding("target", sentence(err)))
	case errors.Is(err, dnssec.ErrPassphraseRequired),
		errors.Is(err, dnssec.ErrPassphraseTooShort),
		errors.Is(err, dnssec.ErrDecryptFailed),
		errors.Is(err, dnssec.ErrUnsupportedFormat),
		errors.Is(err, dnssec.ErrInvalidKeyFormat),
		errors.Is(err, dnssec.ErrPrivateKey):
		return mapDNSSECCodecError(err)
	default:
		return err
	}
}

func readOptionalStringList(f *form, name string, most, maxItemLen int) []string {
	v := f.fields[name]
	if v == nil || v.Kind() == 'n' {
		return nil
	}
	if v.Kind() != '[' {
		f.fail(name, "Must be a list of at most %d items.", most)
		return nil
	}
	dec := jsontext.NewDecoder(bytes.NewBuffer(v))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '[' {
		f.fail(name, "Must be a list of at most %d items.", most)
		return nil
	}
	before := len(f.findings)
	var out []string
	for dec.PeekKind() != ']' {
		if len(out) >= most {
			f.findings = f.findings[:before]
			f.fail(name, "Must be a list of at most %d items.", most)
			return nil
		}
		raw, err := dec.ReadValue()
		if err != nil {
			f.findings = f.findings[:before]
			f.fail(name, "Must be a list of at most %d items.", most)
			return nil
		}
		var text string
		switch {
		case raw.Kind() != '"' || jsonv2.Unmarshal(raw, &text) != nil:
			f.item(name, len(out), "Must be a text.")
		case strings.TrimSpace(text) == "":
			f.item(name, len(out), "Must not be empty.")
		case utf8.RuneCountInString(text) > maxItemLen:
			f.item(name, len(out), fmt.Sprintf("Has more than %d characters.", maxItemLen))
		}
		out = append(out, text)
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != ']' {
		f.findings = f.findings[:before]
		f.fail(name, "Must be a list of at most %d items.", most)
		return nil
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		f.findings = f.findings[:before]
		f.fail(name, "Must be a list of at most %d items.", most)
		return nil
	}
	return out
}

func (s *Server) toolGetTLSStatus(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadServerTLS}); err != nil {
		return nil, err
	}
	if s.TLSManager == nil {
		return viewTLSStatus(cert.TLSInspect{Source: cert.SourceNone}), nil
	}
	return viewTLSStatus(s.TLSManager.Inspect()), nil
}

func (s *Server) toolInstallTLSCertificate(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	beforeCert := len(f.findings)
	certPEMText := f.text("cert_pem", maxTLSCertPEMLen)
	if len(f.findings) == beforeCert && strings.TrimSpace(certPEMText) == "" {
		f.fail("cert_pem", "Must not be empty.")
	}
	keyPEMText, hasKey := f.optionalText("key_pem", maxTLSKeyPEMLen)
	hasKey = hasKey && strings.TrimSpace(keyPEMText) != ""
	passText, _ := f.optionalText("passphrase", maxPassphraseLen)
	completeCSR := false
	if b := f.optionalBool("complete_csr"); b != nil {
		completeCSR = *b
	}
	allowExpired := false
	if b := f.optionalBool("allow_expired"); b != nil {
		allowExpired = *b
	}
	confirmTarget := f.text("confirm_target", 64)
	if completeCSR && hasKey {
		f.fail("complete_csr", "Cannot be combined with key_pem.")
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageServerTLS}); err != nil {
		return nil, err
	}
	if err := confirmExactTarget(confirmTarget, "tls"); err != nil {
		return nil, err
	}
	if s.TLSManager == nil {
		return nil, cert.ErrNoCertificate
	}

	keyBuf := []byte(keyPEMText)
	defer clear(keyBuf)
	passBuf := []byte(passText)
	defer clear(passBuf)

	insp, warnings, err := s.TLSManager.InstallCertificate(cert.InstallCertRequest{
		CertPEM:      []byte(certPEMText),
		KeyPEM:       keyBuf,
		Passphrase:   passBuf,
		CompleteCSR:  completeCSR,
		AllowExpired: allowExpired,
	})
	if err != nil {
		return nil, mapTLSManagerError(err)
	}
	if warnings == nil {
		warnings = []string{}
	}
	mode := "upload"
	if completeCSR || !hasKey {
		mode = "complete_csr"
	}
	s.keySecurityAudit(r, "Managed TLS certificate installed", "tls", "tls.install", "server-tls", "ok",
		[]ulog.Field{ulog.String("mode", mode), ulog.String("fingerprint", insp.SHA256Fingerprint)},
		[]string{"mode=" + mode, "fingerprint=" + insp.SHA256Fingerprint},
	)
	return map[string]any{"tls": viewTLSStatus(insp), "warnings": warnings}, nil
}

func (s *Server) toolGenerateTLSCSR(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	commonName, _ := f.optionalText("common_name", maxCSRNameLen)
	var sans []string
	if f.has("sans") {
		sans = readOptionalStringList(f, "sans", maxCSRSANs, maxCSRNameLen)
	}
	keyAlg := ""
	if f.has("key_algorithm") {
		keyAlg = f.word("key_algorithm", "ecdsa-p256", "ecdsa-p384", "ed25519", "rsa-2048", "rsa-3072", "rsa-4096")
	}
	confirmTarget := f.text("confirm_target", 64)
	if len(f.findings) == 0 && strings.TrimSpace(commonName) == "" && len(sans) == 0 {
		f.fail("common_name", "Provide common_name or at least one entry in sans.")
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageServerTLS}); err != nil {
		return nil, err
	}
	if err := confirmExactTarget(confirmTarget, "tls"); err != nil {
		return nil, err
	}
	if s.TLSManager == nil {
		return nil, cert.ErrNoCertificate
	}
	res, err := s.TLSManager.GenerateCSR(cert.GenerateCSRRequest{
		CommonName:   commonName,
		SANs:         sans,
		KeyAlgorithm: keyAlg,
	})
	if err != nil {
		return nil, mapTLSManagerError(err)
	}
	s.keySecurityAudit(r, "Pending TLS CSR generated", "tls", "tls.generate_csr", res.CommonName, "ok",
		[]ulog.Field{ulog.String("common_name", res.CommonName), ulog.String("key_algorithm", res.KeyAlgorithm)},
		[]string{"key_algorithm=" + res.KeyAlgorithm},
	)
	return viewPendingCSR(res.PendingCSRInfo), nil
}

func (s *Server) toolExportTLSKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	target := f.word("target", "tls", "acme")
	requireEnc := s.Auth != nil && s.Auth.RequiresEncryptedExport()
	format := dnssec.ExportPKCS8PEM
	if requireEnc {
		format = dnssec.ExportPKCS8EncryptedPEM
	}
	if f.has("format") {
		format = dnssec.ExportFormat(f.word("format",
			string(dnssec.ExportPKCS8EncryptedPEM),
			string(dnssec.ExportPKCS8PEM),
		))
	}
	passText, hasPass := f.optionalText("passphrase", maxPassphraseLen)
	confirmTarget := f.text("confirm_target", 64)
	if len(f.findings) == 0 {
		if requireEnc && format != dnssec.ExportPKCS8EncryptedPEM {
			f.fail("format", "Server policy requires encrypted private key export (pkcs8_encrypted_pem).")
		} else {
			switch format {
			case dnssec.ExportPKCS8EncryptedPEM:
				if len(passText) < dnssec.MinExportPassphraseLen {
					f.fail("passphrase", "Passphrase of at least 12 characters is required for pkcs8_encrypted_pem.")
				}
			case dnssec.ExportPKCS8PEM:
				if hasPass && passText != "" {
					f.fail("passphrase", "Only applies when format is pkcs8_encrypted_pem.")
				}
			}
		}
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	r.keyTarget = target
	r.keyFormat = string(format)
	if err := r.caller.Check(r, auth.Request{Action: auth.ExportTLSKey}); err != nil {
		return nil, err
	}
	if err := confirmExactTarget(confirmTarget, target); err != nil {
		return nil, err
	}
	if s.TLSManager == nil {
		if target == "acme" {
			return nil, cert.ErrACMENotConfigured
		}
		return nil, cert.ErrNoCertificate
	}

	passBuf := []byte(passText)
	defer clear(passBuf)

	pemBytes, err := s.TLSManager.ExportPrivateKey(target, format, passBuf)
	defer clear(pemBytes)
	if err != nil {
		return nil, mapTLSManagerError(err)
	}
	insp := s.TLSManager.Inspect()
	var chainPEM *string
	if target == "tls" {
		chainPEM = nonEmptyStrPtr(insp.ChainPEM)
	}
	s.keySecurityAudit(r, "Server TLS private key exported", "tls", "tls.export", target, "ok",
		[]ulog.Field{ulog.String("target", target), ulog.String("format", string(format))},
		[]string{"target=" + target, "format=" + string(format)},
	)
	return tlsKeyExportView{
		Target:        target,
		Format:        string(format),
		PrivateKeyPEM: string(pemBytes),
		ChainPEM:      chainPEM,
	}, nil
}

func (s *Server) toolRenewACMECertificate(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	confirmTarget := f.text("confirm_target", 64)
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageServerTLS}); err != nil {
		return nil, err
	}
	if err := confirmExactTarget(confirmTarget, "acme"); err != nil {
		return nil, err
	}
	if s.TLSManager == nil {
		return nil, cert.ErrACMENotConfigured
	}
	if err := s.TLSManager.RenewACME(r); err != nil {
		return nil, err
	}
	insp := s.TLSManager.Inspect()
	s.keySecurityAudit(r, "ACME certificate renewal triggered", "tls", "tls.acme_renew", "acme", "ok",
		[]ulog.Field{ulog.String("fingerprint", insp.SHA256Fingerprint)},
		[]string{"fingerprint=" + insp.SHA256Fingerprint},
	)
	return viewTLSStatus(insp), nil
}

func (s *Server) toolRollACMEAccountKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	confirmTarget := f.text("confirm_target", 64)
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageServerTLS}); err != nil {
		return nil, err
	}
	if err := confirmExactTarget(confirmTarget, "acme"); err != nil {
		return nil, err
	}
	if s.TLSManager == nil {
		return nil, cert.ErrACMENotConfigured
	}
	thumbprint, err := s.TLSManager.RollACMEAccountKey(r)
	if err != nil {
		return nil, err
	}
	insp := s.TLSManager.Inspect()
	s.keySecurityAudit(r, "ACME account key rolled", "tls", "tls.acme_roll_account_key", "acme", "ok",
		[]ulog.Field{ulog.String("account_key_thumbprint", thumbprint)},
		[]string{"account_key_thumbprint=" + thumbprint},
	)
	return map[string]any{
		"account_key_thumbprint": thumbprint,
		"tls":                    viewTLSStatus(insp),
	}, nil
}

// --- System keys MCP tools --------------------------------------------------------------------------

func (s *Server) toolGetSystemKeysStatus(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadSystemKeys}); err != nil {
		return nil, err
	}
	mk, err := s.Store.MasterKeyStatus(r)
	if err != nil {
		return nil, err
	}
	var bk api.SystemBackupKeyInfo
	var gs api.SystemGroupSecretInfo
	var rec api.SystemBackupRecency
	if s.SystemKeys != nil {
		bk = s.SystemKeys.BackupKeyInfo()
		gs = s.SystemKeys.GroupSecretInfo()
		rec = s.SystemKeys.RecentBackup(r)
	}
	bkSrc := bk.Source
	if bkSrc == "" {
		bkSrc = "none"
	}
	gsSrc := gs.Source
	if gsSrc == "" {
		gsSrc = "none"
	}
	var lastBackup *time.Time
	if rec.LastBackupAt != nil && !rec.LastBackupAt.IsZero() {
		t := rec.LastBackupAt.UTC()
		lastBackup = &t
	}
	return systemKeysStatusView{
		MasterKey: masterKeyStatusView{
			Fingerprint:      mk.Fingerprint,
			RotatedAt:        mk.RotatedAt.UTC(),
			EncryptedSecrets: mk.EncryptedSecrets,
			RecentBackup:     rec.Recent,
			LastBackupAt:     lastBackup,
		},
		BackupKey: backupKeyStatusView{
			Configured:  bk.Configured,
			Source:      bkSrc,
			Fingerprint: nonEmptyStrPtr(bk.Fingerprint),
		},
		GroupSecret: groupSecretStatusView{
			Configured:    gs.Configured,
			Source:        gsSrc,
			HasPrevious:   gs.HasPrevious,
			PeersCurrent:  gs.PeersCurrent,
			PeersPrevious: gs.PeersPrevious,
			Writable:      gs.Writable,
		},
	}, nil
}

func (s *Server) toolGenerateSecret(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	confirmTarget := f.text("confirm_target", 64)
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageSystemKeys}); err != nil {
		return nil, err
	}
	if err := confirmExactTarget(confirmTarget, "system"); err != nil {
		return nil, err
	}
	var raw [32]byte
	defer clear(raw[:])
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	hexVal := hex.EncodeToString(raw[:])
	b64Val := base64.StdEncoding.EncodeToString(raw[:])
	s.keySecurityAudit(r, "Operational secret generated", "system", "system.generate_secret", "operational-secret", "ok",
		[]ulog.Field{ulog.Int("length_bytes", len(raw))},
		[]string{"length_bytes=32"},
	)
	return map[string]any{
		"hex":          hexVal,
		"base64":       b64Val,
		"length_bytes": len(raw),
	}, nil
}

func (s *Server) toolRotateMasterKey(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	newKeyHex, hasNewKey := f.optionalText("new_key", 64)
	hasNewKey = hasNewKey && newKeyHex != ""
	if hasNewKey && len(newKeyHex) != 64 {
		f.fail("new_key", "Must be exactly 64 hexadecimal digits.")
	}
	force := false
	if b := f.optionalBool("force"); b != nil {
		force = *b
	}
	confirmTarget := f.text("confirm_target", 64)
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.RotateMasterKey}); err != nil {
		return nil, err
	}
	if err := confirmExactTarget(confirmTarget, "master.key"); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}

	var newKeyBytes []byte
	if hasNewKey {
		decoded := make([]byte, 32)
		n, derr := hex.Decode(decoded, []byte(newKeyHex))
		if derr != nil || n != 32 {
			clear(decoded)
			return nil, invalid("invalid_request", fieldFinding("new_key", "Must be exactly 64 hexadecimal digits."))
		}
		newKeyBytes = decoded
		defer clear(newKeyBytes)
	}
	if !force && (s.SystemKeys == nil || !s.SystemKeys.RecentBackup(r).Recent) {
		return nil, invalid("invalid_request", fieldFinding("force", "No recent backup (within 24 hours) was found. Create a backup first or set force to true."))
	}

	prevFP := ""
	if before, berr := s.Store.MasterKeyStatus(r); berr == nil {
		prevFP = before.Fingerprint
	}
	var reencryptLocal func(
		open func(purpose string, sealed []byte) ([]byte, error),
		seal func(purpose string, plain []byte) ([]byte, error),
	) (commit func() error, abort func(), err error)
	if s.TLSManager != nil {
		reencryptLocal = s.TLSManager.PrepareMasterKeyReencrypt
	}

	info, err := s.Store.RotateMasterKey(r, newKeyBytes, reencryptLocal)
	if err != nil {
		if errors.Is(err, store.ErrKeyInvalid) {
			return nil, invalid("invalid_request", fieldFinding("new_key", "New master key must be 32 bytes and differ from the current master key."))
		}
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) {
			return nil, api.ErrReadOnlySecretSource
		}
		return nil, err
	}

	s.keySecurityAudit(r, "Master key rotated", "system", "system.rotate_master_key", "master.key", "ok",
		[]ulog.Field{
			ulog.String("previous_fingerprint", prevFP),
			ulog.String("fingerprint", info.Fingerprint),
			ulog.Int("encrypted_secrets", info.EncryptedSecrets),
			ulog.Bool("forced", force),
		},
		[]string{
			"previous_fingerprint=" + prevFP,
			"fingerprint=" + info.Fingerprint,
			fmt.Sprintf("encrypted_secrets=%d", info.EncryptedSecrets),
			fmt.Sprintf("forced=%t", force),
		},
	)
	return map[string]any{
		"fingerprint":       info.Fingerprint,
		"rotated_at":        info.RotatedAt.UTC(),
		"encrypted_secrets": info.EncryptedSecrets,
	}, nil
}

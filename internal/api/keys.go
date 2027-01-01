package api

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// tsigExpiringSoonWindow counts TSIG keys expiring within 30 days in GET /keys summary (specs/020 §3).
	tsigExpiringSoonWindow = 30 * 24 * time.Hour

	maxTLSCertPEMLen = 524288
	maxTLSKeyPEMLen  = 65536
	maxCSRSANs       = 100
	maxCSRNameLen    = 255
)

// keysSummaryView is the schema KeysSummary of the contract.
type keysSummaryView struct {
	DNSSEC           dnssecKeysSummaryView        `json:"dnssec"`
	TSIG             tsigKeysSummaryView          `json:"tsig"`
	TLS              *tlsKeySummaryView           `json:"tls"`
	System           *systemKeysBriefView         `json:"system"`
	ZoneCertificates *zoneCertificatesSummaryView `json:"zone_certificates,omitempty"`
	ManagedKeys      *managedKeysSummaryView      `json:"managed_keys,omitempty"`
	Policy           *keyPolicyPublicView         `json:"policy,omitempty"`
}

type dnssecKeysSummaryView struct {
	Zones          int `json:"zones"`
	Keys           int `json:"keys"`
	MissingPrivate int `json:"missing_private"`
	LostPrivate    int `json:"lost_private"`
}

type tsigKeysSummaryView struct {
	Accessible     bool `json:"accessible"`
	Zones          int  `json:"zones"`
	Keys           int  `json:"keys"`
	MissingPrivate int  `json:"missing_private"`
	ExpiringSoon   int  `json:"expiring_soon"`
}

type tlsKeySummaryView struct {
	Present           bool       `json:"present"`
	Source            string     `json:"source"`
	NotAfter          *time.Time `json:"not_after"`
	SHA256Fingerprint *string    `json:"sha256_fingerprint"`
	RenewalFailing    bool       `json:"renewal_failing"`
	HasPendingCSR     bool       `json:"has_pending_csr"`
	ACMEEnabled       bool       `json:"acme_enabled"`
}

type systemKeysBriefView struct {
	MasterKeyFingerprint  string `json:"master_key_fingerprint"`
	EncryptedSecrets      int    `json:"encrypted_secrets"`
	BackupKeyConfigured   bool   `json:"backup_key_configured"`
	GroupSecretConfigured bool   `json:"group_secret_configured"`
	GroupSecretRotating   bool   `json:"group_secret_rotating"`
}

// dnssecKeyInventoryView is the schema DnssecKeyInventoryItem of the contract.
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

// tsigKeyInventoryView is the schema TsigKeyInventoryItem of the contract.
type tsigKeyInventoryView struct {
	tsigKeyView
	Zone string `json:"zone"`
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

type tlsInstallResponseView struct {
	TLS      tlsStatusView `json:"tls"`
	Warnings []string      `json:"warnings"`
}

type tlsKeyExportView struct {
	Target        string  `json:"target"`
	Format        string  `json:"format"`
	PrivateKeyPEM string  `json:"private_key_pem"`
	ChainPEM      *string `json:"chain_pem"`
}

type acmeAccountRollView struct {
	AccountKeyThumbprint string        `json:"account_key_thumbprint"`
	TLS                  tlsStatusView `json:"tls"`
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

type systemKeysStatusView struct {
	MasterKey   masterKeyStatusView   `json:"master_key"`
	BackupKey   backupKeyStatusView   `json:"backup_key"`
	GroupSecret groupSecretStatusView `json:"group_secret"`
}

type generatedSecretView struct {
	Hex         string `json:"hex"`
	Base64      string `json:"base64"`
	LengthBytes int    `json:"length_bytes"`
}

type masterKeyRotateView struct {
	Fingerprint      string    `json:"fingerprint"`
	RotatedAt        time.Time `json:"rotated_at"`
	EncryptedSecrets int       `json:"encrypted_secrets"`
}

func viewTLSStatus(insp cert.TLSInspect) tlsStatusView {
	source := insp.Source
	if source == "" {
		source = cert.SourceNone
	}
	v := tlsStatusView{
		Present:           insp.Present,
		Source:            source,
		Subject:           orNull(insp.Subject),
		SANs:              cloneOrEmpty(insp.SANs),
		Issuer:            orNull(insp.Issuer),
		NotBefore:         insp.NotBefore,
		NotAfter:          insp.NotAfter,
		KeyAlgorithm:      orNull(insp.KeyAlgorithm),
		SHA256Fingerprint: orNull(insp.SHA256Fingerprint),
		ChainPEM:          orNull(insp.ChainPEM),
		RenewalFailing:    insp.RenewalFailing,
		LastError:         orNull(insp.LastError),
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
			AccountURL:           orNull(insp.ACME.AccountURL),
			Email:                orNull(insp.ACME.Email),
			AccountKeyThumbprint: orNull(insp.ACME.AccountKeyThumbprint),
		}
	}
	return v
}

func viewPendingCSR(p cert.PendingCSRInfo) *pendingCSRView {
	return &pendingCSRView{
		CommonName:   p.CommonName,
		SANs:         cloneOrEmpty(p.SANs),
		KeyAlgorithm: p.KeyAlgorithm,
		KeyBits:      p.KeyBits,
		CreatedAt:    p.CreatedAt.UTC(),
		CSRPEM:       p.CSRPEM,
	}
}

func (a *API) inspectTLS() cert.TLSInspect {
	if a.TLSManager == nil {
		return cert.TLSInspect{Source: cert.SourceNone}
	}
	return a.TLSManager.Inspect()
}

// visibleZonesForKeys returns all zones visible to the caller (respecting multi-tenant and named-view isolation).
func (a *API) visibleZonesForKeys(r *request) ([]store.ZoneInfo, error) {
	all := a.Store.ZoneInfos()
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
			views, err := a.Store.ListViews(r, z.Zone)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			visible, _, _, _, err := r.caller.ZoneSummary(r, z.Zone, viewNamesOf(views))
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

func (a *API) readOptionalZoneFilter(r *request) (dns.Name, bool, error) {
	if !r.query.Has("zone") {
		return dns.Name{}, false, nil
	}
	n, ok := readName(r.query.Get("zone"))
	if !ok {
		return dns.Name{}, false, malformed("zone must be a valid DNS name.")
	}
	return n.Lower(), true, nil
}

func (a *API) getKeysSummary(r *request) (reply, error) {
	visZones, err := a.visibleZonesForKeys(r)
	if err != nil {
		return reply{}, err
	}
	visMap := make(map[string]bool, len(visZones))
	tsigAllowedZones := make(map[string]bool, len(visZones))
	for _, z := range visZones {
		key := z.Zone.Lower().String()
		visMap[key] = true
		if err := r.caller.Check(r, auth.Request{Action: auth.ReadTSIGKeys, Zone: z.Zone}); err == nil {
			tsigAllowedZones[key] = true
		} else if !errors.Is(err, auth.ErrForbidden) && !errors.Is(err, auth.ErrNotFound) && !errors.Is(err, auth.ErrViewAccessDenied) {
			return reply{}, err
		}
	}

	var dnssecSum dnssecKeysSummaryView
	for _, zd := range a.Store.AllDNSSEC() {
		if !visMap[zd.Zone.Zone.Lower().String()] || len(zd.DNSSEC.Keys) == 0 {
			continue
		}
		dnssecSum.Zones++
		for _, k := range zd.DNSSEC.Keys {
			dnssecSum.Keys++
			if k.PrivateLost {
				dnssecSum.LostPrivate++
			} else if k.PrivateMissing {
				dnssecSum.MissingPrivate++
			}
		}
	}

	var tsigSum tsigKeysSummaryView
	if len(tsigAllowedZones) > 0 {
		tsigSum.Accessible = true
	} else if err := r.caller.Check(r, auth.Request{Action: auth.ManageServer}); err == nil {
		tsigSum.Accessible = true
	} else if !errors.Is(err, auth.ErrForbidden) {
		return reply{}, err
	}
	if len(tsigAllowedZones) > 0 {
		items, err := a.Store.Items(r, store.Query{Kind: store.KindTSIGKey})
		if err != nil {
			return reply{}, err
		}
		now := a.now().UTC()
		soonCutoff := now.Add(tsigExpiringSoonWindow)
		zonesWithTSIG := make(map[string]bool)
		for _, item := range items {
			zk := item.Key.Zone.Lower().String()
			if !tsigAllowedZones[zk] {
				continue
			}
			zonesWithTSIG[zk] = true
			tsigSum.Keys++
			if item.PrivateMissing {
				tsigSum.MissingPrivate++
			}
			d := decodeTSIGKeyData(item.Value.Data)
			if d.ExpiresAt != nil && !d.ExpiresAt.After(soonCutoff) {
				tsigSum.ExpiringSoon++
			}
		}
		tsigSum.Zones = len(zonesWithTSIG)
	}

	var tlsSum *tlsKeySummaryView
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadServerTLS}); err == nil {
		insp := a.inspectTLS()
		src := insp.Source
		if src == "" {
			src = cert.SourceNone
		}
		tlsSum = &tlsKeySummaryView{
			Present:           insp.Present,
			Source:            src,
			NotAfter:          insp.NotAfter,
			SHA256Fingerprint: orNull(insp.SHA256Fingerprint),
			RenewalFailing:    insp.RenewalFailing,
			HasPendingCSR:     insp.PendingCSR != nil,
			ACMEEnabled:       insp.ACME != nil && insp.ACME.Enabled,
		}
	} else if !errors.Is(err, auth.ErrForbidden) {
		return reply{}, err
	}

	var sysSum *systemKeysBriefView
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadSystemKeys}); err == nil {
		mk, err := a.Store.MasterKeyStatus(r)
		if err != nil {
			return reply{}, err
		}
		brief := &systemKeysBriefView{
			MasterKeyFingerprint: mk.Fingerprint,
			EncryptedSecrets:     mk.EncryptedSecrets,
		}
		if a.SystemKeys != nil {
			bk := a.SystemKeys.BackupKeyInfo()
			gs := a.SystemKeys.GroupSecretInfo()
			brief.BackupKeyConfigured = bk.Configured
			brief.GroupSecretConfigured = gs.Configured
			brief.GroupSecretRotating = gs.HasPrevious
		}
		sysSum = brief
	} else if !errors.Is(err, auth.ErrForbidden) {
		return reply{}, err
	}

	zcSum, mkSum, err := a.zoneCertAndManagedKeySummary(r, visMap)
	if err != nil {
		return reply{}, err
	}
	pol := a.publicKeyPolicy()

	return reply{body: keysSummaryView{
		DNSSEC:           dnssecSum,
		TSIG:             tsigSum,
		TLS:              tlsSum,
		System:           sysSum,
		ZoneCertificates: &zcSum,
		ManagedKeys:      &mkSum,
		Policy:           &pol,
	}}, nil
}

func (a *API) listAllDNSSECKeys(r *request) (reply, error) {
	zoneFilter, hasFilter, err := a.readOptionalZoneFilter(r)
	if err != nil {
		return reply{}, err
	}
	visZones, err := a.visibleZonesForKeys(r)
	if err != nil {
		return reply{}, err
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
	for _, zd := range a.Store.AllDNSSEC() {
		zNorm := zd.Zone.Zone.Lower()
		if !visMap[zNorm.String()] {
			continue
		}
		if hasFilter && !zNorm.Equal(zoneFilter) {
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
	return listPage(r, rows, func(item row) string { return item.sortKey }, func(item row) any { return item.view })
}

func (a *API) listAllTSIGKeys(r *request) (reply, error) {
	zoneFilter, hasFilter, err := a.readOptionalZoneFilter(r)
	if err != nil {
		return reply{}, err
	}
	visZones, err := a.visibleZonesForKeys(r)
	if err != nil {
		return reply{}, err
	}
	allowedZones := make(map[string]dns.Name, len(visZones))
	for _, z := range visZones {
		zNorm := z.Zone.Lower()
		if hasFilter && !zNorm.Equal(zoneFilter) {
			continue
		}
		if err := r.caller.Check(r, auth.Request{Action: auth.ReadTSIGKeys, Zone: zNorm}); err == nil {
			allowedZones[zNorm.String()] = zNorm
		} else if !errors.Is(err, auth.ErrForbidden) && !errors.Is(err, auth.ErrNotFound) && !errors.Is(err, auth.ErrViewAccessDenied) {
			return reply{}, err
		}
	}

	type row struct {
		sortKey string
		view    tsigKeyInventoryView
	}
	var rows []row
	if len(allowedZones) > 0 {
		q := store.Query{Kind: store.KindTSIGKey}
		if hasFilter {
			q.Zone = &zoneFilter
		}
		items, err := a.Store.Items(r, q)
		if err != nil {
			return reply{}, err
		}
		now := a.now().UTC()
		for _, item := range items {
			zNorm, ok := allowedZones[item.Key.Zone.Lower().String()]
			if !ok {
				continue
			}
			v := viewTSIGKey(zNorm, item, now)
			rows = append(rows, row{
				sortKey: nameKey(zNorm) + "\x00" + tsigSortKey(v),
				view: tsigKeyInventoryView{
					tsigKeyView: v,
					Zone:        nameText(zNorm),
				},
			})
		}
	}
	slices.SortFunc(rows, func(x, y row) int { return strings.Compare(x.sortKey, y.sortKey) })
	return listPage(r, rows, func(item row) string { return item.sortKey }, func(item row) any { return item.view })
}

func (a *API) getTLSStatus(*request) (reply, error) {
	return reply{body: viewTLSStatus(a.inspectTLS())}, nil
}

func mapTLSManagerError(err error) error {
	switch {
	case errors.Is(err, cert.ErrInvalidCertChain):
		return invalid("invalid_request", fieldFinding("cert_pem", sentence(err)))
	case errors.Is(err, cert.ErrCertificateExpired):
		return invalid("invalid_request", fieldFinding("cert_pem", sentence(err)))
	case errors.Is(err, cert.ErrKeyMismatch):
		return invalid("invalid_request", fieldFinding("key_pem", sentence(err)))
	case errors.Is(err, cert.ErrUnsupportedKeyType):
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
		p := mapDNSSECCodecError(err)
		if prob, ok := errors.AsType[*problem](p); ok {
			if errs, ok := prob.extra["errors"].([]finding); ok {
				for i := range errs {
					if errs[i].Field != nil && *errs[i].Field == "private_key" {
						field := "key_pem"
						errs[i].Field = &field
					}
				}
			}
		}
		return p
	default:
		return err
	}
}

func (a *API) installTLSCertificate(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	beforeCert := len(f.findings)
	certPEMText := f.text("cert_pem", maxTLSCertPEMLen)
	if len(f.findings) == beforeCert && strings.TrimSpace(certPEMText) == "" {
		f.fail("cert_pem", "Must not be empty.")
	}
	var keyPEMText string
	hasKeyPEM := false
	if f.has("key_pem") && f.fields["key_pem"].Kind() != 'n' {
		beforeKey := len(f.findings)
		keyPEMText = f.text("key_pem", maxTLSKeyPEMLen)
		hasKeyPEM = len(f.findings) == beforeKey && strings.TrimSpace(keyPEMText) != ""
	}
	var passText string
	if f.has("passphrase") && f.fields["passphrase"].Kind() != 'n' {
		passText = f.text("passphrase", maxPassphraseLen)
	}
	completeCSR := false
	if f.has("complete_csr") {
		completeCSR = f.boolean("complete_csr")
	}
	allowExpired := false
	if f.has("allow_expired") {
		allowExpired = f.boolean("allow_expired")
	}
	if completeCSR && hasKeyPEM {
		f.fail("complete_csr", "Cannot be combined with key_pem.")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	if a.TLSManager == nil {
		return reply{}, cert.ErrNoCertificate
	}

	keyBuf := []byte(keyPEMText)
	defer clear(keyBuf)
	passBuf := []byte(passText)
	defer clear(passBuf)

	insp, warnings, err := a.TLSManager.InstallCertificate(cert.InstallCertRequest{
		CertPEM:      []byte(certPEMText),
		KeyPEM:       keyBuf,
		Passphrase:   passBuf,
		CompleteCSR:  completeCSR,
		AllowExpired: allowExpired,
	})
	if err != nil {
		return reply{}, mapTLSManagerError(err)
	}
	if warnings == nil {
		warnings = []string{}
	}
	mode := "upload"
	if completeCSR || !hasKeyPEM {
		mode = "complete_csr"
	}
	a.keySecurityAudit(r, "Managed TLS certificate installed", "tls", "tls.install", "server-tls", "ok",
		[]ulog.Field{
			ulog.String("mode", mode),
			ulog.String("fingerprint", insp.SHA256Fingerprint),
			ulog.String("key_algorithm", insp.KeyAlgorithm),
		},
		[]string{
			"mode=" + mode,
			"fingerprint=" + insp.SHA256Fingerprint,
			"key_algorithm=" + insp.KeyAlgorithm,
		},
	)
	return reply{body: tlsInstallResponseView{TLS: viewTLSStatus(insp), Warnings: warnings}}, nil
}

// readOptionalStringList decodes an optional JSON array of 0..most non-empty strings up to maxItemLen runes.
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
		case raw.Kind() != '"' || json.Unmarshal(raw, &text) != nil:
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

func (a *API) generateTLSCSR(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	var commonName string
	if f.has("common_name") && f.fields["common_name"].Kind() != 'n' {
		before := len(f.findings)
		commonName = f.text("common_name", maxCSRNameLen)
		if len(f.findings) == before && strings.TrimSpace(commonName) == "" {
			f.fail("common_name", "Must not be empty.")
		}
	}
	var sans []string
	if f.has("sans") {
		sans = readOptionalStringList(f, "sans", maxCSRSANs, maxCSRNameLen)
	}
	keyAlgorithm := ""
	if f.has("key_algorithm") {
		keyAlgorithm = f.word("key_algorithm", "ecdsa-p256", "ecdsa-p384", "ed25519", "rsa-2048", "rsa-3072", "rsa-4096")
	}
	if len(f.findings) == 0 && strings.TrimSpace(commonName) == "" && len(sans) == 0 {
		f.fail("common_name", "Provide common_name or at least one entry in sans.")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	if a.TLSManager == nil {
		return reply{}, cert.ErrNoCertificate
	}

	res, err := a.TLSManager.GenerateCSR(cert.GenerateCSRRequest{
		CommonName:   commonName,
		SANs:         sans,
		KeyAlgorithm: keyAlgorithm,
	})
	if err != nil {
		if errors.Is(err, cert.ErrUnsupportedKeyType) {
			return reply{}, invalid("invalid_request", fieldFinding("key_algorithm", sentence(err)))
		}
		return reply{}, mapTLSManagerError(err)
	}

	a.keySecurityAudit(r, "Pending TLS CSR generated", "tls", "tls.generate_csr", res.CommonName, "ok",
		[]ulog.Field{
			ulog.String("common_name", res.CommonName),
			ulog.String("key_algorithm", res.KeyAlgorithm),
			ulog.Int("sans", len(res.SANs)),
		},
		[]string{
			"key_algorithm=" + res.KeyAlgorithm,
			fmt.Sprintf("sans=%d", len(res.SANs)),
		},
	)
	return reply{status: http.StatusCreated, body: viewPendingCSR(res.PendingCSRInfo)}, nil
}

func (a *API) cancelTLSCSR(r *request) (reply, error) {
	if a.TLSManager == nil {
		return reply{}, cert.ErrNoCertificate
	}
	if err := a.TLSManager.CancelCSR(); err != nil {
		return reply{}, err
	}
	a.keySecurityAudit(r, "Pending TLS CSR canceled", "tls", "tls.cancel_csr", "server-tls", "ok", nil, nil)
	return reply{status: http.StatusNoContent}, nil
}

func (a *API) exportTLSKey(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	target := f.word("target", "tls", "acme")
	requireEnc := a.Auth != nil && a.Auth.RequiresEncryptedExport()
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
	var passText string
	hasPass := false
	if f.has("passphrase") && f.fields["passphrase"].Kind() != 'n' {
		before := len(f.findings)
		passText = f.text("passphrase", maxPassphraseLen)
		hasPass = len(f.findings) == before && passText != ""
	}
	if len(f.findings) == 0 {
		if requireEnc && format != dnssec.ExportPKCS8EncryptedPEM {
			f.fail("format", "Server policy requires pkcs8_encrypted_pem with a passphrase of at least 12 characters.")
		} else {
			switch format {
			case dnssec.ExportPKCS8EncryptedPEM:
				if len(passText) < dnssec.MinExportPassphraseLen {
					f.fail("passphrase", "Passphrase of at least 12 characters is required for pkcs8_encrypted_pem.")
				}
			case dnssec.ExportPKCS8PEM:
				if hasPass {
					f.fail("passphrase", "Only applies when format is pkcs8_encrypted_pem.")
				}
			}
		}
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	r.keyTarget = target
	r.keyFormat = string(format)
	if a.TLSManager == nil {
		if target == "acme" {
			return reply{}, cert.ErrACMENotConfigured
		}
		return reply{}, cert.ErrNoCertificate
	}

	passBuf := []byte(passText)
	defer clear(passBuf)

	pemBytes, err := a.TLSManager.ExportPrivateKey(target, format, passBuf)
	defer clear(pemBytes)
	if err != nil {
		return reply{}, mapTLSManagerError(err)
	}

	var chainPEM *string
	var fingerprint string
	if target == "tls" {
		insp := a.TLSManager.Inspect()
		chainPEM = orNull(insp.ChainPEM)
		fingerprint = insp.SHA256Fingerprint
	} else {
		insp := a.TLSManager.Inspect()
		if insp.ACME != nil {
			fingerprint = insp.ACME.AccountKeyThumbprint
		}
	}

	fields := []ulog.Field{
		ulog.String("target", target),
		ulog.String("format", string(format)),
	}
	details := []string{"target=" + target, "format=" + string(format)}
	if fingerprint != "" {
		fields = append(fields, ulog.String("fingerprint", fingerprint))
		details = append(details, "fingerprint="+fingerprint)
	}
	a.keySecurityAudit(r, "Server TLS private key exported", "tls", "tls.export", target, "ok", fields, details)

	return reply{
		noCache: true,
		body: tlsKeyExportView{
			Target:        target,
			Format:        string(format),
			PrivateKeyPEM: string(pemBytes),
			ChainPEM:      chainPEM,
		},
	}, nil
}

func (a *API) renewACMECertificate(r *request) (reply, error) {
	if a.TLSManager == nil {
		return reply{}, cert.ErrACMENotConfigured
	}
	if err := a.TLSManager.RenewACME(r); err != nil {
		return reply{}, err
	}
	insp := a.TLSManager.Inspect()
	a.keySecurityAudit(r, "ACME certificate renewal triggered", "tls", "tls.acme_renew", "acme", "ok",
		[]ulog.Field{ulog.String("fingerprint", insp.SHA256Fingerprint)},
		[]string{"fingerprint=" + insp.SHA256Fingerprint},
	)
	return reply{body: viewTLSStatus(insp)}, nil
}

func (a *API) rollACMEAccountKey(r *request) (reply, error) {
	if a.TLSManager == nil {
		return reply{}, cert.ErrACMENotConfigured
	}
	thumbprint, err := a.TLSManager.RollACMEAccountKey(r)
	if err != nil {
		return reply{}, err
	}
	insp := a.TLSManager.Inspect()
	a.keySecurityAudit(r, "ACME account key rolled", "tls", "tls.acme_roll_account_key", "acme", "ok",
		[]ulog.Field{ulog.String("account_key_thumbprint", thumbprint)},
		[]string{"account_key_thumbprint=" + thumbprint},
	)
	return reply{body: acmeAccountRollView{
		AccountKeyThumbprint: thumbprint,
		TLS:                  viewTLSStatus(insp),
	}}, nil
}

func (a *API) getSystemKeysStatus(r *request) (reply, error) {
	mk, err := a.Store.MasterKeyStatus(r)
	if err != nil {
		return reply{}, err
	}
	var bk SystemBackupKeyInfo
	var gs SystemGroupSecretInfo
	var rec SystemBackupRecency
	if a.SystemKeys != nil {
		bk = a.SystemKeys.BackupKeyInfo()
		gs = a.SystemKeys.GroupSecretInfo()
		rec = a.SystemKeys.RecentBackup(r)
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
	return reply{body: systemKeysStatusView{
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
			Fingerprint: orNull(bk.Fingerprint),
		},
		GroupSecret: groupSecretStatusView{
			Configured:    gs.Configured,
			Source:        gsSrc,
			HasPrevious:   gs.HasPrevious,
			PeersCurrent:  gs.PeersCurrent,
			PeersPrevious: gs.PeersPrevious,
			Writable:      gs.Writable,
		},
	}}, nil
}

func (a *API) generateSystemSecret(r *request) (reply, error) {
	var raw [32]byte
	defer clear(raw[:])
	if _, err := rand.Read(raw[:]); err != nil {
		return reply{}, err
	}
	hexVal := hex.EncodeToString(raw[:])
	b64Val := base64.StdEncoding.EncodeToString(raw[:])
	a.keySecurityAudit(r, "Operational secret generated", "system", "system.generate_secret", "operational-secret", "ok",
		[]ulog.Field{ulog.Int("length_bytes", len(raw))},
		[]string{"length_bytes=32"},
	)
	return reply{
		noCache: true,
		body: generatedSecretView{
			Hex:         hexVal,
			Base64:      b64Val,
			LengthBytes: len(raw),
		},
	}, nil
}

func (a *API) rotateMasterKey(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	beforeConfirm := len(f.findings)
	confirm := f.boolean("confirm")
	if len(f.findings) == beforeConfirm && !confirm {
		f.fail("confirm", "Must be true to confirm master key rotation.")
	}
	var newKeyHex string
	hasNewKey := false
	if f.has("new_key") && f.fields["new_key"].Kind() != 'n' {
		beforeKey := len(f.findings)
		newKeyHex = f.text("new_key", 64)
		if len(f.findings) == beforeKey {
			if len(newKeyHex) != 64 {
				f.fail("new_key", "Must be exactly 64 hexadecimal digits.")
			} else {
				hasNewKey = true
			}
		}
	}
	force := false
	if f.has("force") {
		force = f.boolean("force")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	var newKeyBytes []byte
	if hasNewKey {
		decoded := make([]byte, 32)
		n, derr := hex.Decode(decoded, []byte(newKeyHex))
		if derr != nil || n != 32 {
			clear(decoded)
			return reply{}, invalid("invalid_request", fieldFinding("new_key", "Must be exactly 64 hexadecimal digits."))
		}
		newKeyBytes = decoded
		defer clear(newKeyBytes)
	}

	if !force && (a.SystemKeys == nil || !a.SystemKeys.RecentBackup(r).Recent) {
		return reply{}, invalid("invalid_request", fieldFinding("force", "No recent backup (within 24 hours) was found. Create a backup first or set force to true."))
	}

	prevFP := ""
	if before, berr := a.Store.MasterKeyStatus(r); berr == nil {
		prevFP = before.Fingerprint
	}

	var reencryptLocal func(
		open func(purpose string, sealed []byte) ([]byte, error),
		seal func(purpose string, plain []byte) ([]byte, error),
	) (commit func() error, abort func(), err error)
	if a.TLSManager != nil {
		reencryptLocal = a.TLSManager.PrepareMasterKeyReencrypt
	}

	info, err := a.Store.RotateMasterKey(r, newKeyBytes, reencryptLocal)
	if err != nil {
		if errors.Is(err, store.ErrKeyInvalid) {
			return reply{}, invalid("invalid_request", fieldFinding("new_key", "New master key must be 32 bytes and differ from the current master key."))
		}
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) {
			return reply{}, ErrReadOnlySecretSource
		}
		return reply{}, err
	}

	a.keySecurityAudit(r, "Master key rotated", "system", "system.rotate_master_key", "master.key", "ok",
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

	return reply{body: masterKeyRotateView{
		Fingerprint:      info.Fingerprint,
		RotatedAt:        info.RotatedAt.UTC(),
		EncryptedSecrets: info.EncryptedSecrets,
	}}, nil
}

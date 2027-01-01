package api

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// Signer is what this package uses of server.Signer, which has the waits of this server. The state and the steps of
// the store do not.
type Signer interface {
	Status(zone store.Key) (server.DNSSECStatus, error)
	Change(ctx context.Context, c store.DNSSECChange) (store.Result, error)
}

// dnssecView is the schema Dnssec of the contract.
type dnssecView struct {
	State      string     `json:"state"`
	Denial     *string    `json:"denial"`
	NextDenial *string    `json:"next_denial"`
	NextStep   *string    `json:"next_step"`
	WaitUntil  *time.Time `json:"wait_until"`
	Actions    []string   `json:"allowed_actions"`
	Keys       []keyView  `json:"keys"`
	DS         []dsView   `json:"ds"`
	Warnings   []finding  `json:"warnings"`
	Version    string     `json:"version"`
}

// keyView is the schema DnssecKey of the contract.
type keyView struct {
	ID            string    `json:"id"`
	Tag           uint16    `json:"key_tag"`
	Algorithm     uint8     `json:"algorithm,omitempty"`
	KeyBits       int       `json:"key_bits,omitempty"`
	State         string    `json:"state"`
	PrivateStatus string    `json:"private_status"`
	Created       time.Time `json:"created_at"`
	DNSKEY        string    `json:"dnskey"`
}

func dnssecPrivateStatus(missing, lost bool) string {
	switch {
	case lost:
		return "lost"
	case missing:
		return "missing"
	default:
		return "present"
	}
}

func dnssecDSState(state store.DSState) string {
	switch state {
	case store.DSPublished:
		return "published"
	case store.DSRemoved:
		return "removed"
	default:
		return "unpublished"
	}
}

// dsView is the schema DsRecord of the contract.
type dsView struct {
	Tag        uint16 `json:"key_tag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
	Use        string `json:"use"`
	Record     string `json:"record"`
}

// maxDSTTL is the limit of the schema DsTtl.
const maxDSTTL = 30 * 24 * 60 * 60

func textOrNull[T ~string](v T) *string {
	if v == "" {
		return nil
	}
	text := string(v)
	return &text
}

// wholeSecond returns the end of a wait as it is shown: never before it, and the same in each answer.
func wholeSecond(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.Add(time.Second - 1).UTC().Truncate(time.Second)
	return &t
}

func viewDNSSEC(zone dns.Name, st *server.DNSSECStatus) *dnssecView {
	v := &dnssecView{
		State: string(st.DNSSEC.State), Denial: textOrNull(st.Denial), NextDenial: textOrNull(st.NextDenial), NextStep: textOrNull(st.Step),
		WaitUntil: wholeSecond(st.Until), Actions: []string{}, Keys: []keyView{}, DS: []dsView{}, Warnings: dnssecWarnings(zone, st),
		Version: st.DNSSEC.Version.String(),
	}
	for _, a := range st.Actions {
		v.Actions = append(v.Actions, string(a))
	}
	for _, k := range st.Keys {
		pub, err := dnssec.ParsePublicKey(k.DNSKEY)
		if err != nil {
			continue // another version of the server made it: the warnings say that the zone is not signed
		}
		v.Keys = append(v.Keys, keyView{
			ID:            k.ID,
			Tag:           k.Tag,
			Algorithm:     pub.Algorithm(),
			KeyBits:       pub.KeyBits(),
			State:         string(k.Role),
			PrivateStatus: dnssecPrivateStatus(k.PrivateMissing, k.PrivateLost),
			Created:       k.Created.UTC(),
			DNSKEY:        string(dns.AppendData(nil, dns.TypeDNSKEY, k.DNSKEY)),
		})
	}
	for _, ds := range st.DS {
		use := "current"
		if ds.New {
			use = "new"
		}
		// RFC 4034, section 5.1: the tag, the algorithm, the type of the digest and the digest.
		v.DS = append(v.DS, dsView{Tag: ds.Tag, Algorithm: ds.Data[2], DigestType: ds.Data[3], Digest: hex.EncodeToString(ds.Data[4:]), Use: use,
			Record: string(dns.AppendData(nil, dns.TypeDS, ds.Data))})
	}
	return v
}

// reverseIPv6 is ip6.arpa, where each address has some thirty names above it that have no record, and NSEC3 needs a
// signed record for each one.
var reverseIPv6 = func() dns.Name {
	n, err := dns.ParseName("ip6.arpa")
	if err != nil {
		panic(err)
	}
	return n
}()

func dnssecWarnings(zone dns.Name, st *server.DNSSECStatus) []finding {
	out := []finding{}
	if st.Err != nil {
		detail := notSignedText(st.Err)
		if st.Answers == server.StateWithheld {
			detail += " Until then, this server answers SERVFAIL for the zone."
		}
		out = append(out, finding{Detail: detail})
	}
	// Only while there is something to do about it: in the other states, the kind of proof does not change.
	can := func(a store.DNSSECAction) bool { return slices.Contains(st.Actions, a) }
	if st.DNSSEC.Denial != store.DenialNSEC && (can(store.EnableDNSSEC) || can(store.SetDenial)) && zone.IsSubdomainOf(reverseIPv6) {
		out = append(out, fieldFinding("denial", "In a zone of ip6.arpa, NSEC3 takes many times the memory of NSEC. Use NSEC: the names of such a "+
			"zone are easy to list in any case."))
	}
	if st.CappedTTL > 0 {
		out = append(out, finding{Detail: "Some records in this zone have a TTL above 4 days. With DNSSEC, they are served and signed with a TTL of 4 days, while the stored TTL stays as it is."})
	}
	if st.DNSSEC.State == store.DNSSECActive && len(st.DNSSEC.Keys) >= store.MaxDNSSECKeys {
		out = append(out, finding{Detail: sentence(store.ErrTooManyKeys)})
	}
	if st.PeerPublishedUnsupported {
		out = append(out, finding{Detail: "Another server in the group is running an older version that does not report published DNSKEY records. Algorithm rollover is paused until all servers are upgraded."})
	}
	return out
}

// notSignedText says why the answers do not have what is recorded.
func notSignedText(err error) string {
	switch {
	case errors.Is(err, store.ErrSigningApart):
		return "The zone is being signed: the answers have all of it when that ends."
	case errors.Is(err, server.ErrNoMemory):
		return "The signatures of the zone do not fit in the memory of this server, and the answers may not have the last changes. " + memoryAdvice
	case errors.Is(err, dnssec.ErrZoneName):
		return "NSEC3 cannot sign a zone whose name exceeds 222 bytes, so the answers may not have the last changes. Use NSEC instead of NSEC3."
	}
	return "The zone could not be signed as it is now, and the answers may not have the last changes. The log of the server has the cause."
}

const memoryAdvice = "Give the server more memory, use NSEC instead of NSEC3 if the zone has it, or make the zone smaller."

func (a *API) getDNSSEC(r *request) (reply, error) {
	st, err := a.Signer.Status(store.ZoneKey(r.zone))
	if err != nil {
		return reply{}, err
	}
	return reply{body: viewDNSSEC(r.zone, &st), version: st.DNSSEC.Version}, nil
}

// dnssecActions are the ones of the contract, with the fields that each one takes.
var dnssecActions = map[store.DNSSECAction][]string{
	store.EnableDNSSEC: {"denial", "algorithm", "key_bits"}, store.ConfirmDS: {"ds_ttl", "lost_private"},
	store.RollDNSSECKey: {"algorithm", "key_bits"}, store.CancelDNSSEC: nil, store.DisableDNSSEC: nil,
	store.ConfirmDSRemoved: {"ds_ttl", "lost_private"}, store.SetDenial: {"denial"},
}

// readDNSSECOptions reads the body of an action.
func readDNSSECOptions(f *form, action store.DNSSECAction) (denial store.Denial, algorithm uint8, keyBits int, dsTTL uint32, lostPrivate bool) {
	takes := dnssecActions[action]
	for _, name := range []string{"denial", "algorithm", "key_bits", "ds_ttl", "lost_private"} {
		if f.has(name) && !slices.Contains(takes, name) {
			f.fail(name, "The action %s does not take it.", action)
		}
	}
	if len(f.findings) > 0 {
		return "", 0, 0, 0, false
	}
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
	if f.has("lost_private") {
		lostPrivate = f.boolean("lost_private")
	}
	return denial, algorithm, keyBits, dsTTL, lostPrivate
}

// actOnDNSSEC takes a step. What may take the zone away from who checks it, which is to delete a key or its signatures, is
// none of the actions: the server does it by itself, and only after confirm-ds or confirm-ds-removed and the wait.
func (a *API) actOnDNSSEC(r *request) (reply, error) {
	action := store.DNSSECAction(r.params[1])
	if _, ok := dnssecActions[action]; !ok {
		return reply{}, notFound()
	}
	if z, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone)); ok && store.NormalizeZoneKind(z.Kind) != store.ZoneKindPrimary {
		isCleanup := action == store.DisableDNSSEC || action == store.CancelDNSSEC || action == store.ConfirmDSRemoved
		if !isCleanup || z.DNSSEC == store.DNSSECUnsigned {
			return reply{}, zoneReadOnlyProblem(z.Kind)
		}
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	denial, algorithm, keyBits, dsTTL, lostPrivate := readDNSSECOptions(f, action)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageDNSSEC, Zone: r.zone})
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by, zone := r.caller.Edit(), store.ZoneKey(r.zone)
	result, err := a.Signer.Change(r, store.DNSSECChange{Author: by.Author, Source: by.Source, Zone: zone, Base: r.base, Action: action,
		Denial: denial, Algorithm: algorithm, KeyBits: keyBits, DSTTL: dsTTL, LostPrivate: lostPrivate, Allowed: allowed})
	if err != nil {
		return reply{}, a.dnssecProblem(r, action, err)
	}
	fields := []ulog.Field{ulog.String("zone", nameText(r.zone)), ulog.String("action", string(action))}
	var detailParts []string
	if denial != "" {
		detailParts = append(detailParts, "denial="+string(denial))
	}
	if lostPrivate {
		fields = append(fields, ulog.Bool("recovery", true))
		detailParts = append(detailParts, "recovery=true")
	}
	a.keySecurityAudit(r, "DNSSEC of a zone changed", "dnssec", "dnssec."+strings.ReplaceAll(string(action), "-", "_"), nameText(r.zone), "ok", fields, detailParts)
	st, err := a.Signer.Status(zone)
	if errors.Is(err, store.ErrNotFound) {
		// Somebody deleted the zone a moment later. An error would say that nothing was done.
		st, err = server.DNSSECStatus{DNSSEC: store.DNSSEC{State: store.DNSSECUnsigned, Version: result.Version}}, nil
	}
	return reply{body: viewDNSSEC(r.zone, &st), version: st.DNSSEC.Version}, err
}

const (
	maxDNSSECPrivateKeyLen = 65536
	maxDNSSECPublicKeyLen  = 8192
	maxPassphraseLen       = 1024
)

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

func (a *API) importDNSSECKey(r *request) (reply, error) {
	if z, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone)); ok && store.NormalizeZoneKind(z.Kind) != store.ZoneKindPrimary {
		return reply{}, zoneReadOnlyProblem(z.Kind)
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	beforePriv := len(f.findings)
	privText := f.text("private_key", maxDNSSECPrivateKeyLen)
	if len(f.findings) == beforePriv && strings.TrimSpace(privText) == "" {
		f.fail("private_key", "Must not be empty.")
	}
	var pubText string
	if f.has("public_key") && f.fields["public_key"].Kind() != 'n' {
		pubText = f.text("public_key", maxDNSSECPublicKeyLen)
	}
	var passText string
	if f.has("passphrase") && f.fields["passphrase"].Kind() != 'n' {
		passText = f.text("passphrase", maxPassphraseLen)
	}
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
	var dsAlreadyPublished bool
	if f.has("ds_already_published") {
		dsAlreadyPublished = f.boolean("ds_already_published")
	}
	var denial store.Denial
	if f.has("denial") {
		denial = store.Denial(f.word("denial", string(store.DenialNSEC3), string(store.DenialNSEC)))
	}
	if mode == "roll_import" {
		if dsAlreadyPublished {
			f.fail("ds_already_published", "Only applies when mode is import.")
		}
		if denial != "" {
			f.fail("denial", "Only applies when mode is import.")
		}
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	r.keyMode = mode
	if mode == "roll_import" {
		r.keyAction = "dnssec.roll_import"
	}

	privBuf := []byte(privText)
	defer clear(privBuf)
	passBuf := []byte(passText)
	defer clear(passBuf)
	var pubBuf []byte
	if pubText != "" {
		pubBuf = []byte(pubText)
	}

	imported, err := dnssec.ImportPrivateKey(privBuf, dnssec.ImportKeyOptions{
		Algorithm:  algorithm,
		Passphrase: passBuf,
		PublicKey:  pubBuf,
		Zone:       r.zone,
	})
	if err != nil {
		return reply{}, mapDNSSECCodecError(err)
	}
	defer imported.Clear()

	action := store.ImportDNSSEC
	if mode == "roll_import" {
		action = store.RollImportDNSSEC
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageDNSSECKeys, Zone: r.zone})
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by, zone := r.caller.Edit(), store.ZoneKey(r.zone)
	result, err := a.Signer.Change(r, store.DNSSECChange{
		Author:             by.Author,
		Source:             by.Source,
		Zone:               zone,
		Base:               r.base,
		Action:             action,
		ImportedKey:        imported,
		DSAlreadyPublished: dsAlreadyPublished,
		Denial:             denial,
		Allowed:            allowed,
	})
	if err != nil {
		return reply{}, a.dnssecProblem(r, action, err)
	}

	pub := imported.Public()
	zoneName := nameText(r.zone)
	auditAction := "dnssec.import"
	if mode == "roll_import" {
		auditAction = "dnssec.roll_import"
	}
	a.keySecurityAudit(r, "DNSSEC private key imported", "dnssec", auditAction, zoneName, "ok",
		[]ulog.Field{
			ulog.String("zone", zoneName),
			ulog.String("mode", mode),
			ulog.Int("algorithm", int(pub.Algorithm())),
			ulog.Int("key_tag", int(pub.Tag())),
			ulog.Bool("ds_already_published", dsAlreadyPublished),
		},
		[]string{
			"mode=" + mode,
			fmt.Sprintf("algorithm=%d", pub.Algorithm()),
			fmt.Sprintf("key_tag=%d", pub.Tag()),
			fmt.Sprintf("ds_already_published=%t", dsAlreadyPublished),
		},
	)

	st, err := a.Signer.Status(zone)
	if errors.Is(err, store.ErrNotFound) {
		st, err = server.DNSSECStatus{DNSSEC: store.DNSSEC{State: store.DNSSECUnsigned, Version: result.Version}}, nil
	}
	return reply{status: http.StatusCreated, body: viewDNSSEC(r.zone, &st), version: st.DNSSEC.Version}, err
}

// dnssecExportView is the schema DnssecKeyExportResponse of the contract.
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

func (a *API) exportDNSSECKey(r *request) (reply, error) {
	keyID := r.params[1]
	if !isVersion(keyID) {
		return reply{}, notFound()
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	requireEnc := a.Auth != nil && a.Auth.RequiresEncryptedExport()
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
			default:
				if hasPass {
					f.fail("passphrase", "Only applies when format is pkcs8_encrypted_pem.")
				}
			}
		}
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	r.keyID = keyID
	r.keyFormat = string(format)

	if err := r.caller.Check(r, auth.Request{Action: auth.ExportDNSSECKey, Zone: r.zone}); err != nil {
		return reply{}, err
	}

	passBuf := []byte(passText)
	defer clear(passBuf)

	meta, priv, err := a.Store.DNSSECKeyPrivate(r, store.ZoneKey(r.zone), keyID)
	defer clear(priv)
	if err != nil {
		return reply{}, err
	}
	pk, err := dnssec.ParsePrivateKeyWithAlgorithm(meta.Algorithm, priv.Reveal())
	if err != nil {
		return reply{}, err
	}
	defer pk.Clear()

	exported, err := dnssec.ExportPrivateKey(pk, r.zone, format, passBuf)
	if err != nil {
		return reply{}, mapDNSSECCodecError(err)
	}
	defer exported.Clear()

	zoneName := nameText(r.zone)
	var pubKey *string
	if len(exported.PublicPEM) > 0 {
		s := string(exported.PublicPEM)
		pubKey = &s
	}

	a.keySecurityAudit(r, "DNSSEC private key exported", "dnssec", "dnssec.export", zoneName, "ok",
		[]ulog.Field{
			ulog.String("zone", zoneName),
			ulog.String("id", meta.ID),
			ulog.Int("key_tag", int(exported.KeyTag)),
			ulog.Int("algorithm", int(exported.Algorithm)),
			ulog.String("format", string(exported.Format)),
		},
		[]string{
			"id=" + meta.ID,
			fmt.Sprintf("key_tag=%d", exported.KeyTag),
			fmt.Sprintf("algorithm=%d", exported.Algorithm),
			"format=" + string(exported.Format),
		},
	)

	return reply{
		noCache: true,
		body: dnssecExportView{
			ID:           meta.ID,
			Zone:         zoneName,
			KeyTag:       exported.KeyTag,
			Algorithm:    exported.Algorithm,
			KeyBits:      exported.KeyBits,
			Format:       string(exported.Format),
			FilenameBase: exported.FilenameBase,
			PrivateKey:   string(exported.PrivatePEM),
			PublicKey:    pubKey,
		},
	}, nil
}

// dnssecProblem returns what the client gets for an action that was refused.
func (a *API) dnssecProblem(r *request, action store.DNSSECAction, err error) error {
	if e, ok := errors.AsType[*server.WaitError](err); ok {
		detail := "Resolvers may still have what the zone answered before its new key, and would refuse the zone with the new DS."
		if e.Until.IsZero() {
			detail = "The answers do not have the new key yet: the zone is still being signed with it. The wait begins when that ends."
		}
		return waiting(detail, e.Until)
	}
	if errors.Is(err, dnssec.ErrUnsupportedAlgorithm) {
		return invalid("invalid_request", fieldFinding("algorithm", "Must be one of 8, 10, 13, 14, 15, or 16."))
	}
	if errors.Is(err, dnssec.ErrWeakKeySize) {
		return invalid("invalid_request", fieldFinding("key_bits", "Must be 2048, 3072, or 4096."))
	}
	if err != nil && strings.Contains(err.Error(), "key_bits is only applicable") {
		return invalid("invalid_request", fieldFinding("key_bits", "Only applies to RSA algorithms (8 and 10)."))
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
	st, err := a.Signer.Status(store.ZoneKey(r.zone))
	if err != nil {
		return err
	}
	if changed {
		return conflict("state", viewDNSSEC(r.zone, &st))
	}
	if (st.Step == server.StepWaitDS || st.Step == server.StepWaitAlgRetire) && appliesAfterWait(st.DNSSEC.State, action) {
		return waiting("Resolvers may still have the DS or old-algorithm DNSKEY that was taken out. The zone keeps its keys until they forget it.", st.Until)
	}
	detail := "This action does not apply now: " + stateTexts[st.DNSSEC.State]
	if len(st.Actions) > 0 {
		names := make([]string, len(st.Actions))
		for i, a := range st.Actions {
			names[i] = string(a)
		}
		detail += " What applies is: " + strings.Join(names, ", ") + "."
	}
	return newProblem("dnssec_wrong_state", detail)
}

var stateTexts = map[store.DNSSECState]string{
	store.DNSSECUnsigned:   "the zone has no DNSSEC.",
	store.DNSSECAwaitingDS: "the zone has DNSSEC, and its DS was not confirmed yet.",
	store.DNSSECActive:     "the zone has DNSSEC, and no change of it is in progress.",
	store.DNSSECRolling:    "the key of the zone is being changed.",
	store.DNSSECDisabling:  "DNSSEC of the zone is being disabled.",
}

// appliesAfterWait reports whether an action applies to what comes after the wait for the DS that was taken out.
func appliesAfterWait(state store.DNSSECState, action store.DNSSECAction) bool {
	if state == store.DNSSECDisabling {
		return action == store.EnableDNSSEC || action == store.ImportDNSSEC
	}
	return slices.Contains([]store.DNSSECAction{store.RollDNSSECKey, store.RollImportDNSSEC, store.DisableDNSSEC, store.SetDenial}, action)
}

// waiting returns the problem of an action that only applies later. A zero instant is not known yet.
func waiting(detail string, until time.Time) *problem {
	p := newProblem("dnssec_waiting", detail)
	p.extra = map[string]any{"available_at": wholeSecond(until)}
	return p
}

package api

import (
	"context"
	"encoding/hex"
	"errors"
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
	Tag       uint16    `json:"key_tag"`
	Algorithm uint8     `json:"algorithm,omitempty"`
	KeyBits   int       `json:"key_bits,omitempty"`
	State     string    `json:"state"`
	Created   time.Time `json:"created_at"`
	DNSKEY    string    `json:"dnskey"`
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
			Tag:       k.Tag,
			Algorithm: pub.Algorithm(),
			KeyBits:   pub.KeyBits(),
			State:     string(k.Role),
			Created:   k.Created.UTC(),
			DNSKEY:    string(dns.AppendData(nil, dns.TypeDNSKEY, k.DNSKEY)),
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
	a.security(r, ulog.LevelInfo, "DNSSEC of a zone changed", fields...)
	a.audit(r, "dnssec."+strings.ReplaceAll(string(action), "-", "_"), nameText(r.zone), strings.Join(detailParts, ", "))
	st, err := a.Signer.Status(zone)
	if errors.Is(err, store.ErrNotFound) {
		// Somebody deleted the zone a moment later. An error would say that nothing was done.
		st, err = server.DNSSECStatus{DNSSEC: store.DNSSEC{State: store.DNSSECUnsigned, Version: result.Version}}, nil
	}
	return reply{body: viewDNSSEC(r.zone, &st), version: st.DNSSEC.Version}, err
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
	if errors.Is(err, store.ErrTooManyKeys) {
		return newProblem("dnssec_wrong_state", sentence(store.ErrTooManyKeys))
	}
	if errors.Is(err, store.ErrAutoPTRWithDNSSEC) {
		return newProblem("dnssec_wrong_state", sentence(store.ErrAutoPTRWithDNSSEC))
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
		return action == store.EnableDNSSEC
	}
	return slices.Contains([]store.DNSSECAction{store.RollDNSSECKey, store.DisableDNSSEC, store.SetDenial}, action)
}

// waiting returns the problem of an action that only applies later. A zero instant is not known yet.
func waiting(detail string, until time.Time) *problem {
	p := newProblem("dnssec_waiting", detail)
	p.extra = map[string]any{"available_at": wholeSecond(until)}
	return p
}

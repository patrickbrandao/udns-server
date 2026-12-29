package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func (x *tester) dnssec(zone string) server.DNSSECStatus {
	x.t.Helper()
	return must[server.DNSSECStatus](x.t)(x.signer.Status(store.ZoneKey(mustName(zone))))
}

// act takes a step without the API, as ana.
func (x *tester) act(zone string, action store.DNSSECAction) {
	x.t.Helper()
	must[store.Result](x.t)(x.signer.Change(x.t.Context(), store.DNSSECChange{Author: "ana", Source: store.SourceWeb,
		Zone: store.ZoneKey(mustName(zone)), Base: x.dnssec(zone).DNSSEC.Version, Action: action}))
}

// step asks for a step of example.com, with the version that the zone has now.
func (x *tester) step(token string, action store.DNSSECAction, body any) *answer {
	x.t.Helper()
	return x.do(call{method: post, path: "/zones/example.com/dnssec/" + string(action), token: token, body: body,
		ifMatch: x.dnssec("example.com").DNSSEC.Version.String()})
}

// summary writes a state in a line: state, next step, proof, actions, keys and DS.
func (a *answer) summary() string {
	a.t.Helper()
	out := fmt.Sprintf("%v %v %v", a.body["state"], a.body["next_step"], a.body["denial"])
	if a.body["next_denial"] != nil {
		out += fmt.Sprintf(">%v", a.body["next_denial"])
	}
	out += fmt.Sprintf(" %v", a.body["allowed_actions"])
	for _, k := range arrayOf(a.body["keys"]) {
		out += fmt.Sprintf(" %v", objectOf(k)["state"])
		for _, ds := range arrayOf(a.body["ds"]) {
			if objectOf(ds)["key_tag"] == objectOf(k)["key_tag"] {
				out += fmt.Sprintf("+%v", objectOf(ds)["use"])
			}
		}
	}
	return out
}

func (a *answer) wantState(want string) *answer {
	a.t.Helper()
	if got := a.want(200, "").summary(); got != want {
		a.t.Fatalf("got  %s\nwant %s", got, want)
	}
	return a
}

// instant returns the instant of a field of an answer, or the zero value for null.
func (a *answer) instant(name string) (t time.Time) {
	a.t.Helper()
	if text := a.text(name); text != "" {
		t = must[time.Time](a.t)(time.Parse(time.RFC3339, text))
	}
	return t
}

// wantIn checks an instant that is so far from now, rounded up to the second. The server begins to count a wait in its next
// look at the zones, up to 5 seconds later.
func (a *answer) wantIn(name string, left time.Duration) *answer {
	a.t.Helper()
	if got := time.Until(a.instant(name)); got < left || got >= left+6*time.Second {
		a.t.Fatalf("%s is %v from now, want %v: %s", name, got, left, a.raw)
	}
	return a
}

func (a *answer) warnings() (out []string) {
	for _, w := range arrayOf(a.body["warnings"]) {
		out = append(out, fmt.Sprint(objectOf(w)["field"], ": ", objectOf(w)["detail"]))
	}
	return out
}

// everyDNSSECAction has the ones of the contract.
var everyDNSSECAction = []store.DNSSECAction{store.EnableDNSSEC, store.ConfirmDS, store.RollDNSSECKey, store.CancelDNSSEC, store.DisableDNSSEC,
	store.ConfirmDSRemoved, store.SetDenial}

// TestDNSSECLife enables DNSSEC, changes the key and disables it, only through the API, with a clock that the test moves. In
// each state, every action is tried by everybody: it answers what it should, and changes nothing unless it applies.
func TestDNSSECLife(t *testing.T) { synctest.Test(t, testDNSSECLife) }

func testDNSSECLife(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com", "other.example") // with TTLs of 5 minutes
	admin, editor, stranger := x.signedIn("admin", true, false), x.signedIn("editor", false, false), x.signedIn("stranger", false, false)
	x.permit("editor", "example.com", auth.Editor)
	x.permit("stranger", "other.example", auth.Viewer)
	tokSeq := 0
	token := func(session string, s auth.Scope) string {
		tokSeq++
		_, value := x.addToken(session, auth.NewToken{Name: fmt.Sprintf("dnssec-tok-%d", tokSeq), Scope: s})
		return value
	}
	root := token(admin, auth.Scope{Role: auth.Administrator, AllZones: true})
	refused := []struct {
		token  string
		status int
		code   string
	}{
		{token(admin, auth.Scope{Role: auth.Editor, AllZones: true}), 403, "forbidden"},
		{token(admin, auth.Scope{Role: auth.Administrator, Zones: []dns.Name{mustName("other.example")}}), 404, "not_found"},
		{token(admin, auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true}), 403, "credential_not_accepted"},
		{token(editor, auth.Scope{Role: auth.Editor, AllZones: true}), 403, "forbidden"},
		{token(stranger, auth.Scope{Role: auth.Viewer, AllZones: true}), 404, "not_found"},
	}
	viewer := token(editor, auth.Scope{Role: auth.Viewer, AllZones: true})

	var answers bytes.Buffer // all of them, to look for the keys
	keep := func(a *answer) *answer {
		answers.Write(a.raw)
		fmt.Fprintln(&answers, a.header)
		return a
	}
	var private [][]byte
	var public []string
	// state checks what is shown, and then each action: codes has the error of the ones that do not apply.
	state := func(want string, codes map[store.DNSSECAction]string) *answer {
		t.Helper()
		got := keep(x.do(call{method: get, path: "/zones/example.com/dnssec", token: viewer})).wantState(want)
		for _, k := range x.dnssec("example.com").DNSSEC.Keys {
			secret := must[store.Private](t)(x.store.Private(t.Context(), k.Item(store.ZoneKey(mustName("example.com"))))).Reveal()
			if !slices.ContainsFunc(private, func(p []byte) bool { return bytes.Equal(p, secret) }) {
				private, public = append(private, secret), append(public, base64.StdEncoding.EncodeToString(k.PublicKey[4:]))
			}
		}
		allowed := fmt.Sprint(got.body["allowed_actions"])
		for _, action := range everyDNSSECAction {
			body := object{}
			if action == store.SetDenial {
				body["denial"] = "nsec"
			}
			for _, who := range refused {
				if a := keep(x.step(who.token, action, body)); a.status != who.status || a.code() != who.code {
					t.Errorf("%s: %s of who may not: %d %s", want, action, a.status, a.raw)
				}
			}
			applies := slices.Contains(strings.Fields(strings.Trim(allowed, "[]")), string(action))
			if applies != (codes[action] == "") {
				t.Errorf("%s: %s applies: %t, and the error is %q", want, action, applies, codes[action])
			}
			if !applies {
				keep(x.step(root, action, body)).want(409, codes[action])
			}
		}
		if after := x.do(call{method: get, path: "/zones/example.com/dnssec", token: root}); !bytes.Equal(after.raw, got.raw) {
			t.Errorf("something changed:\n%s\n%s", got.raw, after.raw)
		}
		return got
	}
	act := func(action store.DNSSECAction, body object) *answer {
		t.Helper()
		return keep(x.step(root, action, body)).want(200, "")
	}
	// pass lets time go by, until just before and just after the end of a wait. The server looks at the waits every 5 seconds.
	pass := func(d time.Duration) { time.Sleep(d); synctest.Wait() }
	const look = 10 * time.Second
	signed := func() bool {
		zone := x.store.Zones().Find(mustName("example.com"), dns.TypeSOA)
		return zone != nil && zone.Attached() != nil
	}
	const wrong, later = "dnssec_wrong_state", "dnssec_waiting"
	const enable, confirm, roll, cancel, disable, removed, denial = store.EnableDNSSEC, store.ConfirmDS, store.RollDNSSECKey, store.CancelDNSSEC,
		store.DisableDNSSEC, store.ConfirmDSRemoved, store.SetDenial

	state("unsigned <nil> <nil> [enable]", map[store.DNSSECAction]string{confirm: wrong, roll: wrong, cancel: wrong, disable: wrong, removed: wrong, denial: wrong})
	act(enable, object{"denial": "nsec"}).wantState("awaiting_ds wait_zone_ttl nsec [disable set-denial] active").wantIn("wait_until", 5*time.Minute)
	first := map[store.DNSSECAction]string{enable: wrong, confirm: later, roll: wrong, cancel: wrong, removed: wrong}
	state("awaiting_ds wait_zone_ttl nsec [disable set-denial] active", first)
	pass(5*time.Minute - look)
	state("awaiting_ds wait_zone_ttl nsec [disable set-denial] active", first).wantIn("wait_until", look)
	x.step(root, confirm, object{}).want(409, later).wantIn("available_at", look)
	pass(2 * look)
	state("awaiting_ds publish_ds nsec [confirm-ds disable set-denial] active+current+current",
		map[store.DNSSECAction]string{enable: wrong, roll: wrong, cancel: wrong, removed: wrong})
	act(denial, object{"denial": "nsec3"}).wantState("awaiting_ds publish_ds nsec3 [confirm-ds disable set-denial] active+current+current")
	active := map[store.DNSSECAction]string{enable: wrong, confirm: wrong, cancel: wrong, removed: wrong}
	act(confirm, object{}).wantState("active <nil> nsec3 [roll-key disable set-denial] active+current+current")
	state("active <nil> nsec3 [roll-key disable set-denial] active+current+current", active)

	// A change of key that is given up, and another one to the end. The key of the first one stays as a spare one.
	rolling := map[store.DNSSECAction]string{enable: wrong, confirm: later, roll: wrong, disable: wrong, removed: wrong, denial: wrong}
	act(roll, object{}).wantState("rolling wait_zone_ttl nsec3 [cancel] incoming outgoing+current+current").wantIn("wait_until", 5*time.Minute+dnssec.PropagationDelay)
	state("rolling wait_zone_ttl nsec3 [cancel] incoming outgoing+current+current", rolling)
	act(cancel, object{}).wantState("active <nil> nsec3 [roll-key disable set-denial] active+current+current spare")
	state("active <nil> nsec3 [roll-key disable set-denial] active+current+current spare", active)
	act(roll, object{}).wantState("rolling wait_zone_ttl nsec3 [cancel] incoming outgoing+current+current spare")
	pass(5*time.Minute + dnssec.PropagationDelay + look)
	replace := map[store.DNSSECAction]string{enable: wrong, roll: wrong, disable: wrong, removed: wrong, denial: wrong}
	state("rolling replace_ds nsec3 [confirm-ds cancel] incoming+new+new outgoing+current+current spare", replace)
	act(confirm, object{"ds_ttl": 3600}).wantIn("wait_until", time.Hour+dnssec.PropagationDelay)
	ending := map[store.DNSSECAction]string{enable: wrong, confirm: wrong, roll: later, cancel: wrong, disable: later, removed: wrong, denial: later}
	state("rolling wait_ds_ttl nsec3 [] incoming+current+current outgoing outgoing", ending)
	pass(time.Hour + dnssec.PropagationDelay - look)
	state("rolling wait_ds_ttl nsec3 [] incoming+current+current outgoing outgoing", ending).wantIn("wait_until", look)
	x.step(root, disable, object{}).want(409, later).wantIn("available_at", look)
	pass(2 * look)
	state("active <nil> nsec3 [roll-key disable set-denial] active+current+current", active)

	// Nothing ends while the removal of the DS is not confirmed, and nobody else can say so.
	act(disable, object{})
	removing := map[store.DNSSECAction]string{enable: wrong, confirm: wrong, roll: wrong, disable: wrong, denial: wrong}
	state("disabling remove_ds nsec3 [cancel confirm-ds-removed] active", removing)
	pass(3 * time.Hour)
	state("disabling remove_ds nsec3 [cancel confirm-ds-removed] active", removing)
	if !signed() {
		t.Error("the zone lost its signatures without a confirmation")
	}
	act(cancel, object{}).wantState("active <nil> nsec3 [roll-key disable set-denial] active+current+current")
	act(disable, object{})
	act(removed, object{"ds_ttl": 1800}).wantIn("wait_until", 35*time.Minute) // and the TTL of the DNSKEY records
	last := map[store.DNSSECAction]string{enable: later, confirm: wrong, roll: wrong, cancel: wrong, disable: wrong, removed: wrong, denial: wrong}
	state("disabling wait_ds_ttl nsec3 [] active", last)
	pass(35*time.Minute - look)
	state("disabling wait_ds_ttl nsec3 [] active", last).wantIn("wait_until", look)
	if !signed() {
		t.Error("the zone lost its signatures before the end of the wait")
	}
	pass(2 * look)
	state("unsigned <nil> <nil> [enable]", map[store.DNSSECAction]string{confirm: wrong, roll: wrong, cancel: wrong, disable: wrong, removed: wrong, denial: wrong})
	if signed() {
		t.Error("the zone still has signatures")
	}

	// Every step is in the history, with who asked for it, and the ones that end by themselves with nobody.
	history := keep(x.do(call{method: get, path: "/zones/example.com/history?limit=1000", token: viewer})).want(200, "")
	origins := map[string]int{}
	for _, b := range history.items() {
		if objectOf(arrayOf(b["changes"])[0])["item"] == "dnssec" {
			origins[fmt.Sprint(b["origin"], " ", b["author"])]++
		}
	}
	if fmt.Sprint(origins) != "map[api admin:11 server :2]" {
		t.Errorf("history: %v", origins)
	}

	// No private part is anywhere, in any form that somebody could write it in, and each public one is.
	if len(private) != 3 {
		t.Fatalf("%d keys", len(private))
	}
	log := x.logged()
	for i, secret := range private {
		if len(secret) < 32 || !strings.Contains(answers.String(), public[i]) {
			t.Errorf("key %d: %d bytes, and the public part %s in the answers: %t", i, len(secret), public[i], strings.Contains(answers.String(), public[i]))
		}
		for _, text := range formsOf(secret) {
			if strings.Contains(answers.String(), text) || strings.Contains(log, text) {
				t.Errorf("the private part of key %d is in an answer, or in the log", i)
			}
		}
	}
	wantParts(t, log, `"msg":"DNSSEC of a zone changed"`, `"action":"confirm-ds-removed"`, `"by":"admin"`)
}

// formsOf returns the texts that bytes may be written as.
func formsOf(b []byte) []string {
	numbers := strings.Trim(fmt.Sprintf("%d", b), "[]")
	return []string{string(b), hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)), base64.RawStdEncoding.EncodeToString(b),
		base64.RawURLEncoding.EncodeToString(b), numbers, strings.ReplaceAll(numbers, " ", ","), strings.Trim(fmt.Sprintf("%q", b), `"`)}
}

// What is shown of the keys is what goes to the registrar, in the forms that they ask for.
func TestDNSSECRecords(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	x.act("example.com", store.EnableDNSSEC)
	x.Signer = changed{x.signer, func(st *server.DNSSECStatus) {
		key := must[dnssec.PublicKey](t)(dnssec.ParsePublicKey(st.DNSSEC.Keys[0].PublicKey))
		st.DS = []server.DSStatus{{Tag: key.Tag(), Data: key.DS(mustName("example.com"))}}
		// The one of another version of the server.
		st.Keys = append(st.Keys, server.KeyStatus{Role: store.KeyOutgoing, DNSKEY: []byte{1, 1, 3}})
	}}
	got := x.do(call{method: get, path: "/zones/example.com/dnssec", session: admin}).want(200, "")
	keys, ds := arrayOf(got.body["keys"]), arrayOf(got.body["ds"])
	if len(keys) != 1 || len(ds) != 1 {
		t.Fatalf("%s", got.raw)
	}
	record := objectOf(ds[0])
	whole := fmt.Sprintf("%v %v %v %v", record["key_tag"], record["algorithm"], record["digest_type"], record["digest"])
	data := must[[]byte](t)(dns.ParseData(dns.TypeDS, fmt.Sprint(record["record"]), mustName("example.com")))
	key := must[[]byte](t)(dns.ParseData(dns.TypeDNSKEY, fmt.Sprint(objectOf(keys[0])["dnskey"]), mustName("example.com")))
	public := must[dnssec.PublicKey](t)(dnssec.ParsePublicKey(key))
	if whole != record["record"] || !bytes.Equal(data, public.DS(mustName("example.com"))) || fmt.Sprint(objectOf(keys[0])["key_tag"]) != fmt.Sprint(public.Tag()) {
		t.Errorf("%s", got.raw)
	}
	if created := must[time.Time](t)(time.Parse(time.RFC3339, fmt.Sprint(objectOf(keys[0])["created_at"]))); time.Since(created).Abs() > time.Hour {
		t.Errorf("created at %v", created)
	}
}

// The end of a wait is never shown before it is.
func TestWholeSecond(t *testing.T) {
	at := time.Date(2026, 1, 31, 12, 0, 0, 0, time.FixedZone("", 3600))
	for add, want := range map[time.Duration]string{0: "2026-01-31 11:00:00 +0000 UTC", 1: "2026-01-31 11:00:01 +0000 UTC", time.Second - 1: "2026-01-31 11:00:01 +0000 UTC"} {
		if got := wholeSecond(at.Add(add)).String(); got != want {
			t.Errorf("%v later: %s, want %s", add, got, want)
		}
	}
	if wholeSecond(time.Time{}) != nil {
		t.Error("there is an end of no wait")
	}
}

// changed is a Signer whose status is changed by a test.
type changed struct {
	Signer

	change func(*server.DNSSECStatus)
}

func (c changed) Status(zone store.Key) (server.DNSSECStatus, error) {
	st, err := c.Signer.Status(zone)
	if err == nil {
		c.change(&st)
	}
	return st, err
}

// refusing is a Signer that refuses every change.
type refusing struct {
	Signer

	err error
}

func (c *refusing) Change(_ context.Context, _ store.DNSSECChange) (store.Result, error) {
	return store.Result{}, c.err
}

func TestDNSSECOptions(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	before := x.dnssec("example.com").DNSSEC.Version
	ask := func(action string, body any) *answer {
		t.Helper()
		return x.do(call{method: post, path: "/zones/example.com/dnssec/" + action, session: admin, body: body, ifMatch: before.String()})
	}
	for _, action := range []string{"finish", "Enable", "enable%20", "nothing", "confirm_ds", "%00"} {
		ask(action, object{}).want(404, "not_found")
	}
	for _, c := range []struct {
		action string
		body   object
		want   string
	}{
		{"enable", object{"ds_ttl": 3600}, "ds_ttl: The action enable does not take it."},
		{"enable", object{"lost_private": true}, "lost_private: The action enable does not take it."},
		{"enable", object{"denial": "NSEC"}, "denial: Must be one of: nsec3, nsec."},
		{"enable", object{"denial": nil}, "denial: Must be one of: nsec3, nsec."},
		{"set-denial", object{}, "denial: Is missing."},
		{"set-denial", object{"denial": "nsec", "ds_ttl": 1}, "ds_ttl: The action set-denial does not take it."},
		{"set-denial", object{"denial": "nsec", "lost_private": true}, "lost_private: The action set-denial does not take it."},
		{"confirm-ds", object{"denial": "nsec"}, "denial: The action confirm-ds does not take it."},
		{"confirm-ds", object{"ds_ttl": 0}, "ds_ttl: Must be at least 1."},
		{"confirm-ds", object{"lost_private": "true"}, "lost_private: Must be true or false."},
		{"confirm-ds", object{"lost_private": nil}, "lost_private: Must be true or false."},
		{"confirm-ds-removed", object{"ds_ttl": maxDSTTL + 1}, "ds_ttl: Must be a whole number from 0 to 2592000."},
		{"confirm-ds-removed", object{"ds_ttl": "3600"}, "ds_ttl: Must be a whole number from 0 to 2592000."},
		{"confirm-ds-removed", object{"lost_private": 1}, "lost_private: Must be true or false."},
		{"roll-key", object{"denial": "nsec"}, "denial: The action roll-key does not take it."},
		{"roll-key", object{"lost_private": true}, "lost_private: The action roll-key does not take it."},
		{"cancel", object{"ds_ttl": 1}, "ds_ttl: The action cancel does not take it."},
		{"cancel", object{"lost_private": true}, "lost_private: The action cancel does not take it."},
		{"disable", object{"ds_ttl": 1}, "ds_ttl: The action disable does not take it."},
		{"disable", object{"lost_private": true}, "lost_private: The action disable does not take it."},
		{"enable", object{"algorithm": 5}, "algorithm: Must be one of 8, 10, 13, 14, 15, or 16."},
		{"enable", object{"algorithm": 1}, "algorithm: Must be one of 8, 10, 13, 14, 15, or 16."},
		{"enable", object{"algorithm": 7}, "algorithm: Must be one of 8, 10, 13, 14, 15, or 16."},
		{"enable", object{"algorithm": 8, "key_bits": 1024}, "key_bits: Must be 2048, 3072, or 4096."},
		{"enable", object{"algorithm": 15, "key_bits": 2048}, "key_bits: Only applies to RSA algorithms (8 and 10)."},
		{"disable", object{"confirmed": true}, "<nil>: There is a field that does not exist. This request has: algorithm, denial, ds_ttl, key_bits, lost_private."},
	} {
		if got := ask(c.action, c.body).want(422, "invalid_request").field(); got != c.want {
			t.Errorf("%s %v: %q, want %q", c.action, c.body, got, c.want)
		}
	}
	// The same zone with another letter case is the same one, and its state has an ETag that works.
	got := x.do(call{method: get, path: "/zones/EXAMPLE.com/dnssec", session: admin}).wantState("unsigned <nil> <nil> [enable]")
	if before != x.dnssec("example.com").DNSSEC.Version || got.text("version") != before.String() {
		t.Error("the state changed")
	}
	next := ask("enable", object{}).wantState("awaiting_ds wait_zone_ttl nsec3 [disable set-denial] active")
	// The same request again finds the new state.
	current := objectOf(ask("enable", object{}).want(412, "version_conflict").body["current"])
	if current["version"] != next.text("version") || current["state"] != "awaiting_ds" {
		t.Errorf("current: %v", current)
	}
}

func TestDNSSECRefusals(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	signer := &refusing{Signer: x.signer}
	x.Signer = signer
	enable := func() *answer {
		t.Helper()
		return x.do(call{method: post, path: "/zones/example.com/dnssec/enable", session: admin, body: object{},
			ifMatch: x.dnssec("example.com").DNSSEC.Version.String()})
	}
	for _, c := range []struct {
		err    error
		status int
		code   string
		text   string
	}{
		{&server.WaitError{Left: time.Hour}, 409, "dnssec_waiting", "still being signed"},
		{fmt.Errorf("x: %w", store.ErrTooManyKeys), 409, "dnssec_wrong_state", "already has 10 DNSSEC keys"},
		{fmt.Errorf("x: %w", store.ErrPrivateMissing), 409, "secret_missing", "has not arrived"},
		{fmt.Errorf("x: %w: %w", store.ErrNotSigned, store.ErrPrivateMissing), 503, "overloaded", "could not be signed"},
		{fmt.Errorf("x: %w: %w", store.ErrNotSigned, server.ErrNoMemory), 409, "not_enough_memory", "more memory"},
		{fmt.Errorf("%w: %w", store.ErrCommitUnknown, store.ErrIO), 500, "result_unknown", "disk"},
		{store.ErrFull, 503, "storage_full", "space"},
		{store.ErrNotFound, 404, "not_found", "does not exist"},
		{errBroken, 500, "internal_error", "failed"},
	} {
		signer.err = c.err
		got := enable().want(c.status, c.code)
		wantParts(t, got.text("detail"), c.text)
		if at, ok := got.body["available_at"]; ok != (c.code == "dnssec_waiting") || at != nil {
			t.Errorf("%v: available_at is %v", c.err, at)
		}
	}
	x.Signer = x.signer
	// Deleted just after: the change was made, so it is no error.
	x.store.afterCommit = func() {
		z := store.ZoneKey(mustName("example.com"))
		must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{Key: z, Base: x.zone("example.com").Version})))
	}
	enable().wantState("unsigned <nil> <nil> []")
	x.do(call{method: get, path: "/zones/example.com/dnssec", session: admin}).want(404, "not_found")

	// Deleted while the request is there.
	x.addZone("example.net")
	x.Signer = &refusing{Signer: gone{x.signer}, err: store.ErrDNSSECState}
	x.do(call{method: post, path: "/zones/example.net/dnssec/enable", session: admin, body: object{}, ifMatch: "a"}).want(404, "not_found")
	x.do(call{method: get, path: "/zones/example.net/dnssec", session: admin}).want(404, "not_found")

	// An administrator who stopped being one while the body was arriving.
	x.Signer = x.signer
	caller := must[*auth.Caller](t)(x.Auth.Session(t.Context(), secretOf(x.signedIn("editor", false, false))))
	x.permit("editor", "example.net", auth.Editor)
	r := &request{Context: t.Context(), caller: caller, params: []string{"example.net", "enable"}, body: []byte("{}"), zone: mustName("example.net"),
		role: auth.Administrator, base: x.dnssec("example.net").DNSSEC.Version}
	if _, err := x.actOnDNSSEC(r); !errors.Is(err, auth.ErrForbidden) || x.dnssec("example.net").DNSSEC.State != store.DNSSECUnsigned {
		t.Errorf("not an administrator any more: %v", err)
	}
}

// gone is a Signer of a zone that was deleted.
type gone struct{ Signer }

func (gone) Status(store.Key) (server.DNSSECStatus, error) {
	return server.DNSSECStatus{}, store.ErrNotFound
}

// TestNoMemory has a server without memory for one more signature: what needs it is refused in every route, with what to
// do about it and without a time to try again, and what does not goes on.
func TestNoMemory(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com", "example.net")
	admin := x.signedIn("admin", true, false)
	_, token := x.addToken(admin, auth.NewToken{Name: "t", Scope: auth.Scope{Role: auth.Administrator, AllZones: true}})
	old := x.put("example.com", "old", "A", "192.0.2.1")
	x.put("example.com", "old", "A")
	here := x.put("example.com", "here", "A", "192.0.2.1")
	x.act("example.com", store.EnableDNSSEC)
	x.resign(1 << 20) // less than the tests themselves use
	if st := x.dnssec("example.com"); st.Answers != server.StateSigned {
		t.Fatalf("%+v", st)
	}
	newest := x.zone("example.com").Newest
	one := http.Header{"If-None-Match": {"*"}}
	change := object{"op": "put", "name": "new", "type": "A", "records": []string{"192.0.2.1"}, "version": nil}
	for _, c := range []call{
		{method: put, path: "/zones/example.com/rrsets/new/A", header: one, body: object{"records": []string{"192.0.2.1"}}},
		{method: post, path: "/zones/example.com/batches", body: object{"changes": []any{change}}},
		{method: post, path: "/zones/example.com/restore", ifMatch: newest.String(), body: object{"scope": "batch", "batch": old.String(), "value": "after"}},
		{method: post, path: "/zones/example.net/dnssec/enable", ifMatch: x.dnssec("example.net").DNSSEC.Version.String(), body: object{}},
	} {
		for _, who := range []call{{session: admin}, {token: token}} {
			c.session, c.token = who.session, who.token
			got := x.do(c).want(409, "not_enough_memory")
			wantParts(t, got.text("detail"), "nothing changed", "more memory", "NSEC instead of NSEC3", "zone smaller")
			if got.header.Get("Retry-After") != "" || strings.Contains(strings.ToLower(got.text("detail")), "again") {
				t.Errorf("it says to try again: %s", got.raw)
			}
		}
	}
	if x.zone("example.com").Newest != newest || x.dnssec("example.net").DNSSEC.State != store.DNSSECUnsigned {
		t.Error("something changed")
	}
	x.do(call{method: post, path: "/zones/example.com/batches?dry_run=true", session: admin, body: object{"changes": []any{change}}}).want(200, "")
	x.do(call{method: del, path: "/zones/example.com/rrsets/here/A", session: admin, ifMatch: here.String()}).want(204, "")
	wantParts(t, x.logged(), `"code":"not_enough_memory"`, "need more memory than the server has: they need ")
}

func TestDNSSECWarnings(t *testing.T) {
	x := newTester(t)
	const reverse = "8.b.d.0.1.0.0.2.ip6.arpa"
	x.addZone("example.com", reverse)
	admin := x.signedIn("admin", true, false)
	act := func(zone, action string, body object) *answer {
		t.Helper()
		return x.do(call{method: post, path: "/zones/" + zone + "/dnssec/" + action, session: admin, body: body,
			ifMatch: x.dnssec(zone).DNSSEC.Version.String()}).want(200, "")
	}
	show := func(zone string) *answer {
		t.Helper()
		return x.do(call{method: get, path: "/zones/" + zone + "/dnssec", session: admin}).want(200, "")
	}
	check := func(a *answer, want ...string) {
		t.Helper()
		got := a.warnings()
		if len(got) != len(want) {
			t.Fatalf("got %q, want %q", got, want)
		}
		for i := range got {
			wantParts(t, got[i], want[i])
		}
	}
	const advice = "denial: In a zone of ip6.arpa, NSEC3 takes many times the memory of NSEC. Use NSEC"
	check(show("example.com"))
	check(act("example.com", "enable", object{}))
	check(show(reverse), advice) // before anybody enables it
	check(act(reverse, "enable", object{}), advice)
	check(act(reverse, "set-denial", object{"denial": "nsec"}))
	check(act(reverse, "set-denial", object{"denial": "nsec3"}), advice)
	check(show(reverse), advice)
	check(act(reverse, "disable", object{})) // there is nothing to choose any more

	// What keeps the answers from having the zone as it is.
	for _, c := range []struct {
		answers server.SigningState
		err     error
		want    string
	}{
		{server.StateUnsigned, store.ErrSigningApart, "<nil>: The zone is being signed: the answers have all of it when that ends."},
		{server.StateWithheld, store.ErrSigningApart, "Until then, this server answers SERVFAIL for the zone."},
		{server.StateOutdated, server.ErrNoMemory, "do not fit in the memory of this server"},
		{server.StateOutdated, store.ErrPrivateMissing, "The log of the server has the cause."},
	} {
		x.Signer = changed{x.signer, func(st *server.DNSSECStatus) {
			st.Answers, st.Err = c.answers, fmt.Errorf("%w: %w", store.ErrNotSigned, c.err)
		}}
		check(show("example.com"), c.want)
	}
	// High TTL (> 4 days) warning on a signed zone, and 10-key warning without roll-key.
	x.Signer = x.signer
	x.Signer = changed{x.signer, func(st *server.DNSSECStatus) {
		st.CappedTTL = 10 * 24 * 60 * 60
	}}
	check(show("example.com"), "TTL above 4 days")
	x.Signer = changed{x.signer, func(st *server.DNSSECStatus) {
		st.PeerPublishedUnsupported = true
	}}
	check(show("example.com"), "older version that does not report published DNSKEY records")
	x.Signer = changed{x.signer, func(st *server.DNSSECStatus) {
		st.DNSSEC.State = store.DNSSECActive
		st.DNSSEC.Keys = make([]store.DNSSECKey, store.MaxDNSSECKeys)
		st.Actions = []store.DNSSECAction{store.DisableDNSSEC, store.SetDenial}
	}}
	got := show("example.com")
	check(got, "already has 10 DNSSEC keys")
	if strings.Contains(fmt.Sprint(got.body["allowed_actions"]), "roll-key") {
		t.Errorf("roll-key offered at 10 keys: %s", got.raw)
	}
	// wait_ds_ttl fulfilled without new key signature: wait_until and available_at must both be null.
	x.Signer = changed{x.signer, func(st *server.DNSSECStatus) {
		st.DNSSEC.State = store.DNSSECRolling
		st.Step = server.StepWaitDS
		st.Left = 0
		st.Until = time.Time{}
	}}
	got = show("example.com")
	if got.body["wait_until"] != nil {
		t.Errorf("wait_until is %v, want null", got.body["wait_until"])
	}
	x.Signer = &refusing{Signer: x.Signer, err: store.ErrDNSSECState}
	waitingResp := x.do(call{method: post, path: "/zones/example.com/dnssec/disable", session: admin, body: object{},
		ifMatch: x.dnssec("example.com").DNSSEC.Version.String()}).want(409, "dnssec_waiting")
	if waitingResp.body["available_at"] != nil {
		t.Errorf("available_at is %v, want null", waitingResp.body["available_at"])
	}
}

// TestWaitUntilStableAPI checks that consecutive GET /dnssec calls during a wait return the exact
// same wait_until timestamp rather than oscillating every 5 seconds.
func TestWaitUntilStableAPI(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)
		first := x.do(call{method: post, path: "/zones/example.com/dnssec/enable", session: admin, body: object{},
			ifMatch: x.dnssec("example.com").DNSSEC.Version.String()}).want(200, "").text("wait_until")
		if first == "" {
			t.Fatal("missing wait_until")
		}
		for range 8 {
			time.Sleep(time.Second)
			synctest.Wait()
			got := x.do(call{method: get, path: "/zones/example.com/dnssec", session: admin}).want(200, "").text("wait_until")
			if got != first {
				t.Fatalf("wait_until oscillated: got %s, want %s", got, first)
			}
		}
	})
}

// TestDNSSECLostPrivate verifies that an administrator can recover a zone whose DNSSEC private key
// was lost in every server via lost_private: true on confirm-ds and confirm-ds-removed, while
// requests without lost_private are still refused and non-administrators are rejected.
func TestDNSSECLostPrivate(t *testing.T) {
	// Source store creates two active DNSSEC zones; batches are then applied to target store without key private parts.
	src := newTester(t)
	src.addZone("roll.example", "disable.example")
	for _, zone := range []string{"roll.example", "disable.example"} {
		src.act(zone, store.EnableDNSSEC)
		must[store.Result](t)(src.store.Store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceCLI, Zone: store.ZoneKey(mustName(zone)),
			Base: src.dnssec(zone).DNSSEC.Version, Action: store.ConfirmDS, DSTTL: 60,
		}))
	}

	x := newTester(t)
	batches := must[[]store.Batch](t)(src.store.Batches(t.Context(), src.store.ServerID(), 0, 100))
	for _, batch := range batches {
		for i := range batch.Changes {
			if batch.Changes[i].Key.Kind == store.KindDNSSECKey && len(batch.Changes[i].Private) > 0 {
				batch.Changes[i].Private = nil
				batch.Changes[i].PrivateOmitted = true
			}
		}
		must[store.Result](t)(x.store.Apply(t.Context(), batch))
	}
	x.resign(0)

	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("ed", false, false)
	x.permit("ed", "roll.example", auth.Editor)
	x.permit("ed", "disable.example", auth.Editor)

	// 1. Recovery via confirm-ds-removed when the active key's private part is lost.
	ver := x.dnssec("disable.example").DNSSEC.Version.String()
	ver = x.do(call{method: post, path: "/zones/disable.example/dnssec/disable", session: admin, ifMatch: ver, body: object{}}).want(200, "").text("version")
	// Without lost_private (and with lost_private: false), confirm-ds-removed is refused with 409 secret_missing.
	x.do(call{method: post, path: "/zones/disable.example/dnssec/confirm-ds-removed", session: admin, ifMatch: ver, body: object{"ds_ttl": 60}}).want(409, "secret_missing")
	x.do(call{method: post, path: "/zones/disable.example/dnssec/confirm-ds-removed", session: admin, ifMatch: ver, body: object{"ds_ttl": 60, "lost_private": false}}).want(409, "secret_missing")
	// Editor cannot pass lost_private either (403 forbidden).
	x.do(call{method: post, path: "/zones/disable.example/dnssec/confirm-ds-removed", session: editor, ifMatch: ver, body: object{"ds_ttl": 60, "lost_private": true}}).want(403, "forbidden")
	// Administrator with lost_private: true succeeds.
	recoveredDisable := x.do(call{method: post, path: "/zones/disable.example/dnssec/confirm-ds-removed", session: admin, ifMatch: ver, body: object{"ds_ttl": 60, "lost_private": true}}).want(200, "")
	if recoveredDisable.text("state") != "disabling" || recoveredDisable.text("next_step") != "wait_ds_ttl" {
		t.Fatalf("after lost_private confirm-ds-removed: %s", recoveredDisable.raw)
	}

	// 2. Recovery via confirm-ds during key roll when the old key's private part is lost.
	ver = x.dnssec("roll.example").DNSSEC.Version.String()
	ver = x.do(call{method: post, path: "/zones/roll.example/dnssec/roll-key", session: admin, ifMatch: ver, body: object{}}).want(200, "").text("version")
	// Without lost_private, confirmation is refused (wait cannot advance without the old private key).
	x.do(call{method: post, path: "/zones/roll.example/dnssec/confirm-ds", session: admin, ifMatch: ver, body: object{"ds_ttl": 60}}).want(409, "dnssec_waiting")
	x.do(call{method: post, path: "/zones/roll.example/dnssec/confirm-ds", session: admin, ifMatch: ver, body: object{"ds_ttl": 60, "lost_private": false}}).want(409, "dnssec_waiting")
	// Editor is forbidden.
	x.do(call{method: post, path: "/zones/roll.example/dnssec/confirm-ds", session: editor, ifMatch: ver, body: object{"ds_ttl": 60, "lost_private": true}}).want(403, "forbidden")
	// Administrator with lost_private: true succeeds and transitions to wait_ds_ttl.
	recoveredRoll := x.do(call{method: post, path: "/zones/roll.example/dnssec/confirm-ds", session: admin, ifMatch: ver, body: object{"ds_ttl": 60, "lost_private": true}}).want(200, "")
	if recoveredRoll.text("state") != "rolling" || recoveredRoll.text("next_step") != "wait_ds_ttl" {
		t.Fatalf("after lost_private confirm-ds: %s", recoveredRoll.raw)
	}

	log := x.logged()
	wantParts(t, log, `"recovery":true`, `"action":"confirm-ds-removed"`, `"action":"confirm-ds"`)
}

// TestDNSSECLongZoneNameNSEC3 verifies that enabling DNSSEC with NSEC3 on a zone whose
// wire name exceeds 222 bytes returns 422 invalid_request advising denial "nsec" (instead
// of 503 overloaded), while enabling with denial "nsec" succeeds, and notSignedText
// distinguishes dnssec.ErrZoneName.
func TestDNSSECLongZoneNameNSEC3(t *testing.T) {
	x := newTester(t)
	// Four 58-byte labels + ".example" = 242 bytes in wire format (> 222 bytes, <= 255 bytes).
	lbl := strings.Repeat("a", 58)
	longZone := lbl + "." + lbl + "." + lbl + "." + lbl + ".example"
	x.addZone(longZone)
	admin := x.signedIn("admin", true, false)

	ver := x.dnssec(longZone).DNSSEC.Version.String()
	// Default denial is nsec3: enabling DNSSEC must fail with 422 invalid_request advising "nsec".
	got := x.do(call{
		method:  post,
		path:    "/zones/" + longZone + "/dnssec/enable",
		session: admin,
		ifMatch: ver,
		body:    object{},
	}).want(422, "invalid_request")
	if !strings.Contains(got.field(), "denial:") || !strings.Contains(strings.ToLower(got.field()), "nsec") {
		t.Fatalf("unexpected 422 finding for >222-byte NSEC3 zone: %q (%s)", got.field(), got.raw)
	}

	// Enabling with denial "nsec" succeeds.
	enabled := x.do(call{
		method:  post,
		path:    "/zones/" + longZone + "/dnssec/enable",
		session: admin,
		ifMatch: ver,
		body:    object{"denial": "nsec"},
	}).want(200, "")
	if enabled.text("denial") != "nsec" {
		t.Fatalf("expected denial=nsec, got %s", enabled.raw)
	}

	// Switching from NSEC to NSEC3 also returns 422 invalid_request.
	x.do(call{
		method:  post,
		path:    "/zones/" + longZone + "/dnssec/set-denial",
		session: admin,
		ifMatch: enabled.text("version"),
		body:    object{"denial": "nsec3"},
	}).want(422, "invalid_request")

	// notSignedText distinguishes dnssec.ErrZoneName from generic signing failures.
	msg := notSignedText(fmt.Errorf("wrap: %w", dnssec.ErrZoneName))
	if !strings.Contains(msg, "222 bytes") || !strings.Contains(msg, "NSEC") {
		t.Errorf("notSignedText(ErrZoneName) = %q, want guidance about 222 bytes and NSEC", msg)
	}
}

func TestDNSSECF12AlgorithmsAndRollover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newTester(t)
		x.addZone("alg.example")
		admin := x.signedIn("admin", true, false)
		pass := func(d time.Duration) { time.Sleep(d); synctest.Wait() }

		// Enable with Ed25519 (algorithm 15).
		st := x.do(call{method: get, path: "/zones/alg.example/dnssec", session: admin}).want(200, "")
		enabled := x.do(call{
			method: post, path: "/zones/alg.example/dnssec/enable", session: admin,
			ifMatch: st.text("version"), body: object{"algorithm": 15, "denial": "nsec3"},
		}).want(200, "")
		keys, _ := enabled.body["keys"].([]any)
		algVal, _ := objectOf(keys[0])["algorithm"].(float64)
		if len(keys) != 1 || int(algVal) != 15 {
			t.Fatalf("expected algorithm 15 key, got %s", enabled.raw)
		}

		// Wait ZoneTTL (5m) -> publish_ds with SHA-256 (2) and SHA-384 (4) DS records.
		pass(5*time.Minute + 10*time.Second)
		pub := x.do(call{method: get, path: "/zones/alg.example/dnssec", session: admin}).want(200, "")
		dsList, _ := pub.body["ds"].([]any)
		if len(dsList) != 2 {
			t.Fatalf("expected 2 DS records, got %d (%s)", len(dsList), pub.raw)
		}
		dt0, _ := objectOf(dsList[0])["digest_type"].(float64)
		dt1, _ := objectOf(dsList[1])["digest_type"].(float64)
		if int(dt0) != 2 || int(dt1) != 4 {
			t.Fatalf("unexpected DS digest types: %s", pub.raw)
		}
		confirmed := x.do(call{
			method: post, path: "/zones/alg.example/dnssec/confirm-ds", session: admin,
			ifMatch: pub.text("version"), body: object{},
		}).want(200, "")

		// Start conservative Algorithm Rollover from Ed25519 (15) to Ed448 (16).
		rolling := x.do(call{
			method: post, path: "/zones/alg.example/dnssec/roll-key", session: admin,
			ifMatch: confirmed.text("version"), body: object{"algorithm": 16},
		}).want(200, "")
		if rolling.text("next_step") != "wait_alg_sig" {
			t.Fatalf("expected wait_alg_sig, got %s", rolling.raw)
		}
		// Step 1 -> Step 2 (wait_zone_ttl) -> Step 3 (replace_ds)
		pass(6*time.Minute + 15*time.Second)
		step2 := x.do(call{method: get, path: "/zones/alg.example/dnssec", session: admin}).want(200, "")
		if step2.text("next_step") != "wait_zone_ttl" {
			t.Fatalf("expected wait_zone_ttl, got %s", step2.raw)
		}
		pass(6*time.Minute + 15*time.Second)
		step3 := x.do(call{method: get, path: "/zones/alg.example/dnssec", session: admin}).want(200, "")
		if step3.text("next_step") != "replace_ds" {
			t.Fatalf("expected replace_ds, got %s", step3.raw)
		}
		step4 := x.do(call{
			method: post, path: "/zones/alg.example/dnssec/confirm-ds", session: admin,
			ifMatch: step3.text("version"), body: object{"ds_ttl": 60},
		}).want(200, "")
		if step4.text("next_step") != "wait_ds_ttl" {
			t.Fatalf("expected wait_ds_ttl, got %s", step4.raw)
		}
		pass(2*time.Minute + 15*time.Second)
		retire := x.do(call{method: get, path: "/zones/alg.example/dnssec", session: admin}).want(200, "")
		if retire.text("next_step") != "wait_alg_retire" {
			t.Fatalf("expected wait_alg_retire, got %s", retire.raw)
		}
		pass(6*time.Minute + 15*time.Second)
		done := x.do(call{method: get, path: "/zones/alg.example/dnssec", session: admin}).want(200, "")
		doneKeys, _ := done.body["keys"].([]any)
		if done.text("state") != "active" || len(doneKeys) != 1 {
			t.Fatalf("expected active with 1 alg-16 key, got %s", done.raw)
		}
	})
}

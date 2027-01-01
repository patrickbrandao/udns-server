package api

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// records are sets of every type of docs/dns.md, as the API answers them: in this form they come back unchanged.
var records = map[string][]string{
	"SOA": {`ns1.example.net. first\.last.example.net. 0 7200 600 3600000 60`}, "NS": {"ns1.example.net.", "ns2.example.net."},
	"A": {"192.0.2.1", "192.0.2.2"}, "AAAA": {"2001:db8::1"},
	"CAA": {`0 issue "ca.example.net"`, `128 iodef "mailto:security@example.com"`}, "CNAME": {"www.example.net."},
	"DS":    {"60485 13 2 " + strings.Repeat("d4", 32)},
	"HTTPS": {`1 . alpn="h2,h3" ipv4hint=192.0.2.1`}, "SVCB": {`1 host.example.net. mandatory=port port=8443 key65280="\001a"`},
	"MX": {"10 mail.example.net.", "20 mail.example.net."}, "PTR": {"host.example.net."}, "SRV": {"0 5 5060 sip.example.net."},
	"SSHFP": {"4 2 " + strings.Repeat("9a", 32)}, "TLSA": {"3 1 1 " + strings.Repeat("0b", 32)},
	"TXT": {`"v=spf1 mx -all"`, `"a \"quoted\" \\ one; \195\169" "second part"`, `"` + strings.Repeat("k", 255) + `" "` + strings.Repeat("k", 40) + `"`},
	// F8 active RFC types and generic RFC 3597 TYPEnnn (D-0054).
	"DNAME": {"target.example.net."}, "NAPTR": {`100 10 "u" "E2U+sip" "!^.*$!sip:info@example.net!" .`},
	"URI": {`10 1 "https://example.net/path"`}, "HINFO": {`"RFC8482" ""`},
	"LOC":    {"42 21 54.000 N 71 6 18.000 W -24.00m 30.00m 10000.00m 10.00m"},
	"ZONEMD": {"2026122301 1 1 " + strings.Repeat("ef", 48)},
	"EUI48":  {"00-00-5e-00-53-2a"}, "TYPE65280": {`\# 3 010203`},
}

func version(a *answer) string { return strings.Trim(a.header.Get("ETag"), `"`) }

func texts(v any) (out []string) {
	list, _ := v.([]any)
	for _, text := range list {
		out = append(out, fmt.Sprint(text))
	}
	return out
}

// Criterion of the task: every type goes in and comes back the same, and so it does again, and in a batch.
func TestEveryType(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	for typStr := range records {
		typ, err := dns.ParseType(typStr)
		if err != nil || !typ.Editable() {
			t.Errorf("%s must be parseable and editable: err=%v editable=%v", typStr, err, typ.Editable())
		}
	}
	for _, blocked := range []dns.Type{dns.TypeOPT, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY, dns.TypeNSEC3, dns.TypeNSEC3PARAM, dns.TypeSPF, dns.TypeMD, 65535} {
		if blocked.Editable() {
			t.Errorf("%s must not be editable (D-0054)", blocked)
		}
	}
	changes := []any{}
	for typ, want := range records {
		name, path := "set-"+strings.ToLower(typ), "/zones/example.com/rrsets/"
		c := call{method: put, session: admin, header: http.Header{"If-None-Match": {"*"}}, body: object{"ttl": 300, "records": want}}
		if typ == "SOA" || typ == "NS" {
			name = "@"
			c.header, c.ifMatch = nil, version(x.do(call{method: get, path: path + "@/" + typ, session: admin}).want(200, ""))
		}
		c.path = path + name + "/" + typ
		var tag string
		for range 2 {
			done := x.do(c).want(200, "")
			got := x.do(call{method: get, path: c.path, session: admin}).want(200, "")
			list := texts(got.body["records"])
			if typ == "SOA" { // the serial is of the server
				fields := strings.Fields(list[0])
				if fields[2] == "0" {
					t.Errorf("SOA without serial: %v", list)
				}
				fields[2] = "0"
				list[0] = strings.Join(fields, " ")
			}
			slices.Sort(list)
			sorted := slices.Sorted(slices.Values(want))
			if !slices.Equal(list, sorted) || got.body["ttl"] != 300.0 || got.body["active"] != true || got.body["editable"] != true || got.text("name") != name ||
				got.text("type") != typ || got.text("updated_by") != "admin" || version(done) != version(got) || done.text("batch") != version(got) {
				t.Errorf("%s:\n got %s\nwant %q", typ, got.raw, sorted)
			}
			// What was read goes back as it is.
			tag = version(got)
			c.header, c.ifMatch, c.body = nil, tag, object{"ttl": got.body["ttl"], "records": got.body["records"]}
		}
		changes = append(changes, object{"op": "put", "name": name, "type": typ, "ttl": 300, "records": want, "version": tag})
	}
	done := x.do(call{method: post, path: "/zones/example.com/batches", session: admin, body: object{"changes": changes}}).want(200, "")
	for i, v := range arrayOf(done.body["changes"]) {
		change := objectOf(v)
		if change["type"] != objectOf(changes[i])["type"] || change["action"] != "changed" ||
			fmt.Sprint(change["before"]) != fmt.Sprint(change["after"]) {
			t.Errorf("in a batch: %v", change)
		}
	}
	// Names relative to the zone, the default TTL, and any case.
	x.do(call{method: put, path: "/zones/example.com/rrsets/MAIL/MX", session: admin, header: http.Header{"If-None-Match": {"*"}},
		body: object{"records": []string{"10 www", "20 @"}}}).want(200, "")
	got := x.do(call{method: get, path: "/zones/example.com/rrsets/mail/MX", session: admin}).want(200, "")
	if fmt.Sprintf("%v %v %v", got.body["records"], got.body["ttl"], got.body["name"]) != "[10 www.example.com. 20 example.com.] 3600 mail" {
		t.Errorf("relative names: %s", got.raw)
	}
}

// Criterion of the task: of two edits of the same set at the same time, one writes and the other gets 412 with what the
// first one wrote.
func TestSimultaneousEdits(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	path := "/zones/example.com/rrsets/www/A"
	for round := range 10 {
		for _, c := range []call{
			{method: put, path: path, header: http.Header{"If-None-Match": {"*"}}},
			{method: put, path: path},
			{method: del, path: path},
		} {
			c.session = admin
			if c.header == nil {
				c.ifMatch = version(x.do(call{method: get, path: path, session: admin}).want(200, ""))
			}
			var requests [2]*http.Request
			var answers [2]object
			var codes [2]int
			var wait sync.WaitGroup
			x.clock = x.clock.Add(time.Second)
			for i := range requests {
				if c.method == put {
					c.body = object{"records": []string{fmt.Sprintf("192.0.2.%d", 10*round+i+1)}}
				}
				requests[i] = c.request(t)
			}
			for i := range requests {
				wait.Go(func() { codes[i], answers[i] = x.serveRaw(requests[i]) })
			}
			wait.Wait()
			won := slices.IndexFunc(codes[:], func(code int) bool { return code < 300 })
			if won < 0 || codes[1-won] < 300 {
				t.Fatalf("%s: %v %v", c.method, codes, answers)
			}
			if c.method == del {
				if codes[1-won] != 404 {
					t.Errorf("deleted twice: %v", codes)
				}
				continue
			}
			current := objectOf(answers[1-won]["current"])
			want := fmt.Sprintf("[192.0.2.%d]", 10*round+won+1)
			if codes[1-won] != 412 || answers[1-won]["code"] != "version_conflict" || fmt.Sprint(current["records"]) != want || current["version"] != answers[won]["batch"] {
				t.Errorf("%s: %v, want %s in %v", c.method, codes, want, answers[1-won])
			}
		}
	}
}

func TestRRsetRefused(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	x.put("example.com", "www", "A", "192.0.2.1")
	x.put("example.com", "mail", "A", "192.0.2.1")
	x.put("example.com", "@", "MX", "10 mail")
	for _, c := range []struct {
		path string
		body object
		code string
		want string
	}{
		{"www/AAAA", object{"records": []string{"192.0.2.1"}}, "invalid_request", "records: Record 1: AAAA address: must be an IPv6 address, such as 2001:db8::1."},
		{"www/AAAA", object{"records": []string{"2001:db8::1", "2001:DB8::1"}}, "invalid_request", "records: Record 2: the same as record 1."},
		{"www/AAAA", object{"records": []string{}}, "invalid_request", "records: Must be a list of 1 to 2500 items."},
		{"www/AAAA", object{"records": []any{"2001:db8::1", 1}}, "invalid_request", "records[1]: Must be a text."},
		{"www/AAAA", object{"records": []string{"2001:db8::1"}, "ttl": 2147483648}, "invalid_request", "ttl: Must be a whole number from 0 to 2147483647."},
		{"www/AAAA", object{"records": []string{"2001:db8::1"}, "ttl": -1}, "invalid_request", "ttl: Must be a whole number from 0 to 2147483647."},
		{"www/AAAA", object{"records": []string{"2001:db8::1"}, "ttl": 1.5}, "invalid_request", "ttl: Must be a whole number from 0 to 2147483647."},
		{"www/AAAA", object{"records": []string{"2001:db8::1"}, "ttl": "300"}, "invalid_request", "ttl: Must be a whole number from 0 to 2147483647."},
		{"www/AAAA", object{"records": []string{"2001:db8::1"}, "ttl": nil}, "invalid_request", "ttl: Must be a whole number from 0 to 2147483647."},
		{"www/AAAA", object{"records": []string{"2001:db8::1"}, "name": "x"}, "invalid_request", "<nil>: There is a field that does not exist. This request has: auto_certificate, auto_hints, certificate_extra_sans, certificate_key_id, certificate_profile, comment, disabled, expires_at, override_groups, records, sync_ptr, ttl, weights."},
		{"www/NOTHING", object{"records": []string{"x"}}, "invalid_request", "type: Unknown record type; a type without a name is written as TYPE and its number."},
		{"www/aaaa", object{"records": []string{"x"}}, "invalid_request", "type: Must be in capital letters, such as AAAA."},
		{"www/ANY", object{"records": []string{"x"}}, "invalid_request", "type: Records of this type cannot be created."},
		{"www/DNSKEY", object{"records": []string{"x"}}, "invalid_request", "type: Records of this type cannot be created."},
		{"a..b/A", object{"records": []string{"192.0.2.1"}}, "invalid_request", "name: The name has an empty part (two dots in a row, or a dot at the start)."},
		{"www.example.com./A", object{"records": []string{"192.0.2.1"}}, "invalid_request", "name: Must be relative to the zone, without the final dot. @ is the zone itself."},
		{"www/CNAME", object{"records": []string{"a.example."}}, "invalid_zone", "type: A name with a CNAME record cannot have records of other types."},
		{"@/CNAME", object{"records": []string{"a.example."}}, "invalid_zone", "type: The name of the zone cannot be an alias (CNAME)."},
		{"www/SOA", object{"records": []string{"a. b. 1 2 3 4 5"}}, "invalid_zone", "type: Only the name of the zone has a SOA record."},
		{"www/TXT", object{"records": slices.Repeat([]string{strings.Repeat(`"`+strings.Repeat("a", 255)+`" `, 60)}, 3)}, "invalid_request",
			"records: The set of records is longer than 32 KB."},
	} {
		got := x.do(call{method: put, path: "/zones/example.com/rrsets/" + c.path, session: admin, header: http.Header{"If-None-Match": {"*"}}, body: c.body}).want(422, c.code)
		if got.field() != c.want {
			t.Errorf("%s %.80v: got %s, want %s", c.path, c.body, got.field(), c.want)
		}
	}
	// What the zone needs does not go away.
	for _, typ := range []string{"SOA", "NS"} {
		c := call{path: "/zones/example.com/rrsets/@/" + typ, session: admin, method: get}
		c.ifMatch, c.method = version(x.do(c)), del
		if got := x.do(c).want(422, "invalid_zone"); got.field() != "<nil>: A zone needs a SOA and at least one NS at its top." {
			t.Errorf("%s: %s", typ, got.field())
		}
	}
	// What is wrong may be of another set.
	alias := object{"op": "put", "name": "mail", "type": "CNAME", "records": []string{"www"}, "version": nil}
	old := object{"op": "delete", "name": "mail", "type": "A", "version": x.put("example.com", "mail", "A", "192.0.2.1").String()}
	before := x.zone("example.com").Newest
	got := x.do(call{method: post, path: "/zones/example.com/batches", session: admin, body: object{"changes": []any{alias, old}}}).want(422, "invalid_zone")
	if got.field() != "name[0]: In the MX records of example.com: exchange mail.example.com: the name is an alias (CNAME) in this zone; use the name that the alias leads to." {
		t.Errorf("an MX that leads to an alias: %s", got.raw)
	}
	for _, path := range []string{"nothing/A", "www/TXT", "www/NOTHING", "a..b/A", "www.example.com./A", "www/ANY", "www/a"} {
		x.do(call{method: get, path: "/zones/example.com/rrsets/" + path, session: admin}).want(404, "not_found")
		x.do(call{method: del, path: "/zones/example.com/rrsets/" + path, session: admin, ifMatch: "a"}).want(404, "not_found")
	}
	if now := x.zone("example.com").Newest; now != before {
		t.Errorf("the zone changed: %s, and was %s", now, before)
	}
	// A set that is not there, with a version, and a version of something else.
	if got := x.do(call{method: put, path: "/zones/example.com/rrsets/new/A", session: admin, ifMatch: before.String(),
		body: object{"records": []string{"192.0.2.1"}}}).want(412, "version_conflict"); got.body["current"] != nil {
		t.Errorf("current: %s", got.raw)
	}
	x.do(call{method: put, path: "/zones/example.com/rrsets/www/A", session: admin, ifMatch: "other-thing", body: object{"records": []string{"192.0.2.1"}}}).want(412, "version_conflict")
}

// inactiveSets leaves in example.com the sets that other servers may: an alias that took the place of an address, and a
// set of a type that this version does not accept.
func inactiveSets(x *tester) {
	x.t.Helper()
	zone := mustName("example.com")
	created := store.Creations{Zone: x.zone("example.com").Version}
	change := func(name string, typ dns.Type, data ...string) store.Change {
		raw := &store.RawRRset{TTL: 4294967295} // more than a TTL has
		if typ == dns.TypeCNAME {
			raw.TTL = 300
		}
		for _, d := range data {
			raw.Data = append(raw.Data, []byte(d))
		}
		return store.Change{Key: store.RRsetKey(zone, must[dns.Name](x.t)(dns.ParseRelativeName(name, zone)), typ), Op: store.OpPut, Value: store.Value{Raw: raw},
			Created: created}
	}
	now := time.Now().Add(time.Second).Truncate(time.Millisecond)
	must[store.Result](x.t)(x.store.Apply(x.t.Context(), store.Batch{BatchInfo: store.BatchInfo{Origin: 7, Seq: 1, Author: "far", Source: store.SourceDNSUpdate,
		Version: store.Version{Time: uint64(now.UnixMilli()), Server: 7}, Time: now.UTC()},
		Changes: []store.Change{change("www", dns.TypeCNAME, "\x03web\x00"), change("odd", dns.TypeA, "xyz"), change("empty", 731), change("other", 731, "a")}}))
}

func TestInactiveSets(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	x.put("example.com", "www", "A", "192.0.2.1")
	x.put("example.com", "www", "TXT", "x")
	inactiveSets(x)
	show := func(query string) string {
		var out []string
		for _, i := range x.do(call{method: get, path: "/zones/example.com/rrsets" + query, session: admin}).want(200, "").items() {
			out = append(out, fmt.Sprintln(i["name"], i["type"], i["ttl"], i["records"], i["active"], i["editable"], i["inactive_reason"], i["superseded_by"], i["supersedes"], i["updated_by"]))
		}
		return strings.Join(out, "")
	}
	const inactive = `empty TYPE731 2.147483647e+09 [\# 0] false true not_accepted [] [] far
odd A 2.147483647e+09 [\# 3 78797a] false true not_accepted [] [] far
other TYPE731 2.147483647e+09 [\# 1 61] false true not_accepted [] [] far
www A 300 [192.0.2.1] false true superseded [CNAME] [] local operator
www TXT 300 ["x"] false true superseded [CNAME] [] local operator
`
	if got := show("?active=false"); got != strings.ReplaceAll(inactive, "local operator", x.Auth.Operator().Edit().Author) {
		t.Errorf("inactive sets:\n%s", got)
	}
	if got := show("?name=WWW&active=true"); got != "www CNAME 300 [web.] true true <nil> [] [A TXT] far\n" {
		t.Errorf("the set that won: %s", got)
	}
	if got := x.do(call{method: get, path: "/zones/example.com", session: admin}).want(200, ""); got.body["rrset_count"] != 8.0 || got.body["inactive_rrset_count"] != 5.0 {
		t.Errorf("zone: %s", got.raw)
	}
	// Any of them may be deleted, and what had lost comes back.
	for _, set := range []string{"www/CNAME", "odd/A", "empty/TYPE731"} {
		path := "/zones/example.com/rrsets/" + set
		x.do(call{method: del, path: path, session: admin, ifMatch: version(x.do(call{method: get, path: path, session: admin}).want(200, ""))}).want(204, "")
	}
	if got := show("?name=www&active=false"); got != "" {
		t.Errorf("after the alias was deleted: %s", got)
	}
}

// A set that changes while a page is made, after it was found and before it is read, is not in a list that it has no place in
// any more.
func TestActiveMeanwhile(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	x.put("example.com", "www", "A", "192.0.2.1")
	x.put("example.com", "www", "TXT", "x")
	inactiveSets(x)
	list := func(query string) string {
		var out []string
		for _, i := range x.do(call{method: get, path: "/zones/example.com/rrsets?name=www&active=" + query, session: admin}).want(200, "").items() {
			out = append(out, fmt.Sprint(i["type"], " ", i["active"]))
		}
		return strings.Join(out, ", ")
	}
	if got := list("false"); got != "A false, TXT false" {
		t.Errorf("before: %s", got)
	}
	x.store.onDetails = func() { x.put("example.com", "www", "CNAME") } // without its alias, the name has its addresses again
	if got := list("false"); got != "" {
		t.Errorf("sets that became active in the list of the inactive ones: %s", got)
	}
	if got := list("true"); got != "A true, TXT true" {
		t.Errorf("after: %s", got)
	}
}

// The list of sets has all of them once, in the canonical order, whatever the size of the pages.
func TestListOfSets(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	for i := range 12 {
		x.put("example.com", fmt.Sprintf("n%d.Sub", i), "A", "192.0.2.1")
		x.put("example.com", fmt.Sprintf("n%d.sub", i), "TXT", `"a"`)
	}
	x.put("example.com", `odd\.\@\000name`, "TXT", "x")
	inactiveSets(x)
	items := must[[]store.Item](t)(x.store.Items(t.Context(), store.Query{Kind: store.KindRRset, Zone: new(mustName("example.com"))}))
	list := func(query string) (out []string, pages int) {
		for next := ""; ; pages++ {
			got := x.do(call{method: get, path: "/zones/example.com/rrsets?" + query + next, session: admin}).want(200, "")
			for _, i := range got.items() {
				out = append(out, fmt.Sprint(i["name"], "/", i["type"]))
			}
			if got.body["next_cursor"] == nil {
				return out, pages + 1
			}
			next = got.after(next)
		}
	}
	for query, keep := range map[string]func(name, typ string, active bool) bool{
		"":                       func(string, string, bool) bool { return true },
		"type=TXT":               func(_, typ string, _ bool) bool { return typ == "TXT" },
		"name=N3.sub":            func(name, _ string, _ bool) bool { return name == "n3.sub" },
		"name=n3.sub&type=A":     func(name, typ string, _ bool) bool { return name == "n3.sub" && typ == "A" },
		"name=nothing":           func(string, string, bool) bool { return false },
		"name=%40":               func(name, _ string, _ bool) bool { return name == "@" },
		"search=SUB":             func(name, _ string, _ bool) bool { return strings.Contains(name, "sub") },
		"search=example":         func(string, string, bool) bool { return false }, // the name of the zone is not in it
		"search=1&type=A":        func(name, typ string, _ bool) bool { return strings.Contains(name, "1") && typ == "A" },
		"active=true&search=odd": func(name, _ string, active bool) bool { return active && strings.Contains(name, "odd") },
		"active=false":           func(_, _ string, active bool) bool { return !active },
	} {
		var want []string
		for _, item := range items {
			if name, typ := relativeText(item.Key.Name, item.Key.Zone), item.Key.Type.String(); keep(name, typ, item.Active) {
				want = append(want, name+"/"+typ)
			}
		}
		for _, limit := range []int{1, 3, 1000} {
			got, pages := list(fmt.Sprintf("limit=%d&%s", limit, query))
			if !slices.Equal(got, want) || pages != max(1, (len(want)+limit-1)/limit) {
				t.Errorf("%q, by %d: %d pages, %v; want %v", query, limit, pages, got, want)
			}
		}
	}
	// A cursor goes on after a set that was deleted meanwhile, and is only of its list.
	first := x.do(call{method: get, path: "/zones/example.com/rrsets?limit=7", session: admin}).want(200, "")
	last := first.items()[6]
	x.put("example.com", fmt.Sprint(last["name"]), fmt.Sprint(last["type"]))
	next := x.do(call{method: get, path: "/zones/example.com/rrsets?limit=1&cursor=" + first.text("next_cursor"), session: admin}).want(200, "")
	if got := next.items()[0]; fmt.Sprint(got["name"], got["type"]) != relativeText(items[7].Key.Name, items[7].Key.Zone)+items[7].Key.Type.String() {
		t.Errorf("after a deleted set: %v", got)
	}
	x.do(call{method: get, path: "/zones/example.com/rrsets?type=A&cursor=" + first.text("next_cursor"), session: admin}).want(400, "invalid_cursor")
	x.do(call{method: get, path: "/zones/example.com/history?cursor=" + first.text("next_cursor"), session: admin}).want(400, "invalid_cursor")

	// Large sets end the page before its limit, and none is lost.
	for i := range 45 {
		x.put("example.com", fmt.Sprintf("big%02d", i), "TXT", `"a"`+strings.Repeat(` "`+strings.Repeat("x", 255)+`"`, 120))
	}
	if got, pages := list("limit=1000&search=big"); len(got) != 45 || pages != 2 || !slices.IsSorted(got) {
		t.Errorf("large sets: %d in %d pages", len(got), pages)
	}
}

// A token for ACME challenges sees and changes only its records, and learns nothing of the others.
func TestACMEToken(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	_, token := x.addToken(admin, auth.NewToken{Name: "acme", Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true, ACMEName: mustName("a.example.com")}})
	old := x.put("example.com", "_acme-challenge.b", "TXT", "other").String()
	x.put("example.com", "www", "A", "192.0.2.1")
	x.put("example.com", "@", "MX", "10 nowhere") // a warning of the zone
	acme := func(method, path, ifMatch string, body any) *answer {
		c := call{method: method, path: "/zones/example.com" + path, token: token, ifMatch: ifMatch, body: body}
		if method == put && ifMatch == "" {
			c.header = http.Header{"If-None-Match": {"*"}}
		}
		return x.do(c)
	}
	value := object{"records": []string{"x"}}
	made := acme(put, "/rrsets/_acme-challenge.a/TXT", "", value).want(200, "")
	if len(arrayOf(made.body["warnings"])) != 0 {
		t.Errorf("warnings of other sets: %s", made.raw)
	}
	if got := acme(get, "/rrsets", "", nil).want(200, ""); got.names("name") != "_acme-challenge.a" {
		t.Errorf("list: %s", got.raw)
	}
	for _, path := range []string{"/rrsets/www/A", "/rrsets/nothing/A", "/rrsets/_acme-challenge.b/TXT", "/rrsets/_acme-challenge.a/A", "/rrsets/@/TXT"} {
		acme(get, path, "", nil).want(403, "credential_not_accepted")
		acme(del, path, old, nil).want(403, "credential_not_accepted")
		acme(put, path, old, value).want(403, "credential_not_accepted")
		acme(put, path, "", object{"records": 1}).want(403, "credential_not_accepted")
	}
	// One set out of its reach refuses the whole batch, before anything is compared or validated (403, not 422).
	for _, query := range []string{"", "?dry_run=true"} {
		acme(post, "/batches"+query, "", object{"changes": []any{object{"op": "put", "name": "_acme-challenge.x.a", "type": "TXT", "records": []string{"x"}, "version": nil},
			object{"op": "delete", "name": "www", "type": "A", "version": old}}}).want(403, "credential_not_accepted")
		// Out-of-scope target with invalid records/ttl/version must return 403 credential_not_accepted, never 422.
		acme(post, "/batches"+query, "", object{"changes": []any{
			object{"op": "put", "name": "www", "type": "A", "ttl": -1, "records": 1},
		}}).want(403, "credential_not_accepted")
		// Out-of-scope _acme-challenge subdomain with invalid records/version also returns 403.
		acme(post, "/batches"+query, "", object{"changes": []any{
			object{"op": "put", "name": "_acme-challenge.b", "type": "TXT", "records": []string{}},
		}}).want(403, "credential_not_accepted")
		// Mixed batch where an in-scope item has invalid payload and another item is out-of-scope returns 403.
		acme(post, "/batches"+query, "", object{"changes": []any{
			object{"op": "put", "name": "_acme-challenge.x.a", "type": "TXT", "records": []string{}, "version": nil},
			object{"op": "delete", "name": "www", "type": "A", "version": nil},
		}}).want(403, "credential_not_accepted")
	}
	// In-scope target with invalid payload still returns 422 invalid_request.
	acme(post, "/batches", "", object{"changes": []any{
		object{"op": "put", "name": "_acme-challenge.x.a", "type": "TXT", "records": []string{}, "version": nil},
	}}).want(422, "invalid_request")
	acme(get, "/rrsets/_acme-challenge.x.a/TXT", "", nil).want(404, "not_found")
	acme(del, "/rrsets/_acme-challenge.a/TXT", version(made), nil).want(204, "")

	// What fails after the change is written cannot say that nothing was done.
	x.put("example.com", "a", "NS", "ns1.example.net.")
	if made = acme(put, "/rrsets/_acme-challenge.a/TXT", "", value).want(200, ""); len(arrayOf(made.body["warnings"])) != 1 {
		t.Errorf("warnings of a set below a delegation: %s", made.raw)
	}
	x.store.afterCommit = func() {
		for _, item := range arrayOf(x.do(call{path: "/tokens", method: get, session: admin}).want(200, "").body["items"]) {
			id, version := fmt.Sprint(objectOf(item)["id"]), fmt.Sprint(objectOf(item)["version"])
			x.do(call{path: "/tokens/" + id, method: del, session: admin, ifMatch: version}).want(204, "")
		}
	}
	if made = acme(put, "/rrsets/_acme-challenge.b.a/TXT", "", value).want(200, ""); len(arrayOf(made.body["warnings"])) != 0 {
		t.Errorf("warnings that could not be checked: %s", made.raw)
	}
	acme(get, "/rrsets", "", nil).want(401, "invalid_token")
}

// The change of a challenge may make another set wrong. Who does not see that set is not told which one it is.
func TestProblemOfAHiddenSet(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	_, token := x.addToken(admin, auth.NewToken{Name: "acme", Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true}})
	// Without the challenges, the names that these two lead to are of the alias of the whole zone.
	direct := x.put("example.com", "_acme-challenge.a", "TXT", "x").String()
	below := x.put("example.com", "_acme-challenge.b", "TXT", "x").String()
	x.put("example.com", "hidden-one", "MX", "10 _acme-challenge.a")
	x.put("example.com", "hidden-two", "MX", "10 b")
	x.put("example.com", "*", "CNAME", "elsewhere.example.net.")
	// And a deletion that brings back an alias that had lost its name.
	newest := x.put("example.com", "_acme-challenge.c", "TXT", "x")
	revived := newest.String()
	before := store.Version{Time: newest.Time - 1, Server: 7}
	must[store.Result](t)(x.store.Apply(t.Context(), store.Batch{BatchInfo: store.BatchInfo{Origin: 7, Seq: 1, Author: "far", Source: store.SourceDNSUpdate,
		Version: before, Time: instantOf(before)}, Changes: []store.Change{{Key: store.RRsetKey(mustName("example.com"), mustName("_acme-challenge.c.example.com"), dns.TypeCNAME),
		Op: store.OpPut, Value: store.Value{Raw: &store.RawRRset{TTL: 300, Data: [][]byte{[]byte("\x03web\x00")}}},
		Created: store.Creations{Zone: x.zone("example.com").Version}}}}))
	x.put("example.com", "hidden-three", "MX", "10 _acme-challenge.c")

	const hidden = "The change would make wrong another set of the zone, which this token does not see."
	for _, c := range []struct{ name, version, shown string }{
		{"_acme-challenge.a", direct, "name: In the MX records of hidden-one.example.com: exchange _acme-challenge.a.example.com: "},
		{"_acme-challenge.b", below, "<nil>: Exchange b.example.com: "},
		{"_acme-challenge.c", revived, "name: The deletion would bring back the inactive CNAME records"},
	} {
		path := "/zones/example.com/rrsets/" + c.name + "/TXT"
		if got := x.do(call{method: del, path: path, session: admin, ifMatch: c.version}).want(422, "invalid_zone"); !strings.HasPrefix(got.field(), c.shown) ||
			!strings.Contains(string(got.raw), "hidden-") {
			t.Errorf("%s, for an administrator: %s", c.name, got.raw)
		}
		change := object{"changes": []any{object{"op": "delete", "name": c.name, "type": "TXT", "version": c.version}}}
		for _, r := range []call{
			{method: del, path: path, ifMatch: c.version}, {method: post, path: "/zones/example.com/batches", body: change},
			{method: post, path: "/zones/example.com/batches?dry_run=true", body: change},
		} {
			r.token = token
			got := x.do(r)
			list := "errors"
			if got.status == 200 {
				list = "problems"
			} else {
				got.want(422, "invalid_zone")
			}
			found := arrayOf(got.body[list])
			if len(found) != 1 || objectOf(found[0])["detail"] != hidden || strings.Contains(string(got.raw), "hidden-") || strings.Contains(string(got.raw), "MX") {
				t.Errorf("%s %s, for the token: %s", r.method, r.path, got.raw)
			}
		}
	}
	// Why the challenge itself cannot be written is said: its name is an alias.
	x.put("example.com", "_acme-challenge.d", "CNAME", "d.acme.example.net.")
	got := x.do(call{method: put, path: "/zones/example.com/rrsets/_acme-challenge.d/TXT", token: token, header: http.Header{"If-None-Match": {"*"}},
		body: object{"ttl": 60, "records": []string{"x"}}}).want(422, "invalid_zone")
	if !strings.Contains(string(got.raw), "with a CNAME record") {
		t.Errorf("a challenge that is an alias: %s", got.raw)
	}
}

func TestBatch(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	a := x.put("example.com", "a", "A", "192.0.2.1").String()
	b := x.put("example.com", "b", "A", "192.0.2.1").String()
	change := func(name, value, version string) object {
		c := object{"op": "put", "name": name, "type": "A", "ttl": 60, "records": []string{value}, "version": nil}
		if version != "" {
			c["version"] = version
		}
		return c
	}
	batch := func(query string, changes ...any) *answer {
		return x.do(call{method: post, path: "/zones/example.com/batches" + query, session: admin, body: object{"changes": changes}})
	}
	before := x.zone("example.com").Newest

	// Conflicts: all of them, and nothing written.
	x.put("example.com", "b", "A", "192.0.2.2")
	got := batch("", change("a", "192.0.2.9", a), change("b", "192.0.2.9", b), change("new", "192.0.2.9", a), object{"op": "delete", "name": "a", "type": "TXT", "version": a}).want(412, "version_conflict")
	var text []string
	for _, v := range arrayOf(got.body["conflicts"]) {
		c := objectOf(v)
		current := objectOf(c["current"])
		text = append(text, fmt.Sprintf("%v %v %v %v", c["index"], c["name"], c["type"], current["records"]))
	}
	if fmt.Sprint(text) != "[1 b A [192.0.2.2] 2 new A <nil> 3 a TXT <nil>]" {
		t.Errorf("conflicts: %v", text)
	}
	b = x.store.mustVersion(t, "b.example.com")

	// What is wrong, by change.
	for _, c := range []struct {
		change any
		code   string
		want   string
	}{
		{object{"op": "replace", "name": "x", "type": "A", "version": nil}, "invalid_request", "op[1]: Must be one of: put, delete."},
		{object{"name": "x", "type": "A", "version": nil}, "invalid_request", "op[1]: Is missing."},
		{object{"op": "put", "name": "x", "type": "A", "records": []string{"192.0.2.1"}}, "invalid_request", "version[1]: Is missing."},
		{object{"op": "put", "name": "x", "type": "A", "records": []string{"192.0.2.1"}, "version": "a b"}, "invalid_request", "version[1]: Must be a version, as it was read."},
		{object{"op": "delete", "name": "x", "type": "A", "version": nil}, "invalid_request", "version[1]: Must be a text."},
		{object{"op": "delete", "name": "x", "type": "A", "version": a, "records": []string{"192.0.2.1"}}, "invalid_request",
			"<nil>[1]: There is a field that does not exist. This item has: name, op, sync_ptr, type, version."},
		{object{"op": "put", "name": "x.", "type": "A", "records": []string{"192.0.2.1"}, "version": nil}, "invalid_request",
			"name[1]: Must be relative to the zone, without the final dot. @ is the zone itself."},
		{object{"op": "put", "name": "x", "type": "Z", "records": []string{"192.0.2.1"}, "version": nil}, "invalid_request", "type[1]: Unknown record type; a type without a name is written as TYPE and its number."},
		{change("x", "x", ""), "invalid_request", "records[1]: Record 1: A address: must be an IPv4 address, such as 192.0.2.1."},
		{change("a", "192.0.2.9", a), "invalid_request", "<nil>[1]: The same item is twice in the batch."},
		{1, "invalid_request", "changes: Must be a list of 1 to 1000 objects."},
	} {
		for _, query := range []string{"", "?dry_run=true", "?dry_run=false"} {
			if got := batch(query, change("a", "192.0.2.9", a), c.change).want(422, c.code); got.field() != c.want {
				t.Errorf("%v%s: got %s, want %s", c.change, query, got.field(), c.want)
			}
		}
	}
	alias := object{"op": "put", "name": "a", "type": "CNAME", "records": []string{"b"}, "version": nil}
	if got := batch("", change("b", "192.0.2.9", b), alias).want(422, "invalid_zone"); got.field() != "type[1]: A name with a CNAME record cannot have records of other types." {
		t.Errorf("an alias with an address: %s", got.raw)
	}

	// The same, only to see: the answer has it as a problem, and what would change.
	newest := x.zone("example.com").Newest
	dry := batch("?dry_run=true", change("b", "192.0.2.9", b), alias).want(200, "")
	problem := objectOf(arrayOf(dry.body["problems"])[0])
	if dry.body["batch"] != nil || len(arrayOf(dry.body["changes"])) != 2 || problem["index"] != 1.0 || problem["name"] != "a" || problem["type"] != "CNAME" ||
		dry.text("content_version") != newest.String() {
		t.Errorf("dry run: %s", dry.raw)
	}
	dry = batch("?dry_run=true", change("b", "192.0.2.9", b), object{"op": "put", "name": "t", "type": "TXT", "records": []string{"v=spf1 mx -all", `"a b" c`, `\# 4 03616263`}, "version": nil},
		object{"op": "put", "name": "@", "type": "MX", "records": []string{"10 nowhere"}, "version": nil}).want(200, "")
	warnings := arrayOf(dry.body["warnings"])
	first := objectOf(warnings[0])
	if len(arrayOf(dry.body["problems"])) != 0 || len(warnings) != 2 || first["index"] != 1.0 || first["field"] != "records" || first["name"] != "t" ||
		!strings.Contains(fmt.Sprint(first["detail"]), "several strings") {
		t.Errorf("warnings: %s", dry.raw)
	}
	if detail := objectOf(warnings[1])["detail"]; detail != "Exchange nowhere.example.com: the name has no address (A or AAAA) in this zone." {
		t.Errorf("warning of the zone: %v", detail)
	}
	if x.zone("example.com").Newest != newest || newest == before {
		t.Error("a dry run, or a refused batch, changed the zone")
	}

	done := batch("", object{"op": "delete", "name": "a", "type": "A", "version": a}, change("b", "192.0.2.9", b), change("c", "192.0.2.9", "")).want(200, "")
	var actions []string
	for _, c := range arrayOf(done.body["changes"]) {
		actions = append(actions, fmt.Sprint(objectOf(c)["action"]))
	}
	if fmt.Sprint(actions) != "[deleted changed created]" || done.text("content_version") != done.text("batch") || x.zone("example.com").Newest.String() != done.text("batch") {
		t.Errorf("done: %s", done.raw)
	}
	for _, name := range []string{"b", "c"} {
		if got := x.do(call{method: get, path: "/zones/example.com/rrsets/" + name + "/A", session: admin}).want(200, ""); version(got) != done.text("batch") || got.body["ttl"] != 60.0 {
			t.Errorf("%s: %s", name, got.raw)
		}
	}
	many := make([]any, 1001)
	for i := range many {
		many[i] = change(fmt.Sprint("m", i), "192.0.2.1", "")
	}
	batch("", many...).want(422, "invalid_request")
	if got := batch("", many[1:]...).want(200, ""); len(arrayOf(got.body["changes"])) != 1000 {
		t.Error("a batch of the largest size")
	}
}

// Conflicts of sets whose records together are large: the answer has the first ones.
func TestLargeConflict(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	var changes []any
	for i := range 45 {
		name := fmt.Sprintf("big%02d", i)
		x.put("example.com", name, "TXT", `"a"`+strings.Repeat(` "`+strings.Repeat("x", 255)+`"`, 120))
		changes = append(changes, object{"op": "put", "name": name, "type": "TXT", "records": []string{"x"}, "version": nil})
	}
	got := x.do(call{method: post, path: "/zones/example.com/batches", session: admin, body: object{"changes": changes}}).want(412, "version_conflict")
	if n := len(arrayOf(got.body["conflicts"])); n < 30 || n >= 45 {
		t.Errorf("%d conflicts in %d bytes", n, len(got.raw))
	}
}

func (s *failingStore) mustVersion(t *testing.T, name string) string {
	t.Helper()
	return must[store.Item](t)(s.Store.Item(t.Context(), store.RRsetKey(mustName("example.com"), mustName(name), dns.TypeA))).Version.String()
}

// Failures of the database: each one has its own code, only one of them may have written, and the permission that ends
// while the request is there counts.
func TestSetFailures(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin, editor := x.signedIn("admin", true, false), x.signedIn("editor", false, false)
	permission := x.permit("editor", "example.com", auth.Editor)
	body := object{"records": []string{"192.0.2.1"}}
	tag := x.put("example.com", "www", "A", "192.0.2.5").String()
	requests := []call{
		{method: put, path: "/zones/example.com/rrsets/www/A", ifMatch: tag, body: body},
		{method: del, path: "/zones/example.com/rrsets/www/A", ifMatch: tag},
		{method: post, path: "/zones/example.com/batches", body: object{"changes": []any{object{"op": "delete", "name": "www", "type": "A", "version": tag}}}},
		{method: post, path: "/zones/example.com/restore", ifMatch: x.zone("example.com").Newest.String(), body: object{"scope": "batch", "batch": tag}},
	}
	newest := x.zone("example.com").Newest
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{fmt.Errorf("%w: %w", store.ErrCommitUnknown, store.ErrFull), 500, "result_unknown"}, {store.ErrFull, 503, "storage_full"},
		{store.ErrIO, 503, "storage_unavailable"}, {store.ErrWritesStopped, 503, "writes_stopped"}, {errBroken, 500, "internal_error"},
		{fmt.Errorf("%w: %w", store.ErrNotSigned, errors.New("too slow")), 503, "overloaded"},
		{fmt.Errorf("%w: %w", store.ErrNotSigned, fmt.Errorf("%w: 5 MiB", server.ErrNoMemory)), 409, "not_enough_memory"},
	} {
		x.store.set(nil, c.err)
		for _, r := range requests {
			r.session = admin
			x.do(r).want(c.status, c.code)
		}
	}
	x.store.set(nil, nil)
	if x.zone("example.com").Newest != newest {
		t.Error("something was written")
	}

	// The role is looked at again right before the edit.
	if err := x.Auth.DeletePermission(t.Context(), x.Auth.Operator(), "editor", mustName("example.com"), permission.Version); err != nil {
		t.Fatal(err)
	}
	for _, r := range requests {
		r.session = editor
		x.do(r).want(404, "not_found")
	}
	// The zone goes away between the check of the zone and the edit.
	for _, r := range requests[:3] {
		x.store.onCommit = func() {
			z := store.ZoneKey(mustName("example.com"))
			if _, err := x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{Key: z, Base: x.zone("example.com").Version})); err != nil {
				t.Error(err)
			}
		}
		r.session = admin
		if got := x.do(r); got.status != 404 && got.status != 412 {
			t.Errorf("%s %s in a zone that went away: %s", r.method, r.path, got.raw)
		}
		x.addZone("example.com")
		x.put("example.com", "www", "A", "192.0.2.5")
	}
	x.store.onCommit = func() {
		z := store.ZoneKey(mustName("example.com"))
		if _, err := x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{Key: z, Base: x.zone("example.com").Version})); err != nil {
			t.Error(err)
		}
	}
	x.do(call{method: put, path: "/zones/example.com/rrsets/new/A", session: admin, header: http.Header{"If-None-Match": {"*"}}, body: body}).want(404, "not_found")
}

// What an edit leaves to look at, besides what is wrong with the records.
func TestResultWarnings(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	r := &request{Context: t.Context(), zone: mustName("example.com")}
	out := must[*editResult](t)(x.viewResult(r, store.Result{NotSigned: []store.NotSigned{{Err: store.ErrNotSigned}}, Ahead: 24*time.Hour + time.Second}, nil, 0))
	if len(out.Warnings) != 2 || out.ContentVersion != x.zone("example.com").Newest.String() {
		t.Errorf("%+v", out)
	}
	out = must[*editResult](t)(x.viewResult(r, store.Result{NotSigned: []store.NotSigned{{Err: fmt.Errorf("%w: %w", store.ErrNotSigned, store.ErrSigningApart)}}}, nil, 0))
	if len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0].Detail, "is being signed") {
		t.Errorf("signed apart: %+v", out.Warnings)
	}
	if out := must[*editResult](t)(x.viewResult(r, store.Result{Ahead: 24 * time.Hour}, nil, 0)); len(out.Warnings) != 0 {
		t.Errorf("a clock 24 hours ahead, and not more: %+v", out.Warnings)
	}
	wrong := make([]*store.ItemError, 1001)
	for i := range wrong {
		wrong[i] = &store.ItemError{Index: i, Err: store.ErrZoneNeeds}
	}
	if out := must[*editResult](t)(x.viewResult(r, store.Result{Problems: wrong}, make([]finding, 1001), len(wrong))); len(out.Warnings) != 1000 || len(out.Problems) != 1000 {
		t.Errorf("%d warnings and %d problems", len(out.Warnings), len(out.Problems))
	}
	r.zone = mustName("nowhere.example")
	if _, err := x.viewResult(r, store.Result{}, nil, 0); problemOf(err, false).code != "not_found" {
		t.Error(err)
	}
	// The two ways of writing a name are the same.
	for _, zone := range []string{"example.com", ".", "0/25.2.0.192.in-addr.arpa"} {
		for _, text := range []string{"@", "www", "*.Sub", "_acme-challenge.a-b", `a\.b.c`, `\000\200`, "a/b", `\@`, "x.y.z.1"} {
			z := mustName(zone)
			n := must[dns.Name](t)(dns.ParseRelativeName(text, z))
			if got, want := string(appendRelative([]byte("before "), n, z)), "before "+relativeText(n, z); got != want {
				t.Errorf("%s in %s: %q, want %q", text, zone, got, want)
			}
		}
	}
	long := strings.Repeat("é", 3000)
	if got := cut(long); len([]rune(got)) != 2000 || !strings.HasSuffix(got, "é...") {
		t.Errorf("%d characters", len([]rune(got)))
	}
	for _, key := range []string{"", "a", "ab", "\x00\x01a..b"} {
		if _, ok := setOfKey(key); ok {
			t.Errorf("%q is a key", key)
		}
	}
	if id, ok := setOfKey(setKey(store.SetID{Name: mustName(`a\.b.example.com`), Type: 731})); !ok || id.Type != 731 || id.Name != mustName(`a\.b.example.com`) {
		t.Errorf("%+v", id)
	}
}

// The permission is checked again just before the write: the role may have changed since the request came.
func TestRoleLost(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	made := x.put("example.com", "www", "A", "192.0.2.1")
	body := func(v object) []byte { return must[[]byte](t)(json.Marshal(v)) }
	batch := body(object{"changes": []any{object{"op": "delete", "name": "www", "type": "A", "version": made.String()}}})
	for role, handlers := range map[auth.Role]map[string]struct {
		handle func(*request) (reply, error)
		body   []byte
	}{
		auth.Viewer: {
			"put":     {x.putRRset, body(object{"records": []string{"192.0.2.2"}})},
			"delete":  {x.deleteRRset, nil},
			"batch":   {x.createBatch, batch},
			"restore": {x.restoreZone, body(object{"scope": "batch", "batch": made.String()})},
		},
		auth.Editor: {
			"delete zone":  {x.deleteZone, nil},
			"create zones": {x.createZones, body(object{"names": []string{"new.example"}, "nameservers": []string{"a.example."}, "contact": "a.example."})},
		},
	} {
		session := x.signedIn(string(role), false, false)
		x.permit(string(role), "example.com", role)
		caller := must[*auth.Caller](t)(x.Auth.Session(t.Context(), config.NewSecret(session)))
		for name, h := range handlers {
			r := &request{Context: t.Context(), caller: caller, body: h.body, params: []string{"example.com", "www", "A"}, zone: mustName("example.com"),
				role: auth.Administrator, base: made}
			if name == "delete zone" {
				r.base = x.zone("example.com").Version
			}
			if _, err := h.handle(r); !errors.Is(err, auth.ErrForbidden) {
				t.Errorf("%s by a %s: %v", name, role, err)
			}
		}
	}
	if z := x.zone("example.com"); z.Newest != made || len(x.store.ZoneInfos()) != 1 {
		t.Errorf("something was written: %+v", z)
	}
}

// Only some requests that may take much memory go at the same time; the others wait, and for no longer than their own time.
func TestLargeRequestsWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)
		if cap(x.large) != 4 {
			t.Fatalf("%d large requests at the same time", cap(x.large))
		}
		for range 4 {
			x.large <- struct{}{}
		}
		x.clock = x.clock.Add(time.Second)
		c := call{method: get, path: "/zones/example.com/rrsets", session: admin}
		done := make(chan int, 1)
		h := c.request(t)
		go func() {
			status, _ := x.serveRaw(h)
			done <- status
		}()
		synctest.Wait()
		// The small ones do not wait.
		x.do(call{method: get, path: "/zones/example.com", session: admin}).want(200, "")
		select {
		case status := <-done:
			t.Fatalf("it did not wait: %d", status)
		default:
		}
		<-x.large
		if status := <-done; status != 200 {
			t.Errorf("after the wait: %d", status)
		}
		x.large <- struct{}{}
		// The one that waited sees what its account may see at the end.
		viewer := x.signedIn("viewer", false, false)
		p := x.permit("viewer", "example.com", auth.Viewer)
		waits := call{method: get, path: "/zones/example.com/rrsets", session: viewer}
		h = waits.request(t)
		go func() {
			status, _ := x.serveRaw(h)
			done <- status
		}()
		synctest.Wait()
		select {
		case status := <-done:
			t.Fatalf("viewer did not wait: %d", status)
		default:
		}
		x.do(call{method: del, path: "/users/viewer/permissions/example.com", session: admin, ifMatch: p.Version.String()}).want(204, "")
		<-x.large
		if status := <-done; status != 404 || len(x.large) != 3 {
			t.Errorf("without the permission, after the wait: %d, and %d places taken", status, len(x.large))
		}
		x.large <- struct{}{}
		for _, c := range []call{
			c, {method: get, path: "/zones/example.com/history", session: admin}, {method: post, path: "/zones/example.com/batches", session: admin, body: object{"changes": []any{}}},
			{method: post, path: "/zones/example.com/restore?dry_run=true", session: admin, body: object{"scope": "instant", "batch": "a"}},
		} {
			h := c.request(t)
			ctx, cancel := context.WithTimeout(h.Context(), 100*time.Millisecond)
			x.clock = x.clock.Add(time.Second)
			if status, body := x.serveRaw(h.WithContext(ctx)); status != 503 || body["code"] != "overloaded" {
				t.Errorf("%s: %d %v", c.path, status, body)
			}
			cancel()
		}
	})
}

func measureAPIAllocsBytes(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	if after.TotalAlloc < before.TotalAlloc {
		return 0
	}
	return after.TotalAlloc - before.TotalAlloc
}

func TestAudit030BoundedJSONLists(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)

	const (
		manyObjects     = 100_000
		manyStrings     = 200_000
		manyWeights     = 350_000
		maxAllowedAlloc = 12 << 20 // 12 MiB ceiling (vs ~33-100+ MiB pre-fix amplification)
	)
	bigBatchBody := `{"changes":[` + strings.Repeat(`{"a":1},`, manyObjects-1) + `{"a":1}]}`
	bigRecordsBody := `{"records":[` + strings.Repeat(`"a",`, manyStrings-1) + `"a"]}`
	bigWeightsBody := `{"records":["192.0.2.1"],"weights":[` + strings.Repeat(`1,`, manyWeights-1) + `1]}`
	bigViewBody := `{"name":"big","priority":10,"networks":[` + strings.Repeat(`"a",`, manyStrings-1) + `"a"]}`

	cases := []struct {
		name      string
		req       call
		wantCode  string
		wantField string
	}{
		{
			name:      "batches_100k_objects",
			req:       call{method: post, path: "/zones/example.com/batches", session: admin, body: bigBatchBody},
			wantCode:  "invalid_request",
			wantField: "Must be a list of 1 to 1000 objects.",
		},
		{
			name: "put_rrset_200k_records",
			req: call{
				method:  put,
				path:    "/zones/example.com/rrsets/bigtxt/TXT",
				session: admin,
				header:  http.Header{"If-None-Match": {"*"}},
				body:    bigRecordsBody,
			},
			wantCode:  "invalid_request",
			wantField: "Must be a list of 1 to 2500 items.",
		},
		{
			name: "put_rrset_350k_weights",
			req: call{
				method:  put,
				path:    "/zones/example.com/rrsets/bigw/A",
				session: admin,
				header:  http.Header{"If-None-Match": {"*"}},
				body:    bigWeightsBody,
			},
			wantCode:  "invalid_request",
			wantField: "Must be a list of positive whole numbers.",
		},
		{
			name:      "create_view_200k_networks",
			req:       call{method: post, path: "/zones/example.com/views", session: admin, body: bigViewBody},
			wantCode:  "invalid_request",
			wantField: fmt.Sprintf("Must be a list of at most %d items.", store.MaxViewNetworks),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x.clock = x.clock.Add(time.Second)
			h := tc.req.request(t)
			var status int
			var body map[string]any
			allocBytes := measureAPIAllocsBytes(func() {
				status, body = x.serveRaw(h)
			})
			if status != http.StatusUnprocessableEntity || body["code"] != tc.wantCode {
				t.Fatalf("status=%d body=%v, want 422 %s", status, body, tc.wantCode)
			}
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal response: %v", err)
			}
			if !strings.Contains(string(raw), tc.wantField) {
				t.Errorf("body missing %q: %s", tc.wantField, raw)
			}
			if allocBytes > maxAllowedAlloc {
				t.Fatalf("allocated %d bytes (%.2f MiB), exceeds %d MiB cap",
					allocBytes, float64(allocBytes)/(1<<20), maxAllowedAlloc>>20)
			}
		})
	}

	// Null item in changes and duplicate keys inside a batch object are properly rejected.
	t.Run("null_item_and_duplicate_keys", func(t *testing.T) {
		got := x.do(call{
			method:  post,
			path:    "/zones/example.com/batches",
			session: admin,
			body:    `{"changes":[null]}`,
		}).want(422, "invalid_request")
		if got.field() != "changes: Must be a list of 1 to 1000 objects." {
			t.Fatalf("changes=[null]: got %q", got.field())
		}

		x.clock = x.clock.Add(time.Second)
		status, body := x.serveRaw((&call{
			method:  post,
			path:    "/zones/example.com/batches",
			session: admin,
			body:    `{"changes":[{"op":"put","op":"delete"}]}`,
		}).request(t))
		if status != http.StatusBadRequest || body["code"] != "malformed_request" {
			t.Fatalf("duplicate keys in batch item: status=%d body=%v, want 400 malformed_request", status, body)
		}

		// Overflow with an earlier non-string item in records must emit only the list-size finding.
		overflow := `{"records":[123` + strings.Repeat(`,"a"`, maxRecords) + `]}`
		gotOver := x.do(call{
			method:  put,
			path:    "/zones/example.com/rrsets/over/TXT",
			session: admin,
			header:  http.Header{"If-None-Match": {"*"}},
			body:    overflow,
		}).want(422, "invalid_request")
		if errs := arrayOf(gotOver.body["errors"]); len(errs) != 1 || gotOver.field() != "records: Must be a list of 1 to 2500 items." {
			t.Fatalf("records overflow with non-string item 0: errors=%v field=%q", errs, gotOver.field())
		}
	})

	// importZone acquires a.hold(r) BEFORE decoding content (and before f.done).
	t.Run("import_holds_before_decoding_content", func(t *testing.T) {
		for range maxLarge {
			x.large <- struct{}{}
		}
		defer func() {
			for range maxLarge {
				<-x.large
			}
		}()

		x.clock = x.clock.Add(time.Second)
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		h := (&call{
			method:  post,
			path:    "/zones/example.com/import",
			session: admin,
			body:    `{"content":""}`, // invalid content; must still block on a.hold before decoding
		}).request(t).WithContext(ctx)
		rec := httptest.NewRecorder()
		x.ServeHTTP(rec, h)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("import with full hold slots: status=%d body=%s, want 503 overloaded", rec.Code, rec.Body.String())
		}
	})

	// Direct form streaming helpers reject trailing tokens and rewind findings on overflow.
	t.Run("form_helpers_edge_cases", func(t *testing.T) {
		f := &form{
			what:   "request",
			fields: map[string]jsontext.Value{"networks": jsontext.Value(`[123,"192.0.2.0/24","198.51.100.0/24"]`)},
			known:  map[string]bool{"networks": true},
		}
		if got := f.optionalTexts("networks", 2); got != nil || len(f.findings) != 1 || f.findings[0].Index != nil {
			t.Fatalf("optionalTexts overflow rewind: got=%v findings=%+v", got, f.findings)
		}
		if _, _, ok := readPositiveUint32s(jsontext.Value(`[1] 2`), 5); ok {
			t.Fatal("readPositiveUint32s trailing token should fail")
		}
	})

	// Wide JSON objects with 100,000 short distinct keys (~852 KiB) must be rejected with bounded memory
	// while preserving 400 malformed_request vs 422 invalid_request semantics.
	t.Run("wide_object_100k_keys", func(t *testing.T) {
		var wb strings.Builder
		wb.Grow(900 << 10)
		wb.WriteByte('{')
		for i := range 100_000 {
			if i > 0 {
				wb.WriteByte(',')
			}
			wb.WriteByte('"')
			wb.WriteString(strconv.FormatInt(int64(i), 36))
			wb.WriteString(`":1`)
		}
		wb.WriteByte('}')
		wideObj := wb.String()
		zoneVer := x.zone("example.com").Version.String()

		wideCases := []struct {
			name       string
			req        call
			wantStatus int
			wantCode   string
		}{
			{
				name:       "top_level_wide_object",
				req:        call{method: post, path: "/zones/example.com/batches", session: admin, body: wideObj},
				wantStatus: http.StatusUnprocessableEntity,
				wantCode:   "invalid_request",
			},
			{
				name:       "nested_wide_object_in_changes",
				req:        call{method: post, path: "/zones/example.com/batches", session: admin, body: `{"changes":[` + wideObj + `]}`},
				wantStatus: http.StatusUnprocessableEntity,
				wantCode:   "invalid_request",
			},
			{
				name:       "nested_wide_object_in_auto_ptr",
				req:        call{method: put, path: "/zones/example.com/options", session: admin, ifMatch: zoneVer, body: `{"auto_ptr":` + wideObj + `}`},
				wantStatus: http.StatusUnprocessableEntity,
				wantCode:   "invalid_request",
			},
			{
				name:       "wide_object_with_invalid_json_tail",
				req:        call{method: post, path: "/zones/example.com/batches", session: admin, body: wideObj[:len(wideObj)-1] + `,broken`},
				wantStatus: http.StatusBadRequest,
				wantCode:   "malformed_request",
			},
		}

		for _, tc := range wideCases {
			t.Run(tc.name, func(t *testing.T) {
				x.clock = x.clock.Add(time.Second)
				h := tc.req.request(t)
				var status int
				var body map[string]any
				allocBytes := measureAPIAllocsBytes(func() {
					status, body = x.serveRaw(h)
				})
				if status != tc.wantStatus || body["code"] != tc.wantCode {
					t.Fatalf("status=%d body=%v, want %d %s", status, body, tc.wantStatus, tc.wantCode)
				}
				if allocBytes > maxAllowedAlloc {
					t.Fatalf("allocated %d bytes (%.2f MiB), exceeds %d MiB cap",
						allocBytes, float64(allocBytes)/(1<<20), maxAllowedAlloc>>20)
				}
			})
		}
	})
}

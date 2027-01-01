package api

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// names returns a field of the items of a list, in order.
func (a *answer) names(field string) string {
	var out []string
	for _, item := range a.items() {
		out = append(out, fmt.Sprint(item[field]))
	}
	return strings.Join(out, " ")
}

func TestZones(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	create := func(body object) *answer {
		return x.do(call{method: post, path: "/zones", session: admin, body: body})
	}
	made := create(object{"names": []string{"Example.com.", "0/25.2.0.192.in-addr.arpa", "100.51.198.in-addr.arpa", "a.example"},
		"nameservers": []string{"NS1.example.net.", "ns2.example.net."}, "contact": `first\.last.example.net.`}).want(201, "")
	if got := made.names("name"); got != "example.com 0/25.2.0.192.in-addr.arpa 100.51.198.in-addr.arpa a.example" {
		t.Errorf("created: %s", got)
	}
	zone := made.items()[1]
	if zone["rrset_count"] != 2.0 || zone["role"] != "administrator" || zone["content_version"] != zone["version"] || zone["dnssec"] != "unsigned" {
		t.Errorf("new zone: %v", zone)
	}

	// The slash goes in the address in the two ways of the contract.
	for _, path := range []string{"0%2F25.2.0.192.in-addr.arpa", "0%5C04725.2.0.192.in-addr.arpa", "0%2f25.2.0.192.IN-ADDR.arpa."} {
		got := x.do(call{method: get, path: "/zones/" + path, session: admin}).want(200, "")
		if got.text("name") != "0/25.2.0.192.in-addr.arpa" || got.header.Get("ETag") != `"`+got.text("version")+`"` {
			t.Errorf("%s: %s", path, got.raw)
		}
		set := x.do(call{method: get, path: "/zones/" + path + "/rrsets/%40/SOA", session: admin}).want(200, "")
		want := fmt.Sprintf(`NS1.example.net. first\.last.example.net. %.0f 7200 3600 1209600 300`, got.body["serial"])
		if records := fmt.Sprint(set.body["records"]); records != "["+want+"]" || set.body["ttl"] != 3600.0 {
			t.Errorf("SOA: %s", set.raw)
		}
	}
	x.do(call{method: get, path: "/zones/0/25.2.0.192.in-addr.arpa", session: admin}).want(404, "route_not_found")

	// In the canonical order, in pages, with filters.
	const all = "100.51.198.in-addr.arpa 0/25.2.0.192.in-addr.arpa example.com a.example"
	order := strings.Fields(all)
	slices.SortFunc(order, func(a, b string) int { return mustName(a).Compare(mustName(b)) })
	list := func(query string) *answer {
		return x.do(call{method: get, path: "/zones" + query, session: admin}).want(200, "")
	}
	for query, want := range map[string]string{
		"": strings.Join(order, " "), "?search=EXAMPLE": "example.com a.example", "?search=0%2F25": "0/25.2.0.192.in-addr.arpa",
		"?search=nothing": "", "?query_log=true": "", "?query_log=false&search=.com": "example.com",
	} {
		if got := list(query); got.names("name") != want {
			t.Errorf("%s: %s, want %s", query, got.names("name"), want)
		}
	}
	var seen []string
	for cursor, pages := "", 0; ; pages++ {
		got := list("?limit=1" + cursor)
		seen = append(seen, got.names("name"))
		if got.body["next_cursor"] == nil {
			if pages != 3 {
				t.Errorf("%d pages", pages+1)
			}
			break
		}
		cursor = got.after(cursor)
	}
	if !slices.Equal(seen, order) {
		t.Errorf("by pages: %v", seen)
	}

	// All of them, or none.
	exists := create(object{"names": []string{"b.example", "example.COM", "c.example", "a.example"}, "nameservers": []string{"ns1.example.net."},
		"contact": "admin.example.net."}).want(409, "zone_exists")
	if exists.field() != "names[1]: The zone example.com already exists." || len(arrayOf(exists.body["errors"])) != 2 {
		t.Errorf("existing zones: %s", exists.raw)
	}
	if got := list(""); got.names("name") != strings.Join(order, " ") {
		t.Errorf("after a creation that was refused: %s", got.names("name"))
	}

	// Deleting: only the version that was read.
	first := x.do(call{method: get, path: "/zones/example.com", session: admin}).want(200, "")
	x.put("example.com", "www", "A", "192.0.2.1")
	second := x.do(call{method: get, path: "/zones/example.com", session: admin}).want(200, "")
	if first.text("version") != second.text("version") || first.text("content_version") == second.text("content_version") || second.body["rrset_count"] != 3.0 {
		t.Errorf("versions after a change of the records: %s %s", first.raw, second.raw)
	}
	wrong := x.do(call{method: del, path: "/zones/example.com", session: admin, ifMatch: second.text("content_version")}).want(412, "version_conflict")
	if current, _ := wrong.body["current"].(map[string]any); current["version"] != first.text("version") {
		t.Errorf("conflict: %s", wrong.raw)
	}
	x.do(call{method: del, path: "/zones/example.com", session: admin, ifMatch: first.text("version")}).want(204, "")
	x.do(call{method: del, path: "/zones/example.com", session: admin, ifMatch: first.text("version")}).want(404, "not_found")
	wantParts(t, x.logged(), `"msg":"zone created"`, `"msg":"zone deleted"`, `"by":"admin"`)
}

func TestZoneRefused(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	for _, c := range []struct {
		field string
		value any
		want  string
	}{
		{"names", []string{"a.example", "b..example"}, "names[1]: Must be the complete name of a zone."},
		{"names", []string{"."}, "names[0]: Must be the complete name of a zone."},
		{"names", []string{"a.example", "A.example."}, "names[1]: This name is already in the list."},
		{"names", []string{}, "names: Must be a list of 1 to 256 items."},
		{"names", slices.Repeat([]string{"a.example"}, 257), "names: Must be a list of 1 to 256 items."},
		{"names", "a.example", "names: Must be a list of 1 to 256 items."},
		{"nameservers", []string{"ns1.example.net"}, "nameservers[0]: Must end in a dot: without it, the name would be relative to the zone."},
		{"nameservers", []string{"ns1.example.net.", "NS1.example.net."}, "nameservers[1]: This name is already in the list."},
		{"nameservers", []string{"."}, "nameservers[0]: Must be the name of a server or of a mailbox."},
		{"nameservers", slices.Repeat([]string{"a.example."}, 21), "nameservers: Must be a list of 1 to 20 items."},
		{"contact", "first.last@example.net", `contact: Must be a name, and not an address: first.last@example.net is first\.last.example.net.`},
		{"contact", `first.example.net\.`, "contact: Must end in a dot: without it, the name would be relative to the zone."},
		{"contact", 1, "contact: Must be a text."},
		{"other", 1, "<nil>: There is a field that does not exist. This request has: auto_certificate, contact, kind, names, nameservers, tenant_id, transfer."},
	} {
		body := object{"names": []string{"a.example"}, "nameservers": []string{"ns1.example.net."}, "contact": "admin.example.net."}
		body[c.field] = c.value
		if got := x.do(call{method: post, path: "/zones", session: admin, body: body}).want(422, "invalid_request"); got.field() != c.want {
			t.Errorf("%s %.80v: %s, want %s", c.field, c.value, got.field(), c.want)
		}
	}
	if zones := x.store.ZoneInfos(); len(zones) != 0 {
		t.Errorf("zones created: %v", zones)
	}
	// More than a batch takes.
	long := strings.Repeat(strings.Repeat("a", 61)+".", 4)[:240]
	names, servers := make([]string, 256), make([]string, 20)
	for i := range names {
		names[i] = fmt.Sprintf("n%d.example", i)
	}
	for i := range servers {
		servers[i] = fmt.Sprintf("n%d.%s.", i, strings.Trim(long, "."))
	}
	got := x.do(call{method: post, path: "/zones", session: admin, body: object{"names": names, "nameservers": servers, "contact": "a.example.net."}}).want(422, "invalid_request")
	if got.field() != "names: The batch is larger than 1 MB; split it into smaller ones." {
		t.Error(got.field())
	}
}

// hidden are requests on a zone, one for each route and answer that could tell something.
func hiddenRequests(zone string) []call {
	path, version := "/zones/"+url.PathEscape(zone), store.Version{Time: 1, Server: 1}.String()
	batch := object{"changes": []any{object{"op": "delete", "name": "www", "type": "A", "version": version}}}
	return []call{
		{method: get, path: path}, {method: get, path: path + "?nothing=1"}, {method: del, path: path, ifMatch: version}, {method: del, path: path},
		{method: get, path: path + "/rrsets"}, {method: get, path: path + "/rrsets?limit=x"}, {method: get, path: path + "/rrsets/www/A"},
		{method: get, path: path + "/rrsets/nothing/A"}, {method: put, path: path + "/rrsets/www/A", ifMatch: version, body: object{"records": []string{"192.0.2.1"}}},
		{method: put, path: path + "/rrsets/www/A", body: "{"}, {method: del, path: path + "/rrsets/www/A", ifMatch: version},
		{method: post, path: path + "/batches", body: batch}, {method: post, path: path + "/batches?dry_run=true", body: batch},
		{method: get, path: path + "/history"}, {method: post, path: path + "/restore?dry_run=true", body: object{"scope": "batch", "batch": version}},
		{method: post, path: path + "/restore", body: object{}},
	}
}

// Criterion of the task: a zone that the account does not see answers as one that does not exist, also in the headers, in
// the limit of requests and in what the server does to answer.
func TestHiddenZone(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com", "seen.example")
	x.put("example.com", "www", "A", "192.0.2.1")
	admin, viewer := x.signedIn("admin", true, false), x.signedIn("viewer", false, false)
	x.permit("viewer", "seen.example", auth.Viewer)
	_, scoped := x.addToken(admin, auth.NewToken{Name: "scoped", Scope: auth.Scope{Role: auth.Administrator, Zones: []dns.Name{mustName("seen.example")}}})
	_, acme := x.addToken(admin, auth.NewToken{Name: "acme", Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("seen.example")}, ACMEOnly: true}})
	for _, who := range []call{{session: viewer}, {token: scoped}, {token: acme}} {
		there, absent := hiddenRequests("example.com"), hiddenRequests("nowhere.example")
		for i := range there {
			var answers [2]*answer
			var reads [2]int
			for j, c := range []call{there[i], absent[i]} {
				c.session, c.token = who.session, who.token
				x.clock = x.clock.Add(time.Minute)
				before := x.store.calls()
				answers[j] = x.exchange(c)
				reads[j] = x.store.calls() - before
				if answers[j].code() != "not_found" && answers[j].code() != "credential_not_accepted" {
					t.Errorf("%s %s: %s", c.method, c.path, answers[j].raw)
				}
				// Each one counted once in the limit.
				passed := 0
				for x.exchange(call{method: get, path: "/me", session: who.session, token: who.token}).status != 429 {
					passed++
				}
				if passed != requestsPerSecond-1 {
					t.Errorf("%s %s: %d more requests in the same second", c.method, c.path, passed)
				}
			}
			if answers[0].status != answers[1].status || string(answers[0].raw) != string(answers[1].raw) ||
				!maps.EqualFunc(answers[0].header, answers[1].header, slices.Equal[[]string]) || reads[0] != reads[1] {
				t.Errorf("%s %s: %d %v %s, %d reads; and the one that does not exist: %d %v %s, %d reads", there[i].method, there[i].path, answers[0].status,
					answers[0].header, answers[0].raw, reads[0], answers[1].status, answers[1].header, answers[1].raw, reads[1])
			}
		}
		// Nor in the list, whatever the filter.
		for _, query := range []string{"", "?search=example.com", "?search=example"} {
			got := x.do(call{method: get, path: "/zones" + query, session: who.session, token: who.token}).want(200, "")
			if strings.Contains(string(got.raw), "example.com") {
				t.Errorf("%s: %s", query, got.raw)
			}
		}
	}
	// Who may not create a zone is not told which ones exist.
	for _, name := range []string{"example.com", "free.example"} {
		for _, who := range []call{{session: viewer}, {token: scoped}} {
			who.method, who.path = post, "/zones"
			who.body = object{"names": []string{name}, "nameservers": []string{"a.example."}, "contact": "a.example."}
			x.do(who).want(403, "forbidden")
		}
	}
}

// The challenges that nobody removed for a day are in the warning of the zone, in order and not all of them.
func TestStaleChallenges(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	first := instantOf(x.put("example.com", "_acme-challenge.b", "TXT", "b"))
	last := instantOf(x.put("example.com", "_acme-challenge", "TXT", "a"))
	x.put("example.com", "_acme-challenge.c", "A", "192.0.2.1")
	_, token := x.addToken(admin, auth.NewToken{Name: "acme", Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true, ACMEName: mustName("other.example.com")}})
	_, below := x.addToken(admin, auth.NewToken{Name: "below", Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true, ACMEName: mustName("b.example.com")}})
	stale := func(c call) string {
		c.method, c.path = get, "/zones/example.com"
		return fmt.Sprint(x.do(c).want(200, "").body["stale_challenges"])
	}
	if got := stale(call{session: admin}); got != "[]" {
		t.Errorf("new ones: %s", got)
	}
	x.rate = newRateLimiter(func() time.Time { return x.clock })
	x.now = func() time.Time { return first.Add(24 * time.Hour) }
	if got := stale(call{session: admin}); got != "[]" {
		t.Errorf("a day later, and not more: %s", got)
	}
	x.now = func() time.Time { return last.Add(24*time.Hour + time.Millisecond) }
	// The sessions and the tokens have the clock of package auth.
	if got := stale(call{session: admin}); got != "[_acme-challenge _acme-challenge.b]" {
		t.Errorf("a day later: %s", got)
	}
	if got := stale(call{token: token}); got != "[]" {
		t.Errorf("of a token for another name: %s", got)
	}
	if got := stale(call{token: below}); got != "[_acme-challenge.b]" {
		t.Errorf("of a token for one name: %s", got)
	}
	x.now = func() time.Time { return last.Add(48 * time.Hour) }
	items := make([]store.EditItem, 0, 150)
	for i := range 150 {
		zone := mustName("example.com")
		name := must[dns.Name](t)(dns.ParseRelativeName(fmt.Sprintf("_acme-challenge.n%03d", i), zone))
		set := must[dns.RRset](t)(dns.ParseRRset(name, dns.TypeTXT, 1, []string{"x"}, zone))
		items = append(items, store.EditItem{Key: store.RRsetKey(zone, name, dns.TypeTXT), Value: store.Value{RRset: &set}})
	}
	must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(items...)))
	list := arrayOf(x.do(call{method: get, path: "/zones", session: admin}).want(200, "").items()[0]["stale_challenges"])
	if len(list) != 100 || list[99] != "_acme-challenge.n097" {
		t.Errorf("%d of many: %v", len(list), list[len(list)-1])
	}
}

// A failure of the database while the zones are changed.
func TestZoneFailures(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	version := x.zone("example.com").Version.String()
	body := object{"names": []string{"a.example"}, "nameservers": []string{"ns1.example.net."}, "contact": "a.example.net."}
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{fmt.Errorf("%w: %w", store.ErrCommitUnknown, store.ErrIO), 500, "result_unknown"}, {store.ErrFull, 503, "storage_full"},
		{store.ErrWritesStopped, 503, "writes_stopped"}, {errBroken, 500, "internal_error"},
		{fmt.Errorf("%w: %w", store.ErrNotSigned, store.ErrPrivateMissing), 503, "overloaded"},
	} {
		x.store.set(nil, c.err)
		x.do(call{method: post, path: "/zones", session: admin, body: body}).want(c.status, c.code)
		x.do(call{method: del, path: "/zones/example.com", session: admin, ifMatch: version}).want(c.status, c.code)
	}
	x.store.set(nil, nil)
	// Deleted just before.
	x.store.onCommit = func() {
		z := store.ZoneKey(mustName("example.com"))
		must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{Key: z, Base: x.zone("example.com").Version})))
	}
	x.do(call{method: del, path: "/zones/example.com", session: admin, ifMatch: version}).want(404, "not_found")
	if len(x.store.ZoneInfos()) != 0 {
		t.Error("the zone is still there")
	}
}

func TestCreationProblemNegativeIndex(t *testing.T) {
	t.Parallel()
	zFirst := mustName("first.example")
	zConflict := mustName("already.example")
	ce := &store.ConflictError{
		Items: []store.Conflict{
			{Index: -3, Key: store.ZoneKey(zConflict)},
			{Index: -1, Key: store.ZoneKey(zConflict)},
			{Index: 999, Key: store.ZoneKey(zConflict)},
		},
	}
	err := creationProblem(ce, []dns.Name{zFirst, zConflict}, itemsPerZone(store.ZoneKindPrimary))
	p, ok := errors.AsType[*problem](err)
	if !ok || p.code != "zone_exists" {
		t.Fatalf("creationProblem = %#v, want zone_exists", err)
	}
	findings, _ := p.extra["errors"].([]finding)
	if len(findings) != 3 {
		t.Fatalf("creationProblem findings = %#v, want 3", findings)
	}
	for i := range 2 {
		if findings[i].Index != nil || !strings.Contains(findings[i].Detail, "already.example") || strings.Contains(findings[i].Detail, "first.example") {
			t.Errorf("negative-index finding[%d] = %+v, want nil Index and already.example", i, findings[i])
		}
	}
	if !strings.Contains(findings[2].Detail, "already.example") {
		t.Errorf("out-of-range finding = %+v, want already.example", findings[2])
	}
}

// TestCreateZonesAllowedUnderWriteLock verifies that createZones re-checks administrator
// authorization inside Store.Commit's Allowed callback under the write lock, preventing zone
// creation when privileges or credentials are revoked after the pre-lock check.
func TestCreateZonesAllowedUnderWriteLock(t *testing.T) {
	x := newTester(t)
	admin1 := x.signedIn("admin1", true, false)
	admin2 := x.signedIn("admin2", true, false)

	// 1. Demote admin2 right before Store.Commit acquires the write lock.
	admin2Info := x.do(call{method: get, path: "/users/admin2", session: admin1}).want(200, "")
	admin2Ver := admin2Info.text("version")
	x.store.onCommit = func() {
		x.do(call{
			method:  patch,
			path:    "/users/admin2",
			session: admin1,
			ifMatch: admin2Ver,
			body:    object{"administrator": false},
		}).want(200, "")
	}
	body := object{"names": []string{"revoked-admin.example"}, "nameservers": []string{"ns1.example.net."}, "contact": "admin.example.net."}
	x.do(call{method: post, path: "/zones", session: admin2, body: body}).want(403, "forbidden")
	if zones := x.store.ZoneInfos(); len(zones) != 0 {
		t.Fatalf("zone was created despite demotion before write lock: %v", zones)
	}

	// 2. Revoke an administrator token right before Store.Commit acquires the write lock.
	tokMeta, tok := x.addToken(admin1, auth.NewToken{
		Name:  "create-tok",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	x.store.onCommit = func() {
		x.do(call{method: del, path: "/tokens/" + tokMeta.ID, session: admin1, ifMatch: tokMeta.Version.String()}).want(204, "")
	}
	body2 := object{"names": []string{"revoked-tok.example"}, "nameservers": []string{"ns1.example.net."}, "contact": "admin.example.net."}
	x.do(call{method: post, path: "/zones", token: tok, body: body2}).want(401, "invalid_token")
	if zones := x.store.ZoneInfos(); len(zones) != 0 {
		t.Fatalf("zone was created despite token revocation before write lock: %v", zones)
	}
}

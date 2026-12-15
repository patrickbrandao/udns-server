package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// historyText writes a page of the history, one line for each batch.
func historyText(a *answer) string {
	var out strings.Builder
	for _, b := range a.items() {
		fmt.Fprintf(&out, "%v %v %v:", b["author"], b["origin"], b["server"])
		changes := arrayOf(b["changes"])
		out.WriteString(changesText(changes) + "\n")
	}
	return out.String()
}

func changesText(changes []any) string {
	var out strings.Builder
	value := func(v any) string {
		m, ok := v.(map[string]any)
		if !ok {
			return "-"
		}
		return fmt.Sprint(m["records"])
	}
	for _, v := range changes {
		c := objectOf(v)
		if c["item"] != "rrset" {
			fmt.Fprintf(&out, " (%v %v %v)", c["item"], c["action"], c["applied"])
			continue
		}
		fmt.Fprintf(&out, " (%v %v %v %v>%v %v)", c["action"], c["name"], c["type"], value(c["before"]), value(c["after"]), c["applied"])
	}
	return out.String()
}

// TestHistoryOfServer has the steps of DNSSEC that end by themselves: of nobody, and in the history as the others.
func TestHistoryOfServer(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	x.act("example.com", store.EnableDNSSEC)
	zone := store.ZoneKey(mustName("example.com"))
	for _, step := range []store.DNSSECChange{
		{Author: "ana", Source: store.SourceWeb, Action: store.DisableDNSSEC},
		{Author: "ana", Source: store.SourceWeb, Action: store.ConfirmDSRemoved},
		{Source: store.SourceServer, Action: store.FinishDNSSEC},
	} {
		step.Zone, step.Base = zone, must[store.DNSSEC](t)(x.store.DNSSEC(zone)).Version
		must[store.Result](t)(x.store.ChangeDNSSEC(t.Context(), step))
	}
	got := x.do(call{method: get, path: "/zones/example.com/history?limit=2", session: x.signedIn("admin", true, false)}).want(200, "")
	if text, want := historyText(got), " server ns1: (dnssec changed true)\nana web ns1: (dnssec changed true)\n"; text != want {
		t.Errorf("got:\n%s\nwant:\n%s", text, want)
	}
}

func TestHistory(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	viewer := x.signedIn("viewer", false, false)
	x.permit("viewer", "example.com", auth.Viewer)
	first := x.zone("example.com").Version
	write := func(method, ifMatch string, body any) {
		c := call{method: method, path: "/zones/example.com/rrsets/www/A", session: admin, ifMatch: ifMatch, body: body}
		if method == put && ifMatch == "" {
			c.header = http.Header{"If-None-Match": {"*"}}
		}
		if got := x.do(c); got.status >= 300 {
			t.Fatalf("%s", got.raw)
		}
	}
	write(put, "", object{"records": []string{"192.0.2.1"}})
	// Another server, at the same time: the newest one stays.
	www := store.RRsetKey(mustName("example.com"), mustName("www.example.com"), dns.TypeA)
	at := must[store.Item](t)(x.store.Store.Item(t.Context(), www)).Version
	at.Time--
	at.Server = 7
	set := must[dns.RRset](t)(dns.ParseRRset(www.Name, dns.TypeA, 60, []string{"192.0.2.7"}, www.Zone))
	must[store.Result](t)(x.store.Apply(t.Context(), store.Batch{BatchInfo: store.BatchInfo{Origin: 7, Seq: 1, Version: at, Author: "far", Source: store.SourceDNSUpdate,
		Time: time.UnixMilli(int64(at.Time)).UTC()}, //nolint:gosec // G115: it is now
		Changes: []store.Change{{Key: www, Op: store.OpPut, Value: store.Value{RRset: &set}, Created: store.Creations{Zone: first}}}}))
	write(put, must[store.Item](t)(x.store.Store.Item(t.Context(), www)).Version.String(), object{"records": []string{"192.0.2.2"}})
	write(del, must[store.Item](t)(x.store.Store.Item(t.Context(), www)).Version.String(), nil)
	x.act("example.com", store.EnableDNSSEC)

	list := func(query string) *answer {
		return x.do(call{method: get, path: "/zones/example.com/history" + query, session: viewer}).want(200, "")
	}
	if got := x.viewBatch(store.HistoryBatch{BatchInfo: store.BatchInfo{Source: "some-later-source"}, Changes: make([]store.HistoryChange, 1)}); got.Origin != "server" {
		t.Errorf("a source of a later version: %s", got.Origin)
	}
	own := x.Auth.Operator().Edit().Author
	const ofSet = `admin web ns1: (deleted www A [192.0.2.2]>- true)
admin web ns1: (changed www A [192.0.2.1]>[192.0.2.2] true)
admin web ns1: (created www A ->[192.0.2.1] true)
far dns_update 0000000000000007: (created www A ->[192.0.2.7] false)
`
	whole := "ana web ns1: (dnssec changed true)\n" + ofSet + own + " cli ns1: (zone created true) (created @ SOA ->[ns.example.net. admin.example.net. 0 3600 600 86400 300] true)" +
		" (created @ NS ->[ns.example.net.] true)\n"
	for query, want := range map[string]string{
		"": whole, "?name=WWW": ofSet, "?type=A": ofSet, "?name=www&type=A": ofSet, "?name=www&type=AAAA": "", "?name=nothing": "",
		"?limit=2": strings.Join(strings.SplitAfter(whole, "\n")[:2], ""),
	} {
		if got := historyText(list(query)); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", query, got, want)
		}
	}
	for _, query := range []string{"", "&type=A"} {
		pages := ""
		for next := ""; ; {
			got := list("?limit=1" + query + next)
			pages += historyText(got)
			if got.body["next_cursor"] == nil {
				break
			}
			next = got.after(next)
		}
		if want := historyText(list("?limit=1000" + query)); pages != want {
			t.Errorf("by pages, %q:\n%s\nwant:\n%s", query, pages, want)
		}
	}
	if got := list("").items()[5]; got["id"] != first.String() {
		t.Errorf("first batch: %v", got["id"])
	}
	if raw := string(list("").raw); strings.Contains(raw, "not a real key") || strings.Contains(raw, "pppp") || strings.Contains(raw, "viewer") {
		t.Errorf("the history has a key, or a permission: %s", raw)
	}

	// Large changes end the page before its limit, and none is lost.
	for i := range 40 {
		x.put("example.com", "big", "TXT", fmt.Sprintf(`"%02d"`, i)+strings.Repeat(` "`+strings.Repeat("x", 255)+`"`, 120))
	}
	n, pages := 0, 0
	for next := ""; ; {
		got := list("?name=big&limit=1000" + next)
		n, pages = n+len(got.items()), pages+1
		if got.body["next_cursor"] == nil {
			break
		}
		next = got.after(next)
	}
	if n != 40 || pages < 3 || pages > 5 {
		t.Errorf("%d large batches in %d pages", n, pages)
	}
}

// restoreCall returns a restoration of a batch, or of part of it.
func restoreCall(session string, batch store.Version, scope string, more object) call {
	body := object{"scope": scope, "batch": batch.String()}
	for k, v := range more {
		body[k] = v
	}
	return call{method: post, path: "/zones/example.com/restore?dry_run=true", session: session, body: body}
}

// What the zone had before it was created again is only for administrators, in the history and in what is restored from it.
func TestCreatedAgain(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com", "example.net")
	admin, editor := x.signedIn("admin", true, false), x.signedIn("editor", false, false)
	old := x.put("example.com", "old", "TXT", `"what the old one had"`)
	x.do(call{method: del, path: "/zones/example.com", session: admin, ifMatch: x.zone("example.com").Version.String()}).want(204, "")
	x.addZone("example.com")
	x.permit("editor", "example.com", auth.Editor)
	again := x.put("example.com", "new", "TXT", "x")
	own := x.Auth.Operator().Edit().Author

	got := historyText(x.do(call{method: get, path: "/zones/example.com/history", session: editor}).want(200, ""))
	if strings.Contains(got, "old") || strings.Count(got, "\n") != 2 || strings.Count(got, own) != 2 || !strings.Contains(got, "(zone created true)") {
		t.Errorf("for an editor:\n%s", got)
	}
	if got := historyText(x.do(call{method: get, path: "/zones/example.com/history?name=old", session: editor}).want(200, "")); got != "" {
		t.Errorf("for an editor, by name:\n%s", got)
	}
	page := x.do(call{method: get, path: "/zones/example.com/history?limit=1", session: editor}).want(200, "")
	page = x.do(call{method: get, path: "/zones/example.com/history?limit=1&cursor=" + page.text("next_cursor"), session: editor}).want(200, "")
	if page.body["next_cursor"] != nil {
		t.Error("a cursor tells that there is something before")
	}
	// The long past that the editor does not see is not read either: the list ends at the first batch of it.
	for i := range 30 {
		x.put("example.net", "www", "A", fmt.Sprint("192.0.2.", i+1))
	}
	x.do(call{method: del, path: "/zones/example.net", session: admin, ifMatch: x.zone("example.net").Version.String()}).want(204, "")
	x.addZone("example.net")
	x.permit("editor", "example.net", auth.Editor)
	for _, query := range []string{"", "&name=www&type=A"} {
		x.store.histories, x.store.batches = 0, 0
		got := x.do(call{method: get, path: "/zones/example.net/history?limit=2" + query, session: editor}).want(200, "")
		if n := len(got.items()); n > 1 || got.body["next_cursor"] != nil || x.store.histories != 1 || x.store.batches > 3 {
			t.Errorf("%q: %d batches in the answer, and %d read in %d times", query, n, x.store.batches, x.store.histories)
		}
	}
	if got := historyText(x.do(call{method: get, path: "/zones/example.com/history", session: admin}).want(200, "")); !strings.Contains(got, "what the old one had") ||
		strings.Count(got, "\n") != 5 || !strings.Contains(got, "(zone deleted true)") {
		t.Errorf("for an administrator:\n%s", got)
	}

	// A server that did not know that the zone was created again may change the old one later.
	floor := store.Version{Time: 10}
	late := store.HistoryBatch{BatchInfo: store.BatchInfo{Version: store.Version{Time: 12}}, Changes: []store.HistoryChange{
		{Change: store.Change{Created: store.Creations{Zone: store.Version{Time: 5}}}}, {Change: store.Change{Created: store.Creations{Zone: floor}}},
	}}
	if got := above(late, floor).Changes; len(got) != 1 || got[0].Created.Zone != floor {
		t.Errorf("a late change of the old zone: %+v", got)
	}

	// A version that is of no batch, and the ones of the old zone, are the same for the editor.
	unknown := x.do(restoreCall(editor, store.Version{Time: 5, Server: 5}, "batch", nil)).want(404, "not_found")
	for _, c := range []call{
		restoreCall(editor, old, "batch", object{"value": "after"}), restoreCall(editor, old, "instant", nil),
		restoreCall(editor, old, "rrset", object{"name": "old", "type": "TXT"}), restoreCall(editor, old, "rrset", object{"name": "none", "type": "TXT"}),
	} {
		if got := x.do(c).want(404, "not_found"); string(got.raw) != string(unknown.raw) {
			t.Errorf("%v: %s", c.body, got.raw)
		}
		c.path, c.ifMatch = "/zones/example.com/restore", again.String()
		x.do(c).want(404, "not_found")
	}
	x.do(restoreCall(editor, again, "batch", nil)).want(200, "")
	back := x.do(restoreCall(admin, old, "instant", nil)).want(200, "")
	if text := changesText(arrayOf(back.body["changes"])); !strings.Contains(text, `(created old TXT ->["what the old one had"] true)`) {
		t.Errorf("restored by an administrator: %s", text)
	}
	if x.zone("example.com").Newest != again {
		t.Error("a dry run wrote something")
	}
}

// A server that did not know that the zone was created again goes on changing the old one, after others changed the new one. An
// editor sees nothing of these late batches, and all of what comes before them.
func TestHistoryPastLateBatches(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin, editor := x.signedIn("admin", true, false), x.signedIn("editor", false, false)
	old := x.zone("example.com").Version
	x.do(call{method: del, path: "/zones/example.com", session: admin, ifMatch: old.String()}).want(204, "")
	x.addZone("example.com")
	x.permit("editor", "example.com", auth.Editor)
	again := x.zone("example.com").Version

	// The newest ones are of the old zone too, and there are two of them in a row.
	zone, at := mustName("example.com"), again
	var want []string
	for i, created := range []store.Version{again, old, again, old, old, again, old, old} {
		at.Time, at.Server = at.Time+1, 7
		text := fmt.Sprintf(`"new %d"`, i)
		if created == old {
			text = fmt.Sprintf(`"late %d"`, i)
		} else {
			want = append([]string{fmt.Sprintf("far api 0000000000000007: (created t%d TXT ->[%s] true)\n", i, text)}, want...)
		}
		name := must[dns.Name](t)(dns.ParseRelativeName(fmt.Sprintf("t%d", i), zone))
		set := must[dns.RRset](t)(dns.ParseRRset(name, dns.TypeTXT, 60, []string{text}, zone))
		must[store.Result](t)(x.store.Apply(t.Context(), store.Batch{BatchInfo: store.BatchInfo{Origin: 7, Seq: uint64(i) + 1, Version: at, Author: "far",
			Source: store.SourceAPI, Time: time.UnixMilli(int64(at.Time)).UTC()}, //nolint:gosec // G115: it is now
			Changes: []store.Change{{Key: store.RRsetKey(zone, name, dns.TypeTXT), Op: store.OpPut, Value: store.Value{RRset: &set}, Created: store.Creations{Zone: created}}}}))
	}
	read := func(session string, limit int) (text string, pages int) {
		for next := ""; ; {
			got := x.do(call{method: get, path: fmt.Sprintf("/zones/example.com/history?limit=%d%s", limit, next), session: session}).want(200, "")
			text, pages = text+historyText(got), pages+1
			if got.body["next_cursor"] == nil {
				return text, pages
			}
			next = got.after(next)
		}
	}
	for limit, wantPages := range map[int]int{1: 4, 2: 2, 3: 2, 100: 1} {
		got, pages := read(editor, limit)
		// The last one is the creation of the zone.
		if !strings.HasPrefix(got, strings.Join(want, "")) || strings.Count(got, "\n") != len(want)+1 || !strings.Contains(got, "(zone created true)") ||
			strings.Contains(got, "late") || pages != wantPages {
			t.Errorf("for an editor, limit %d, %d pages:\n%s\nwant first:\n%s", limit, pages, got, strings.Join(want, ""))
		}
	}
	if got, _ := read(admin, 2); strings.Count(got, "late") != 5 {
		t.Errorf("for an administrator:\n%s", got)
	}
}

func TestRestore(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	editor, admin := x.signedIn("editor", false, false), x.signedIn("admin", true, false)
	x.permit("editor", "example.com", auth.Editor)
	start := x.put("example.com", "www", "A", "192.0.2.1")
	second := x.put("example.com", "www", "A", "192.0.2.2")
	x.put("example.com", "mail", "A", "192.0.2.3")
	x.put("example.com", "www", "A", "192.0.2.4")

	// Seen first, and then done with the version that the dry run gave.
	run := func(c call) (seen, done *answer) {
		t.Helper()
		newest := x.zone("example.com").Newest.String()
		seen = x.do(c).want(200, "")
		if seen.body["batch"] != nil || version(seen) != newest || seen.text("content_version") != newest || x.zone("example.com").Newest.String() != newest {
			t.Errorf("dry run: %s", seen.raw)
		}
		c.path, c.ifMatch = "/zones/example.com/restore", version(seen)
		done = x.do(c).want(200, "")
		now := x.zone("example.com").Newest.String()
		if done.text("batch") != now || version(done) != now || done.text("content_version") != now || now == newest ||
			fmt.Sprint(done.body["changes"]) != fmt.Sprint(seen.body["changes"]) {
			t.Errorf("done: %s\nseen: %s", done.raw, seen.raw)
		}
		x.do(c).want(412, "version_conflict")
		return seen, done
	}
	seen, done := run(restoreCall(editor, second, "rrset", object{"name": "WWW", "type": "A"}))
	if text := changesText(arrayOf(done.body["changes"])); text != " (changed www A [192.0.2.4]>[192.0.2.1] true)" {
		t.Errorf("one set: %s", text)
	}
	warning := objectOf(arrayOf(seen.body["warnings"])[0])
	if warning["index"] != 0.0 || warning["name"] != "www" || warning["type"] != "A" || !strings.HasPrefix(fmt.Sprint(warning["detail"]), "This set changed again after the batch, at 20") {
		t.Errorf("warning: %v", warning)
	}
	_, done = run(restoreCall(editor, second, "batch", object{"value": "after"}))
	if text := changesText(arrayOf(done.body["changes"])); text != " (changed www A [192.0.2.1]>[192.0.2.2] true)" {
		t.Errorf("what a batch wrote: %s", text)
	}
	_, done = run(restoreCall(editor, start, "instant", nil))
	if text := changesText(arrayOf(done.body["changes"])); text != " (deleted mail A [192.0.2.3]>- true) (changed www A [192.0.2.2]>[192.0.2.1] true)" {
		t.Errorf("an instant: %s", text)
	}

	// With another version, the answer has the zone as it is.
	c := restoreCall(editor, second, "batch", nil)
	c.path, c.ifMatch = "/zones/example.com/restore", start.String()
	if got := x.do(c).want(412, "version_conflict"); objectOf(got.body["current"])["content_version"] != x.zone("example.com").Newest.String() {
		t.Errorf("conflict: %s", got.raw)
	}
	c.ifMatch = ""
	x.do(c).want(428, "version_required")

	for _, r := range []struct {
		scope string
		more  object
		want  string
	}{
		{"zone", nil, "scope: Must be one of: rrset, batch, instant."},
		{"rrset", nil, "name: Is missing."},
		{"rrset", object{"name": "www"}, "type: Is missing."},
		{"rrset", object{"name": "www", "type": "A", "value": "now"}, "value: Must be one of: before, after."},
		{"instant", object{"value": "before"}, "<nil>: There is a field that does not exist. This request has: batch, scope."},
		{"batch", object{"name": "www"}, "<nil>: There is a field that does not exist. This request has: batch, scope, value."},
		{"batch", object{"batch": "a b"}, "batch: Must be a version, as it was read."},
		// Also in a dry run: there is nothing to see.
		{"instant", object{"batch": x.zone("example.com").Newest.String()}, "<nil>: The zone already has these records; there is nothing to restore."},
	} {
		c := restoreCall(editor, start, r.scope, r.more)
		for _, path := range []string{"/zones/example.com/restore", c.path} {
			c.path, c.ifMatch = path, x.zone("example.com").Newest.String()
			if got := x.do(c).want(422, "invalid_request"); got.field() != r.want {
				t.Errorf("%s %v: %s", r.scope, r.more, got.field())
			}
		}
	}
	for _, c := range []call{restoreCall(editor, start, "rrset", object{"name": "mail", "type": "A"}), restoreCall(editor, start, "batch", object{"batch": "other"})} {
		x.do(c).want(404, "not_found")
	}

	// What would leave the zone wrong is a problem of the dry run, and then an error.
	x.put("example.com", "gone", "A", "192.0.2.1")
	removed := x.put("example.com", "gone", "A")
	x.put("example.com", "gone", "CNAME", "www")
	c = restoreCall(editor, removed, "batch", nil)
	dry := x.do(c).want(200, "")
	if problems := arrayOf(dry.body["problems"]); len(problems) != 1 || objectOf(problems[0])["index"] != 0.0 ||
		objectOf(problems[0])["detail"] != "A name with a CNAME record cannot have records of other types." {
		t.Errorf("problems: %s", dry.raw)
	}
	c.path, c.ifMatch = "/zones/example.com/restore", version(dry)
	if got := x.do(c).want(422, "invalid_zone"); got.field() != "type: A name with a CNAME record cannot have records of other types." {
		t.Errorf("refused: %s", got.raw)
	}

	// Who does not see the permissions is not told of them.
	x.put("example.com", "new", "A", "192.0.2.1")
	x.permit("admin", "example.com", auth.Viewer)
	x.act("example.com", store.EnableDNSSEC)
	for session, want := range map[string][]string{
		editor: {"DNSSEC stays as it is now: its state and its keys do not come back."},
		admin:  {"DNSSEC stays as it is now: its state and its keys do not come back.", "The permissions in the zone stay as they are now."},
	} {
		var details []string
		for _, w := range arrayOf(x.do(restoreCall(session, start, "instant", nil)).want(200, "").body["warnings"]) {
			details = append(details, fmt.Sprint(objectOf(w)["detail"]))
		}
		for _, text := range want {
			if !strings.Contains(strings.Join(details, "\n"), text) {
				t.Errorf("%q is missing in %q", text, details)
			}
		}
		if len(details) != len(want) {
			t.Errorf("warnings: %q", details)
		}
	}
}

// More than a batch takes: what it would change is not in the answer, and the reason is.
func TestRestoreTooLarge(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	start := x.zone("example.com").Newest
	zone := mustName("example.com")
	for part := range 2 {
		var items []store.EditItem
		for i := range 501 {
			name := must[dns.Name](t)(dns.ParseRelativeName(fmt.Sprintf("n%d-%d", part, i), zone))
			set := must[dns.RRset](t)(dns.ParseRRset(name, dns.TypeA, 1, []string{"192.0.2.1"}, zone))
			items = append(items, store.EditItem{Key: store.RRsetKey(zone, name, dns.TypeA), Value: store.Value{RRset: &set}})
		}
		must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(items...)))
	}
	const want = "<nil>: The restoration would change 1002 sets of records: the batch has more than 1000 items; restore smaller parts, such as one batch at a time."
	for _, c := range []call{restoreCall(admin, start, "instant", nil), restoreCall(admin, start, "instant", nil)} {
		c.ifMatch = x.zone("example.com").Newest.String()
		if got := x.do(c).want(422, "invalid_request"); got.field() != want {
			t.Error(got.field())
		}
	}
}

// The zone is created again while somebody looks at what a restoration would bring: the answer has nothing of the old one.
func TestCreatedAgainMeanwhile(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	editor := x.signedIn("editor", false, false)
	x.permit("editor", "example.com", auth.Editor)
	old := x.put("example.com", "old", "A", "192.0.2.1")
	x.store.onPreview = func() {
		z := store.ZoneKey(mustName("example.com"))
		must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{Key: z, Base: x.zone("example.com").Version})))
		x.addZone("example.com")
	}
	x.do(restoreCall(editor, old, "batch", object{"value": "after"})).want(404, "not_found")
}

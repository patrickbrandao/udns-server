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
	seen, pages := map[string]bool{}, 0
	for next := ""; ; {
		got := list("?name=big&limit=1000" + next)
		items := got.items()
		if len(items) == 0 {
			t.Fatalf("empty page %d with next_cursor %v", pages+1, got.body["next_cursor"])
		}
		for _, item := range items {
			id := fmt.Sprint(item["id"])
			if seen[id] {
				t.Fatalf("duplicate batch %s on page %d", id, pages+1)
			}
			seen[id] = true
		}
		pages++
		if got.body["next_cursor"] == nil {
			break
		}
		next = got.after(next)
	}
	if len(seen) != 40 || pages < 10 || pages > 20 {
		t.Errorf("%d large batches in %d pages", len(seen), pages)
	}
}

// TestHistoryLargeBatches checks pagination over maximum-size (1,000-set) batches, single oversized batches,
// store chunk bounding, small batches filling limit, compact batches hitting the change cap, filters, and late
// invisible batches of a recreated zone.
func TestHistoryLargeBatches(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	zone := mustName("example.com")
	createID := x.zone("example.com").Version.String()

	commitBatch := func(prefix string, count int, typ dns.Type, rdata string) string {
		t.Helper()
		items := make([]store.EditItem, count)
		for i := range count {
			name := must[dns.Name](t)(dns.ParseRelativeName(fmt.Sprintf("%s%04d", prefix, i), zone))
			set := must[dns.RRset](t)(dns.ParseRRset(name, typ, 300, []string{rdata}, zone))
			items[i] = store.EditItem{Key: store.RRsetKey(zone, name, typ), Value: store.Value{RRset: &set}}
		}
		res := must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(items...)))
		return res.Version.String()
	}

	collect := func(session, query string) (ids []string, changeCounts []int, pageSizes []int) {
		t.Helper()
		seen := map[string]bool{}
		for next := ""; ; {
			got := x.do(call{method: get, path: "/zones/example.com/history" + query + next, session: session}).want(200, "")
			items := got.items()
			pageSizes = append(pageSizes, len(items))
			if len(items) == 0 && got.body["next_cursor"] != nil {
				t.Fatalf("%s: empty page with non-null next_cursor", query)
			}
			for _, item := range items {
				id := fmt.Sprint(item["id"])
				if seen[id] {
					t.Fatalf("%s: duplicate batch %s", query, id)
				}
				seen[id] = true
				ids = append(ids, id)
				changeCounts = append(changeCounts, len(arrayOf(item["changes"])))
			}
			if got.body["next_cursor"] == nil {
				break
			}
			next = got.after(next)
			if len(pageSizes) > 100 {
				t.Fatalf("%s: pagination did not terminate", query)
			}
		}
		return ids, changeCounts, pageSizes
	}

	// 1. A single maximum batch of 1,000 sets with large TXT values is always returned whole without looping.
	bigTXT := `"` + strings.Repeat("a", 200) + `"`
	txtBatch := commitBatch("txt", store.MaxBatchItems, dns.TypeTXT, bigTXT)
	ids, counts, pages := collect(admin, "?type=TXT&limit=20")
	if len(ids) != 1 || ids[0] != txtBatch || counts[0] != store.MaxBatchItems || len(pages) != 1 {
		t.Fatalf("single max TXT batch: ids=%v counts=%v pages=%v", ids, counts, pages)
	}
	ids, counts, pages = collect(admin, "?limit=20")
	if len(ids) != 2 || ids[0] != txtBatch || ids[1] != createID || counts[0] != store.MaxBatchItems || len(pages) != 2 {
		t.Fatalf("single max TXT batch + create: ids=%v counts=%v pages=%v", ids, counts, pages)
	}

	// 2. Multiple batches of 1,000 A sets paginate completely via next_cursor with no skips or duplicates.
	var wantA []string
	for b := range 3 {
		id := commitBatch(fmt.Sprintf("h%d-", b), store.MaxBatchItems, dns.TypeA, "192.0.2.1")
		wantA = append([]string{id}, wantA...)
	}
	// A first-page request over 1,000-set batches reads at most 2 batches from the store (1 for the page + 1 lookahead).
	x.store.histories, x.store.batches = 0, 0
	firstA := x.do(call{method: get, path: "/zones/example.com/history?type=A&limit=20", session: admin}).want(200, "")
	if len(firstA.items()) != 1 || fmt.Sprint(firstA.items()[0]["id"]) != wantA[0] || firstA.body["next_cursor"] == nil || x.store.batches > 2 {
		t.Fatalf("first page over 1,000-set A batches: items=%d next=%v store_batches=%d store_calls=%d",
			len(firstA.items()), firstA.body["next_cursor"], x.store.batches, x.store.histories)
	}
	ids, counts, pages = collect(admin, "?type=A&limit=20")
	if fmt.Sprint(ids) != fmt.Sprint(wantA) || len(pages) != 3 {
		t.Fatalf("3 max A batches (type=A): ids=%v want=%v pages=%v", ids, wantA, pages)
	}
	for i, c := range counts {
		if c != store.MaxBatchItems {
			t.Errorf("batch %d had %d changes, want %d", i, c, store.MaxBatchItems)
		}
	}
	wantAll := append(append([]string{}, wantA...), txtBatch, createID)
	ids, _, pages = collect(admin, "?limit=20")
	if fmt.Sprint(ids) != fmt.Sprint(wantAll) || len(pages) != 5 {
		t.Fatalf("all large batches: ids=%v want=%v pages=%v", ids, wantAll, pages)
	}
	// Name filter hits just one change in one page.
	ids, counts, pages = collect(admin, "?name=h1-0500&limit=20")
	if len(ids) != 1 || ids[0] != wantA[1] || counts[0] != 1 || len(pages) != 1 {
		t.Fatalf("name filter: ids=%v counts=%v pages=%v", ids, counts, pages)
	}

	// 3. Small batches still fill a page up to limit, and continue seamlessly into the large batches below.
	var wantSmall []string
	for i := range 25 {
		wantSmall = append([]string{x.put("example.com", fmt.Sprintf("s%02d", i), "A", "192.0.2.9").String()}, wantSmall...)
	}
	wantCombined := append(append([]string{}, wantSmall...), wantAll...)
	ids, _, pages = collect(admin, "?limit=20")
	if fmt.Sprint(ids) != fmt.Sprint(wantCombined) {
		t.Fatalf("small + large batches: got %d ids, want %d", len(ids), len(wantCombined))
	}
	if len(pages) < 2 || pages[0] != 20 {
		t.Fatalf("small batches did not fill limit=20 on first page: pages=%v", pages)
	}

	// 4. Recreated zone with a 1,000-set TXT batch and late invisible TXT batches of the old zone for an editor.
	x.addZone("recreated.example")
	rzone := mustName("recreated.example")
	editor := x.signedIn("editor", false, false)
	oldFloor := x.zone("recreated.example").Version
	x.put("recreated.example", "oldtxt", "TXT", `"old"`)
	x.do(call{method: del, path: "/zones/recreated.example", session: admin, ifMatch: oldFloor.String()}).want(204, "")
	x.addZone("recreated.example")
	x.permit("editor", "recreated.example", auth.Editor)
	newFloor := x.zone("recreated.example").Version

	// Late invisible TXT batch of the old zone, then a 1,000-set TXT batch on the new zone, then another late invisible TXT batch.
	late := func(seq uint64, label string) {
		t.Helper()
		at := x.zone("recreated.example").Newest
		at.Time, at.Server = at.Time+seq, 7
		name := must[dns.Name](t)(dns.ParseRelativeName(label, rzone))
		set := must[dns.RRset](t)(dns.ParseRRset(name, dns.TypeTXT, 60, []string{`"late"`}, rzone))
		must[store.Result](t)(x.store.Apply(t.Context(), store.Batch{
			BatchInfo: store.BatchInfo{Origin: 7, Seq: seq, Version: at, Author: "far", Source: store.SourceAPI,
				Time: time.UnixMilli(int64(at.Time)).UTC()}, //nolint:gosec // G115: it is now
			Changes: []store.Change{{Key: store.RRsetKey(rzone, name, dns.TypeTXT), Op: store.OpPut, Value: store.Value{RRset: &set}, Created: store.Creations{Zone: oldFloor}}},
		}))
	}
	late(1, "late1")
	items := make([]store.EditItem, store.MaxBatchItems)
	for i := range items {
		name := must[dns.Name](t)(dns.ParseRelativeName(fmt.Sprintf("r%04d", i), rzone))
		set := must[dns.RRset](t)(dns.ParseRRset(name, dns.TypeTXT, 300, []string{`"new"`}, rzone))
		items[i] = store.EditItem{Key: store.RRsetKey(rzone, name, dns.TypeTXT), Value: store.Value{RRset: &set}}
	}
	bigNew := must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(items...))).Version.String()
	late(2, "late2")

	var gotRecreated []string
	var recreatedPages []int
	for next := ""; ; {
		got := x.do(call{method: get, path: "/zones/recreated.example/history?limit=20" + next, session: editor}).want(200, "")
		batchItems := got.items()
		recreatedPages = append(recreatedPages, len(batchItems))
		if len(batchItems) == 0 && got.body["next_cursor"] != nil {
			t.Fatal("recreated zone: empty page with non-null next_cursor")
		}
		for _, item := range batchItems {
			gotRecreated = append(gotRecreated, fmt.Sprint(item["id"]))
		}
		if got.body["next_cursor"] == nil {
			break
		}
		next = got.after(next)
	}
	wantRecreated := []string{bigNew, newFloor.String()}
	if fmt.Sprint(gotRecreated) != fmt.Sprint(wantRecreated) || len(recreatedPages) != 2 {
		t.Fatalf("recreated zone for editor: got=%v want=%v pages=%v", gotRecreated, wantRecreated, recreatedPages)
	}
	// With type=TXT filter, bigNew is followed only by late1 (invisible TXT above floor) and pre-floor TXT: next_cursor must be null.
	onlyTXT := x.do(call{method: get, path: "/zones/recreated.example/history?type=TXT&limit=20", session: editor}).want(200, "")
	if len(onlyTXT.items()) != 1 || fmt.Sprint(onlyTXT.items()[0]["id"]) != bigNew || onlyTXT.body["next_cursor"] != nil {
		t.Fatalf("recreated zone type=TXT for editor: items=%d next=%v", len(onlyTXT.items()), onlyTXT.body["next_cursor"])
	}

	// 5. Compact batches whose combined JSON stays under historyPageSize (128 KiB) still break a page at historyPageChanges (500).
	x.addZone("compact.example")
	czone := mustName("compact.example")
	var wantCompact []string
	for b := range 3 {
		compactItems := make([]store.EditItem, 250)
		for i := range compactItems {
			name := must[dns.Name](t)(dns.ParseRelativeName(fmt.Sprintf("c%d-%d", b, i), czone))
			set := must[dns.RRset](t)(dns.ParseRRset(name, dns.TypeA, 300, []string{"192.0.2.1"}, czone))
			compactItems[i] = store.EditItem{Key: store.RRsetKey(czone, name, dns.TypeA), Value: store.Value{RRset: &set}}
		}
		res := must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(compactItems...)))
		wantCompact = append([]string{res.Version.String()}, wantCompact...)
	}
	var gotCompact []string
	var compactPages []int
	compactBytes := 0
	for next := ""; ; {
		got := x.do(call{method: get, path: "/zones/compact.example/history?type=A&limit=20" + next, session: admin}).want(200, "")
		compactBytes += len(got.raw)
		batchItems := got.items()
		compactPages = append(compactPages, len(batchItems))
		for _, item := range batchItems {
			gotCompact = append(gotCompact, fmt.Sprint(item["id"]))
		}
		if got.body["next_cursor"] == nil {
			break
		}
		next = got.after(next)
	}
	if compactBytes >= historyPageSize {
		t.Fatalf("compact batches exceeded historyPageSize (%d >= %d), so size cap masked change cap", compactBytes, historyPageSize)
	}
	if fmt.Sprint(gotCompact) != fmt.Sprint(wantCompact) || fmt.Sprint(compactPages) != "[2 1]" {
		t.Fatalf("compact batches: ids=%v want=%v pages=%v bytes=%d", gotCompact, wantCompact, compactPages, compactBytes)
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

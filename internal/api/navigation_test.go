package api

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func f22Int(t *testing.T, m map[string]any, key string) int {
	t.Helper()
	v, ok := m[key].(float64)
	if !ok {
		t.Fatalf("field %q = %T (%v), want JSON number", key, m[key], m[key])
	}
	return int(v)
}

func f22Str(t *testing.T, m map[string]any, key string) string {
	t.Helper()
	v, ok := m[key].(string)
	if !ok {
		t.Fatalf("field %q = %T (%v), want string", key, m[key], m[key])
	}
	return v
}

func f22Map(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("value %T (%v), want JSON object", v, v)
	}
	return m
}

func TestF22PaginatedListsAllModeAndCompactZones(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	// Create 7 zones across multiple TLDs and attach a record group + view + $GENERATE rule.
	zoneNames := []string{
		"a1.example.com", "a2.example.com", "a3.example.com",
		"b1.example.net", "b2.example.net",
		"c1.example.org", "c2.example.org",
	}
	x.addZone(zoneNames...)
	x.addView("a1.example.com", "internal", 10, []string{"192.0.2.0/24"}, nil)
	x.addView("a1.example.com", "hidden", 20, []string{"198.51.100.0/24"}, nil)
	x.addGroup("std-web")
	x.addGroup("secret-grp")
	if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
		Author: "test", Source: store.SourceCLI, Group: "std-web",
		Targets: []store.GroupTarget{{Zone: mustName("a1.example.com")}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
		Author: "test", Source: store.SourceCLI, Group: "secret-grp",
		Targets: []store.GroupTarget{{Zone: mustName("a1.example.com")}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.store.CreateGenerateRule(t.Context(), mustName("a1.example.com"), "", store.GenerateRule{
		Mode: dns.GenerateModeRange, Start: 1, Stop: 5, Step: 1, LHS: "g-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
	}, store.GenerateWriteMeta{Author: "test", Source: store.SourceCLI}); err != nil {
		t.Fatal(err)
	}

	// 1. Numbered pagination on GET /zones.
	p1 := x.do(call{method: get, path: "/zones?page=1&per_page=3", session: admin}).want(200, "")
	if len(p1.items()) != 3 || f22Int(t, p1.body, "total_count") != 7 ||
		f22Int(t, p1.body, "page") != 1 || f22Int(t, p1.body, "per_page") != 3 ||
		f22Int(t, p1.body, "total_pages") != 3 || p1.body["truncated"] != false ||
		p1.body["next_cursor"] == nil {
		t.Fatalf("zones page 1 unexpected: %s", p1.raw)
	}
	p3 := x.do(call{method: get, path: "/zones?page=3&per_page=3", session: admin}).want(200, "")
	if len(p3.items()) != 1 || p3.body["next_cursor"] != nil || f22Int(t, p3.body, "total_count") != 7 {
		t.Fatalf("zones page 3 unexpected: %s", p3.raw)
	}
	// Beyond last page returns empty list with exact total_count.
	p4 := x.do(call{method: get, path: "/zones?page=4&per_page=3", session: admin}).want(200, "")
	if len(p4.items()) != 0 || p4.body["next_cursor"] != nil || f22Int(t, p4.body, "total_count") != 7 {
		t.Fatalf("zones page 4 unexpected: %s", p4.raw)
	}
	// Empty filter returns total_pages=0.
	pEmpty := x.do(call{method: get, path: "/zones?search=doesnotexist&page=1&per_page=10", session: admin}).want(200, "")
	if len(pEmpty.items()) != 0 || f22Int(t, pEmpty.body, "total_count") != 0 || f22Int(t, pEmpty.body, "total_pages") != 0 {
		t.Fatalf("zones empty unexpected: %s", pEmpty.raw)
	}

	// 2. All mode + MaxAllItems ceiling truncation.
	x.MaxAllItems = 5
	allTrunc := x.do(call{method: get, path: "/zones?per_page=all", session: admin}).want(200, "")
	if len(allTrunc.items()) != 5 || f22Int(t, allTrunc.body, "total_count") != 7 ||
		allTrunc.body["truncated"] != true || allTrunc.body["next_cursor"] != nil ||
		f22Int(t, allTrunc.body, "page") != 1 || f22Int(t, allTrunc.body, "per_page") != 5 ||
		f22Int(t, allTrunc.body, "total_pages") != 1 {
		t.Fatalf("zones per_page=all truncated unexpected: %s", allTrunc.raw)
	}
	allLimit := x.do(call{method: get, path: "/zones?limit=all&page=1", session: admin}).want(200, "")
	if len(allLimit.items()) != 5 || allLimit.body["truncated"] != true {
		t.Fatalf("zones limit=all&page=1 unexpected: %s", allLimit.raw)
	}
	x.MaxAllItems = 100
	allFull := x.do(call{method: get, path: "/zones?per_page=all", session: admin}).want(200, "")
	if len(allFull.items()) != 7 || allFull.body["truncated"] != false || allFull.body["next_cursor"] != nil {
		t.Fatalf("zones per_page=all full unexpected: %s", allFull.raw)
	}

	// 3. fields=compact (valid + multi-tenant view/group isolation + invalid value refused).
	x.do(call{method: get, path: "/zones?fields=invalid", session: admin}).want(400, "malformed_request")
	compactAdmin := x.do(call{method: get, path: "/zones?fields=compact&search=a1.example.com", session: admin}).want(200, "")
	if len(compactAdmin.items()) != 1 {
		t.Fatalf("compact admin items = %d, want 1", len(compactAdmin.items()))
	}
	cItem := compactAdmin.items()[0]
	if _, hasSerial := cItem["serial"]; hasSerial {
		t.Fatalf("compact zone must omit full-only field serial: %v", cItem)
	}
	if cItem["name"] != "a1.example.com" || f22Int(t, cItem, "generate_rule_count") != 1 {
		t.Fatalf("compact zone fields unexpected: %v", cItem)
	}

	// Multi-tenant explicit-view user on a1.example.com (@default=none, internal=viewer) + full viewer on b1.example.net.
	scopedSess := x.signedIn("scoped-compact", false, false)
	x.putScopedPerm("scoped-compact", "a1.example.com", auth.Viewer, "explicit", map[string]auth.Role{"@default": auth.None, "internal": auth.Viewer})
	x.permit("scoped-compact", "b1.example.net", auth.Viewer)
	x.permitGroup("scoped-compact", "std-web", auth.GroupViewer)
	x.putViewRecord("a1.example.com", "internal", "onlyint", "A", "192.0.2.77")

	compactScoped := x.do(call{method: get, path: "/zones?fields=compact&per_page=all", session: scopedSess}).want(200, "")
	if f22Int(t, compactScoped.body, "total_count") != 2 || len(compactScoped.items()) != 2 {
		t.Fatalf("scoped compact total_count/items: %s", compactScoped.raw)
	}
	for _, it := range compactScoped.items() {
		if it["name"] == "a1.example.com" {
			if it["default_view_role"] != nil {
				t.Fatalf("a1.example.com default_view_role must be null: %v", it)
			}
			if f22Int(t, it, "generate_rule_count") != 0 || f22Int(t, it, "rrset_count") != 1 {
				t.Fatalf("a1.example.com leaked default-view counts: %v", it)
			}
			if len(arrayOf(it["record_groups"])) != 0 {
				t.Fatalf("a1.example.com leaked default-view record_groups: %v", it)
			}
			av := arrayOf(it["accessible_views"])
			if len(av) != 1 || av[0] != "internal" {
				t.Fatalf("a1.example.com accessible_views = %v, want [internal]", av)
			}
		}
	}

	// 4. Parameter conflict / mutual exclusion checks.
	for _, bad := range []string{
		"/zones?page=1&cursor=abc",
		"/zones?limit=10&per_page=20",
		"/zones?limit=all&per_page=10",
		"/zones?limit=all&cursor=abc",
		"/zones?per_page=all&page=2",
		"/zones?per_page=0",
		"/zones?per_page=1001",
		"/zones?per_page=ALL",
		"/zones?page=0",
		"/zones?fields=full&limit=5&per_page=6",
	} {
		x.do(call{method: get, path: bad, session: admin}).want(400, "malformed_request")
	}

	// 5. GET /zones/{zone}/rrsets: numbered pagination, include_inherited=true, AND all mode bypasses 1 MiB pageSize!
	for i := range 45 {
		x.put("a2.example.com", fmt.Sprintf("big%02d", i), "TXT", `"a"`+strings.Repeat(` "`+strings.Repeat("x", 255)+`"`, 120))
	}
	// Legacy limit=1000 still cuts at 1 MiB, gives next_cursor, and omits page/per_page/total_pages (no contradictory total_pages=1!).
	rrCursor := x.do(call{method: get, path: "/zones/a2.example.com/rrsets?limit=1000&search=big", session: admin}).want(200, "")
	if len(rrCursor.items()) >= 45 || rrCursor.body["next_cursor"] == nil || f22Int(t, rrCursor.body, "total_count") != 45 {
		t.Fatalf("legacy rrsets limit=1000 expected 1 MiB split with total_count=45, got items=%d total=%v next=%v",
			len(rrCursor.items()), rrCursor.body["total_count"], rrCursor.body["next_cursor"])
	}
	for _, field := range []string{"page", "per_page", "total_pages"} {
		if _, present := rrCursor.body[field]; present {
			t.Fatalf("1 MiB cut rrsets limit=1000 must omit %q when next_cursor!=null, got %v", field, rrCursor.body[field])
		}
	}
	// Same coherence on include_inherited=true (listPaginated path) when cut by 1 MiB!
	rrInhCut := x.do(call{method: get, path: "/zones/a2.example.com/rrsets?include_inherited=true&limit=1000&search=big", session: admin}).want(200, "")
	if len(rrInhCut.items()) >= 45 || rrInhCut.body["next_cursor"] == nil || f22Int(t, rrInhCut.body, "total_count") != 45 {
		t.Fatalf("legacy include_inherited limit=1000 expected 1 MiB split, got items=%d total=%v next=%v",
			len(rrInhCut.items()), rrInhCut.body["total_count"], rrInhCut.body["next_cursor"])
	}
	for _, field := range []string{"page", "per_page", "total_pages"} {
		if _, present := rrInhCut.body[field]; present {
			t.Fatalf("1 MiB cut include_inherited limit=1000 must omit %q when next_cursor!=null, got %v", field, rrInhCut.body[field])
		}
	}
	// Explicit numbered page=1&per_page=45 returns ALL 45 (>1 MiB) cleanly without contradictory total_pages!
	rrNumAll := x.do(call{method: get, path: "/zones/a2.example.com/rrsets?page=1&per_page=45&search=big", session: admin}).want(200, "")
	if len(rrNumAll.items()) != 45 || rrNumAll.body["next_cursor"] != nil || f22Int(t, rrNumAll.body, "total_pages") != 1 {
		t.Fatalf("rrsets page=1&per_page=45 unexpected: items=%d total_pages=%v next=%v",
			len(rrNumAll.items()), rrNumAll.body["total_pages"], rrNumAll.body["next_cursor"])
	}
	// per_page=all returns ALL 45 huge TXT RRsets in a single response without 1 MiB cutoff!
	rrAll := x.do(call{method: get, path: "/zones/a2.example.com/rrsets?per_page=all&search=big", session: admin}).want(200, "")
	if len(rrAll.items()) != 45 || rrAll.body["next_cursor"] != nil || rrAll.body["truncated"] != false ||
		f22Int(t, rrAll.body, "total_count") != 45 {
		t.Fatalf("rrsets per_page=all got items=%d total=%v truncated=%v next=%v, want 45/45/false/nil",
			len(rrAll.items()), rrAll.body["total_count"], rrAll.body["truncated"], rrAll.body["next_cursor"])
	}
	// MaxAllItems truncation on rrsets.
	x.MaxAllItems = 10
	rrAllTrunc := x.do(call{method: get, path: "/zones/a2.example.com/rrsets?limit=all&search=big", session: admin}).want(200, "")
	if len(rrAllTrunc.items()) != 10 || rrAllTrunc.body["truncated"] != true || f22Int(t, rrAllTrunc.body, "total_count") != 45 {
		t.Fatalf("rrsets limit=all truncated got items=%d total=%v trunc=%v", len(rrAllTrunc.items()), rrAllTrunc.body["total_count"], rrAllTrunc.body["truncated"])
	}
	x.MaxAllItems = 1000
	// Numbered page on rrsets.
	rrP2 := x.do(call{method: get, path: "/zones/a2.example.com/rrsets?page=2&per_page=10&search=big", session: admin}).want(200, "")
	if len(rrP2.items()) != 10 || f22Int(t, rrP2.body, "total_pages") != 5 || rrP2.body["next_cursor"] == nil {
		t.Fatalf("rrsets page=2 unexpected: items=%d total_pages=%v", len(rrP2.items()), rrP2.body["total_pages"])
	}
	// include_inherited=true numbered pagination & all mode.
	x.putGroupRec("std-web", "grp-host", "A", "192.0.2.9")
	rrInh := x.do(call{method: get, path: "/zones/a1.example.com/rrsets?include_inherited=true&per_page=all", session: admin}).want(200, "")
	if f22Int(t, rrInh.body, "total_count") != len(rrInh.items()) || rrInh.body["truncated"] != false {
		t.Fatalf("rrsets include_inherited all unexpected: %s", rrInh.raw)
	}

	// 6. GET /record-groups & GET /record-groups/{group}/rrsets numbered + all mode.
	for i := range 4 {
		x.addGroup(fmt.Sprintf("grp-%d", i))
		x.putGroupRec("std-web", fmt.Sprintf("h%d", i), "A", fmt.Sprintf("192.0.2.%d", 20+i))
	}
	rgP2 := x.do(call{method: get, path: "/record-groups?page=2&per_page=2", session: admin}).want(200, "")
	if len(rgP2.items()) != 2 || f22Int(t, rgP2.body, "total_count") != 6 || f22Int(t, rgP2.body, "total_pages") != 3 {
		t.Fatalf("record-groups page 2 unexpected: %s", rgP2.raw)
	}
	x.MaxAllItems = 3
	rgAll := x.do(call{method: get, path: "/record-groups?per_page=all", session: admin}).want(200, "")
	if len(rgAll.items()) != 3 || rgAll.body["truncated"] != true || f22Int(t, rgAll.body, "total_count") != 6 {
		t.Fatalf("record-groups all truncated unexpected: %s", rgAll.raw)
	}
	grAll := x.do(call{method: get, path: "/record-groups/std-web/rrsets?limit=all", session: admin}).want(200, "")
	if len(grAll.items()) != 3 || grAll.body["truncated"] != true || f22Int(t, grAll.body, "total_count") != 5 {
		t.Fatalf("group rrsets all truncated unexpected: %s", grAll.raw)
	}
	x.MaxAllItems = 100
	grP2 := x.do(call{method: get, path: "/record-groups/std-web/rrsets?page=2&per_page=2", session: admin}).want(200, "")
	if len(grP2.items()) != 2 || f22Int(t, grP2.body, "total_count") != 5 || f22Int(t, grP2.body, "total_pages") != 3 {
		t.Fatalf("group rrsets page 2 unexpected: %s", grP2.raw)
	}
}

func TestF22LazyDomainTreeEndpointsAndIsolation(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	// Build a rich hierarchy: TLDs (com, in-addr.arpa, ip6.arpa, secret-tld), hosted subzones (6 levels deep!),
	// named views, record groups, disabled zone/record, and $GENERATE rules.
	x.addZone(
		"example.com",
		"api.example.com",
		"v1.api.example.com",
		"eu.v1.api.example.com",
		"edge.eu.v1.api.example.com",
		"deep.edge.eu.v1.api.example.com", // 6th level -> flattened to depth 5 cleanly!
		"0/25.2.0.192.in-addr.arpa",
		"0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
		"hidden.secret-tld",
		"sub.hidden.secret-tld",
		"disabled.example.com",
	)
	if _, err := x.store.SetZoneOptions(t.Context(), store.ZoneOptionsChange{
		Author: "test", Source: store.SourceCLI, Zone: store.ZoneKey(mustName("disabled.example.com")),
		Base: x.zone("disabled.example.com").Version, SetDisabled: true, Disabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	x.put("example.com", "www", "A", "192.0.2.1")
	x.put("example.com", "app.prod.k8s", "A", "192.0.2.10")
	x.put("example.com", "db.prod.k8s", "A", "192.0.2.11")
	x.put("example.com", "web.stage.k8s", "A", "192.0.2.12")
	x.addView("example.com", "internal", 10, []string{"10.0.0.0/8"}, nil)
	x.addView("example.com", "eu", 20, []string{"192.0.2.0/24"}, nil)
	x.addView("example.com", "hidden-v", 30, []string{"198.51.100.0/24"}, nil)
	x.putViewRecord("example.com", "internal", "int-host", "A", "10.0.0.5")
	x.putViewRecord("example.com", "eu", "eu-host", "A", "192.0.2.88")
	x.putViewRecord("example.com", "hidden-v", "secret-host", "A", "198.51.100.5")

	x.addGroup("std-web")
	x.addGroup("hidden-grp")
	x.putGroupRec("std-web", "cdn", "A", "192.0.2.50")
	x.putGroupRec("std-web", "mail", "A", "192.0.2.51")
	if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
		Author: "test", Source: store.SourceCLI, Group: "std-web",
		Targets: []store.GroupTarget{
			{Zone: mustName("example.com")},
			{Zone: mustName("hidden.secret-tld")},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
		Author: "test", Source: store.SourceCLI, Group: "hidden-grp",
		Targets: []store.GroupTarget{{Zone: mustName("example.com")}},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Admin GET /tree: verifies TLD grouping (com, in-addr.arpa, ip6.arpa, secret-tld), 6-level nesting, and include_disabled=false.
	rootAdmin := x.do(call{method: get, path: "/tree", session: admin}).want(200, "")
	if f22Int(t, rootAdmin.body, "total_zones") != 11 || f22Int(t, rootAdmin.body, "total_groups") != 2 {
		t.Fatalf("admin /tree totals unexpected: %s", rootAdmin.raw)
	}
	var gotTLDs []string
	for _, tld := range arrayOf(rootAdmin.body["tlds"]) {
		gotTLDs = append(gotTLDs, fmt.Sprint(f22Map(t, tld)["tld"]))
	}
	wantTLDs := []string{"com", "in-addr.arpa", "ip6.arpa", "secret-tld"}
	if !slices.Equal(gotTLDs, wantTLDs) {
		t.Fatalf("admin /tree TLDs = %v, want %v", gotTLDs, wantTLDs)
	}
	rootNoDis := x.do(call{method: get, path: "/tree?include_disabled=false", session: admin}).want(200, "")
	if f22Int(t, rootNoDis.body, "total_zones") != 10 || strings.Contains(string(rootNoDis.raw), "disabled.example.com") {
		t.Fatalf("admin /tree?include_disabled=false leaked disabled zone: %s", rootNoDis.raw)
	}

	// 2. Scoped user: sees sub.hidden.secret-tld (WITHOUT parent hidden.secret-tld!) and explicit views on example.com (@default=none, internal+eu=viewer).
	scoped := x.signedIn("tree-user", false, false)
	x.permit("tree-user", "sub.hidden.secret-tld", auth.Viewer)
	x.putScopedPerm("tree-user", "example.com", auth.Viewer, "explicit", map[string]auth.Role{
		"@default": auth.None,
		"internal": auth.Viewer,
		"eu":       auth.Viewer,
	})
	x.permitGroup("tree-user", "std-web", auth.GroupViewer)

	rootScoped := x.do(call{method: get, path: "/tree", session: scoped}).want(200, "")
	if f22Int(t, rootScoped.body, "total_zones") != 2 || f22Int(t, rootScoped.body, "total_groups") != 1 {
		t.Fatalf("scoped /tree totals unexpected: %s", rootScoped.raw)
	}
	if strings.Contains(string(rootScoped.raw), `"hidden.secret-tld"`) || strings.Contains(string(rootScoped.raw), "hidden-grp") ||
		strings.Contains(string(rootScoped.raw), "in-addr.arpa") || strings.Contains(string(rootScoped.raw), "hidden-v") {
		t.Fatalf("scoped /tree leaked hidden resources: %s", rootScoped.raw)
	}
	// std-web zone_count must be 0 for scoped (attached to example.com/@default and hidden.secret-tld, neither visible!).
	if rg := f22Map(t, arrayOf(rootScoped.body["record_groups"])[0]); f22Int(t, rg, "zone_count") != 0 {
		t.Fatalf("scoped /tree std-web zone_count = %v, want 0", rg["zone_count"])
	}

	// 3. GET /tree/zone/{zone} isolation & views_mode=explicit behavior.
	// Hidden zone -> 404.
	x.do(call{method: get, path: "/tree/zone/hidden.secret-tld", session: scoped}).want(404, "not_found")
	// Explicit @default when @default == none -> 403 view_access_denied.
	x.do(call{method: get, path: "/tree/zone/example.com?view=@default", session: scoped}).want(403, "view_access_denied")
	// Hidden named view -> 404.
	x.do(call{method: get, path: "/tree/zone/example.com?view=hidden-v", session: scoped}).want(404, "not_found")
	// Omitted view with >=2 accessible named views and @default==none: lists only accessible views, branch=null!
	ztMulti := x.do(call{method: get, path: "/tree/zone/example.com", session: scoped}).want(200, "")
	if ztMulti.body["branch"] != nil || len(arrayOf(ztMulti.body["views"])) != 2 || strings.Contains(string(ztMulti.raw), "hidden-v") || strings.Contains(string(ztMulti.raw), "@default") {
		t.Fatalf("scoped multi-view /tree/zone unexpected: %s", ztMulti.raw)
	}
	// Omitted view with prefix when @default==none & >=2 views -> 403 view_access_denied!
	x.do(call{method: get, path: "/tree/zone/example.com?prefix=k8s", session: scoped}).want(403, "view_access_denied")
	// Explicit ?view=internal -> 200, shows int-host, ZERO default-view records (www, k8s, cdn)!
	ztInt := x.do(call{method: get, path: "/tree/zone/example.com?view=internal", session: scoped}).want(200, "")
	if !strings.Contains(string(ztInt.raw), "int-host") || strings.Contains(string(ztInt.raw), `"www"`) || strings.Contains(string(ztInt.raw), "cdn") {
		t.Fatalf("scoped ?view=internal leaked default view or missed int-host: %s", ztInt.raw)
	}

	// Single-view user (@default=none, ONLY internal=viewer) -> omitted view auto-expands internal!
	singleView := x.signedIn("single-view-user", false, false)
	x.putScopedPerm("single-view-user", "example.com", auth.Viewer, "explicit", map[string]auth.Role{
		"@default": auth.None,
		"internal": auth.Viewer,
	})
	ztSingle := x.do(call{method: get, path: "/tree/zone/example.com", session: singleView}).want(200, "")
	if ztSingle.body["branch"] == nil || !strings.Contains(string(ztSingle.raw), "int-host") || strings.Contains(string(ztSingle.raw), `"www"`) {
		t.Fatalf("single-view auto-expand unexpected: %s", ztSingle.raw)
	}

	// 4. Admin lazy expansion with depth, prefix, and cursor pagination (including nested child next_cursor!).
	ztDepth := x.do(call{method: get, path: "/tree/zone/example.com?prefix=k8s&depth=2&limit=1", session: admin}).want(200, "")
	br := f22Map(t, ztDepth.body["branch"])
	if f22Int(t, br, "total_children") != 2 || len(arrayOf(br["children"])) != 1 || br["next_cursor"] == nil {
		t.Fatalf("admin /tree/zone prefix=k8s limit=1 unexpected: %s", ztDepth.raw)
	}
	// Follow top-level next_cursor for k8s!
	cur := f22Str(t, br, "next_cursor")
	ztNext := x.do(call{method: get, path: "/tree/zone/example.com?prefix=k8s&depth=2&limit=1&cursor=" + url.QueryEscape(cur), session: admin}).want(200, "")
	brNext := f22Map(t, ztNext.body["branch"])
	if len(arrayOf(brNext["children"])) != 1 || brNext["next_cursor"] != nil {
		t.Fatalf("admin /tree/zone k8s page 2 unexpected: %s", ztNext.raw)
	}
	// Follow nested child next_cursor (prod.k8s has 2 children: app, db; limit=1 emitted child.next_cursor!).
	firstChild := f22Map(t, arrayOf(br["children"])[0])
	if firstChild["label"] == "prod" && firstChild["next_cursor"] != nil {
		nestedCur := f22Str(t, firstChild, "next_cursor")
		ztNested := x.do(call{method: get, path: "/tree/zone/example.com?prefix=prod.k8s&limit=1&cursor=" + url.QueryEscape(nestedCur), session: admin}).want(200, "")
		if len(arrayOf(f22Map(t, ztNested.body["branch"])["children"])) != 1 {
			t.Fatalf("nested cursor follow-up unexpected: %s", ztNested.raw)
		}
	}
	// Invalid depth / prefix -> 400 malformed_request.
	x.do(call{method: get, path: "/tree/zone/example.com?depth=5", session: admin}).want(400, "malformed_request")
	x.do(call{method: get, path: "/tree/zone/example.com?prefix=a..b", session: admin}).want(400, "malformed_request")
	x.do(call{method: get, path: "/tree/zone/example.com?prefix=", session: admin}).want(400, "malformed_request")

	// 5. GET /tree/group/{group}: pagination + linked_zones isolation + 404 anti-oracle.
	x.do(call{method: get, path: "/tree/group/hidden-grp", session: scoped}).want(404, "not_found")
	x.do(call{method: get, path: "/tree/group/nonexistent-grp", session: scoped}).want(404, "not_found")
	gtScoped := x.do(call{method: get, path: "/tree/group/std-web?limit=1", session: scoped}).want(200, "")
	if f22Int(t, gtScoped.body, "total_records") != 2 || len(arrayOf(gtScoped.body["records"])) != 1 ||
		gtScoped.body["next_cursor"] == nil || len(arrayOf(gtScoped.body["linked_zones"])) != 0 {
		t.Fatalf("scoped /tree/group/std-web unexpected: %s", gtScoped.raw)
	}
	gtCur := f22Str(t, gtScoped.body, "next_cursor")
	gtScoped2 := x.do(call{method: get, path: "/tree/group/std-web?limit=1&cursor=" + url.QueryEscape(gtCur), session: scoped}).want(200, "")
	if len(arrayOf(gtScoped2.body["records"])) != 1 || gtScoped2.body["next_cursor"] != nil {
		t.Fatalf("scoped /tree/group/std-web page 2 unexpected: %s", gtScoped2.raw)
	}
	// Admin sees both linked zones!
	gtAdmin := x.do(call{method: get, path: "/tree/group/std-web", session: admin}).want(200, "")
	if len(arrayOf(gtAdmin.body["linked_zones"])) != 2 {
		t.Fatalf("admin /tree/group/std-web linked_zones = %d, want 2: %s", len(arrayOf(gtAdmin.body["linked_zones"])), gtAdmin.raw)
	}
}

func TestF22GlobalSearchRecordsModesIsolationAndRegex(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	x.addZone("alpha.example.com", "beta.example.net", "2.0.192.in-addr.arpa")
	x.put("alpha.example.com", "web-01.prod", "A", "192.0.2.10")
	x.put("alpha.example.com", "web-02.prod", "A", "192.0.2.11")
	x.put("alpha.example.com", "api.stage", "CNAME", "web-01.prod.alpha.example.com.")
	x.put("beta.example.net", "secret-host", "A", "198.51.100.77")

	x.addView("alpha.example.com", "internal", 10, []string{"10.0.0.0/8"}, nil)
	x.addView("alpha.example.com", "hidden-v", 20, []string{"198.51.100.0/24"}, nil)
	x.putViewRecord("alpha.example.com", "internal", "int-app", "A", "10.0.0.42")
	x.putViewRecord("alpha.example.com", "hidden-v", "secret-view-app", "A", "10.0.0.99")

	// Record Group + attach.
	x.addGroup("shared-g")
	x.putGroupRec("shared-g", "cdn-edge", "A", "203.0.113.5")
	if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
		Author: "test", Source: store.SourceCLI, Group: "shared-g",
		Targets: []store.GroupTarget{{Zone: mustName("alpha.example.com")}},
	}); err != nil {
		t.Fatal(err)
	}

	// Linked-pair $GENERATE rule on alpha.example.com -> 2.0.192.in-addr.arpa (for D-0067 test!).
	if _, _, err := x.store.CreateGenerateRule(t.Context(), mustName("alpha.example.com"), "", store.GenerateRule{
		ID:         "fwd-gen-uuid-1234",
		Mode:       dns.GenerateModeCIDR,
		CIDR:       "192.0.2.128/29",
		TTL:        300,
		Type:       "A",
		Template:   "pool-{ip}",
		LinkedPair: true,
		LinkedZone: "2.0.192.in-addr.arpa.",
	}, store.GenerateWriteMeta{Author: "test", Source: store.SourceCLI}); err != nil {
		t.Fatal(err)
	}

	// 1. All 5 match modes + auto-detection (/regex/, wildcard *, exact prioritized).
	exactAllViews := x.do(call{method: get, path: "/search/records?q=web-01.prod.alpha.example.com&match=exact", session: admin}).want(200, "")
	if f22Int(t, exactAllViews.body, "total_count") != 3 {
		t.Fatalf("exact search across all 3 views unexpected: %s", exactAllViews.raw)
	}
	exact := x.do(call{method: get, path: "/search/records?q=web-01.prod.alpha.example.com&match=exact&view=@default", session: admin}).want(200, "")
	if f22Int(t, exact.body, "total_count") != 1 || exact.items()[0]["fqdn"] != "web-01.prod.alpha.example.com" {
		t.Fatalf("exact search on @default unexpected: %s", exact.raw)
	}
	wild := x.do(call{method: get, path: "/search/records?q=web-0%3F.prod.*&view=@default", session: admin}).want(200, "")
	if wild.body["effective_match_mode"] != "wildcard" || f22Int(t, wild.body, "total_count") != 2 {
		t.Fatalf("auto wildcard unexpected: %s", wild.raw)
	}
	reRes := x.do(call{method: get, path: "/search/records?q=" + url.QueryEscape("/^web-[0-9]{2}\\.prod\\./") + "&view=@default", session: admin}).want(200, "")
	if reRes.body["effective_match_mode"] != "regex" || f22Int(t, reRes.body, "total_count") != 2 {
		t.Fatalf("auto regex unexpected: %s", reRes.raw)
	}
	valRes := x.do(call{method: get, path: "/search/records?q=203.0.113.5&scope=value", session: admin}).want(200, "")
	if f22Int(t, valRes.body, "total_count") < 2 { // both zone_record (group inherited) and group_record definition!
		t.Fatalf("scope=value expected >=2 (zone + group definition), got: %s", valRes.raw)
	}

	// 2. O(1) $GENERATE search (by FQDN and by IP) + D-0067 redaction for reverse-only viewer!
	genFQDN := x.do(call{method: get, path: "/search/records?q=pool-192-0-2-129.alpha.example.com&source=generate", session: admin}).want(200, "")
	if f22Int(t, genFQDN.body, "total_count") != 1 || genFQDN.items()[0]["origin"] != "generate" ||
		genFQDN.items()[0]["generate_rule_id"] != "fwd-gen-uuid-1234" {
		t.Fatalf("generate FQDN search unexpected: %s", genFQDN.raw)
	}
	revViewer := x.signedIn("rev-only", false, false)
	x.permit("rev-only", "2.0.192.in-addr.arpa", auth.Viewer)
	revGen := x.do(call{method: get, path: "/search/records?q=129.2.0.192.in-addr.arpa&source=generate", session: revViewer}).want(200, "")
	if f22Int(t, revGen.body, "total_count") != 1 {
		t.Fatalf("reverse viewer generate search unexpected: %s", revGen.raw)
	}
	rid, _ := revGen.items()[0]["generate_rule_id"].(string)
	if !strings.HasPrefix(rid, "paired-") || strings.Contains(rid, "fwd-gen-uuid-1234") {
		t.Fatalf("D-0067 failed to sanitize inherited generate_rule_id: got %q", rid)
	}

	// 3. Invalid RE2 regex -> 422 invalid_regex (never reflects raw secret input!).
	for _, badRe := range []string{"[unclosed", "(?=lookahead)", "a(?P<bad"} {
		res := x.do(call{method: get, path: "/search/records?q=" + url.QueryEscape(badRe) + "&match=regex", session: admin}).want(422, "invalid_regex")
		if strings.Contains(string(res.raw), badRe) {
			t.Fatalf("422 invalid_regex echoed raw pattern %q: %s", badRe, res.raw)
		}
	}
	// Invalid regex even when scoped to an inaccessible zone still returns 422 invalid_regex!
	x.do(call{method: get, path: "/search/records?q=[bad&match=regex&zone=beta.example.net", session: revViewer}).want(422, "invalid_regex")

	// 4. Multi-tenant zero-oracle + explicit view isolation!
	expUser := x.signedIn("exp-search", false, false)
	x.putScopedPerm("exp-search", "alpha.example.com", auth.Viewer, "explicit", map[string]auth.Role{
		"@default": auth.None,
		"internal": auth.Viewer,
	})
	// Out-of-scope zone, out-of-scope view, @default when denied, and unscoped query for hidden records ALL return 200 empty!
	for _, path := range []string{
		"/search/records?q=secret&zone=beta.example.net",
		"/search/records?q=secret-view-app&zone=alpha.example.com&view=hidden-v",
		"/search/records?q=web-01&zone=alpha.example.com&view=@default",
		"/search/records?q=web-01",
		"/search/records?q=cdn-edge",
	} {
		got := x.do(call{method: get, path: path, session: expUser}).want(200, "")
		if f22Int(t, got.body, "total_count") != 0 || len(got.items()) != 0 {
			t.Fatalf("exp-search leaked records on %s: %s", path, got.raw)
		}
	}
	// Allowed view "internal" finds int-app!
	intHit := x.do(call{method: get, path: "/search/records?q=int-app&view=internal", session: expUser}).want(200, "")
	if f22Int(t, intHit.body, "total_count") != 1 || intHit.items()[0]["view"] != "internal" {
		t.Fatalf("exp-search internal hit unexpected: %s", intHit.raw)
	}

	// 5. Pagination (page/per_page AND cursor/limit) + parameter refusals.
	sp1 := x.do(call{method: get, path: "/search/records?q=example&page=1&per_page=2", session: admin}).want(200, "")
	total := f22Int(t, sp1.body, "total_count")
	if total < 3 || len(sp1.items()) != 2 || sp1.body["next_cursor"] == nil {
		t.Fatalf("search page 1 unexpected: %s", sp1.raw)
	}
	scur := f22Str(t, sp1.body, "next_cursor")
	spCur := x.do(call{method: get, path: "/search/records?q=example&limit=2&cursor=" + url.QueryEscape(scur), session: admin}).want(200, "")
	if len(spCur.items()) == 0 || f22Int(t, spCur.body, "total_count") != total {
		t.Fatalf("search cursor page 2 unexpected: %s", spCur.raw)
	}
	for _, bad := range []string{
		"/search/records",
		"/search/records?q=",
		"/search/records?q=" + strings.Repeat("a", 256),
		"/search/records?q=a&match=bogus",
		"/search/records?q=a&scope=bogus",
		"/search/records?q=a&source=bogus",
		"/search/records?q=a&per_page=501",
		"/search/records?q=a&limit=501",
		"/search/records?q=a&limit=10&per_page=20",
		"/search/records?q=a&page=1&cursor=" + url.QueryEscape(scur),
	} {
		x.do(call{method: get, path: bad, session: admin}).want(400, "malformed_request")
	}

	// 6. ACME-only and HasRules tokens refused on /tree* and /search/records!
	_, acmeTok := x.addToken(admin, auth.NewToken{Name: "acme-nav", Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true}})
	_, ruleTok := x.addToken(admin, auth.NewToken{Name: "rule-nav", Scope: auth.Scope{
		Role: auth.Editor, Zones: []dns.Name{mustName("alpha.example.com")},
		Rules: []auth.Rule{{Pattern: "web-01.prod.alpha.example.com", Types: []dns.Type{dns.TypeA}}},
	}})
	for _, p := range []string{"/tree", "/tree/zone/alpha.example.com", "/tree/group/shared-g", "/search/records?q=web"} {
		x.do(call{method: get, path: p, token: acmeTok}).want(403, "credential_not_accepted")
		x.do(call{method: get, path: p, token: ruleTok}).want(403, "forbidden")
	}
}

func (x *tester) putScopedPerm(account, zone string, role auth.Role, viewsMode string, views map[string]auth.Role) {
	x.t.Helper()
	caller := x.Auth.Operator()
	if _, err := x.Auth.SetZonePermission(x.t.Context(), caller, account, mustName(zone), auth.PermissionInput{
		Role:      role,
		ViewsMode: viewsMode,
		Views:     views,
	}, store.Version{}); err != nil {
		x.t.Fatal(err)
	}
}

func (x *tester) putViewRecord(zone, view, relName, typ, data string) {
	x.t.Helper()
	z := mustName(zone)
	n, err := dns.ParseRelativeName(relName, z)
	if err != nil {
		x.t.Fatal(err)
	}
	t, err := dns.ParseType(typ)
	if err != nil {
		x.t.Fatal(err)
	}
	rr, err := dns.ParseRRset(n, t, 300, []string{data}, z)
	if err != nil {
		x.t.Fatal(err)
	}
	if _, err := x.store.Commit(x.t.Context(), store.Edit{
		Author: "test", Source: store.SourceCLI,
		Items: []store.EditItem{{Key: store.RRsetViewKey(z, view, n, t), Value: store.Value{RRset: &rr}}},
	}); err != nil {
		x.t.Fatal(err)
	}
}

func (x *tester) putGroupRec(group, owner, typ, data string) {
	x.t.Helper()
	t, err := dns.ParseType(typ)
	if err != nil {
		x.t.Fatal(err)
	}
	if _, err := x.store.CommitGroupRRsets(x.t.Context(), store.GroupBatchRequest{
		Author: "test", Source: store.SourceCLI, Group: group,
		Edits: []store.GroupRRsetEdit{{Owner: owner, Type: t, TTL: 300, Records: []string{data}}},
	}); err != nil {
		x.t.Fatal(err)
	}
}

func TestF22RecordRulesPreFilterUTF8RootZoneAndD0067(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	x.addZone("rules.example.com", "bigrules.example.com")
	x.put("rules.example.com", "app.allowed", "A", "192.0.2.10")
	x.put("rules.example.com", "secret.hidden", "A", "192.0.2.99")
	x.put("rules.example.com", "other", "A", "192.0.2.98")
	x.addView("rules.example.com", "v1", 10, []string{"10.0.0.0/8"}, nil)
	x.addView("rules.example.com", "v2", 20, []string{"198.51.100.0/24"}, nil)
	x.putViewRecord("rules.example.com", "v1", "ok.allowed", "A", "10.0.0.10")
	x.putViewRecord("rules.example.com", "v1", "nope.hidden", "A", "10.0.0.99")
	x.putViewRecord("rules.example.com", "v2", "only-hidden", "A", "198.51.100.5")

	// Add 1 active + 1 disabled $GENERATE rule on rules.example.com to verify generate_rule_count consistency!
	if _, _, err := x.store.CreateGenerateRule(t.Context(), mustName("rules.example.com"), "", store.GenerateRule{
		Mode: dns.GenerateModeRange, Start: 1, Stop: 3, Step: 1, LHS: "act-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
	}, store.GenerateWriteMeta{Author: "test", Source: store.SourceCLI}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.store.CreateGenerateRule(t.Context(), mustName("rules.example.com"), "", store.GenerateRule{
		Mode: dns.GenerateModeRange, Start: 10, Stop: 12, Step: 1, LHS: "dis-$", TTL: 300, Type: "A", RHS: "192.0.2.$", Disabled: true,
	}, store.GenerateWriteMeta{Author: "test", Source: store.SourceCLI}); err != nil {
		t.Fatal(err)
	}

	// Admin check: views[0].generate_rule_count == branch.generate_rule_count == resp.generate_rule_count == 2.
	ztAdm := x.do(call{method: get, path: "/tree/zone/rules.example.com", session: admin}).want(200, "")
	ztAdmBr := f22Map(t, ztAdm.body["branch"])
	ztAdmDefView := f22Map(t, arrayOf(ztAdm.body["views"])[0])
	if f22Int(t, ztAdm.body, "generate_rule_count") != 2 ||
		f22Int(t, ztAdmBr, "generate_rule_count") != 2 ||
		f22Int(t, ztAdmDefView, "generate_rule_count") != 2 {
		t.Fatalf("generate_rule_count inconsistent across response: %s", ztAdm.raw)
	}

	// 1. Account with record_rules on rules.example.com: ONLY *.allowed.rules.example.com (A)!
	ruleSess := x.signedIn("acct-rule-user", false, false)
	if _, err := x.Auth.SetZonePermission(t.Context(), x.Auth.Operator(), "acct-rule-user", mustName("rules.example.com"), auth.PermissionInput{
		Role:      auth.Viewer,
		ViewsMode: auth.ViewsModeAll,
		RecordRules: []auth.Rule{{
			Pattern: "*.allowed.rules.example.com",
			Types:   []dns.Type{dns.TypeA},
		}},
	}, store.Version{}); err != nil {
		t.Fatal(err)
	}

	ztRule := x.do(call{method: get, path: "/tree/zone/rules.example.com?depth=2", session: ruleSess}).want(200, "")
	brRule := f22Map(t, ztRule.body["branch"])
	// Only "allowed" subtree exists; "hidden", "other", and "@" are completely absent (pre-node filtered!).
	if f22Int(t, brRule, "total_children") != 1 || strings.Contains(string(ztRule.raw), "hidden") || strings.Contains(string(ztRule.raw), `"other"`) {
		t.Fatalf("record_rules leaked forbidden nodes in /tree/zone: %s", ztRule.raw)
	}
	// views[i].rrset_count must be strictly filtered by record_rules: @default=1, v1=2 (app.allowed inherited + ok.allowed), v2=1 (app.allowed inherited, NOT only-hidden!).
	for _, rawV := range arrayOf(ztRule.body["views"]) {
		vm := f22Map(t, rawV)
		cnt := f22Int(t, vm, "rrset_count")
		switch f22Str(t, vm, "name") {
		case "@default":
			if cnt != 1 {
				t.Fatalf("record_rules @default rrset_count = %d, want 1: %s", cnt, ztRule.raw)
			}
		case "v1":
			if cnt != 2 {
				t.Fatalf("record_rules v1 rrset_count = %d, want 2: %s", cnt, ztRule.raw)
			}
		case "v2":
			if cnt != 1 {
				t.Fatalf("record_rules v2 rrset_count = %d, want 1 (only inherited allowed): %s", cnt, ztRule.raw)
			}
		}
	}

	// Explicit views (@default=none, v1+v2=viewer -> branch==null when view omitted) + record_rules: views[i].rrset_count STILL strictly filtered!
	expRuleSess := x.signedIn("exp-rule-user", false, false)
	if _, err := x.Auth.SetZonePermission(t.Context(), x.Auth.Operator(), "exp-rule-user", mustName("rules.example.com"), auth.PermissionInput{
		Role:      auth.Viewer,
		ViewsMode: auth.ViewsModeExplicit,
		Views:     map[string]auth.Role{"@default": auth.None, "v1": auth.Viewer, "v2": auth.Viewer},
		RecordRules: []auth.Rule{{
			Pattern: "*.allowed.rules.example.com",
			Types:   []dns.Type{dns.TypeA},
		}},
	}, store.Version{}); err != nil {
		t.Fatal(err)
	}
	ztExpRule := x.do(call{method: get, path: "/tree/zone/rules.example.com", session: expRuleSess}).want(200, "")
	if ztExpRule.body["branch"] != nil {
		t.Fatalf("expected branch=null with 2 explicit views and @default=none: %s", ztExpRule.raw)
	}
	for _, rawV := range arrayOf(ztExpRule.body["views"]) {
		vm := f22Map(t, rawV)
		cnt := f22Int(t, vm, "rrset_count")
		switch f22Str(t, vm, "name") {
		case "v1":
			if cnt != 1 {
				t.Fatalf("explicit record_rules v1 rrset_count = %d, want 1 (ok.allowed only): %s", cnt, ztExpRule.raw)
			}
		case "v2":
			if cnt != 0 {
				t.Fatalf("explicit record_rules v2 rrset_count = %d, want 0 (only-hidden filtered): %s", cnt, ztExpRule.raw)
			}
		}
	}

	// 2. Pre-count/pre-truncation record_rules in GET /search/records: 5,005 forbidden records + 1 allowed record!
	// Proves ZERO truncated=true oracle and ZERO dropped legitimate match beyond MaxResults=5000!
	bigZ := mustName("bigrules.example.com")
	const forbiddenN = 5005
	for base := 0; base < forbiddenN; base += 1000 {
		end := min(base+1000, forbiddenN)
		items := make([]store.EditItem, 0, end-base)
		for i := base; i < end; i++ {
			n, err := dns.ParseRelativeName(fmt.Sprintf("f%05d", i), bigZ)
			if err != nil {
				t.Fatal(err)
			}
			rr, err := dns.ParseRRset(n, dns.TypeA, 300, []string{"192.0.2.1"}, bigZ)
			if err != nil {
				t.Fatal(err)
			}
			items = append(items, store.EditItem{
				Key:   store.RRsetKey(bigZ, n, dns.TypeA),
				Value: store.Value{RRset: &rr},
			})
		}
		if _, err := x.store.Commit(t.Context(), store.Edit{Author: "test", Source: store.SourceCLI, Items: items}); err != nil {
			t.Fatal(err)
		}
	}
	x.put("bigrules.example.com", "zzz-allowed", "A", "192.0.2.200")
	bigRuleSess := x.signedIn("big-rule-user", false, false)
	if _, err := x.Auth.SetZonePermission(t.Context(), x.Auth.Operator(), "big-rule-user", bigZ, auth.PermissionInput{
		Role:      auth.Viewer,
		ViewsMode: auth.ViewsModeAll,
		RecordRules: []auth.Rule{{
			Pattern: "zzz-allowed.bigrules.example.com",
			Types:   []dns.Type{dns.TypeA},
		}},
	}, store.Version{}); err != nil {
		t.Fatal(err)
	}
	srBig := x.do(call{method: get, path: "/search/records?q=bigrules.example.com&zone=bigrules.example.com", session: bigRuleSess}).want(200, "")
	if f22Int(t, srBig.body, "total_count") != 1 || srBig.body["truncated"] != false ||
		len(srBig.items()) != 1 || srBig.items()[0]["name"] != "zzz-allowed" {
		t.Fatalf("pre-count record_rules failed (oracle or dropped match): %s", srBig.raw)
	}

	// 3. UTF-8 multi-byte query q: 200 and 255 runes (>255 bytes!) accepted; 256 runes rejected.
	q200 := strings.Repeat("é", 200) // 200 runes = 400 bytes
	q255 := strings.Repeat("é", 255) // 255 runes = 510 bytes
	q256 := strings.Repeat("é", 256) // 256 runes -> 400 malformed_request
	x.do(call{method: get, path: "/search/records?q=" + url.QueryEscape(q200), session: admin}).want(200, "")
	x.do(call{method: get, path: "/search/records?q=" + url.QueryEscape(q255), session: admin}).want(200, "")
	x.do(call{method: get, path: "/search/records?q=" + url.QueryEscape(q256), session: admin}).want(400, "malformed_request")

	// 4. D-0067 merged_from redaction in GET /search/records!
	x.addGroup("vis-merge-g")
	x.addGroup("hid-merge-g")
	for grp, val := range map[string]string{"vis-merge-g": `"v=vis"`, "hid-merge-g": `"v=hid"`} {
		if _, err := x.store.CommitGroupRRsets(t.Context(), store.GroupBatchRequest{
			Author: "test", Source: store.SourceCLI, Group: grp,
			Edits: []store.GroupRRsetEdit{{Owner: "shared-m", Type: dns.TypeTXT, TTL: 300, Records: []string{val}, Meta: &store.GroupRRsetMetaPatch{SetMerge: true, Merge: true}}},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
			Author: "test", Source: store.SourceCLI, Group: grp,
			Targets: []store.GroupTarget{{Zone: mustName("rules.example.com")}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	mergeViewer := x.signedIn("merge-viewer", false, false)
	x.permit("merge-viewer", "rules.example.com", auth.Viewer)
	x.permitGroup("merge-viewer", "vis-merge-g", auth.GroupViewer)
	srMerge := x.do(call{method: get, path: "/search/records?q=shared-m&zone=rules.example.com&view=@default", session: mergeViewer}).want(200, "")
	if f22Int(t, srMerge.body, "total_count") != 1 || strings.Contains(string(srMerge.raw), "hid-merge-g") {
		t.Fatalf("D-0067 leaked hidden group in merged_from: %s", srMerge.raw)
	}
	if !strings.Contains(string(srMerge.raw), "vis-merge-g") {
		t.Fatalf("expected visible group vis-merge-g in search result: %s", srMerge.raw)
	}

	// 5. Root zone "." formatting in formatSearchRecordMatch (must be ".", NEVER nil!).
	rootName := mustName(".")
	rootView := formatSearchRecordMatch(store.SearchRecordMatch{
		Kind:         store.SearchKindZoneRecord,
		Zone:         rootName,
		FQDN:         rootName,
		RelativeName: "@",
		Type:         dns.TypeNS,
		TTL:          3600,
		Records:      []string{"a.root-servers.net."},
		Active:       true,
		Origin:       store.SearchOriginDirect,
	})
	if rootView.Zone == nil || *rootView.Zone != "." || rootView.FQDN == nil || *rootView.FQDN != "." {
		t.Fatalf("root zone match serialized as zone=%v fqdn=%v, want \".\"", rootView.Zone, rootView.FQDN)
	}
	grpView := formatSearchRecordMatch(store.SearchRecordMatch{
		Kind:         store.SearchKindGroupRecord,
		RelativeName: "cdn",
		Type:         dns.TypeA,
		TTL:          300,
		Records:      []string{"192.0.2.5"},
		Active:       true,
		Origin:       store.SearchOriginGroup,
		SourceGroup:  "vis-merge-g",
	})
	if grpView.Zone != nil || grpView.FQDN != nil {
		t.Fatalf("group_record match must have nil zone/fqdn, got zone=%v fqdn=%v", grpView.Zone, grpView.FQDN)
	}
}

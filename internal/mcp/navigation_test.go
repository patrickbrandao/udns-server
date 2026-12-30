package mcp

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func f22MCPInt(t *testing.T, m map[string]any, key string) int {
	t.Helper()
	v, ok := m[key].(float64)
	if !ok {
		t.Fatalf("field %q = %T (%v), want JSON number", key, m[key], m[key])
	}
	return int(v)
}

func f22MCPStr(t *testing.T, m map[string]any, key string) string {
	t.Helper()
	v, ok := m[key].(string)
	if !ok {
		t.Fatalf("field %q = %T (%v), want string", key, m[key], m[key])
	}
	return v
}

func f22MCPMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("value %T (%v), want JSON object", v, v)
	}
	return m
}

func f22MCPSlice(t *testing.T, m map[string]any, key string) []any {
	t.Helper()
	s, ok := m[key].([]any)
	if !ok {
		t.Fatalf("field %q = %T (%v), want JSON array", key, m[key], m[key])
	}
	return s
}

func TestF22MCPToolCatalogCountsAndPaginationAllMode(t *testing.T) {
	x := newTester(t)

	for i := range 6 {
		x.addZone(fmt.Sprintf("z%d.example.com", i))
	}
	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name: "full-admin",
		Scope: auth.Scope{
			Role:              auth.Administrator,
			AllZones:          true,
			AllRecordGroups:   true,
			ManageKeys:        true,
			ExportPrivateKeys: true,
		},
	})

	// 1. Verify exact tool counts across all 3 mcp.key_management modes: disabled=35, lifecycle=48, full=51.
	x.KeyManagement = config.MCPKeyManagementDisabled
	if got := len(x.listTools(adminTok)); got != 35 {
		t.Fatalf("disabled mode tool count = %d, want 35", got)
	}
	x.KeyManagement = config.MCPKeyManagementLifecycle
	if got := len(x.listTools(adminTok)); got != 48 {
		t.Fatalf("lifecycle mode tool count = %d, want 48", got)
	}
	x.KeyManagement = config.MCPKeyManagementFull
	listed := toolNames(x.listTools(adminTok))
	if len(listed) != 51 {
		t.Fatalf("full mode tool count = %d, want 51", len(listed))
	}
	for _, name := range []string{"get_domain_tree", "search_records"} {
		if !slices.Contains(listed, name) {
			t.Fatalf("missing F22 MCP tool %q in tools/list", name)
		}
	}

	// 2. list_zones numbered pagination, compact mode, and limit/per_page="all" with MaxAllItems cap.
	p1 := x.callTool(adminTok, "list_zones", map[string]any{"page": 1, "per_page": 2})
	if p1.isError {
		t.Fatalf("list_zones page 1 failed: %s", p1.text)
	}
	if f22MCPInt(t, p1.data, "total_count") != 6 || f22MCPInt(t, p1.data, "total_pages") != 3 ||
		p1.data["truncated"] != false || p1.data["next_cursor"] == nil {
		t.Fatalf("list_zones page 1 metadata unexpected: %s", p1.text)
	}
	pCompact := x.callTool(adminTok, "list_zones", map[string]any{"fields": "compact", "limit": "all"})
	if pCompact.isError {
		t.Fatalf("list_zones compact all failed: %s", pCompact.text)
	}
	items := f22MCPSlice(t, pCompact.data, "items")
	if len(items) != 6 || pCompact.data["truncated"] != false || pCompact.data["next_cursor"] != nil {
		t.Fatalf("list_zones compact all unexpected: %s", pCompact.text)
	}
	if _, hasSerial := f22MCPMap(t, items[0])["serial"]; hasSerial {
		t.Fatalf("compact list_zones must omit serial: %v", items[0])
	}

	// Truncation by MaxAllItems!
	x.MaxAllItems = 4
	pTrunc := x.callTool(adminTok, "list_zones", map[string]any{"per_page": "all"})
	if pTrunc.isError {
		t.Fatalf("list_zones per_page=all truncated failed: %s", pTrunc.text)
	}
	if gotItems := f22MCPSlice(t, pTrunc.data, "items"); len(gotItems) != 4 || pTrunc.data["truncated"] != true ||
		f22MCPInt(t, pTrunc.data, "total_count") != 6 || pTrunc.data["next_cursor"] != nil {
		t.Fatalf("list_zones truncated unexpected: %s", pTrunc.text)
	}
	x.MaxAllItems = 1000

	// 3. list_records: legacy limit=1000 1 MiB coherence, numbered pagination, and all mode bypassing 1 MiB pageSize!
	for i := range 45 {
		x.putRecord("z0.example.com", fmt.Sprintf("big%02d", i), "TXT", `"a"`+strings.Repeat(` "`+strings.Repeat("x", 255)+`"`, 120))
	}
	recCut := x.callTool(adminTok, "list_records", map[string]any{
		"zone":   "z0.example.com",
		"search": "big",
		"limit":  1000,
	})
	if recCut.isError {
		t.Fatalf("list_records limit=1000 failed: %s", recCut.text)
	}
	if gotItems := f22MCPSlice(t, recCut.data, "items"); len(gotItems) >= 45 || recCut.data["next_cursor"] == nil ||
		f22MCPInt(t, recCut.data, "total_count") != 45 {
		t.Fatalf("list_records limit=1000 expected 1 MiB split, got len=%d total=%v next=%v",
			len(gotItems), recCut.data["total_count"], recCut.data["next_cursor"])
	}
	for _, field := range []string{"page", "per_page", "total_pages"} {
		if _, present := recCut.data[field]; present {
			t.Fatalf("MCP 1 MiB cut list_records must omit %q when next_cursor!=null, got %v", field, recCut.data[field])
		}
	}
	recAll := x.callTool(adminTok, "list_records", map[string]any{
		"zone":   "z0.example.com",
		"search": "big",
		"limit":  "all",
	})
	if recAll.isError {
		t.Fatalf("list_records limit=all failed: %s", recAll.text)
	}
	if gotItems := f22MCPSlice(t, recAll.data, "items"); len(gotItems) != 45 || recAll.data["truncated"] != false ||
		f22MCPInt(t, recAll.data, "total_count") != 45 || recAll.data["next_cursor"] != nil {
		t.Fatalf("list_records all mode got len=%d total=%v trunc=%v next=%v, want 45/45/false/nil",
			len(gotItems), recAll.data["total_count"], recAll.data["truncated"], recAll.data["next_cursor"])
	}
	recP2 := x.callTool(adminTok, "list_records", map[string]any{
		"zone":     "z0.example.com",
		"search":   "big",
		"page":     2,
		"per_page": 10,
	})
	if recP2.isError {
		t.Fatalf("list_records page 2 failed: %s", recP2.text)
	}
	if gotItems := f22MCPSlice(t, recP2.data, "items"); len(gotItems) != 10 || f22MCPInt(t, recP2.data, "total_pages") != 5 {
		t.Fatalf("list_records page 2 unexpected: %s", recP2.text)
	}

	// Refusals: page+cursor, conflicting limit/per_page, page>1 with all, cursor with all.
	for _, args := range []map[string]any{
		{"page": 1, "cursor": "abc"},
		{"limit": 10, "per_page": 20},
		{"limit": "all", "cursor": "abc"},
		{"per_page": "all", "page": 2},
		{"fields": "bogus"},
	} {
		res := x.callTool(adminTok, "list_zones", args)
		if !res.isError || res.errCode != "invalid_request" {
			t.Fatalf("list_zones(%v): got isError=%v code=%q, want invalid_request", args, res.isError, res.errCode)
		}
	}
	resBadRec := x.callTool(adminTok, "list_records", map[string]any{"zone": "z0.example.com", "page": 1, "cursor": "abc"})
	if !resBadRec.isError || resBadRec.errCode != "invalid_request" {
		t.Fatalf("list_records page+cursor: got isError=%v code=%q, want invalid_request", resBadRec.isError, resBadRec.errCode)
	}
}

func TestF22MCPGetDomainTreeAndSearchRecordsMultiTenant(t *testing.T) {
	x := newTester(t)

	for _, zn := range []string{"alpha.example.com", "sub.alpha.example.com", "beta.other-tld", "2.0.192.in-addr.arpa"} {
		x.addZone(zn)
	}
	x.putRecord("alpha.example.com", "web-01.prod", "A", "192.0.2.10")
	x.putRecord("alpha.example.com", "web-02.prod", "A", "192.0.2.11")
	x.putRecord("beta.other-tld", "secret", "A", "198.51.100.77")

	// Add views on alpha.example.com.
	for _, vn := range []string{"internal", "hidden-v"} {
		vd, _ := store.EncodeViewData(store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
		if _, err := x.store.Commit(t.Context(), store.Edit{
			Author: "test", Source: store.SourceCLI,
			Items: []store.EditItem{{Key: store.ZoneViewKey(mustName("alpha.example.com"), vn), Value: store.Value{Data: vd}}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	putViewRec := func(zone, view, rel, typ, val string) {
		z := mustName(zone)
		n, _ := dns.ParseRelativeName(rel, z)
		tp, _ := dns.ParseType(typ)
		rr, _ := dns.ParseRRset(n, tp, 300, []string{val}, z)
		if _, err := x.store.Commit(t.Context(), store.Edit{
			Author: "test", Source: store.SourceCLI,
			Items: []store.EditItem{{Key: store.RRsetViewKey(z, view, n, tp), Value: store.Value{RRset: &rr}}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	putViewRec("alpha.example.com", "internal", "int-svc", "A", "10.0.0.42")
	putViewRec("alpha.example.com", "hidden-v", "hid-svc", "A", "10.0.0.99")

	// Record group attached to BOTH alpha.example.com and beta.other-tld.
	if _, err := x.store.CreateRecordGroup(t.Context(), store.CreateRecordGroupRequest{
		Author: "test", Source: store.SourceCLI, Name: "std-site", Description: "Shared",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.store.CommitGroupRRsets(t.Context(), store.GroupBatchRequest{
		Author: "test", Source: store.SourceCLI, Group: "std-site",
		Edits: []store.GroupRRsetEdit{{Owner: "cdn", Type: dns.TypeA, TTL: 300, Records: []string{"203.0.113.5"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
		Author: "test", Source: store.SourceCLI, Group: "std-site",
		Targets: []store.GroupTarget{
			{Zone: mustName("alpha.example.com")},
			{Zone: mustName("beta.other-tld")},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Linked-pair $GENERATE rule on alpha.example.com -> 2.0.192.in-addr.arpa.
	if _, _, err := x.store.CreateGenerateRule(t.Context(), mustName("alpha.example.com"), "", store.GenerateRule{
		ID:         "mcp-fwd-gen-999",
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

	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true, AllRecordGroups: true},
	})

	// Explicit-view scoped user: @default=none, internal=viewer on alpha.example.com; viewer on std-site.
	x.addAccount("scoped", false)
	if _, err := x.Auth.SetZonePermission(t.Context(), x.Auth.Operator(), "scoped", mustName("alpha.example.com"), auth.PermissionInput{
		Role:      auth.Viewer,
		ViewsMode: "explicit",
		Views:     map[string]auth.Role{"@default": auth.None, "internal": auth.Viewer},
	}, store.Version{}); err != nil {
		t.Fatal(err)
	}
	x.setGroupPermission("scoped", "std-site", auth.GroupViewer)
	scopedTok, _, _ := x.createToken("scoped", auth.NewToken{
		Name:  "scoped-tok",
		Scope: auth.Scope{Role: auth.Viewer, AllZones: true, AllRecordGroups: true},
	})

	// Reverse-only viewer for D-0067 check.
	x.addAccount("revviewer", false)
	x.setPermission("revviewer", "2.0.192.in-addr.arpa", auth.Viewer)
	revTok, _, _ := x.createToken("revviewer", auth.NewToken{
		Name:  "rev-tok",
		Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
	})

	// 1. get_domain_tree: root, zone, group, and mutual exclusion.
	rootAdmin := x.callTool(adminTok, "get_domain_tree", map[string]any{})
	if rootAdmin.isError || f22MCPInt(t, rootAdmin.data, "total_zones") != 4 || f22MCPInt(t, rootAdmin.data, "total_groups") != 1 {
		t.Fatalf("admin get_domain_tree root unexpected: %s", rootAdmin.text)
	}
	rootScoped := x.callTool(scopedTok, "get_domain_tree", map[string]any{})
	if rootScoped.isError || f22MCPInt(t, rootScoped.data, "total_zones") != 1 ||
		strings.Contains(rootScoped.text, "beta.other-tld") || strings.Contains(rootScoped.text, "hidden-v") {
		t.Fatalf("scoped get_domain_tree root leaked/unexpected: %s", rootScoped.text)
	}

	// Mutual exclusion zone+group & invalid argument combinations.
	for _, args := range []map[string]any{
		{"zone": "alpha.example.com", "group": "std-site"},
		{"group": "std-site", "prefix": "www"},
		{"view": "internal"},
		{"limit": 10},
	} {
		res := x.callTool(adminTok, "get_domain_tree", args)
		if !res.isError || res.errCode != "invalid_request" {
			t.Fatalf("get_domain_tree(%v): got isError=%v code=%q, want invalid_request", args, res.isError, res.errCode)
		}
	}

	// Zone tree isolation: @default=none -> view_access_denied; hidden-v -> not_found; internal -> only int-svc.
	if res := x.callTool(scopedTok, "get_domain_tree", map[string]any{"zone": "alpha.example.com", "view": "@default"}); !res.isError || res.errCode != "view_access_denied" {
		t.Fatalf("scoped get_domain_tree @default: got %v %q, want view_access_denied", res.isError, res.errCode)
	}
	if res := x.callTool(scopedTok, "get_domain_tree", map[string]any{"zone": "alpha.example.com", "view": "hidden-v"}); !res.isError || res.errCode != "not_found" {
		t.Fatalf("scoped get_domain_tree hidden-v: got %v %q, want not_found", res.isError, res.errCode)
	}
	ztInt := x.callTool(scopedTok, "get_domain_tree", map[string]any{"zone": "alpha.example.com", "view": "internal"})
	if ztInt.isError || !strings.Contains(ztInt.text, "int-svc") || strings.Contains(ztInt.text, "web-01") {
		t.Fatalf("scoped get_domain_tree internal unexpected: %s", ztInt.text)
	}

	// Group tree: linked_zones filtered strictly to visible zone/views!
	gtScoped := x.callTool(scopedTok, "get_domain_tree", map[string]any{"group": "std-site"})
	if gtScoped.isError || len(f22MCPSlice(t, gtScoped.data, "linked_zones")) != 0 || strings.Contains(gtScoped.text, "beta.other-tld") {
		t.Fatalf("scoped get_domain_tree group leaked linked_zones: %s", gtScoped.text)
	}
	gtAdmin := x.callTool(adminTok, "get_domain_tree", map[string]any{"group": "std-site"})
	if gtAdmin.isError || len(f22MCPSlice(t, gtAdmin.data, "linked_zones")) != 2 {
		t.Fatalf("admin get_domain_tree group unexpected: %s", gtAdmin.text)
	}

	// 2. search_records: regex, wildcard, value, $GENERATE + D-0067, invalid_regex, zero-oracle, pagination.
	sRe := x.callTool(adminTok, "search_records", map[string]any{"q": "/^web-[0-9]{2}\\.prod\\./", "view": "@default", "page": 1, "per_page": 1})
	if sRe.isError || f22MCPInt(t, sRe.data, "total_count") != 2 || sRe.data["effective_match_mode"] != "regex" || sRe.data["next_cursor"] == nil {
		t.Fatalf("admin search_records regex unexpected: %s", sRe.text)
	}
	sCur := x.callTool(adminTok, "search_records", map[string]any{
		"q":      "/^web-[0-9]{2}\\.prod\\./",
		"view":   "@default",
		"limit":  1,
		"cursor": f22MCPStr(t, sRe.data, "next_cursor"),
	})
	if sCur.isError || len(f22MCPSlice(t, sCur.data, "items")) != 1 || sCur.data["next_cursor"] != nil {
		t.Fatalf("admin search_records cursor page 2 unexpected: %s", sCur.text)
	}

	// Invalid RE2 regex -> invalid_regex!
	badRe := x.callTool(adminTok, "search_records", map[string]any{"q": "(?=lookahead)", "match": "regex"})
	if !badRe.isError || badRe.errCode != "invalid_regex" {
		t.Fatalf("search_records invalid regex: got %v %q, want invalid_regex", badRe.isError, badRe.errCode)
	}

	// Zero-oracle on out-of-scope zone & view!
	for _, args := range []map[string]any{
		{"q": "secret", "zone": "beta.other-tld"},
		{"q": "hid-svc", "zone": "alpha.example.com", "view": "hidden-v"},
		{"q": "web-01", "zone": "alpha.example.com", "view": "@default"},
	} {
		got := x.callTool(scopedTok, "search_records", args)
		if got.isError || f22MCPInt(t, got.data, "total_count") != 0 {
			t.Fatalf("scoped search_records(%v) leaked or errored: %s", args, got.text)
		}
	}

	// D-0067 redaction on inherited paired $GENERATE rule!
	revGen := x.callTool(revTok, "search_records", map[string]any{"q": "129.2.0.192.in-addr.arpa", "source": "generate"})
	if revGen.isError || f22MCPInt(t, revGen.data, "total_count") != 1 {
		t.Fatalf("revviewer search_records generate unexpected: %s", revGen.text)
	}
	rid, _ := f22MCPMap(t, f22MCPSlice(t, revGen.data, "items")[0])["generate_rule_id"].(string)
	if !strings.HasPrefix(rid, "paired-") || strings.Contains(rid, "mcp-fwd-gen-999") {
		t.Fatalf("MCP D-0067 failed to sanitize generate_rule_id: %q", rid)
	}

	// HasRules token refused on both get_domain_tree and search_records!
	ruleTok, _, _ := x.createToken("admin", auth.NewToken{
		Name: "rule-tok",
		Scope: auth.Scope{
			Role:  auth.Editor,
			Zones: []dns.Name{mustName("alpha.example.com")},
			Rules: []auth.Rule{{Pattern: "web-01.prod.alpha.example.com", Types: []dns.Type{dns.TypeA}}},
		},
	})
	for _, tool := range []string{"get_domain_tree", "search_records"} {
		if res := x.callTool(ruleTok, tool, map[string]any{"q": "web"}); !res.isError || res.errCode != "forbidden" {
			t.Fatalf("ruleTok %s: got %v %q, want forbidden", tool, res.isError, res.errCode)
		}
	}
}

func TestF22MCPRecordRulesPreFilterUTF8RootZoneAndD0067(t *testing.T) {
	x := newTester(t)

	x.addZone("mcprules.example.com")
	x.putRecord("mcprules.example.com", "app.allowed", "A", "192.0.2.10")
	x.putRecord("mcprules.example.com", "secret.hidden", "A", "192.0.2.99")
	x.putRecord("mcprules.example.com", "other", "A", "192.0.2.98")

	// Named views on mcprules.example.com.
	for _, vn := range []string{"v1", "v2"} {
		vd, _ := store.EncodeViewData(store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
		if _, err := x.store.Commit(t.Context(), store.Edit{
			Author: "test", Source: store.SourceCLI,
			Items: []store.EditItem{{Key: store.ZoneViewKey(mustName("mcprules.example.com"), vn), Value: store.Value{Data: vd}}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	putV := func(view, rel, val string) {
		z := mustName("mcprules.example.com")
		n, _ := dns.ParseRelativeName(rel, z)
		rr, _ := dns.ParseRRset(n, dns.TypeA, 300, []string{val}, z)
		if _, err := x.store.Commit(t.Context(), store.Edit{
			Author: "test", Source: store.SourceCLI,
			Items: []store.EditItem{{Key: store.RRsetViewKey(z, view, n, dns.TypeA), Value: store.Value{RRset: &rr}}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	putV("v1", "ok.allowed", "10.0.0.10")
	putV("v1", "nope.hidden", "10.0.0.99")
	putV("v2", "only-hidden", "10.0.0.88")

	// 1 active + 1 disabled $GENERATE rule to assert generate_rule_count consistency.
	if _, _, err := x.store.CreateGenerateRule(t.Context(), mustName("mcprules.example.com"), "", store.GenerateRule{
		Mode: dns.GenerateModeRange, Start: 1, Stop: 3, Step: 1, LHS: "act-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
	}, store.GenerateWriteMeta{Author: "test", Source: store.SourceCLI}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.store.CreateGenerateRule(t.Context(), mustName("mcprules.example.com"), "", store.GenerateRule{
		Mode: dns.GenerateModeRange, Start: 10, Stop: 12, Step: 1, LHS: "dis-$", TTL: 300, Type: "A", RHS: "192.0.2.$", Disabled: true,
	}, store.GenerateWriteMeta{Author: "test", Source: store.SourceCLI}); err != nil {
		t.Fatal(err)
	}

	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm-f22-rev",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true, AllRecordGroups: true},
	})

	ztAdm := x.callTool(adminTok, "get_domain_tree", map[string]any{"zone": "mcprules.example.com"})
	if ztAdm.isError {
		t.Fatalf("admin get_domain_tree failed: %s", ztAdm.text)
	}
	admBr := f22MCPMap(t, ztAdm.data["branch"])
	admDefV := f22MCPMap(t, f22MCPSlice(t, ztAdm.data, "views")[0])
	if f22MCPInt(t, ztAdm.data, "generate_rule_count") != 2 ||
		f22MCPInt(t, admBr, "generate_rule_count") != 2 ||
		f22MCPInt(t, admDefV, "generate_rule_count") != 2 {
		t.Fatalf("MCP generate_rule_count inconsistent: %s", ztAdm.text)
	}

	// 1. Account with record_rules on mcprules.example.com: ONLY *.allowed.mcprules.example.com (A).
	x.addAccount("mcp-rule-acct", false)
	if _, err := x.Auth.SetZonePermission(t.Context(), x.Auth.Operator(), "mcp-rule-acct", mustName("mcprules.example.com"), auth.PermissionInput{
		Role:      auth.Viewer,
		ViewsMode: auth.ViewsModeAll,
		RecordRules: []auth.Rule{{
			Pattern: "*.allowed.mcprules.example.com",
			Types:   []dns.Type{dns.TypeA},
		}},
	}, store.Version{}); err != nil {
		t.Fatal(err)
	}
	acctRuleTok, _, _ := x.createToken("mcp-rule-acct", auth.NewToken{
		Name:  "acct-rule-tok",
		Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
	})

	ztRule := x.callTool(acctRuleTok, "get_domain_tree", map[string]any{"zone": "mcprules.example.com", "depth": 2})
	if ztRule.isError {
		t.Fatalf("acctRuleTok get_domain_tree failed: %s", ztRule.text)
	}
	brRule := f22MCPMap(t, ztRule.data["branch"])
	if f22MCPInt(t, brRule, "total_children") != 1 || strings.Contains(ztRule.text, "hidden") || strings.Contains(ztRule.text, `"other"`) {
		t.Fatalf("MCP record_rules leaked forbidden nodes: %s", ztRule.text)
	}
	for _, rawV := range f22MCPSlice(t, ztRule.data, "views") {
		vm := f22MCPMap(t, rawV)
		cnt := f22MCPInt(t, vm, "rrset_count")
		switch f22MCPStr(t, vm, "name") {
		case "@default":
			if cnt != 1 {
				t.Fatalf("MCP record_rules @default rrset_count = %d, want 1: %s", cnt, ztRule.text)
			}
		case "v1":
			if cnt != 2 {
				t.Fatalf("MCP record_rules v1 rrset_count = %d, want 2: %s", cnt, ztRule.text)
			}
		case "v2":
			if cnt != 1 {
				t.Fatalf("MCP record_rules v2 rrset_count = %d, want 1: %s", cnt, ztRule.text)
			}
		}
	}

	// Pre-count record_rules on MCP search_records!
	srRule := x.callTool(acctRuleTok, "search_records", map[string]any{"q": "mcprules.example.com", "view": "@default"})
	if srRule.isError || f22MCPInt(t, srRule.data, "total_count") != 1 || srRule.data["truncated"] != false ||
		strings.Contains(srRule.text, "hidden") {
		t.Fatalf("MCP search_records record_rules unexpected: %s", srRule.text)
	}

	// 2. UTF-8 multi-byte q: 200 and 255 runes (>255 bytes!) accepted; 256 runes rejected.
	for _, okQ := range []string{strings.Repeat("é", 200), strings.Repeat("é", 255)} {
		if res := x.callTool(adminTok, "search_records", map[string]any{"q": okQ}); res.isError {
			t.Fatalf("MCP search_records rejected valid UTF-8 query (%d runes): %s", len([]rune(okQ)), res.text)
		}
	}
	if res := x.callTool(adminTok, "search_records", map[string]any{"q": strings.Repeat("é", 256)}); !res.isError || res.errCode != "invalid_request" {
		t.Fatalf("MCP search_records 256-rune query: got %v %q, want invalid_request", res.isError, res.errCode)
	}

	// 3. D-0067 merged_from redaction on MCP search_records!
	for grp, val := range map[string]string{"mcp-vis-g": `"v=vis"`, "mcp-hid-g": `"v=hid"`} {
		if _, err := x.store.CreateRecordGroup(t.Context(), store.CreateRecordGroupRequest{
			Author: "test", Source: store.SourceCLI, Name: grp, Description: grp,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := x.store.CommitGroupRRsets(t.Context(), store.GroupBatchRequest{
			Author: "test", Source: store.SourceCLI, Group: grp,
			Edits: []store.GroupRRsetEdit{{Owner: "shared-m", Type: dns.TypeTXT, TTL: 300, Records: []string{val}, Meta: &store.GroupRRsetMetaPatch{SetMerge: true, Merge: true}}},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
			Author: "test", Source: store.SourceCLI, Group: grp,
			Targets: []store.GroupTarget{{Zone: mustName("mcprules.example.com")}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	x.addAccount("mcp-merge-v", false)
	x.setPermission("mcp-merge-v", "mcprules.example.com", auth.Viewer)
	x.setGroupPermission("mcp-merge-v", "mcp-vis-g", auth.GroupViewer)
	mergeTok, _, _ := x.createToken("mcp-merge-v", auth.NewToken{
		Name:  "merge-tok",
		Scope: auth.Scope{Role: auth.Viewer, AllZones: true, AllRecordGroups: true},
	})
	srMerge := x.callTool(mergeTok, "search_records", map[string]any{
		"q":    "shared-m",
		"zone": "mcprules.example.com",
		"view": "@default",
	})
	if srMerge.isError || f22MCPInt(t, srMerge.data, "total_count") != 1 ||
		strings.Contains(srMerge.text, "mcp-hid-g") || !strings.Contains(srMerge.text, "mcp-vis-g") {
		t.Fatalf("MCP D-0067 merged_from unexpected: %s", srMerge.text)
	}

	// 4. Root zone "." formatting in formatSearchRecordMatch.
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
		t.Fatalf("MCP root zone match serialized as zone=%v fqdn=%v, want \".\"", rootView.Zone, rootView.FQDN)
	}
}

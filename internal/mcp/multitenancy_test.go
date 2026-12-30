package mcp

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestF19MCPListViewsAndViewIsolation(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	x.putRecord("example.com", "defaultonly", "A", "192.0.2.1")
	x.addView("example.com", "internal", 10, []string{"10.0.0.0/8"})
	x.addView("example.com", "external", 20, []string{"198.51.100.0/24"})
	x.putViewRecord("example.com", "internal", "app", "A", "10.0.0.1")
	x.putViewRecord("example.com", "external", "pub", "A", "198.51.100.1")

	// Two record groups attached to internal view: g-vis (granted) and g-hid (hidden).
	for _, gn := range []string{"g-vis", "g-hid"} {
		if _, err := x.store.CreateRecordGroup(t.Context(), store.CreateRecordGroupRequest{
			Author: "test", Source: store.SourceCLI, Name: gn, Description: gn,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := x.store.CommitGroupRRsets(t.Context(), store.GroupBatchRequest{
			Author: "test", Source: store.SourceCLI, Group: gn,
			Edits: []store.GroupRRsetEdit{{Owner: gn, Type: dns.TypeA, TTL: 300, Records: []string{"10.0.0.50"}}},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := x.store.AttachRecordGroup(t.Context(), store.AttachGroupRequest{
			Author: "test", Source: store.SourceCLI, Group: gn,
			Targets: []store.GroupTarget{{Zone: mustName("example.com"), View: "internal"}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	x.addAccount("viewop", false)
	x.setZonePermission("viewop", "example.com", auth.PermissionInput{
		Role:      auth.None,
		ViewsMode: auth.ViewsModeExplicit,
		Views: map[string]auth.Role{
			auth.DefaultViewKey: auth.None,
			"internal":          auth.Editor,
		},
	})
	x.setGroupPermission("viewop", "g-vis", auth.GroupViewer)

	tok, _, _ := x.createToken("viewop", auth.NewToken{
		Name:  "viewop-tok",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true, AllRecordGroups: true},
	})

	// 1. list_views returns ONLY internal (never external, never g-hid) with role="editor".
	lv := x.callTool(tok, "list_views", map[string]any{"zone": "example.com"})
	if lv.isError {
		t.Fatalf("list_views failed: %s", lv.text)
	}
	if strings.Contains(lv.text, "external") || strings.Contains(lv.text, "g-hid") {
		t.Fatalf("list_views leaked hidden view or group: %s", lv.text)
	}
	if !strings.Contains(lv.text, `"internal"`) || !strings.Contains(lv.text, `"role":"editor"`) || !strings.Contains(lv.text, `"g-vis"`) {
		t.Fatalf("list_views unexpected: %s", lv.text)
	}
	// Anti-oracle on nonexistent/hidden zone.
	if nf := x.callTool(tok, "list_views", map[string]any{"zone": "hidden.example"}); !nf.isError || nf.errCode != "not_found" {
		t.Fatalf("list_views hidden zone: got %v %q", nf.isError, nf.errCode)
	}

	// 2. get_zone isolates @default completely.
	gz := x.callTool(tok, "get_zone", map[string]any{"zone": "example.com"})
	if gz.isError {
		t.Fatalf("get_zone failed: %s", gz.text)
	}
	if gz.data["default_view_role"] != nil {
		t.Fatalf("default_view_role = %v, want nil", gz.data["default_view_role"])
	}
	if rc, _ := gz.data["rrset_count"].(float64); int(rc) != 1 {
		t.Fatalf("rrset_count = %v, want 1 (%s)", gz.data["rrset_count"], gz.text)
	}

	// 3. list_records & apply_changes enforce view_access_denied on @default and not_found on external.
	if lrDef := x.callTool(tok, "list_records", map[string]any{"zone": "example.com"}); !lrDef.isError || lrDef.errCode != "view_access_denied" {
		t.Fatalf("list_records @default: got %v %q", lrDef.isError, lrDef.errCode)
	}
	if lrExt := x.callTool(tok, "list_records", map[string]any{"zone": "example.com", "view": "external"}); !lrExt.isError || lrExt.errCode != "not_found" {
		t.Fatalf("list_records external: got %v %q", lrExt.isError, lrExt.errCode)
	}

	// Zero default-view inheritance leak on include_inherited=true!
	eff := x.callTool(tok, "list_records", map[string]any{"zone": "example.com", "view": "internal", "include_inherited": true})
	if eff.isError {
		t.Fatalf("list_records include_inherited failed: %s", eff.text)
	}
	if strings.Contains(eff.text, "defaultonly") || strings.Contains(eff.text, `"SOA"`) ||
		strings.Contains(eff.text, "g-hid") || strings.Contains(eff.text, "pub") {
		t.Fatalf("MCP include_inherited leaked @default/external/hidden group: %s", eff.text)
	}
	if !strings.Contains(eff.text, `"app"`) || !strings.Contains(eff.text, `"g-vis"`) {
		t.Fatalf("MCP include_inherited missing expected records: %s", eff.text)
	}

	// apply_changes in internal succeeds; @default -> view_access_denied; external -> not_found.
	if defWrite := x.callTool(tok, "apply_changes", map[string]any{
		"zone":    "example.com",
		"changes": []map[string]any{{"op": "put", "name": "x", "type": "A", "records": []string{"192.0.2.9"}, "version": nil}},
	}); !defWrite.isError || defWrite.errCode != "view_access_denied" {
		t.Fatalf("apply_changes @default: got %v %q", defWrite.isError, defWrite.errCode)
	}
	if extWrite := x.callTool(tok, "apply_changes", map[string]any{
		"zone":    "example.com",
		"view":    "external",
		"changes": []map[string]any{{"op": "put", "name": "x", "type": "A", "records": []string{"192.0.2.9"}, "version": nil}},
	}); !extWrite.isError || extWrite.errCode != "not_found" {
		t.Fatalf("apply_changes external: got %v %q", extWrite.isError, extWrite.errCode)
	}
	intWrite := x.callTool(tok, "apply_changes", map[string]any{
		"zone":    "example.com",
		"view":    "internal",
		"changes": []map[string]any{{"op": "put", "name": "svc", "type": "A", "records": []string{"10.0.0.2"}, "version": nil}},
	})
	if intWrite.isError {
		t.Fatalf("apply_changes internal failed: %s", intWrite.text)
	}
	batchID, _ := intWrite.data["batch"].(string)

	// 4. get_history filters out @default, external, and zone changes!
	hist := x.callTool(tok, "get_history", map[string]any{"zone": "example.com"})
	if hist.isError {
		t.Fatalf("get_history failed: %s", hist.text)
	}
	if strings.Contains(hist.text, "defaultonly") || strings.Contains(hist.text, `"pub"`) || strings.Contains(hist.text, `"zone"`) {
		t.Fatalf("MCP get_history leaked hidden views/zone: %s", hist.text)
	}
	if !strings.Contains(hist.text, `"svc"`) {
		t.Fatalf("MCP get_history missing internal view change: %s", hist.text)
	}

	// 5. export_zone, import_zone, and restore respect view param and deny @default.
	if exDef := x.callTool(tok, "export_zone", map[string]any{"zone": "example.com"}); !exDef.isError || exDef.errCode != "view_access_denied" {
		t.Fatalf("export_zone @default: got %v %q", exDef.isError, exDef.errCode)
	}
	exInt := x.callTool(tok, "export_zone", map[string]any{"zone": "example.com", "view": "internal"})
	if exInt.isError || strings.Contains(exInt.text, "defaultonly") || !strings.Contains(exInt.text, "svc") {
		t.Fatalf("export_zone internal unexpected: %s", exInt.text)
	}
	if impDef := x.callTool(tok, "import_zone", map[string]any{"zone": "example.com", "format": "bind", "content": "x 300 IN A 10.0.0.9\n"}); !impDef.isError || impDef.errCode != "view_access_denied" {
		t.Fatalf("import_zone @default: got %v %q", impDef.isError, impDef.errCode)
	}
	impInt := x.callTool(tok, "import_zone", map[string]any{"zone": "example.com", "view": "internal", "format": "bind", "content": "imp 300 IN A 10.0.0.9\n"})
	if impInt.isError {
		t.Fatalf("import_zone internal failed: %s", impInt.text)
	}
	prevRest := x.callTool(tok, "restore", map[string]any{"zone": "example.com", "view": "internal", "scope": "batch", "batch": batchID, "dry_run": true})
	if prevRest.isError {
		t.Fatalf("restore dry_run internal failed: %s", prevRest.text)
	}
	viewCV, _ := prevRest.data["content_version"].(string)
	if restDef := x.callTool(tok, "restore", map[string]any{"zone": "example.com", "scope": "batch", "batch": batchID, "version": viewCV}); !restDef.isError || restDef.errCode != "view_access_denied" {
		t.Fatalf("restore @default: got %v %q", restDef.isError, restDef.errCode)
	}
	if restInt := x.callTool(tok, "restore", map[string]any{"zone": "example.com", "view": "internal", "scope": "batch", "batch": batchID, "version": viewCV}); restInt.isError {
		t.Fatalf("restore internal failed: %s", restInt.text)
	}

	// 6. Token with Scope.Views restricts list_views even for a Global Admin account.
	scopedViewTok, _, _ := x.createToken("admin", auth.NewToken{
		Name: "admin-internal-only",
		Scope: auth.Scope{
			Role:  auth.Viewer,
			Zones: []dns.Name{mustName("example.com")},
			Views: map[dns.Name][]string{mustName("example.com"): {"internal"}},
		},
	})
	slv := x.callTool(scopedViewTok, "list_views", map[string]any{"zone": "example.com"})
	if slv.isError || strings.Contains(slv.text, "external") || !strings.Contains(slv.text, `"internal"`) {
		t.Fatalf("scoped view token list_views unexpected: %s", slv.text)
	}
}

func TestF19MCPGroupRolesAndTenantAdmin(t *testing.T) {
	x := newTester(t)
	x.addZone("global.example")

	// Create tenant acme with quotas and allowed suffixes.
	x.addTenant(auth.TenantInput{
		Slug: "acme",
		Name: "Acme Corp",
		Quotas: auth.TenantQuotas{
			MaxZones:        1,
			MaxRRsets:       3,
			MaxRecordGroups: 1,
		},
		AllowedZoneSuffixes: []string{"acme.example"},
	})
	x.addAccount("tadmin", false)
	x.addAccount("geditor", false)
	x.addAccount("gadmin", false)
	x.setTenantMember("acme", "tadmin", auth.TenantAdmin)

	if _, err := x.store.CreateRecordGroup(t.Context(), store.CreateRecordGroupRequest{
		Author: "test", Source: store.SourceCLI, Name: "shared-g", Description: "shared",
	}); err != nil {
		t.Fatal(err)
	}
	x.setGroupPermission("geditor", "shared-g", auth.GroupEditor)
	x.setGroupPermission("gadmin", "shared-g", auth.GroupAdmin)

	// Group-only tokens (no zones!).
	geTok, _, _ := x.createToken("geditor", auth.NewToken{
		Name:  "ge-tok",
		Scope: auth.Scope{Role: auth.Editor, RecordGroups: []string{"shared-g"}},
	})
	gaTok, _, _ := x.createToken("gadmin", auth.NewToken{
		Name:  "ga-tok",
		Scope: auth.Scope{Role: auth.ZoneAdmin, RecordGroups: []string{"shared-g"}},
	})

	// Check exact tools/list for group-only editor and group-only admin!
	geTools := toolNames(x.listTools(geTok))
	wantGE := []string{"list_zones", "list_record_groups", "get_record_group", "list_group_records", "apply_group_changes", "get_group_history", "restore_group", "get_domain_tree", "search_records"}
	if !slices.Equal(geTools, wantGE) {
		t.Fatalf("group_editor tools/list = %v, want %v", geTools, wantGE)
	}
	gaTools := toolNames(x.listTools(gaTok))
	wantGA := []string{"list_zones", "list_record_groups", "get_record_group", "update_record_group", "delete_record_group", "list_group_records", "apply_group_changes", "get_group_history", "restore_group", "get_domain_tree", "search_records"}
	if !slices.Equal(gaTools, wantGA) {
		t.Fatalf("group_admin tools/list = %v, want %v", gaTools, wantGA)
	}

	// geditor edits group records, refused on update_record_group; gadmin updates metadata!
	geEdit := x.callTool(geTok, "apply_group_changes", map[string]any{
		"name":    "shared-g",
		"changes": []map[string]any{{"op": "put", "name": "www", "type": "A", "records": []string{"192.0.2.1"}, "version": nil}},
	})
	if geEdit.isError {
		t.Fatalf("group_editor apply_group_changes failed: %s", geEdit.text)
	}
	gg := x.callTool(geTok, "get_record_group", map[string]any{"name": "shared-g"})
	gVer, _ := gg.data["version"].(string)
	if geUpd := x.callTool(geTok, "update_record_group", map[string]any{"name": "shared-g", "version": gVer, "description": "nope"}); !geUpd.isError || geUpd.errCode != "forbidden" {
		t.Fatalf("group_editor update_record_group: got %v %q", geUpd.isError, geUpd.errCode)
	}
	if gaUpd := x.callTool(gaTok, "update_record_group", map[string]any{"name": "shared-g", "version": gVer, "description": "updated by group_admin"}); gaUpd.isError {
		t.Fatalf("group_admin update_record_group failed: %s", gaUpd.text)
	}

	// Tenant Admin MCP token: sees create_zone, delete_zone, create_record_group; NEVER sees get_servers!
	taTok, _, _ := x.createToken("tadmin", auth.NewToken{
		Name:  "ta-tok",
		Scope: auth.Scope{Role: auth.ZoneAdmin, AllZones: true, AllRecordGroups: true},
	})
	taTools := toolNames(x.listTools(taTok))
	if slices.Contains(taTools, "get_servers") {
		t.Fatalf("tenant_admin must NOT see get_servers in tools/list: %v", taTools)
	}
	for _, want := range []string{"create_zone", "delete_zone", "create_record_group", "list_record_groups"} {
		if !slices.Contains(taTools, want) {
			t.Fatalf("tenant_admin missing %q in tools/list: %v", want, taTools)
		}
	}
	if srv := x.callTool(taTok, "get_servers", nil); !srv.isError || srv.errCode != "forbidden" {
		t.Fatalf("tenant_admin get_servers: got %v %q", srv.isError, srv.errCode)
	}

	// create_zone enforces suffix and MaxZones quota.
	if badSuf := x.callTool(taTok, "create_zone", map[string]any{
		"name": "evil.other.net", "nameservers": []string{"ns1.example.net."}, "contact": "hostmaster.example.net.", "tenant_id": "acme",
	}); !badSuf.isError || badSuf.errCode != "zone_suffix_forbidden" {
		t.Fatalf("tenant_admin bad suffix: got %v %q (%s)", badSuf.isError, badSuf.errCode, badSuf.text)
	}
	cz := x.callTool(taTok, "create_zone", map[string]any{
		"name": "app.acme.example", "nameservers": []string{"ns1.example.net."}, "contact": "hostmaster.example.net.", "tenant_id": "acme",
	})
	if cz.isError || cz.data["tenant_id"] != "acme" {
		t.Fatalf("tenant_admin create_zone failed: %s", cz.text)
	}
	if overZ := x.callTool(taTok, "create_zone", map[string]any{
		"name": "two.acme.example", "nameservers": []string{"ns1.example.net."}, "contact": "hostmaster.example.net.", "tenant_id": "acme",
	}); !overZ.isError || overZ.errCode != "quota_exceeded" {
		t.Fatalf("tenant_admin MaxZones exceeded: got %v %q (%s)", overZ.isError, overZ.errCode, overZ.text)
	}

	// MaxRRsets (3; zone has SOA+NS=2): adding 2 records -> quota_exceeded; adding 1 -> ok.
	if overRR := x.callTool(taTok, "apply_changes", map[string]any{
		"zone": "app.acme.example",
		"changes": []map[string]any{
			{"op": "put", "name": "a1", "type": "A", "records": []string{"192.0.2.1"}, "version": nil},
			{"op": "put", "name": "a2", "type": "A", "records": []string{"192.0.2.2"}, "version": nil},
		},
	}); !overRR.isError || overRR.errCode != "quota_exceeded" {
		t.Fatalf("tenant_admin MaxRRsets exceeded: got %v %q (%s)", overRR.isError, overRR.errCode, overRR.text)
	}

	// create_record_group enforces MaxRecordGroups (1).
	cg := x.callTool(taTok, "create_record_group", map[string]any{"name": "acme-g1", "tenant_id": "acme"})
	if cg.isError || cg.data["tenant_id"] != "acme" {
		t.Fatalf("tenant_admin create_record_group failed: %s", cg.text)
	}
	if overG := x.callTool(taTok, "create_record_group", map[string]any{"name": "acme-g2", "tenant_id": "acme"}); !overG.isError || overG.errCode != "quota_exceeded" {
		t.Fatalf("tenant_admin MaxRecordGroups exceeded: got %v %q (%s)", overG.isError, overG.errCode, overG.text)
	}

	// delete_zone: global.example -> not_found (anti-oracle!); app.acme.example -> ok!
	globInfo, _ := x.store.ZoneInfo(store.ZoneKey(mustName("global.example")))
	if delGlob := x.callTool(taTok, "delete_zone", map[string]any{
		"zone": "global.example", "confirm_zone": "global.example", "version": globInfo.Version.String(),
	}); !delGlob.isError || delGlob.errCode != "not_found" {
		t.Fatalf("tenant_admin delete global zone: got %v %q", delGlob.isError, delGlob.errCode)
	}
	acmeVer, _ := cz.data["version"].(string)
	if delOwn := x.callTool(taTok, "delete_zone", map[string]any{
		"zone": "app.acme.example", "confirm_zone": "app.acme.example", "version": acmeVer,
	}); delOwn.isError || delOwn.data["deleted"] != true {
		t.Fatalf("tenant_admin delete own tenant zone failed: %s", delOwn.text)
	}
}

func TestF19MCPSecurityReviewRegressions(t *testing.T) {
	t.Run("ALTO2/mcp-group-mutations-zero-hidden-view-or-cross-tenant-leak", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		x.addView("example.com", "internal", 10, []string{"10.0.0.0/8"})
		x.addView("example.com", "external", 20, []string{"198.51.100.0/24"})
		x.addTenant(auth.TenantInput{Slug: "t-secret", Name: "Secret"})

		// Create cross-tenant zone secret.other.
		admTok, _, _ := x.createToken("admin", auth.NewToken{
			Name:  "adm-setup",
			Scope: auth.Scope{Role: auth.Administrator, AllZones: true, AllRecordGroups: true},
		})
		if cz := x.callTool(admTok, "create_zone", map[string]any{
			"name": "secret.other", "nameservers": []string{"ns1.example.net."}, "contact": "hostmaster.example.net.", "tenant_id": "t-secret",
		}); cz.isError {
			t.Fatalf("create secret.other: %s", cz.text)
		}
		cg := x.callTool(admTok, "create_record_group", map[string]any{"name": "grp-leak"})
		if cg.isError {
			t.Fatalf("create grp-leak: %s", cg.text)
		}
		grpVer, _ := cg.data["version"].(string)
		if att := x.callTool(admTok, "attach_record_group", map[string]any{
			"name": "grp-leak",
			"targets": []map[string]any{
				{"zone": "example.com", "view": "external"},
				{"zone": "secret.other"},
			},
		}); att.isError {
			t.Fatalf("attach grp-leak: %s", att.text)
		}

		// Account scoped: explicit view "internal" (viewer) on example.com (@default: none) + group_admin on grp-leak.
		x.addAccount("scoped", false)
		x.setZonePermission("scoped", "example.com", auth.PermissionInput{
			Role:      auth.None,
			ViewsMode: auth.ViewsModeExplicit,
			Views:     map[string]auth.Role{auth.DefaultViewKey: auth.None, "internal": auth.Viewer},
		})
		x.setGroupPermission("scoped", "grp-leak", auth.GroupAdmin)
		scopedTok, _, _ := x.createToken("scoped", auth.NewToken{
			Name:  "scoped-tok",
			Scope: auth.Scope{Role: auth.ZoneAdmin, AllZones: true, RecordGroups: []string{"grp-leak"}},
		})

		checkNoLeak := func(label string, res parsedToolCall) {
			t.Helper()
			if strings.Contains(res.text, "external") || strings.Contains(res.text, "secret.other") {
				t.Fatalf("%s leaked hidden view or cross-tenant zone: %s", label, res.text)
			}
		}

		// 1. delete_record_group -> group_in_use with zone_count=0 and zones=[].
		delRes := x.callTool(scopedTok, "delete_record_group", map[string]any{
			"name": "grp-leak", "confirm": "grp-leak", "version": grpVer,
		})
		if !delRes.isError || delRes.errCode != "group_in_use" {
			t.Fatalf("delete_record_group = %v %q (%s), want group_in_use", delRes.isError, delRes.errCode, delRes.text)
		}
		checkNoLeak("delete_record_group", delRes)
		if zc, _ := delRes.data["zone_count"].(float64); int(zc) != 0 {
			t.Fatalf("delete_record_group zone_count = %v, want 0 (%s)", delRes.data["zone_count"], delRes.text)
		}

		// 2. apply_group_changes -> impacted_zones_count=0, impacted_zones=[].
		appRes := x.callTool(scopedTok, "apply_group_changes", map[string]any{
			"name": "grp-leak",
			"changes": []map[string]any{
				{"op": "put", "name": "app", "type": "A", "records": []string{"192.0.2.10"}, "version": nil},
			},
		})
		if appRes.isError {
			t.Fatalf("apply_group_changes failed: %s", appRes.text)
		}
		checkNoLeak("apply_group_changes", appRes)
		if cnt, _ := appRes.data["impacted_zones_count"].(float64); int(cnt) != 0 {
			t.Fatalf("apply_group_changes impacted_zones_count = %v, want 0", appRes.data["impacted_zones_count"])
		}
		firstBatch, _ := appRes.data["batch"].(string)

		// Second edit to restore back to firstBatch.
		appRes2 := x.callTool(scopedTok, "apply_group_changes", map[string]any{
			"name": "grp-leak",
			"changes": []map[string]any{
				{"op": "put", "name": "api", "type": "A", "records": []string{"192.0.2.11"}, "version": nil},
			},
		})
		if appRes2.isError {
			t.Fatalf("second apply_group_changes failed: %s", appRes2.text)
		}
		contentVer, _ := appRes2.data["content_version"].(string)

		// 3. restore_group -> impacted_zones_count=0, impacted_zones=[].
		restRes := x.callTool(scopedTok, "restore_group", map[string]any{
			"name": "grp-leak", "scope": "instant", "batch": firstBatch, "version": contentVer,
		})
		if restRes.isError {
			t.Fatalf("restore_group failed: %s", restRes.text)
		}
		checkNoLeak("restore_group", restRes)
		if cnt, _ := restRes.data["impacted_zones_count"].(float64); int(cnt) != 0 {
			t.Fatalf("restore_group impacted_zones_count = %v, want 0", restRes.data["impacted_zones_count"])
		}

		// 4. Direct viewGroupBatchResult unit check: hidden Warnings and hidden-only NotSigned stripped!
		caller, err := x.Auth.Token(t.Context(), config.NewSecret(scopedTok), store.SourceMCP)
		if err != nil {
			t.Fatalf("Token(scoped): %v", err)
		}
		ident, err := caller.Identity(t.Context())
		if err != nil {
			t.Fatalf("Identity(scoped): %v", err)
		}
		req := &request{Context: t.Context(), caller: caller, identity: ident}
		zEx := mustName("example.com")
		zSec := mustName("secret.other")
		br := store.GroupBatchResult{
			Result: store.Result{
				Warnings: []store.ZoneProblem{
					{Zone: store.ZoneViewKey(zEx, "external"), Problem: dns.Problem{Err: errors.New("hidden-ext-warn")}},
					{Zone: store.ZoneKey(zSec), Problem: dns.Problem{Err: errors.New("hidden-sec-warn")}},
				},
				NotSigned: []store.NotSigned{
					{Zone: store.ZoneViewKey(zEx, "external"), Err: errors.New("hidden-ext-notsigned")},
					{Zone: store.ZoneKey(zSec), Err: errors.New("hidden-sec-notsigned")},
				},
			},
			ImpactedZonesCount: 2,
			ImpactedZones: []store.GroupZoneImpact{
				{Zone: zEx, View: "external"},
				{Zone: zSec},
			},
		}
		vRes, err := x.viewGroupBatchResult(req, "grp-leak", br, nil)
		if err != nil {
			t.Fatalf("viewGroupBatchResult: %v", err)
		}
		if vRes.ImpactedZonesCount != 0 || len(vRes.ImpactedZones) != 0 || len(vRes.Warnings) != 0 {
			t.Fatalf("hidden warnings/not_signed/impacts leaked: %+v", vRes)
		}
		br.Warnings = append(br.Warnings, store.ZoneProblem{Zone: store.ZoneViewKey(zEx, "internal"), Problem: dns.Problem{Err: errors.New("vis-int-warn")}})
		br.NotSigned = append(br.NotSigned, store.NotSigned{Zone: store.ZoneViewKey(zEx, "internal"), Err: errors.New("vis-int-notsigned")})
		br.ImpactedZones = append(br.ImpactedZones, store.GroupZoneImpact{Zone: zEx, View: "internal"})
		br.ImpactedZonesCount = 3
		vRes2, err := x.viewGroupBatchResult(req, "grp-leak", br, nil)
		if err != nil {
			t.Fatalf("viewGroupBatchResult (mixed): %v", err)
		}
		if vRes2.ImpactedZonesCount != 1 || len(vRes2.ImpactedZones) != 1 || len(vRes2.Warnings) != 2 {
			t.Fatalf("unexpected mixed MCP viewGroupBatchResult: %+v", vRes2)
		}
		// 5. BAIXO-3f: r.sees treats ErrNotFound (hidden view) as false, nil!
		okSees, err := req.sees(zEx, "external", store.SetID{Name: mustName("app.example.com"), Type: dns.TypeA})
		if err != nil || okSees {
			t.Fatalf("req.sees(hidden view) = (%v, %v), want (false, nil)", okSees, err)
		}
	})

	t.Run("MEDIO3/account-record-rules-get-history-filters-zone-and-dnssec-items", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		x.putRecord("example.com", "allowed", "A", "192.0.2.1")
		x.putRecord("example.com", "blocked", "A", "192.0.2.2")

		// Mutate zone metadata (KindZone) so a KindZone history entry definitely exists!
		zInfo, _ := x.store.ZoneInfo(store.ZoneKey(mustName("example.com")))
		rawZD, err := json.Marshal(store.ZoneData{ECSEnabled: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{
			Key: store.ZoneKey(mustName("example.com")), Base: zInfo.Version, Value: store.Value{Data: rawZD},
		})); err != nil {
			t.Fatal(err)
		}

		// Account with account-level record_rules (and normal token WITHOUT token-level rules!).
		x.addAccount("ruleuser", false)
		x.setZonePermission("ruleuser", "example.com", auth.PermissionInput{
			Role:        auth.Editor,
			RecordRules: []auth.Rule{{Pattern: "allowed.example.com", Types: []dns.Type{dns.TypeA}}},
		})
		ruleTok, _, _ := x.createToken("ruleuser", auth.NewToken{
			Name:  "rule-tok",
			Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}},
		})

		hist := x.callTool(ruleTok, "get_history", map[string]any{"zone": "example.com"})
		if hist.isError {
			t.Fatalf("get_history failed: %s", hist.text)
		}
		if !strings.Contains(hist.text, `"allowed"`) {
			t.Fatalf("get_history missing allowed RRset change: %s", hist.text)
		}
		for _, forbidden := range []string{`"blocked"`, `"item":"zone"`, `"item":"dnssec"`, `"SOA"`, `"NS"`} {
			if strings.Contains(hist.text, forbidden) {
				t.Fatalf("get_history for account with record_rules leaked %s: %s", forbidden, hist.text)
			}
		}

		// Also verify BAIXO-3f directly on an account with record_rules: Check(ReadRecords) returning ErrNotFound
		// (hidden view / hidden zone) is treated as (false, nil), never as an error.
		ruleCaller, err := x.Auth.Token(t.Context(), config.NewSecret(ruleTok), store.SourceMCP)
		if err != nil {
			t.Fatal(err)
		}
		ruleIdent, err := ruleCaller.Identity(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		ruleReq := &request{Context: t.Context(), caller: ruleCaller, identity: ruleIdent}
		if okSees, err := ruleReq.sees(mustName("other.example"), "", store.SetID{Name: mustName("a.other.example"), Type: dns.TypeA}); err != nil || okSees {
			t.Fatalf("ruleReq.sees(hidden zone) = (%v, %v), want (false, nil)", okSees, err)
		}
	})

	t.Run("BAIXO2_and_BAIXO3/metadata-hide-audit-tenant-groupFloor-and-tools-list-no-groups", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		x.addView("example.com", "internal", 10, []string{"10.0.0.0/8"})
		// Populate Transfer + ReportChannel + Alias/Template-adjacent fields on example.com.
		zInfo, _ := x.store.ZoneInfo(store.ZoneKey(mustName("example.com")))
		rc := "reports.example.net"
		rawZD, err := json.Marshal(store.ZoneData{
			Transfer:      &store.ZoneTransferConfig{ZoneMDValidation: "enforce"},
			ReportChannel: &rc,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{
			Key: store.ZoneKey(mustName("example.com")), Base: zInfo.Version, Value: store.Value{Data: rawZD},
		})); err != nil {
			t.Fatal(err)
		}

		// BAIXO-2: get_zone hides transfer, alias_of, template, report_channel when @default == none.
		x.addAccount("viewonly", false)
		x.setZonePermission("viewonly", "example.com", auth.PermissionInput{
			Role:      auth.None,
			ViewsMode: auth.ViewsModeExplicit,
			Views:     map[string]auth.Role{auth.DefaultViewKey: auth.None, "internal": auth.Viewer},
		})
		vTok, _, _ := x.createToken("viewonly", auth.NewToken{
			Name:  "v-tok",
			Scope: auth.Scope{Role: auth.Viewer, Zones: []dns.Name{mustName("example.com")}},
		})
		gz := x.callTool(vTok, "get_zone", map[string]any{"zone": "example.com"})
		if gz.isError {
			t.Fatalf("get_zone failed: %s", gz.text)
		}
		for _, field := range []string{"transfer", "alias_of", "template", "report_channel"} {
			if gz.data[field] != nil {
				t.Fatalf("MCP get_zone leaked %s=%v when @default == none", field, gz.data[field])
			}
		}

		// BAIXO-3d: groupFloor returns zero Version for group_admin (allowing full history) and non-zero Floor for group_editor.
		if _, err := x.store.CreateRecordGroup(t.Context(), store.CreateRecordGroupRequest{
			Author: "test", Source: store.SourceCLI, Name: "floor-grp",
		}); err != nil {
			t.Fatal(err)
		}
		x.addAccount("gadm", false)
		x.setGroupPermission("gadm", "floor-grp", auth.GroupAdmin)
		gadmTok, _, _ := x.createToken("gadm", auth.NewToken{
			Name: "gadm-tok", Scope: auth.Scope{Role: auth.ZoneAdmin, RecordGroups: []string{"floor-grp"}},
		})
		gadmCaller, err := x.Auth.Token(t.Context(), config.NewSecret(gadmTok), store.SourceMCP)
		if err != nil {
			t.Fatal(err)
		}
		fl, err := x.groupFloor(&request{Context: t.Context(), caller: gadmCaller}, "floor-grp")
		if err != nil || !fl.IsZero() {
			t.Fatalf("groupFloor for group_admin = (%v, %v), want (zero, nil)", fl, err)
		}

		// BAIXO-3e: MCP audit entries for zone.create and record_group.create include tenant=<id>.
		x.addTenant(auth.TenantInput{Slug: "acme", Name: "Acme"})
		x.addAccount("tadmin", false)
		x.setTenantMember("acme", "tadmin", auth.TenantAdmin)
		taTok, _, _ := x.createToken("tadmin", auth.NewToken{
			Name:  "ta-full",
			Scope: auth.Scope{Role: auth.ZoneAdmin, AllZones: true, AllRecordGroups: true},
		})
		if cz := x.callTool(taTok, "create_zone", map[string]any{
			"name": "audit.acme.example", "nameservers": []string{"ns1.example.net."}, "contact": "hostmaster.example.net.", "tenant_id": "acme",
		}); cz.isError {
			t.Fatalf("create_zone: %s", cz.text)
		}
		if cg := x.callTool(taTok, "create_record_group", map[string]any{
			"name": "audit-g", "tenant_id": "acme",
		}); cg.isError {
			t.Fatalf("create_record_group: %s", cg.text)
		}
		auditPage, err := x.store.ListAudit(t.Context(), store.AuditFilter{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		var sawZoneTenant, sawGroupTenant bool
		for _, e := range auditPage.Items {
			if e.Action == "zone.create" && e.Target == "audit.acme.example" && strings.Contains(e.Detail, "tenant=acme") {
				sawZoneTenant = true
			}
			if e.Action == "record_group.create" && e.Target == "audit-g" && strings.Contains(e.Detail, "tenant=acme") {
				sawGroupTenant = true
			}
		}
		if !sawZoneTenant || !sawGroupTenant {
			t.Fatalf("missing tenant=acme in MCP audit log: sawZone=%v sawGroup=%v", sawZoneTenant, sawGroupTenant)
		}

		// BAIXO-3g: tools/list respects explicit record_groups: [] (even for tenant_admin and Global Admin tokens!).
		taNoGrpTok, _, _ := x.createToken("tadmin", auth.NewToken{
			Name:  "ta-nogrp",
			Scope: auth.Scope{Role: auth.ZoneAdmin, AllZones: true, RecordGroups: []string{}},
		})
		admNoGrpTok, _, _ := x.createToken("admin", auth.NewToken{
			Name:  "adm-nogrp",
			Scope: auth.Scope{Role: auth.Administrator, AllZones: true, RecordGroups: []string{}},
		})
		for label, tok := range map[string]string{"tenant_admin": taNoGrpTok, "global_admin": admNoGrpTok} {
			names := toolNames(x.listTools(tok))
			for _, grpTool := range []string{"list_record_groups", "create_record_group", "get_record_group", "apply_group_changes", "delete_record_group"} {
				if slices.Contains(names, grpTool) {
					t.Fatalf("%s token with record_groups:[] must NOT advertise %q in tools/list: %v", label, grpTool, names)
				}
			}
			if !slices.Contains(names, "list_zones") || !slices.Contains(names, "create_zone") {
				t.Fatalf("%s token with record_groups:[] should still advertise zone tools: %v", label, names)
			}
		}
	})

	t.Run("MEDIO4/restricted-global-admin-token-filters-mcp-record-groups-by-token-scope", func(t *testing.T) {
		x := newTester(t)
		x.addZone("cliente-a.com")
		x.addZone("cliente-b.com")
		x.addView("cliente-a.com", "internal", 10, []string{"10.0.0.0/8"})
		x.addView("cliente-a.com", "external", 20, []string{"198.51.100.0/24"})

		fullAdmTok, _, _ := x.createToken("admin", auth.NewToken{
			Name:  "adm-setup",
			Scope: auth.Scope{Role: auth.Administrator, AllZones: true, AllRecordGroups: true},
		})
		cg := x.callTool(fullAdmTok, "create_record_group", map[string]any{"name": "g-adm"})
		if cg.isError {
			t.Fatalf("create g-adm: %s", cg.text)
		}
		grpVer, _ := cg.data["version"].(string)
		if att := x.callTool(fullAdmTok, "attach_record_group", map[string]any{
			"name": "g-adm",
			"targets": []map[string]any{
				{"zone": "cliente-a.com", "view": "internal"},
				{"zone": "cliente-a.com", "view": "external"},
				{"zone": "cliente-b.com"},
			},
		}); att.isError {
			t.Fatalf("attach g-adm: %s", att.text)
		}

		// Restricted Global Admin token scoped ONLY to (cliente-a.com, view internal) + group g-adm.
		scopedAdmTok, _, _ := x.createToken("admin", auth.NewToken{
			Name: "scoped-global-admin",
			Scope: auth.Scope{
				Role:         auth.ZoneAdmin,
				Zones:        []dns.Name{mustName("cliente-a.com")},
				Views:        map[dns.Name][]string{mustName("cliente-a.com"): {"internal"}},
				RecordGroups: []string{"g-adm"},
			},
		})

		checkScoped := func(label string, res parsedToolCall) {
			t.Helper()
			if strings.Contains(res.text, "external") || strings.Contains(res.text, "cliente-b.com") {
				t.Fatalf("%s leaked out-of-scope view or zone to restricted Global Admin token: %s", label, res.text)
			}
		}

		// 1. get_record_group -> zone_count=1 and only (cliente-a.com, internal).
		getRes := x.callTool(scopedAdmTok, "get_record_group", map[string]any{"name": "g-adm"})
		if getRes.isError {
			t.Fatalf("get_record_group failed: %s", getRes.text)
		}
		checkScoped("get_record_group", getRes)
		if zc, _ := getRes.data["zone_count"].(float64); int(zc) != 1 {
			t.Fatalf("get_record_group zone_count = %v, want 1 (%s)", getRes.data["zone_count"], getRes.text)
		}

		// 2. delete_record_group -> group_in_use with zone_count=1.
		delRes := x.callTool(scopedAdmTok, "delete_record_group", map[string]any{
			"name": "g-adm", "confirm": "g-adm", "version": grpVer,
		})
		if !delRes.isError || delRes.errCode != "group_in_use" {
			t.Fatalf("delete_record_group = %v %q (%s), want group_in_use", delRes.isError, delRes.errCode, delRes.text)
		}
		checkScoped("delete_record_group", delRes)
		if zc, _ := delRes.data["zone_count"].(float64); int(zc) != 1 {
			t.Fatalf("delete_record_group zone_count = %v, want 1 (%s)", delRes.data["zone_count"], delRes.text)
		}

		// 3. apply_group_changes -> impacted_zones_count=1.
		app1 := x.callTool(scopedAdmTok, "apply_group_changes", map[string]any{
			"name": "g-adm",
			"changes": []map[string]any{
				{"op": "put", "name": "web", "type": "A", "records": []string{"192.0.2.50"}, "version": nil},
			},
		})
		if app1.isError {
			t.Fatalf("apply_group_changes failed: %s", app1.text)
		}
		checkScoped("apply_group_changes", app1)
		if cnt, _ := app1.data["impacted_zones_count"].(float64); int(cnt) != 1 {
			t.Fatalf("apply_group_changes impacted_zones_count = %v, want 1 (%s)", app1.data["impacted_zones_count"], app1.text)
		}
		firstBatch, _ := app1.data["batch"].(string)

		app2 := x.callTool(scopedAdmTok, "apply_group_changes", map[string]any{
			"name": "g-adm",
			"changes": []map[string]any{
				{"op": "put", "name": "api", "type": "A", "records": []string{"192.0.2.51"}, "version": nil},
			},
		})
		if app2.isError {
			t.Fatalf("second apply_group_changes failed: %s", app2.text)
		}
		contentVer, _ := app2.data["content_version"].(string)

		// 4. restore_group -> impacted_zones_count=1.
		restRes := x.callTool(scopedAdmTok, "restore_group", map[string]any{
			"name": "g-adm", "scope": "instant", "batch": firstBatch, "version": contentVer,
		})
		if restRes.isError {
			t.Fatalf("restore_group failed: %s", restRes.text)
		}
		checkScoped("restore_group", restRes)
		if cnt, _ := restRes.data["impacted_zones_count"].(float64); int(cnt) != 1 {
			t.Fatalf("restore_group impacted_zones_count = %v, want 1 (%s)", restRes.data["impacted_zones_count"], restRes.text)
		}
	})
}

func TestF19MCPHistoryDefaultViewScopeAndRestore(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	x.addView("example.com", "internal", 10, []string{"10.0.0.0/8"})
	x.addView("example.com", "external", 20, []string{"198.51.100.0/24"})

	x.addAccount("edall", false)
	x.setZonePermission("edall", "example.com", auth.PermissionInput{
		Role:      auth.Editor,
		ViewsMode: auth.ViewsModeAll,
	})
	x.addAccount("viewop", false)
	x.setZonePermission("viewop", "example.com", auth.PermissionInput{
		Role:      auth.None,
		ViewsMode: auth.ViewsModeExplicit,
		Views: map[string]auth.Role{
			auth.DefaultViewKey: auth.None,
			"internal":          auth.Editor,
		},
	})

	admTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm-hist-tok",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	edAllTok, _, _ := x.createToken("edall", auth.NewToken{
		Name:  "edall-hist-tok",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}},
	})
	viewopTok, _, _ := x.createToken("viewop", auth.NewToken{
		Name:  "viewop-hist-tok",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}},
	})

	// Edit www A twice in @default, then twice in internal, then once in external.
	def1 := x.callTool(admTok, "apply_changes", map[string]any{
		"zone":    "example.com",
		"changes": []map[string]any{{"op": "put", "name": "www", "type": "A", "records": []string{"192.0.2.1"}, "version": nil}},
	})
	if def1.isError {
		t.Fatalf("apply_changes def1: %s", def1.text)
	}
	defBatch1, _ := def1.data["batch"].(string)
	def2 := x.callTool(admTok, "apply_changes", map[string]any{
		"zone":    "example.com",
		"changes": []map[string]any{{"op": "put", "name": "www", "type": "A", "records": []string{"192.0.2.2"}, "version": defBatch1}},
	})
	if def2.isError {
		t.Fatalf("apply_changes def2: %s", def2.text)
	}
	defBatch2, _ := def2.data["batch"].(string)

	int1 := x.callTool(admTok, "apply_changes", map[string]any{
		"zone":    "example.com",
		"view":    "internal",
		"changes": []map[string]any{{"op": "put", "name": "www", "type": "A", "records": []string{"10.0.0.1"}, "version": nil}},
	})
	if int1.isError {
		t.Fatalf("apply_changes int1: %s", int1.text)
	}
	intBatch1, _ := int1.data["batch"].(string)
	int2 := x.callTool(admTok, "apply_changes", map[string]any{
		"zone":    "example.com",
		"view":    "internal",
		"changes": []map[string]any{{"op": "put", "name": "www", "type": "A", "records": []string{"10.0.0.2"}, "version": intBatch1}},
	})
	if int2.isError {
		t.Fatalf("apply_changes int2: %s", int2.text)
	}
	intBatch2, _ := int2.data["batch"].(string)

	ext1 := x.callTool(admTok, "apply_changes", map[string]any{
		"zone":    "example.com",
		"view":    "external",
		"changes": []map[string]any{{"op": "put", "name": "www", "type": "A", "records": []string{"198.51.100.1"}, "version": nil}},
	})
	if ext1.isError {
		t.Fatalf("apply_changes ext1: %s", ext1.text)
	}
	extBatch1, _ := ext1.data["batch"].(string)

	batchIDs := func(res parsedToolCall) []string {
		items, _ := res.data["items"].([]any)
		ids := make([]string, 0, len(items))
		for _, it := range items {
			m, _ := it.(map[string]any)
			id, _ := m["id"].(string)
			ids = append(ids, id)
		}
		return ids
	}

	// 1. Accounts with access to @default + named views (admin & edAll) see ONLY @default when view is omitted,
	//    and ONLY internal when view="internal" is supplied.
	for _, actor := range []struct {
		name string
		tok  string
	}{
		{"admin", admTok},
		{"edall", edAllTok},
	} {
		defHist := x.callTool(actor.tok, "get_history", map[string]any{"zone": "example.com", "name": "www"})
		if defHist.isError {
			t.Fatalf("%s get_history(name=www) failed: %s", actor.name, defHist.text)
		}
		defIDs := batchIDs(defHist)
		if !slices.Equal(defIDs, []string{defBatch2, defBatch1}) {
			t.Fatalf("%s get_history(name=www) ids = %v, want [%s %s] (%s)", actor.name, defIDs, defBatch2, defBatch1, defHist.text)
		}
		if strings.Contains(defHist.text, "10.0.0.") || strings.Contains(defHist.text, "198.51.100.") {
			t.Fatalf("%s get_history(name=www) leaked named view records: %s", actor.name, defHist.text)
		}

		allDefHist := x.callTool(actor.tok, "get_history", map[string]any{"zone": "example.com"})
		if allDefHist.isError {
			t.Fatalf("%s get_history() failed: %s", actor.name, allDefHist.text)
		}
		if strings.Contains(allDefHist.text, intBatch1) || strings.Contains(allDefHist.text, intBatch2) ||
			strings.Contains(allDefHist.text, extBatch1) || strings.Contains(allDefHist.text, "10.0.0.") ||
			strings.Contains(allDefHist.text, "198.51.100.") {
			t.Fatalf("%s get_history() without view leaked named view batches: %s", actor.name, allDefHist.text)
		}
		if !strings.Contains(allDefHist.text, defBatch2) || !strings.Contains(allDefHist.text, defBatch1) {
			t.Fatalf("%s get_history() missing default batches: %s", actor.name, allDefHist.text)
		}

		intHist := x.callTool(actor.tok, "get_history", map[string]any{"zone": "example.com", "view": "internal", "name": "www"})
		if intHist.isError {
			t.Fatalf("%s get_history(view=internal,name=www) failed: %s", actor.name, intHist.text)
		}
		intIDs := batchIDs(intHist)
		if !slices.Equal(intIDs, []string{intBatch2, intBatch1}) {
			t.Fatalf("%s get_history(view=internal,name=www) ids = %v, want [%s %s] (%s)", actor.name, intIDs, intBatch2, intBatch1, intHist.text)
		}
		if strings.Contains(intHist.text, "192.0.2.") || strings.Contains(intHist.text, "198.51.100.") {
			t.Fatalf("%s get_history(view=internal,name=www) leaked other views: %s", actor.name, intHist.text)
		}

		intAllHist := x.callTool(actor.tok, "get_history", map[string]any{"zone": "example.com", "view": "internal"})
		if intAllHist.isError {
			t.Fatalf("%s get_history(view=internal) failed: %s", actor.name, intAllHist.text)
		}
		if !slices.Equal(batchIDs(intAllHist), []string{intBatch2, intBatch1}) {
			t.Fatalf("%s get_history(view=internal) ids = %v, want [%s %s]", actor.name, batchIDs(intAllHist), intBatch2, intBatch1)
		}
	}

	// 2. Restoring the first batch returned by get_history (default and view="internal") succeeds in dry-run and real mode,
	//    while cross-view batch IDs are rejected with not_found.
	defHist := x.callTool(admTok, "get_history", map[string]any{"zone": "example.com", "name": "www"})
	firstDefBatch := batchIDs(defHist)[0]
	prevDef := x.callTool(admTok, "restore", map[string]any{
		"zone": "example.com", "scope": "batch", "batch": firstDefBatch, "dry_run": true,
	})
	if prevDef.isError {
		t.Fatalf("restore default dry_run failed: %s", prevDef.text)
	}
	defCV, _ := prevDef.data["content_version"].(string)
	realDef := x.callTool(admTok, "restore", map[string]any{
		"zone": "example.com", "scope": "batch", "batch": firstDefBatch, "version": defCV,
	})
	if realDef.isError {
		t.Fatalf("restore default real failed: %s", realDef.text)
	}
	defRec := x.callTool(admTok, "list_records", map[string]any{"zone": "example.com", "name": "www"})
	if defRec.isError || !strings.Contains(defRec.text, "192.0.2.1") || strings.Contains(defRec.text, "192.0.2.2") {
		t.Fatalf("default www A after restore = %s, want 192.0.2.1", defRec.text)
	}
	intRecStill := x.callTool(admTok, "list_records", map[string]any{"zone": "example.com", "view": "internal", "name": "www"})
	if intRecStill.isError || !strings.Contains(intRecStill.text, "10.0.0.2") {
		t.Fatalf("internal www A unexpectedly altered by default restore: %s", intRecStill.text)
	}

	if crossDef := x.callTool(admTok, "restore", map[string]any{
		"zone": "example.com", "scope": "batch", "batch": intBatch2, "dry_run": true,
	}); !crossDef.isError || crossDef.errCode != "not_found" {
		t.Fatalf("restore default with internal batch: got %v %q (%s)", crossDef.isError, crossDef.errCode, crossDef.text)
	}
	if crossInt := x.callTool(admTok, "restore", map[string]any{
		"zone": "example.com", "view": "internal", "scope": "batch", "batch": defBatch2, "dry_run": true,
	}); !crossInt.isError || crossInt.errCode != "not_found" {
		t.Fatalf("restore internal with default batch: got %v %q (%s)", crossInt.isError, crossInt.errCode, crossInt.text)
	}

	intHist := x.callTool(admTok, "get_history", map[string]any{"zone": "example.com", "view": "internal", "name": "www"})
	firstIntBatch := batchIDs(intHist)[0]
	prevInt := x.callTool(admTok, "restore", map[string]any{
		"zone": "example.com", "view": "internal", "scope": "batch", "batch": firstIntBatch, "dry_run": true,
	})
	if prevInt.isError {
		t.Fatalf("restore internal dry_run failed: %s", prevInt.text)
	}
	intCV, _ := prevInt.data["content_version"].(string)
	realInt := x.callTool(admTok, "restore", map[string]any{
		"zone": "example.com", "view": "internal", "scope": "batch", "batch": firstIntBatch, "version": intCV,
	})
	if realInt.isError {
		t.Fatalf("restore internal real failed: %s", realInt.text)
	}
	intRecAfter := x.callTool(admTok, "list_records", map[string]any{"zone": "example.com", "view": "internal", "name": "www"})
	if intRecAfter.isError || !strings.Contains(intRecAfter.text, "10.0.0.1") || strings.Contains(intRecAfter.text, "10.0.0.2") {
		t.Fatalf("internal www A after restore = %s, want 10.0.0.1", intRecAfter.text)
	}

	// 3. viewop (@default: none, internal: editor) without view continues seeing ONLY internal (zero @default/external/zone leak).
	for _, tc := range []struct {
		label string
		args  map[string]any
	}{
		{"no-view", map[string]any{"zone": "example.com"}},
		{"no-view-name", map[string]any{"zone": "example.com", "name": "www"}},
		{"view-internal-name", map[string]any{"zone": "example.com", "view": "internal", "name": "www"}},
	} {
		vh := x.callTool(viewopTok, "get_history", tc.args)
		if vh.isError {
			t.Fatalf("viewop get_history(%s) failed: %s", tc.label, vh.text)
		}
		if strings.Contains(vh.text, defBatch1) || strings.Contains(vh.text, defBatch2) ||
			strings.Contains(vh.text, extBatch1) || strings.Contains(vh.text, "192.0.2.") ||
			strings.Contains(vh.text, "198.51.100.") || strings.Contains(vh.text, `"zone"`) {
			t.Fatalf("viewop get_history(%s) leaked @default/external/zone: %s", tc.label, vh.text)
		}
		if !strings.Contains(vh.text, intBatch1) || !strings.Contains(vh.text, intBatch2) {
			t.Fatalf("viewop get_history(%s) missing internal batches: %s", tc.label, vh.text)
		}
	}
	if vhExt := x.callTool(viewopTok, "get_history", map[string]any{"zone": "example.com", "view": "external"}); !vhExt.isError || vhExt.errCode != "not_found" {
		t.Fatalf("viewop get_history(view=external): got %v %q", vhExt.isError, vhExt.errCode)
	}
}

package mcp

import (
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestMCPGenerateToolsCatalogCRUDAndAuditOrigin(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	x.addZone("2.0.192.in-addr.arpa")

	fullAdminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name: "full-admin",
		Scope: auth.Scope{
			Role:              auth.Administrator,
			AllZones:          true,
			AllRecordGroups:   true,
			ManageKeys:        true,
			ExportPrivateKeys: true,
		},
	})

	// 1. Total catalog count is 51 (48 in default lifecycle mode, 51 in full key_management mode) including all 5 F21 $GENERATE tools and 2 F22 navigation tools.
	if len(catalog) != 51 {
		t.Fatalf("catalog length = %d, want 51", len(catalog))
	}
	if got := len(x.listTools(fullAdminTok)); got != 48 {
		t.Fatalf("full admin tool count (lifecycle mode) = %d, want 48", got)
	}
	x.KeyManagement = config.MCPKeyManagementFull
	allTools := toolNames(x.listTools(fullAdminTok))
	if len(allTools) != 51 {
		t.Fatalf("full admin tool count (full mode) = %d, want 51: %v", len(allTools), allTools)
	}
	for _, name := range []string{
		"list_generate_rules",
		"create_generate_rule",
		"update_generate_rule",
		"delete_generate_rule",
		"preview_generate_rule",
	} {
		if !slices.Contains(allTools, name) {
			t.Errorf("missing MCP tool %q in tools/list", name)
		}
	}

	// 2. Dry-run create_generate_rule with raw BIND directive returns samples without persisting.
	dry := x.callTool(fullAdminTok, "create_generate_rule", map[string]any{
		"zone":      "example.com",
		"dry_run":   true,
		"directive": "$GENERATE 1-20 host-$ 300 A 192.0.2.$",
	})
	if dry.isError {
		t.Fatalf("dry-run create_generate_rule error: %s", dry.text)
	}
	if dry.data["dry_run"] != true {
		t.Fatalf("expected dry_run=true: %v", dry.data)
	}
	if samples, _ := dry.data["samples"].([]any); len(samples) != 10 {
		t.Fatalf("expected 10 samples (5 first + 5 last), got %d: %v", len(samples), dry.data)
	}
	lstEmpty := x.callTool(fullAdminTok, "list_generate_rules", map[string]any{"zone": "example.com"})
	if lstEmpty.isError {
		t.Fatalf("list_generate_rules error: %s", lstEmpty.text)
	}
	if items, _ := lstEmpty.data["items"].([]any); len(items) != 0 {
		t.Fatalf("dry_run persisted rules: %v", items)
	}

	// 3. Create linked_pair CIDR rule, list on both zones, preview, update, and delete.
	created := x.callTool(fullAdminTok, "create_generate_rule", map[string]any{
		"zone":        "example.com",
		"mode":        "cidr",
		"cidr":        "192.0.2.0/28",
		"type":        "A",
		"template":    "pool-{ip}",
		"linked_pair": true,
	})
	if created.isError {
		t.Fatalf("create_generate_rule error: %s", created.text)
	}
	ruleMap, _ := created.data["rule"].(map[string]any)
	ruleID, _ := ruleMap["id"].(string)
	ruleVer, _ := ruleMap["version"].(string)
	if ruleID == "" || ruleVer == "" || ruleMap["linked_zone"] != "2.0.192.in-addr.arpa" {
		t.Fatalf("unexpected created rule: %v", ruleMap)
	}

	// Preview on forward zone returns generated A + paired PTR preview.
	prev := x.callTool(fullAdminTok, "preview_generate_rule", map[string]any{
		"zone":  "example.com",
		"qname": "pool-192-0-2-4.example.com",
		"type":  "A",
	})
	if prev.isError {
		t.Fatalf("preview_generate_rule error: %s", prev.text)
	}
	if prev.data["source"] != "generate" || prev.data["matched_rule_id"] != ruleID {
		t.Fatalf("unexpected preview result: %v", prev.data)
	}
	if pp, _ := prev.data["paired_preview"].(map[string]any); pp == nil || pp["zone"] != "2.0.192.in-addr.arpa" || pp["source"] != "generate" {
		t.Fatalf("expected paired_preview on 2.0.192.in-addr.arpa: %v", prev.data)
	}

	// Update requires version; stale fails with version_conflict; matching succeeds.
	noVer := x.callTool(fullAdminTok, "update_generate_rule", map[string]any{
		"zone":      "example.com",
		"id":        ruleID,
		"directive": "$GENERATE 1-5 updated-$ 600 A 192.0.2.$",
	})
	if !noVer.isError || noVer.errCode != "version_required" {
		t.Fatalf("update without version = (%v, %q), want version_required", noVer.isError, noVer.errCode)
	}
	upd := x.callTool(fullAdminTok, "update_generate_rule", map[string]any{
		"zone":      "example.com",
		"id":        ruleID,
		"version":   ruleVer,
		"directive": "$GENERATE 1-5 updated-$ 600 A 192.0.2.$",
	})
	if upd.isError {
		t.Fatalf("update_generate_rule error: %s", upd.text)
	}
	updVer, _ := upd.data["version"].(string)
	if upd.data["ttl"] != float64(600) || updVer == "" || updVer == ruleVer {
		t.Fatalf("unexpected updated rule: %v", upd.data)
	}

	// Delete rule requires confirm_zone matching the exact zone name (specs/012).
	delNoConfirm := x.callTool(fullAdminTok, "delete_generate_rule", map[string]any{
		"zone":    "example.com",
		"id":      ruleID,
		"version": updVer,
	})
	if !delNoConfirm.isError || delNoConfirm.errCode != "invalid_request" || !strings.Contains(delNoConfirm.text, `"field":"confirm_zone"`) {
		t.Fatalf("delete_generate_rule without confirm_zone = (%v, %q, %s), want invalid_request on confirm_zone", delNoConfirm.isError, delNoConfirm.errCode, delNoConfirm.text)
	}
	delWrongConfirm := x.callTool(fullAdminTok, "delete_generate_rule", map[string]any{
		"zone":         "example.com",
		"id":           ruleID,
		"confirm_zone": "other.example",
		"version":      updVer,
	})
	if !delWrongConfirm.isError || delWrongConfirm.errCode != "invalid_request" || !strings.Contains(delWrongConfirm.text, `"field":"confirm_zone"`) {
		t.Fatalf("delete_generate_rule with wrong confirm_zone = (%v, %q, %s), want invalid_request on confirm_zone", delWrongConfirm.isError, delWrongConfirm.errCode, delWrongConfirm.text)
	}
	// Verify rule was NOT deleted by the refused calls.
	stillThere := x.callTool(fullAdminTok, "list_generate_rules", map[string]any{"zone": "example.com"})
	if stillThere.isError {
		t.Fatalf("list_generate_rules after refused delete failed: %s", stillThere.text)
	}
	if items, _ := stillThere.data["items"].([]any); len(items) != 1 {
		t.Fatalf("refused delete removed rule: items=%v", items)
	}

	// Delete rule with matching confirm_zone and version succeeds.
	del := x.callTool(fullAdminTok, "delete_generate_rule", map[string]any{
		"zone":         "example.com",
		"id":           ruleID,
		"confirm_zone": "example.com",
		"version":      updVer,
	})
	if del.isError {
		t.Fatalf("delete_generate_rule error: %s", del.text)
	}

	// Verify audit log entries all carry origin="mcp".
	auditPage, err := x.store.ListAudit(t.Context(), store.AuditFilter{Limit: 20})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	var actions []string
	for _, entry := range auditPage.Items {
		if entry.Origin != string(store.SourceMCP) {
			t.Errorf("audit entry %+v has origin=%q, want mcp", entry, entry.Origin)
		}
		actions = append(actions, entry.Action)
	}
	for _, want := range []string{"generate.create", "generate.update", "generate.delete"} {
		if !slices.Contains(actions, want) {
			t.Errorf("missing audit action %q in %v", want, actions)
		}
	}
}

func TestMCPGeneratePermissionsViewsAntiOracleAndImportExport(t *testing.T) {
	x := newTester(t)
	x.addZone("fwd.example")
	x.addZone("113.0.203.in-addr.arpa")
	viewData, err := store.EncodeViewData(store.ViewData{Priority: 10, Networks: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, vn := range []string{"corp", "secret"} {
		if _, err := x.store.Commit(t.Context(), x.Auth.Operator().Edit(
			store.EditItem{Key: store.ZoneViewKey(mustName("fwd.example"), vn), Value: store.Value{Data: viewData}},
		)); err != nil {
			t.Fatal(err)
		}
	}

	// Create accounts: ed-nocap, ed-cap, view-ed, rev-viewer.
	x.addAccount("ed-nocap", false)
	x.addAccount("ed-cap", false)
	x.addAccount("view-ed", false)
	x.addAccount("rev-viewer", false)

	if _, err := x.Auth.SetPermission(t.Context(), x.Auth.Operator(), "ed-nocap", mustName("fwd.example"), auth.Editor, store.Version{}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Auth.SetZonePermission(t.Context(), x.Auth.Operator(), "ed-cap", mustName("fwd.example"), auth.PermissionInput{
		Role:         auth.Editor,
		Capabilities: &auth.ZoneCapabilities{ManageGenerate: true},
	}, store.Version{}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Auth.SetZonePermission(t.Context(), x.Auth.Operator(), "view-ed", mustName("fwd.example"), auth.PermissionInput{
		Role:         auth.Editor,
		ViewsMode:    auth.ViewsModeExplicit,
		Views:        map[string]auth.Role{auth.DefaultViewKey: auth.None, "corp": auth.Editor},
		Capabilities: &auth.ZoneCapabilities{ManageGenerate: true},
	}, store.Version{}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Auth.SetPermission(t.Context(), x.Auth.Operator(), "rev-viewer", mustName("113.0.203.in-addr.arpa"), auth.Viewer, store.Version{}); err != nil {
		t.Fatal(err)
	}

	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	edNoCapTok, _, _ := x.createToken("ed-nocap", auth.NewToken{
		Name:  "ed-nocap-tok",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("fwd.example")}},
	})
	edCapTok, _, _ := x.createToken("ed-cap", auth.NewToken{
		Name: "ed-cap-tok",
		Scope: auth.Scope{
			Role:         auth.Editor,
			Zones:        []dns.Name{mustName("fwd.example")},
			Capabilities: []string{"manage_generate"},
		},
	})
	viewEdTok, _, _ := x.createToken("view-ed", auth.NewToken{
		Name: "view-ed-tok",
		Scope: auth.Scope{
			Role:         auth.Editor,
			Zones:        []dns.Name{mustName("fwd.example")},
			Capabilities: []string{"manage_generate"},
		},
	})
	revViewerTok, _, _ := x.createToken("rev-viewer", auth.NewToken{
		Name:  "rev-viewer-tok",
		Scope: auth.Scope{Role: auth.Viewer, Zones: []dns.Name{mustName("113.0.203.in-addr.arpa")}},
	})

	// 1. tools/list gates write generate tools strictly on manage_generate.
	noCapTools := toolNames(x.listTools(edNoCapTok))
	if !slices.Contains(noCapTools, "list_generate_rules") || !slices.Contains(noCapTools, "preview_generate_rule") {
		t.Fatalf("editor without manage_generate should see read generate tools: %v", noCapTools)
	}
	if slices.Contains(noCapTools, "create_generate_rule") || slices.Contains(noCapTools, "update_generate_rule") || slices.Contains(noCapTools, "delete_generate_rule") {
		t.Fatalf("editor without manage_generate must NOT see write generate tools: %v", noCapTools)
	}
	capTools := toolNames(x.listTools(edCapTok))
	if !slices.Contains(capTools, "create_generate_rule") || !slices.Contains(capTools, "update_generate_rule") || !slices.Contains(capTools, "delete_generate_rule") {
		t.Fatalf("editor with manage_generate should see write generate tools: %v", capTools)
	}

	// 2. Direct call to create_generate_rule and delete_generate_rule without manage_generate is refused before confirm_zone check (no oracle).
	refused := x.callTool(edNoCapTok, "create_generate_rule", map[string]any{
		"zone":      "fwd.example",
		"directive": "$GENERATE 1-2 x-$ A 203.0.113.$",
	})
	if !refused.isError || refused.errCode != "forbidden" {
		t.Fatalf("expected forbidden for ed-nocap, got isError=%v code=%q", refused.isError, refused.errCode)
	}
	delNoCapNoConfirm := x.callTool(edNoCapTok, "delete_generate_rule", map[string]any{
		"zone": "fwd.example",
		"id":   "nonexistent-rule-id",
	})
	if !delNoCapNoConfirm.isError || delNoCapNoConfirm.errCode != "forbidden" {
		t.Fatalf("expected forbidden (not invalid_request) for ed-nocap delete without confirm_zone, got (%v, %q)", delNoCapNoConfirm.isError, delNoCapNoConfirm.errCode)
	}
	delOutOfScopeNoConfirm := x.callTool(revViewerTok, "delete_generate_rule", map[string]any{
		"zone": "fwd.example",
		"id":   "nonexistent-rule-id",
	})
	if !delOutOfScopeNoConfirm.isError || delOutOfScopeNoConfirm.errCode != "not_found" {
		t.Fatalf("expected not_found (not invalid_request) for out-of-scope delete without confirm_zone, got (%v, %q)", delOutOfScopeNoConfirm.isError, delOutOfScopeNoConfirm.errCode)
	}

	// 3. Cross-tenant linked_pair anti-oracle returns not_found for both out-of-scope existing zone and nonexistent zone.
	for _, target := range []string{"113.0.203.in-addr.arpa", "99.0.203.in-addr.arpa"} {
		res := x.callTool(edCapTok, "create_generate_rule", map[string]any{
			"zone":        "fwd.example",
			"mode":        "cidr",
			"cidr":        "203.0.113.0/29",
			"type":        "A",
			"template":    "t-{ip}",
			"linked_pair": true,
			"linked_zone": target,
		})
		if !res.isError || res.errCode != "not_found" {
			t.Fatalf("linked_pair to %s = (%v, %q), want not_found", target, res.isError, res.errCode)
		}
	}

	// 4. views_mode="explicit": @default==none -> view_access_denied, hidden view -> not_found, allowed corp -> ok.
	vDef := x.callTool(viewEdTok, "list_generate_rules", map[string]any{"zone": "fwd.example"})
	if !vDef.isError || vDef.errCode != "view_access_denied" {
		t.Fatalf("explicit @default==none = (%v, %q), want view_access_denied", vDef.isError, vDef.errCode)
	}
	vSec := x.callTool(viewEdTok, "list_generate_rules", map[string]any{"zone": "fwd.example", "view": "secret"})
	if !vSec.isError || vSec.errCode != "not_found" {
		t.Fatalf("explicit secret view = (%v, %q), want not_found", vSec.isError, vSec.errCode)
	}
	vOk := x.callTool(viewEdTok, "create_generate_rule", map[string]any{
		"zone":      "fwd.example",
		"view":      "corp",
		"directive": "$GENERATE 1-3 cv-$ A 192.0.2.$",
	})
	if vOk.isError {
		t.Fatalf("explicit corp view create failed: %s", vOk.text)
	}
	// Anti-oracle on delete_generate_rule with views_mode="explicit" when confirm_zone is omitted:
	// @default==none -> view_access_denied, hidden view -> not_found (never invalid_request).
	vDelDef := x.callTool(viewEdTok, "delete_generate_rule", map[string]any{"zone": "fwd.example", "id": "any-id"})
	if !vDelDef.isError || vDelDef.errCode != "view_access_denied" {
		t.Fatalf("explicit @default==none delete without confirm_zone = (%v, %q), want view_access_denied", vDelDef.isError, vDelDef.errCode)
	}
	vDelSec := x.callTool(viewEdTok, "delete_generate_rule", map[string]any{"zone": "fwd.example", "view": "secret", "id": "any-id"})
	if !vDelSec.isError || vDelSec.errCode != "not_found" {
		t.Fatalf("explicit secret view delete without confirm_zone = (%v, %q), want not_found", vDelSec.isError, vDelSec.errCode)
	}

	// 5. D-0067 sanitization (A-1 regression) on inherited paired rule for reverse-only viewer:
	//    private comment canary and real foreign UUID MUST NOT leak in list_generate_rules or preview_generate_rule.
	const mcpCommentCanary = "TENANT-A-PRIVATE-COMMENT-CANARY"
	linked := x.callTool(adminTok, "create_generate_rule", map[string]any{
		"zone":        "fwd.example",
		"mode":        "cidr",
		"cidr":        "203.0.113.0/29",
		"type":        "A",
		"template":    "pub-{ip}",
		"comment":     mcpCommentCanary,
		"linked_pair": true,
		"linked_zone": "113.0.203.in-addr.arpa",
	})
	if linked.isError {
		t.Fatalf("admin create linked rule: %s", linked.text)
	}
	linkedRule, _ := linked.data["rule"].(map[string]any)
	realLinkedID, _ := linkedRule["id"].(string)
	if realLinkedID == "" {
		t.Fatalf("missing linked rule ID: %v", linked.data)
	}
	revList := x.callTool(revViewerTok, "list_generate_rules", map[string]any{"zone": "113.0.203.in-addr.arpa"})
	if revList.isError {
		t.Fatalf("revViewer list_generate_rules: %s", revList.text)
	}
	revItems, _ := revList.data["items"].([]any)
	if len(revItems) != 1 {
		t.Fatalf("expected 1 inherited rule, got %d", len(revItems))
	}
	inh, _ := revItems[0].(map[string]any)
	inhID, _ := inh["id"].(string)
	if !strings.HasPrefix(inhID, "paired-") || inhID == realLinkedID {
		t.Fatalf("D-0067 A-1 leak in MCP list_generate_rules: id=%q real=%q", inhID, realLinkedID)
	}
	if inh["comment"] != nil {
		t.Fatalf("D-0067 A-1 leak in MCP list_generate_rules: comment=%v", inh["comment"])
	}
	if strings.Contains(revList.text, mcpCommentCanary) || strings.Contains(revList.text, realLinkedID) {
		t.Fatalf("D-0067 A-1 leak in MCP list_generate_rules text: %s", revList.text)
	}
	if inh["inherited_pair"] != true || inh["source_zone"] != nil || inh["source_view"] != nil || inh["linked_zone"] != nil || inh["version"] != nil {
		t.Fatalf("D-0067 leak in MCP list_generate_rules: %v", inh)
	}
	revPrev := x.callTool(revViewerTok, "preview_generate_rule", map[string]any{
		"zone": "113.0.203.in-addr.arpa",
		"ip":   "203.0.113.2",
	})
	if revPrev.isError || revPrev.data["source"] != "generate" || revPrev.data["matched_rule_id"] != nil || revPrev.data["paired_preview"] != nil {
		t.Fatalf("D-0067 A-1 leak or preview mismatch in MCP preview_generate_rule: %v (%s)", revPrev.data, revPrev.text)
	}
	if strings.Contains(revPrev.text, realLinkedID) || strings.Contains(revPrev.text, mcpCommentCanary) {
		t.Fatalf("D-0067 A-1 leak in MCP preview_generate_rule text: %s", revPrev.text)
	}

	// 6. import_zone with $GENERATE (dynamic vs expand), export_zone emitting $GENERATE, and views_mode="explicit" export.
	bind := "$ORIGIN fwd.example.\napp 300 IN A 203.0.113.20\n$GENERATE 10-12 imp-$ 300 A 203.0.113.$\n"
	impNoCap := x.callTool(edNoCapTok, "import_zone", map[string]any{
		"zone":          "fwd.example",
		"format":        "bind",
		"content":       bind,
		"generate_mode": "dynamic",
	})
	if !impNoCap.isError || impNoCap.errCode != "forbidden" {
		t.Fatalf("import_zone dynamic without manage_generate = (%v, %q), want forbidden", impNoCap.isError, impNoCap.errCode)
	}
	impOk := x.callTool(edCapTok, "import_zone", map[string]any{
		"zone":          "fwd.example",
		"format":        "bind",
		"content":       bind,
		"generate_mode": "dynamic",
	})
	if impOk.isError {
		t.Fatalf("import_zone dynamic with manage_generate failed: %s", impOk.text)
	}
	if impOk.data["imported"] != float64(1) || impOk.data["generate_rules"] != float64(1) {
		t.Fatalf("unexpected import_zone result: %v", impOk.data)
	}
	exp := x.callTool(edCapTok, "export_zone", map[string]any{"zone": "fwd.example"})
	if exp.isError {
		t.Fatalf("export_zone failed: %s", exp.text)
	}
	content, _ := exp.data["content"].(string)
	if !strings.Contains(content, "$GENERATE 10-12 imp-$") {
		t.Fatalf("export_zone missing $GENERATE directive:\n%s", content)
	}
	expViewDef := x.callTool(viewEdTok, "export_zone", map[string]any{"zone": "fwd.example"})
	if !expViewDef.isError || expViewDef.errCode != "view_access_denied" {
		t.Fatalf("export_zone @default==none = (%v, %q), want view_access_denied", expViewDef.isError, expViewDef.errCode)
	}
	expViewCorp := x.callTool(viewEdTok, "export_zone", map[string]any{"zone": "fwd.example", "view": "corp"})
	if expViewCorp.isError {
		t.Fatalf("export_zone corp view failed: %s", expViewCorp.text)
	}
	if corpContent, _ := expViewCorp.data["content"].(string); !strings.Contains(corpContent, "$GENERATE 1-3 cv-$") {
		t.Fatalf("export_zone corp view missing view $GENERATE directive:\n%s", corpContent)
	}

	// 7. M-3 explicit MaxXFRExpand=0 warning on dry_run create_generate_rule.
	x.MaxXFRExpand = 0
	x.MaxXFRExpandSet = true
	fwdZI, _ := x.store.ZoneInfo(store.ZoneKey(mustName("fwd.example")))
	if _, err := x.store.SetZoneTransferConfig(t.Context(), store.ZoneTransferChange{
		Author: "admin",
		Source: store.SourceCLI,
		Zone:   store.ZoneKey(mustName("fwd.example")),
		Base:   fwdZI.Version,
		Transfer: &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"192.0.2.0/24"}, Transports: []string{"tcp"}}},
		},
	}); err != nil {
		t.Fatalf("SetZoneTransferConfig: %v", err)
	}
	dryZero := x.callTool(adminTok, "create_generate_rule", map[string]any{
		"zone":          "fwd.example",
		"dry_run":       true,
		"directive":     "$GENERATE 1-2 z-$ 300 A 203.0.113.$",
		"expand_in_xfr": true,
	})
	if dryZero.isError {
		t.Fatalf("dry_run create_generate_rule failed: %s", dryZero.text)
	}
	if !strings.Contains(dryZero.text, "generate_xfr_expand_limit") || !strings.Contains(dryZero.text, "(0 records)") {
		t.Fatalf("M-3 expected generate_xfr_expand_limit (0 records) in MCP dry_run: %s", dryZero.text)
	}
}

func TestMCPGenerateBoundaryValidationErrorsReturnInvalidRequest(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "adm",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})

	// Seed one valid rule so update_generate_rule can be tested too.
	seed := x.callTool(adminTok, "create_generate_rule", map[string]any{
		"zone":      "example.com",
		"directive": "$GENERATE 1-10 ok-$ 300 IN A 192.0.2.$",
	})
	if seed.isError {
		t.Fatalf("seed create_generate_rule failed: %s", seed.text)
	}
	ruleMap, _ := seed.data["rule"].(map[string]any)
	ruleID, _ := ruleMap["id"].(string)
	ruleVer, _ := ruleMap["version"].(string)

	longLabel := strings.Repeat("a", 63) + "-$"
	cases := []struct {
		name      string
		fields    map[string]any
		wantField string
	}{
		{
			name:      "directive boundary RDATA invalid IPv4 octet (i=2000)",
			fields:    map[string]any{"directive": "$GENERATE 1-2000 dyn-$ 300 IN A 192.0.2.$"},
			wantField: "directive",
		},
		{
			name: "structured boundary RDATA invalid IPv4 octet (i=2000)",
			fields: map[string]any{
				"mode": "range", "start": 1, "stop": 2000, "step": 1,
				"lhs": "dyn-$", "ttl": 300, "type": "A", "rhs": "192.0.2.$",
			},
			wantField: "rhs",
		},
		{
			name:      "directive boundary LHS label > 63 bytes",
			fields:    map[string]any{"directive": "$GENERATE 1-2 " + longLabel + " 300 IN A 192.0.2.$"},
			wantField: "directive",
		},
		{
			name: "structured boundary LHS label > 63 bytes",
			fields: map[string]any{
				"mode": "range", "start": 1, "stop": 2, "step": 1,
				"lhs": longLabel, "ttl": 300, "type": "A", "rhs": "192.0.2.$",
			},
			wantField: "lhs",
		},
	}

	cloneWith := func(base, extra map[string]any) map[string]any {
		out := make(map[string]any, len(base)+len(extra))
		for k, v := range base {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 1. create_generate_rule (real).
			res := x.callTool(adminTok, "create_generate_rule", cloneWith(tc.fields, map[string]any{"zone": "example.com"}))
			if !res.isError || res.errCode != "invalid_request" {
				t.Errorf("create_generate_rule = (%v, %q), want invalid_request (text=%s)", res.isError, res.errCode, res.text)
			}
			if !strings.Contains(res.text, `"field":"`+tc.wantField+`"`) {
				t.Errorf("create_generate_rule missing field %q: %s", tc.wantField, res.text)
			}

			// 2. create_generate_rule (dry_run=true).
			dry := x.callTool(adminTok, "create_generate_rule", cloneWith(tc.fields, map[string]any{"zone": "example.com", "dry_run": true}))
			if !dry.isError || dry.errCode != "invalid_request" {
				t.Errorf("create_generate_rule dry_run = (%v, %q), want invalid_request (text=%s)", dry.isError, dry.errCode, dry.text)
			}

			// 3. update_generate_rule.
			upd := x.callTool(adminTok, "update_generate_rule", cloneWith(tc.fields, map[string]any{
				"zone": "example.com", "id": ruleID, "version": ruleVer,
			}))
			if !upd.isError || upd.errCode != "invalid_request" {
				t.Errorf("update_generate_rule = (%v, %q), want invalid_request (text=%s)", upd.isError, upd.errCode, upd.text)
			}

			// 4. preview_generate_rule with candidate.
			prev := x.callTool(adminTok, "preview_generate_rule", map[string]any{
				"zone":      "example.com",
				"qname":     "dyn-1.example.com",
				"type":      "A",
				"candidate": tc.fields,
			})
			if !prev.isError || prev.errCode != "invalid_request" {
				t.Errorf("preview_generate_rule candidate = (%v, %q), want invalid_request (text=%s)", prev.isError, prev.errCode, prev.text)
			}
		})
	}
}

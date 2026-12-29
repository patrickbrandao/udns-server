package mcp

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestMCPRecordGroupsLifecycleAndIsolation(t *testing.T) {
	x := newTester(t)
	x.addZone("visible.example")
	x.addZone("readonly.example")
	x.addZone("secret.example")

	x.addAccount("editor", false)
	x.setPermission("editor", "visible.example", auth.Editor)
	x.setPermission("editor", "readonly.example", auth.Viewer)

	x.addAccount("viewer", false)
	x.setPermission("viewer", "visible.example", auth.Viewer)

	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "admin-tok",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	editorTok, _, _ := x.createToken("editor", auth.NewToken{
		Name:  "editor-tok",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true},
	})
	viewerTok, _, _ := x.createToken("viewer", auth.NewToken{
		Name:  "viewer-tok",
		Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
	})
	rulesTok, _, _ := x.createToken("admin", auth.NewToken{
		Name: "rules-tok",
		Scope: auth.Scope{
			Role:  auth.Editor,
			Zones: []dns.Name{mustName("visible.example")},
			Rules: []auth.Rule{{Pattern: "*.visible.example", Types: []dns.Type{dns.TypeA}}},
		},
	})
	acmeTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "acme-tok",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true},
	})

	// 1. Create record group via MCP.
	cr := x.callTool(adminTok, "create_record_group", map[string]any{
		"name":        "web-tier",
		"description": "Shared web tier",
	})
	if cr.isError {
		t.Fatalf("create_record_group failed: %s", cr.text)
	}
	v1, _ := cr.data["version"].(string)
	if v1 == "" {
		t.Fatalf("missing version in create_record_group: %s", cr.text)
	}
	// Duplicate -> name_in_use.
	dup := x.callTool(adminTok, "create_record_group", map[string]any{"name": "web-tier"})
	if !dup.isError || dup.errCode != "name_in_use" {
		t.Fatalf("duplicate create_record_group: got isError=%v code=%q", dup.isError, dup.errCode)
	}

	// 2. Update record group + stale version conflict.
	upd := x.callTool(adminTok, "update_record_group", map[string]any{
		"name":        "web-tier",
		"version":     v1,
		"description": "Updated web tier",
	})
	if upd.isError {
		t.Fatalf("update_record_group failed: %s", upd.text)
	}
	v2, _ := upd.data["version"].(string)
	if stale := x.callTool(adminTok, "update_record_group", map[string]any{
		"name":     "web-tier",
		"version":  v1,
		"disabled": true,
	}); !stale.isError || stale.errCode != "version_conflict" {
		t.Fatalf("stale update_record_group: got isError=%v code=%q", stale.isError, stale.errCode)
	}

	// 3. Apply group changes: apex NS forbidden, merge on CNAME forbidden, dry_run, then commit.
	if nsErr := x.callTool(adminTok, "apply_group_changes", map[string]any{
		"name": "web-tier",
		"changes": []map[string]any{
			{"op": "put", "name": "@", "type": "NS", "ttl": 300, "records": []string{"ns1.example.net."}, "version": nil},
		},
	}); !nsErr.isError || nsErr.errCode != "group_apex_ns_forbidden" {
		t.Fatalf("apex NS expected group_apex_ns_forbidden, got %v %q (%s)", nsErr.isError, nsErr.errCode, nsErr.text)
	}
	if mergeErr := x.callTool(adminTok, "apply_group_changes", map[string]any{
		"name": "web-tier",
		"changes": []map[string]any{
			{"op": "put", "name": "blog", "type": "CNAME", "ttl": 300, "records": []string{"www.{{zone_fqdn}}"}, "merge": true, "version": nil},
		},
	}); !mergeErr.isError || mergeErr.errCode != "group_merge_singleton" {
		t.Fatalf("CNAME merge expected group_merge_singleton, got %v %q (%s)", mergeErr.isError, mergeErr.errCode, mergeErr.text)
	}

	dry := x.callTool(adminTok, "apply_group_changes", map[string]any{
		"name":    "web-tier",
		"dry_run": true,
		"changes": []map[string]any{
			{"op": "put", "name": "www", "type": "A", "ttl": 300, "records": []string{"192.0.2.10"}, "merge": true, "version": nil},
			{"op": "put", "name": "@", "type": "TXT", "ttl": 300, "records": []string{`"zone={{zone}}"`}, "version": nil},
		},
	})
	if dry.isError || dry.data["batch"] != nil {
		t.Fatalf("dry_run apply_group_changes unexpected: %s", dry.text)
	}

	applied := x.callTool(adminTok, "apply_group_changes", map[string]any{
		"name": "web-tier",
		"changes": []map[string]any{
			{"op": "put", "name": "www", "type": "A", "ttl": 300, "records": []string{"192.0.2.10"}, "merge": true, "version": nil},
			{"op": "put", "name": "@", "type": "TXT", "ttl": 300, "records": []string{`"zone={{zone}}"`}, "version": nil},
		},
	})
	if applied.isError {
		t.Fatalf("apply_group_changes failed: %s", applied.text)
	}
	b1, _ := applied.data["batch"].(string)
	if b1 == "" {
		t.Fatalf("missing batch id: %s", applied.text)
	}

	// 4. F19: without explicit group permission, non-admin viewer/editor receive not_found (anti-oracle).
	if hidden := x.callTool(viewerTok, "get_record_group", map[string]any{"name": "web-tier"}); !hidden.isError || hidden.errCode != "not_found" {
		t.Fatalf("viewer without group permission expected not_found, got %v %q", hidden.isError, hidden.errCode)
	}
	x.setGroupPermission("viewer", "web-tier", auth.GroupViewer)
	x.setGroupPermission("editor", "web-tier", auth.GroupViewer)

	// List group records with filter.
	recs := x.callTool(viewerTok, "list_group_records", map[string]any{"name": "web-tier", "type": "A", "search": "www"})
	if recs.isError {
		t.Fatalf("list_group_records failed: %s", recs.text)
	}
	items, _ := recs.data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("expected 1 filtered group rrset, got %s", recs.text)
	}

	// 5. Attach to visible.example (by editor) and secret.example (by admin).
	if inv := x.callTool(editorTok, "attach_record_group", map[string]any{
		"name":    "web-tier",
		"targets": []map[string]any{{"zone": "secret.example"}},
	}); !inv.isError || inv.errCode != "not_found" {
		t.Fatalf("attach invisible zone: got %v %q", inv.isError, inv.errCode)
	}
	if ro := x.callTool(editorTok, "attach_record_group", map[string]any{
		"name":    "web-tier",
		"targets": []map[string]any{{"zone": "readonly.example"}},
	}); !ro.isError || ro.errCode != "forbidden" {
		t.Fatalf("attach viewer-only zone: got %v %q", ro.isError, ro.errCode)
	}
	if okAtt := x.callTool(editorTok, "attach_record_group", map[string]any{
		"name":     "web-tier",
		"position": 0,
		"targets":  []map[string]any{{"zone": "visible.example"}},
	}); okAtt.isError {
		t.Fatalf("editor attach visible.example failed: %s", okAtt.text)
	}
	if okSec := x.callTool(adminTok, "attach_record_group", map[string]any{
		"name":    "web-tier",
		"targets": []map[string]any{{"zone": "secret.example"}},
	}); okSec.isError {
		t.Fatalf("admin attach secret.example failed: %s", okSec.text)
	}

	// Cross-tenant isolation: viewer calling get_record_group sees zone_count=1 and ONLY visible.example in zones!
	vGrp := x.callTool(viewerTok, "get_record_group", map[string]any{"name": "web-tier"})
	if vGrp.isError {
		t.Fatalf("viewer get_record_group failed: %s", vGrp.text)
	}
	if zc, _ := vGrp.data["zone_count"].(float64); int(zc) != 1 {
		t.Fatalf("viewer get_record_group zone_count = %v, want 1 (cross-tenant count leak: %s)", vGrp.data["zone_count"], vGrp.text)
	}
	if strings.Contains(vGrp.text, "secret.example") {
		t.Fatalf("cross-tenant leak in MCP get_record_group: %s", vGrp.text)
	}
	if !strings.Contains(vGrp.text, "visible.example") {
		t.Fatalf("missing visible.example in MCP get_record_group: %s", vGrp.text)
	}

	// 6. get_zone exposes record_groups; list_records with include_inherited=true & apply_changes with override_groups=true.
	gz := x.callTool(editorTok, "get_zone", map[string]any{"zone": "visible.example"})
	if gz.isError || !strings.Contains(gz.text, "web-tier") {
		t.Fatalf("expected record_groups in get_zone: %s", gz.text)
	}
	// Rules and ACME tokens refused on include_inherited=true.
	if rr := x.callTool(rulesTok, "list_records", map[string]any{"zone": "visible.example", "include_inherited": true}); !rr.isError || rr.errCode != "forbidden" {
		t.Fatalf("rules token include_inherited: got %v %q", rr.isError, rr.errCode)
	}
	if ar := x.callTool(acmeTok, "list_records", map[string]any{"zone": "visible.example", "include_inherited": true}); !ar.isError || ar.errCode != "credential_not_accepted" {
		t.Fatalf("acme token include_inherited: got %v %q", ar.isError, ar.errCode)
	}
	// Override www/A with override_groups=true.
	if ov := x.callTool(editorTok, "apply_changes", map[string]any{
		"zone": "visible.example",
		"changes": []map[string]any{
			{"op": "put", "name": "www", "type": "A", "ttl": 300, "records": []string{"198.51.100.7"}, "override_groups": true, "version": nil},
		},
	}); ov.isError {
		t.Fatalf("apply_changes with override_groups failed: %s", ov.text)
	}
	eff := x.callTool(viewerTok, "list_records", map[string]any{"zone": "visible.example", "include_inherited": true})
	if eff.isError {
		t.Fatalf("list_records include_inherited failed: %s", eff.text)
	}
	if !strings.Contains(eff.text, `"override_groups":true`) || !strings.Contains(eff.text, `"source_group":"web-tier"`) || !strings.Contains(eff.text, `zone=visible.example`) {
		t.Fatalf("unexpected effective records: %s", eff.text)
	}

	// 7. History records origin="mcp", and restore_group reverts edits.
	hist := x.callTool(viewerTok, "get_group_history", map[string]any{"name": "web-tier", "record_name": "www", "type": "A"})
	if hist.isError || !strings.Contains(hist.text, `"origin":"mcp"`) {
		t.Fatalf("expected MCP origin in get_group_history: %s", hist.text)
	}
	// Modify www/A then restore batch.
	recs2 := x.callTool(adminTok, "list_group_records", map[string]any{"name": "web-tier", "type": "A"})
	recsItems, _ := recs2.data["items"].([]any)
	firstRec, _ := recsItems[0].(map[string]any)
	wwwVer, _ := firstRec["version"].(string)
	b2Res := x.callTool(adminTok, "apply_group_changes", map[string]any{
		"name": "web-tier",
		"changes": []map[string]any{
			{"op": "put", "name": "www", "type": "A", "ttl": 300, "records": []string{"192.0.2.20"}, "version": wwwVer},
		},
	})
	if b2Res.isError {
		t.Fatalf("second apply_group_changes failed: %s", b2Res.text)
	}
	b2, _ := b2Res.data["batch"].(string)
	// Dry-run restore works without version.
	if rd := x.callTool(adminTok, "restore_group", map[string]any{
		"name":    "web-tier",
		"scope":   "batch",
		"batch":   b2,
		"dry_run": true,
	}); rd.isError || rd.data["batch"] != nil {
		t.Fatalf("dry_run restore_group unexpected: %s", rd.text)
	}
	// Real restore requires version and restores 192.0.2.10.
	if rr := x.callTool(adminTok, "restore_group", map[string]any{
		"name":    "web-tier",
		"scope":   "batch",
		"batch":   b2,
		"version": b2,
	}); rr.isError {
		t.Fatalf("restore_group failed: %s", rr.text)
	}
	afterRestore := x.callTool(adminTok, "list_group_records", map[string]any{"name": "web-tier", "type": "A"})
	if !strings.Contains(afterRestore.text, "192.0.2.10") {
		t.Fatalf("expected 192.0.2.10 after restore_group: %s", afterRestore.text)
	}

	// 8. Detach with materialize=true copies expanded @/TXT into visible.example own records.
	det := x.callTool(editorTok, "detach_record_group", map[string]any{
		"name":        "web-tier",
		"materialize": true,
		"targets":     []map[string]any{{"zone": "visible.example"}},
	})
	if det.isError || det.data["materialized"] != true {
		t.Fatalf("detach_record_group materialize failed: %s", det.text)
	}
	ownAfter := x.callTool(viewerTok, "list_records", map[string]any{"zone": "visible.example", "name": "@", "type": "TXT"})
	if ownAfter.isError || !strings.Contains(ownAfter.text, `zone=visible.example`) {
		t.Fatalf("expected materialized @/TXT in visible.example: %s", ownAfter.text)
	}

	// 9. Delete record group: confirm mismatch -> invalid_request; in use -> group_in_use; force=true -> deleted!
	if badConfirm := x.callTool(adminTok, "delete_record_group", map[string]any{
		"name":    "web-tier",
		"confirm": "wrong-name",
		"version": v2,
	}); !badConfirm.isError || badConfirm.errCode != "invalid_request" {
		t.Fatalf("confirm mismatch expected invalid_request, got %v %q", badConfirm.isError, badConfirm.errCode)
	}
	if inUse := x.callTool(adminTok, "delete_record_group", map[string]any{
		"name":    "web-tier",
		"confirm": "web-tier",
		"version": v2,
	}); !inUse.isError || inUse.errCode != "group_in_use" {
		t.Fatalf("in-use delete expected group_in_use, got %v %q (%s)", inUse.isError, inUse.errCode, inUse.text)
	}
	if forced := x.callTool(adminTok, "delete_record_group", map[string]any{
		"name":    "web-tier",
		"confirm": "web-tier",
		"version": v2,
		"force":   true,
	}); forced.isError || forced.data["deleted"] != true {
		t.Fatalf("forced delete_record_group failed: %s", forced.text)
	}

	// Verify MCP audit log entries exist and record_group.update includes changed fields in Detail.
	auditPage, err := x.store.ListAudit(t.Context(), store.AuditFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	seenActions := map[string]string{}
	for _, e := range auditPage.Items {
		seenActions[e.Action] = e.Detail
	}
	for _, want := range []string{"record_group.create", "record_group.update", "record_group.batch", "record_group.attach", "record_group.detach", "record_group.restore", "record_group.delete"} {
		if _, ok := seenActions[want]; !ok {
			t.Errorf("missing MCP audit action %q", want)
		}
	}
	if detail := seenActions["record_group.update"]; detail != "description" {
		t.Errorf("record_group.update audit detail = %q, want %q", detail, "description")
	}
}

type manyMCPGroupZonesStore struct {
	Store
	zones []store.GroupZoneRef
}

func (m *manyMCPGroupZonesStore) GroupZones(string) []store.GroupZoneRef { return m.zones }

func TestMCPRecordGroupTruncationAndAtomicity(t *testing.T) {
	x := newTester(t)
	x.addZone("visible.example")
	x.addZone("readonly.example")
	x.addZone("secret.example")

	x.addAccount("editor", false)
	x.setPermission("editor", "visible.example", auth.Editor)
	x.setPermission("editor", "readonly.example", auth.Viewer)

	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "admin-trunc",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	editorTok, _, _ := x.createToken("editor", auth.NewToken{
		Name:  "editor-atom",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true},
	})

	if _, err := x.store.CreateRecordGroup(t.Context(), store.CreateRecordGroupRequest{
		Author: "test", Source: store.SourceCLI, Name: "big-mcp-grp",
	}); err != nil {
		t.Fatal(err)
	}
	x.setGroupPermission("editor", "big-mcp-grp", auth.GroupViewer)
	br, err := x.store.CommitGroupRRsets(t.Context(), store.GroupBatchRequest{
		Author: "test", Source: store.SourceCLI, Group: "big-mcp-grp",
		Edits: []store.GroupRRsetEdit{{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.1"}}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Multi-target attach/detach atomicity via MCP.
	if res := x.callTool(editorTok, "attach_record_group", map[string]any{
		"name":    "big-mcp-grp",
		"targets": []map[string]any{{"zone": "visible.example"}, {"zone": "secret.example"}},
	}); !res.isError || res.errCode != "not_found" {
		t.Fatalf("multi attach invisible: got %v %q", res.isError, res.errCode)
	}
	if zi, _ := x.store.ZoneInfo(store.ZoneKey(mustName("visible.example"))); len(zi.RecordGroups) != 0 {
		t.Fatalf("partial MCP attach modified visible.example: %v", zi.RecordGroups)
	}
	if res := x.callTool(editorTok, "attach_record_group", map[string]any{
		"name":    "big-mcp-grp",
		"targets": []map[string]any{{"zone": "visible.example"}, {"zone": "readonly.example"}},
	}); !res.isError || res.errCode != "forbidden" {
		t.Fatalf("multi attach readonly: got %v %q", res.isError, res.errCode)
	}
	if zi, _ := x.store.ZoneInfo(store.ZoneKey(mustName("visible.example"))); len(zi.RecordGroups) != 0 {
		t.Fatalf("partial MCP attach modified visible.example: %v", zi.RecordGroups)
	}

	// Attach all three as admin, then verify multi-target detach atomicity.
	if res := x.callTool(adminTok, "attach_record_group", map[string]any{
		"name":    "big-mcp-grp",
		"targets": []map[string]any{{"zone": "visible.example"}, {"zone": "readonly.example"}, {"zone": "secret.example"}},
	}); res.isError {
		t.Fatalf("admin attach failed: %s", res.text)
	}
	if res := x.callTool(editorTok, "detach_record_group", map[string]any{
		"name":    "big-mcp-grp",
		"targets": []map[string]any{{"zone": "visible.example"}, {"zone": "secret.example"}},
	}); !res.isError || res.errCode != "not_found" {
		t.Fatalf("multi detach invisible: got %v %q", res.isError, res.errCode)
	}
	if zi, _ := x.store.ZoneInfo(store.ZoneKey(mustName("visible.example"))); !slices.Contains(zi.RecordGroups, "big-mcp-grp") {
		t.Fatalf("partial MCP detach modified visible.example: %v", zi.RecordGroups)
	}
	if res := x.callTool(editorTok, "detach_record_group", map[string]any{
		"name":    "big-mcp-grp",
		"targets": []map[string]any{{"zone": "visible.example"}, {"zone": "readonly.example"}},
	}); !res.isError || res.errCode != "forbidden" {
		t.Fatalf("multi detach readonly: got %v %q", res.isError, res.errCode)
	}
	if zi, _ := x.store.ZoneInfo(store.ZoneKey(mustName("visible.example"))); !slices.Contains(zi.RecordGroups, "big-mcp-grp") {
		t.Fatalf("partial MCP detach modified visible.example: %v", zi.RecordGroups)
	}

	// 2. Truncation above maxFindings in problemOf, viewGroupBatchResult, and restore_group.
	const total = maxFindings + 205
	refs := make([]store.GroupZoneRef, total)
	inUseKeys := make([]store.Key, total)
	impacts := make([]store.GroupZoneImpact, total)
	warns := make([]dns.CompositionWarning, total)
	probs := make([]store.ZoneProblem, total)
	for i := range total {
		zn := mustName(fmt.Sprintf("z%04d.example", i))
		refs[i] = store.GroupZoneRef{Zone: zn}
		inUseKeys[i] = store.ZoneKey(zn)
		impacts[i] = store.GroupZoneImpact{Zone: zn}
		warns[i] = dns.CompositionWarning{
			Code:        dns.WarningCNAMEConflictSuppressed,
			RelOwner:    "www",
			Type:        dns.TypeCNAME,
			SourceGroup: "big-mcp-grp",
			Message:     "conflict",
		}
		probs[i] = store.ZoneProblem{
			Problem: dns.Problem{Name: zn, Type: dns.TypeA, Err: dns.ErrCNAMEAlone},
		}
	}
	impacts[0].Warnings = warns
	impacts[0].Problems = probs

	prob := problemOf(&store.GroupInUseError{Group: "big-mcp-grp", TotalZones: total, Zones: inUseKeys}, true)
	if prob.code != "group_in_use" {
		t.Fatalf("code = %q, want group_in_use", prob.code)
	}
	if zc, _ := prob.extra["zone_count"].(int); zc != total {
		t.Fatalf("zone_count = %d, want %d", zc, total)
	}
	if zs, _ := prob.extra["zones"].([]groupZoneRefView); len(zs) != maxFindings {
		t.Fatalf("len(zones) = %d, want %d", len(zs), maxFindings)
	}

	res, err := x.viewGroupBatchResult(nil, "big-mcp-grp", store.GroupBatchResult{
		Result:             store.Result{Version: br.Version},
		ImpactedZonesCount: total,
		ImpactedZones:      impacts,
	}, nil)
	if err != nil {
		t.Fatalf("viewGroupBatchResult: %v", err)
	}
	if res.ImpactedZonesCount != total || len(res.ImpactedZones) != maxFindings ||
		len(res.ImpactedZones[0].Warnings) != maxFindings || len(res.ImpactedZones[0].Problems) != maxFindings {
		t.Fatalf("unexpected truncation counts: count=%d len=%d warns=%d probs=%d",
			res.ImpactedZonesCount, len(res.ImpactedZones), len(res.ImpactedZones[0].Warnings), len(res.ImpactedZones[0].Problems))
	}

	x.Store = &manyMCPGroupZonesStore{Store: x.Store, zones: refs}
	dry := x.callTool(adminTok, "restore_group", map[string]any{
		"name":    "big-mcp-grp",
		"scope":   "batch",
		"batch":   br.Version.String(),
		"dry_run": true,
	})
	if dry.isError {
		t.Fatalf("restore_group dry_run failed: %s", dry.text)
	}
	if ic, _ := dry.data["impacted_zones_count"].(float64); int(ic) != total {
		t.Fatalf("impacted_zones_count = %v, want %d", dry.data["impacted_zones_count"], total)
	}
	if gotImp, _ := dry.data["impacted_zones"].([]any); len(gotImp) != maxFindings {
		t.Fatalf("len(impacted_zones) = %d, want %d", len(gotImp), maxFindings)
	}
}

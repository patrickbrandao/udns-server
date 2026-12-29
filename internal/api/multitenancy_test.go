package api

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func etagOf(a *answer) string {
	return strings.Trim(a.header.Get("ETag"), `"`)
}

func TestF19GranularViewPermissionsAndZeroDefaultLeak(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	viewop := x.signedIn("viewop", false, false)
	x.addZone("example.com")

	// Seed default-view RRset, two named views (internal & external), and two record groups.
	x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/defaultonly/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"records": []string{"192.0.2.1"}},
	}).want(http.StatusOK, "")

	x.do(call{
		method: "POST", path: "/zones/example.com/views", session: admin,
		body: map[string]any{"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"}},
	}).want(http.StatusCreated, "")
	x.do(call{
		method: "POST", path: "/zones/example.com/views", session: admin,
		body: map[string]any{"name": "external", "priority": 20, "networks": []string{"198.51.100.0/24"}},
	}).want(http.StatusCreated, "")

	x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/app/A?view=internal", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"records": []string{"10.0.0.1"}},
	}).want(http.StatusOK, "")
	x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/pub/A?view=external", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"records": []string{"198.51.100.1"}},
	}).want(http.StatusOK, "")

	// Record groups: g-visible (granted viewer to viewop) and g-hidden (NOT granted to viewop).
	for _, gn := range []string{"g-visible", "g-hidden"} {
		x.do(call{
			method: "POST", path: "/record-groups", session: admin,
			body: map[string]any{"name": gn, "description": gn},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "PUT", path: "/record-groups/" + gn + "/rrsets/" + gn + "/A", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"records": []string{"10.0.0.50"}},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "POST", path: "/record-groups/" + gn + "/attach", session: admin,
			body: map[string]any{"targets": []any{map[string]any{"zone": "example.com", "view": "internal"}}},
		}).want(http.StatusOK, "")
	}
	// Also attach g-hidden to default view to ensure default-view groups never leak into GET /zones.
	x.do(call{
		method: "POST", path: "/record-groups/g-hidden/attach", session: admin,
		body: map[string]any{"targets": []any{map[string]any{"zone": "example.com"}}},
	}).want(http.StatusOK, "")

	// Grant viewop editor ONLY on view "internal" (@default = none, external omitted = fail-closed) + viewer on g-visible.
	permAns := x.do(call{
		method: "PUT", path: "/users/viewop/permissions/example.com", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body: map[string]any{
			"role":       "none",
			"views_mode": "explicit",
			"views": []any{
				map[string]any{"view": "@default", "role": "none"},
				map[string]any{"view": "internal", "role": "editor"},
			},
		},
	}).want(http.StatusOK, "")
	if permAns.body["views_mode"] != "explicit" || permAns.body["role"] != "none" {
		t.Fatalf("unexpected permission body: %s", permAns.raw)
	}
	// Read back via GET /users/{user}/permissions/{zone}.
	x.do(call{method: "GET", path: "/users/viewop/permissions/example.com", session: admin}).want(http.StatusOK, "")

	x.do(call{
		method: "PUT", path: "/users/viewop/group-permissions/g-visible", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"role": "viewer"},
	}).want(http.StatusOK, "")

	// 1. GET /zones and GET /zones/example.com isolate @default completely.
	gz := x.do(call{method: "GET", path: "/zones/example.com", session: viewop}).want(http.StatusOK, "")
	if gz.body["default_view_role"] != nil {
		t.Fatalf("default_view_role = %v, want nil", gz.body["default_view_role"])
	}
	if rc, _ := gz.body["rrset_count"].(float64); int(rc) != 1 {
		t.Fatalf("rrset_count = %v, want 1 (only internal view; raw=%s)", gz.body["rrset_count"], gz.raw)
	}
	if strings.Contains(string(gz.raw), "g-hidden") {
		t.Fatalf("default-view record group leaked into GET /zones/example.com: %s", gz.raw)
	}
	accViews, _ := gz.body["accessible_views"].([]any)
	if len(accViews) != 1 || accViews[0] != "internal" {
		t.Fatalf("accessible_views = %v, want [internal]", accViews)
	}

	// 2. GET /zones/example.com/views lists ONLY internal (no external, no g-hidden).
	lv := x.do(call{method: "GET", path: "/zones/example.com/views", session: viewop}).want(http.StatusOK, "")
	if strings.Contains(string(lv.raw), "external") || strings.Contains(string(lv.raw), "g-hidden") {
		t.Fatalf("GET /views leaked hidden view or hidden group: %s", lv.raw)
	}
	if !strings.Contains(string(lv.raw), `"internal"`) || !strings.Contains(string(lv.raw), `"g-visible"`) {
		t.Fatalf("GET /views missing internal or g-visible: %s", lv.raw)
	}

	// 3. Anti-oracle on hidden named view (404) vs view_access_denied on @default (403).
	x.do(call{method: "GET", path: "/zones/example.com/views/external", session: viewop}).want(http.StatusNotFound, "not_found")
	x.do(call{method: "GET", path: "/zones/example.com/rrsets?view=external", session: viewop}).want(http.StatusNotFound, "not_found")
	x.do(call{method: "GET", path: "/zones/example.com/rrsets", session: viewop}).want(http.StatusForbidden, "view_access_denied")
	x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/nope/A", session: viewop,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"records": []string{"192.0.2.9"}},
	}).want(http.StatusForbidden, "view_access_denied")

	// 4. Zero default-view inheritance leak on ?view=internal&include_inherited=true!
	eff := x.do(call{method: "GET", path: "/zones/example.com/rrsets?view=internal&include_inherited=true", session: viewop}).want(http.StatusOK, "")
	if strings.Contains(string(eff.raw), "defaultonly") || strings.Contains(string(eff.raw), `"SOA"`) ||
		strings.Contains(string(eff.raw), "g-hidden") || strings.Contains(string(eff.raw), "pub") {
		t.Fatalf("include_inherited leaked @default, external, or hidden group records: %s", eff.raw)
	}
	if !strings.Contains(string(eff.raw), `"app"`) || !strings.Contains(string(eff.raw), `"g-visible"`) {
		t.Fatalf("include_inherited missing internal/g-visible records: %s", eff.raw)
	}

	// 5. viewop edits records in ?view=internal, but CANNOT alter view CIDRs/priority or create/delete views!
	putInt := x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/svc/A?view=internal", session: viewop,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"records": []string{"10.0.0.2"}},
	}).want(http.StatusOK, "")
	intView := x.do(call{method: "GET", path: "/zones/example.com/views/internal", session: viewop}).want(http.StatusOK, "")
	x.do(call{
		method: "PUT", path: "/zones/example.com/views/internal", session: viewop, ifMatch: etagOf(intView),
		body: map[string]any{"priority": 1, "networks": []string{"0.0.0.0/0"}},
	}).want(http.StatusForbidden, "forbidden")
	x.do(call{
		method: "POST", path: "/zones/example.com/views", session: viewop,
		body: map[string]any{"name": "hijack", "priority": 1, "networks": []string{"0.0.0.0/0"}},
	}).want(http.StatusForbidden, "forbidden")
	x.do(call{
		method: "DELETE", path: "/zones/example.com/views/internal", session: viewop, ifMatch: etagOf(intView),
	}).want(http.StatusForbidden, "forbidden")

	// 6. History filters out @default, external, and DNSSEC changes!
	hist := x.do(call{method: "GET", path: "/zones/example.com/history", session: viewop}).want(http.StatusOK, "")
	if strings.Contains(string(hist.raw), "defaultonly") || strings.Contains(string(hist.raw), `"pub"`) || strings.Contains(string(hist.raw), `"zone"`) {
		t.Fatalf("history leaked @default/external/zone changes: %s", hist.raw)
	}
	if !strings.Contains(string(hist.raw), `"svc"`) || !strings.Contains(string(hist.raw), `"app"`) {
		t.Fatalf("history missing internal view changes: %s", hist.raw)
	}

	// 7. Export, import, and restore respect ?view= and deny @default with 403 view_access_denied.
	x.do(call{method: "GET", path: "/zones/example.com/export", session: viewop}).want(http.StatusForbidden, "view_access_denied")
	x.do(call{method: "GET", path: "/zones/example.com/export?view=external", session: viewop}).want(http.StatusNotFound, "not_found")
	exp := x.do(call{method: "GET", path: "/zones/example.com/export?view=internal", session: viewop}).want(http.StatusOK, "")
	if strings.Contains(string(exp.raw), "defaultonly") || !strings.Contains(string(exp.raw), "svc") {
		t.Fatalf("view export unexpected: %s", exp.raw)
	}
	x.do(call{
		method: "POST", path: "/zones/example.com/import", session: viewop,
		body: map[string]any{"format": "bind", "content": "imp 300 IN A 10.0.0.9\n"},
	}).want(http.StatusForbidden, "view_access_denied")
	x.do(call{
		method: "POST", path: "/zones/example.com/import?view=internal", session: viewop,
		body: map[string]any{"format": "bind", "content": "imp 300 IN A 10.0.0.9\n"},
	}).want(http.StatusOK, "")

	zAfter := x.do(call{method: "GET", path: "/zones/example.com", session: viewop}).want(http.StatusOK, "")
	cv, _ := zAfter.body["content_version"].(string)
	x.do(call{
		method: "POST", path: "/zones/example.com/restore", session: viewop, ifMatch: cv,
		body: map[string]any{"scope": "batch", "batch": putInt.text("batch")},
	}).want(http.StatusForbidden, "view_access_denied")
	previewRest := x.do(call{
		method: "POST", path: "/zones/example.com/restore?view=internal&dry_run=true", session: viewop,
		body: map[string]any{"scope": "batch", "batch": putInt.text("batch")},
	}).want(http.StatusOK, "")
	x.do(call{
		method: "POST", path: "/zones/example.com/restore?view=internal", session: viewop, ifMatch: previewRest.text("content_version"),
		body: map[string]any{"scope": "batch", "batch": putInt.text("batch")},
	}).want(http.StatusOK, "")
}

func TestF19ZoneAdminCapabilitiesAndAccountRecordRules(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	zadmin := x.signedIn("zadmin", false, false)
	optonly := x.signedIn("optonly", false, false)
	ruleuser := x.signedIn("ruleuser", false, false)
	x.addZone("example.com")

	// Grant zadmin role=zone_admin.
	x.do(call{
		method: "PUT", path: "/users/zadmin/permissions/example.com", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"role": "zone_admin"},
	}).want(http.StatusOK, "")

	// Grant optonly role=editor with ONLY manage_options=true (no manage_tsig, no manage_views, no manage_dnssec).
	x.do(call{
		method: "PUT", path: "/users/optonly/permissions/example.com", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body: map[string]any{
			"role": "editor",
			"capabilities": map[string]any{
				"manage_options":        true,
				"manage_tsig":           false,
				"manage_groups_binding": false,
			},
		},
	}).want(http.StatusOK, "")

	// Grant ruleuser role=editor with account-level record_rules for *.app.example.com A.
	x.do(call{
		method: "PUT", path: "/users/ruleuser/permissions/example.com", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body: map[string]any{
			"role": "editor",
			"record_rules": []any{
				map[string]any{"pattern": "*.app.example.com", "types": []string{"A"}},
			},
		},
	}).want(http.StatusOK, "")

	// zadmin succeeds on views, dnssec, transfer, notify, options, ecs, query-log, tsig; refused on DELETE /zones/example.com.
	vRes := x.do(call{
		method: "POST", path: "/zones/example.com/views", session: zadmin,
		body: map[string]any{"name": "za-view", "priority": 10, "networks": []string{"192.0.2.0/24"}},
	}).want(http.StatusCreated, "")
	x.do(call{method: "DELETE", path: "/zones/example.com/views/za-view", session: zadmin, ifMatch: etagOf(vRes)}).want(http.StatusNoContent, "")

	ds := x.do(call{method: "GET", path: "/zones/example.com/dnssec", session: zadmin}).want(http.StatusOK, "")
	x.do(call{method: "POST", path: "/zones/example.com/dnssec/enable", session: zadmin, ifMatch: etagOf(ds), body: map[string]any{}}).want(http.StatusOK, "")

	zv := x.do(call{method: "GET", path: "/zones/example.com", session: zadmin}).want(http.StatusOK, "")
	zv2 := x.do(call{
		method: "PUT", path: "/zones/example.com/transfer", session: zadmin, ifMatch: etagOf(zv),
		body: map[string]any{"transfer": map[string]any{"allow_transfer": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "transports": []string{"tcp"}}}}},
	}).want(http.StatusOK, "")
	x.do(call{method: "POST", path: "/zones/example.com/notify", session: zadmin}).want(http.StatusOK, "")
	zv3 := x.do(call{
		method: "PUT", path: "/zones/example.com/ecs", session: zadmin, ifMatch: etagOf(zv2),
		body: map[string]any{"enabled": true},
	}).want(http.StatusOK, "")
	zv4 := x.do(call{
		method: "PUT", path: "/zones/example.com/query-log", session: zadmin, ifMatch: etagOf(zv3),
		body: map[string]any{"enabled": true, "hours": 1},
	}).want(http.StatusOK, "")
	zv5 := x.do(call{
		method: "PUT", path: "/zones/example.com/options", session: zadmin, ifMatch: etagOf(zv4),
		body: map[string]any{"confine_to_zone": true},
	}).want(http.StatusOK, "")
	x.do(call{method: "DELETE", path: "/zones/example.com", session: zadmin, ifMatch: etagOf(zv5)}).want(http.StatusForbidden, "forbidden")

	// optonly can edit options, but NOT TSIG keys!
	x.do(call{
		method: "PUT", path: "/zones/example.com/options", session: optonly, ifMatch: etagOf(zv5),
		body: map[string]any{"confine_to_zone": false},
	}).want(http.StatusOK, "")
	x.do(call{
		method: "POST", path: "/zones/example.com/tsig-keys", session: optonly,
		body: map[string]any{"name": "blocked", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil},
	}).want(http.StatusForbidden, "forbidden")

	// ruleuser edits web.app A, blocked on other A, sees only matching records on list.
	x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/secret/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"records": []string{"192.0.2.99"}},
	}).want(http.StatusOK, "")
	x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/web.app/A", session: ruleuser,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"records": []string{"192.0.2.10"}},
	}).want(http.StatusOK, "")
	x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/other/A", session: ruleuser,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"records": []string{"192.0.2.11"}},
	}).want(http.StatusForbidden, "forbidden")
	rl := x.do(call{method: "GET", path: "/zones/example.com/rrsets", session: ruleuser}).want(http.StatusOK, "")
	if strings.Contains(string(rl.raw), "secret") || !strings.Contains(string(rl.raw), "web.app") {
		t.Fatalf("account record_rules list unexpected: %s", rl.raw)
	}
}

func TestF19TenantsQuotasTenantAdminAndGroupIsolation(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	ta := x.signedIn("tadmin", false, false)
	tuser := x.signedIn("tuser", false, false)
	betaadmin := x.signedIn("betaadmin", false, false)
	x.addZone("global.example")

	// 1. Global Admin creates tenants t-alpha (with quotas + suffix) and t-beta.
	tAlpha := x.do(call{
		method: "POST", path: "/tenants", session: admin,
		body: map[string]any{
			"slug":        "t-alpha",
			"name":        "Tenant Alpha",
			"description": "Primary customer",
			"quotas": map[string]any{
				"max_zones":          2,
				"max_rrsets":         6,
				"max_record_groups":  1,
				"max_views_per_zone": 1,
			},
			"allowed_zone_suffixes": []string{"alpha.example"},
		},
	}).want(http.StatusCreated, "")
	tBeta := x.do(call{
		method: "POST", path: "/tenants", session: admin,
		body: map[string]any{"slug": "t-beta", "name": "Tenant Beta"},
	}).want(http.StatusCreated, "")
	// Update t-alpha description.
	tAlpha = x.do(call{
		method: "PUT", path: "/tenants/t-alpha", session: admin, ifMatch: etagOf(tAlpha),
		body: map[string]any{
			"name":                  "Tenant Alpha Inc",
			"description":           "Updated customer",
			"quotas":                map[string]any{"max_zones": 2, "max_rrsets": 6, "max_record_groups": 1, "max_views_per_zone": 1},
			"allowed_zone_suffixes": []string{"alpha.example"},
		},
	}).want(http.StatusOK, "")

	// Add members.
	x.do(call{
		method: "PUT", path: "/tenants/t-alpha/members/tadmin", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"role": "tenant_admin"},
	}).want(http.StatusOK, "")
	x.do(call{
		method: "PUT", path: "/tenants/t-alpha/members/tuser", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"role": "tenant_viewer"},
	}).want(http.StatusOK, "")
	x.do(call{
		method: "PUT", path: "/tenants/t-beta/members/betaadmin", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"role": "tenant_admin"},
	}).want(http.StatusOK, "")

	// 2. GET /me exposes tenants and accessible_group_count; GET /tenants isolates tenants.
	meTA := x.do(call{method: "GET", path: "/me", session: ta}).want(http.StatusOK, "")
	if !strings.Contains(string(meTA.raw), `"t-alpha"`) || !strings.Contains(string(meTA.raw), `"tenant_admin"`) {
		t.Fatalf("GET /me missing tenant info: %s", meTA.raw)
	}
	lt := x.do(call{method: "GET", path: "/tenants", session: ta}).want(http.StatusOK, "")
	if strings.Contains(string(lt.raw), "t-beta") || !strings.Contains(string(lt.raw), "t-alpha") {
		t.Fatalf("ta GET /tenants leaked t-beta: %s", lt.raw)
	}
	x.do(call{method: "GET", path: "/tenants/t-beta", session: ta}).want(http.StatusNotFound, "not_found")

	// 3. D-0070: tenant_admin CANNOT create/edit/delete global accounts or manage tenants!
	x.do(call{
		method: "POST", path: "/users", session: ta,
		body: map[string]any{"username": "illegal", "email": "x@example.net", "administrator": false, "password": testPassword},
	}).want(http.StatusForbidden, "forbidden")
	x.do(call{
		method: "POST", path: "/tenants", session: ta,
		body: map[string]any{"slug": "rogue", "name": "Rogue"},
	}).want(http.StatusForbidden, "forbidden")
	x.do(call{
		method: "PUT", path: "/tenants/t-alpha", session: ta, ifMatch: etagOf(tAlpha),
		body: map[string]any{"name": "Hijack"},
	}).want(http.StatusForbidden, "forbidden")

	// 4. tenant_admin creates zones within allowed_zone_suffixes & quotas!
	x.do(call{
		method: "POST", path: "/zones", session: ta,
		body: map[string]any{
			"names": []string{"evil.other.net"}, "nameservers": []string{"ns1.example.net."},
			"contact": "hostmaster.example.net.", "tenant_id": "t-alpha",
		},
	}).want(http.StatusForbidden, "zone_suffix_forbidden")

	x.do(call{
		method: "POST", path: "/zones", session: ta,
		body: map[string]any{
			"names": []string{"one.alpha.example"}, "nameservers": []string{"ns1.example.net."},
			"contact": "hostmaster.example.net.", "tenant_id": "t-alpha",
		},
	}).want(http.StatusCreated, "")

	// Clone one.alpha.example -> two.alpha.example (inherits t-alpha; now 2/2 zones, 4/6 RRsets).
	cloneAns := x.do(call{
		method: "POST", path: "/zones/one.alpha.example/clone", session: ta,
		body: map[string]any{"target": "two.alpha.example"},
	}).want(http.StatusCreated, "")
	// Exceed MaxZones (2) -> 409 quota_exceeded.
	x.do(call{
		method: "POST", path: "/zones", session: ta,
		body: map[string]any{
			"names": []string{"three.alpha.example"}, "nameservers": []string{"ns1.example.net."},
			"contact": "hostmaster.example.net.", "tenant_id": "t-alpha",
		},
	}).want(http.StatusConflict, "quota_exceeded")

	// MaxViewsPerZone (1): first view succeeds, second -> 409 quota_exceeded.
	x.do(call{
		method: "POST", path: "/zones/one.alpha.example/views", session: ta,
		body: map[string]any{"name": "corp", "priority": 10, "networks": []string{"10.0.0.0/8"}},
	}).want(http.StatusCreated, "")
	x.do(call{
		method: "POST", path: "/zones/one.alpha.example/views", session: ta,
		body: map[string]any{"name": "second", "priority": 20, "networks": []string{"10.1.0.0/16"}},
	}).want(http.StatusConflict, "quota_exceeded")

	// MaxRecordGroups (1): first group succeeds, second -> 409 quota_exceeded.
	x.do(call{
		method: "POST", path: "/record-groups", session: ta,
		body: map[string]any{"name": "alpha-g1", "description": "Alpha group", "tenant_id": "t-alpha"},
	}).want(http.StatusCreated, "")
	x.do(call{
		method: "POST", path: "/record-groups", session: ta,
		body: map[string]any{"name": "alpha-g2", "description": "Over quota", "tenant_id": "t-alpha"},
	}).want(http.StatusConflict, "quota_exceeded")

	// MaxRRsets (6; currently 4): adding 3 RRsets in one batch -> 409 quota_exceeded.
	x.do(call{
		method: "POST", path: "/zones/one.alpha.example/batches", session: ta,
		body: map[string]any{
			"changes": []any{
				map[string]any{"op": "put", "name": "a1", "type": "A", "records": []string{"192.0.2.1"}, "version": nil},
				map[string]any{"op": "put", "name": "a2", "type": "A", "records": []string{"192.0.2.2"}, "version": nil},
				map[string]any{"op": "put", "name": "a3", "type": "A", "records": []string{"192.0.2.3"}, "version": nil},
			},
		},
	}).want(http.StatusConflict, "quota_exceeded")

	// tenant_admin CANNOT reassign tenant_id on PUT /zones/{zone}/options (Global Admin only).
	z1Info := x.do(call{method: "GET", path: "/zones/one.alpha.example", session: ta}).want(http.StatusOK, "")
	x.do(call{
		method: "PUT", path: "/zones/one.alpha.example/options", session: ta, ifMatch: etagOf(z1Info),
		body: map[string]any{"tenant_id": "t-beta"},
	}).want(http.StatusForbidden, "forbidden")

	// tenant_admin manages permissions for own tenant's users & resources, blocked cross-tenant!
	gp := x.do(call{
		method: "PUT", path: "/users/tuser/group-permissions/alpha-g1", session: ta,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"role": "editor"},
	}).want(http.StatusOK, "")
	x.do(call{method: "GET", path: "/users/tuser/group-permissions", session: ta}).want(http.StatusOK, "")
	x.do(call{method: "GET", path: "/users/tuser/group-permissions/alpha-g1", session: ta}).want(http.StatusOK, "")
	// tuser with GroupEditor can edit alpha-g1 RRsets, NOT update group metadata (requires group_admin)!
	x.do(call{
		method: "PUT", path: "/record-groups/alpha-g1/rrsets/shared/A", session: tuser,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"records": []string{"192.0.2.77"}},
	}).want(http.StatusOK, "")
	ag := x.do(call{method: "GET", path: "/record-groups/alpha-g1", session: tuser}).want(http.StatusOK, "")
	x.do(call{
		method: "PUT", path: "/record-groups/alpha-g1", session: tuser, ifMatch: etagOf(ag),
		body: map[string]any{"description": "not allowed"},
	}).want(http.StatusForbidden, "forbidden")

	// Cross-tenant group attachment isolation: attach alpha-g1 to one.alpha.example AND global.example (by admin).
	x.do(call{
		method: "POST", path: "/record-groups/alpha-g1/attach", session: admin,
		body: map[string]any{"targets": []any{map[string]any{"zone": "one.alpha.example"}, map[string]any{"zone": "global.example"}}},
	}).want(http.StatusOK, "")
	gzTuser := x.do(call{method: "GET", path: "/record-groups/alpha-g1/zones", session: tuser}).want(http.StatusOK, "")
	if strings.Contains(string(gzTuser.raw), "global.example") || !strings.Contains(string(gzTuser.raw), "one.alpha.example") {
		t.Fatalf("cross-tenant leak in /record-groups/{group}/zones: %s", gzTuser.raw)
	}
	gSummary := x.do(call{method: "GET", path: "/record-groups/alpha-g1", session: tuser}).want(http.StatusOK, "")
	if zc, _ := gSummary.body["zone_count"].(float64); int(zc) != 1 {
		t.Fatalf("tuser zone_count = %v, want 1 (global.example must not leak)", gSummary.body["zone_count"])
	}

	// Clean up group permission & delete cloned zone as ta; betaadmin cannot see t-alpha zone!
	x.do(call{method: "DELETE", path: "/users/tuser/group-permissions/alpha-g1", session: ta, ifMatch: etagOf(gp)}).want(http.StatusNoContent, "")
	x.do(call{method: "GET", path: "/zones/one.alpha.example", session: betaadmin}).want(http.StatusNotFound, "not_found")
	z2Info := x.do(call{method: "GET", path: "/zones/two.alpha.example", session: ta}).want(http.StatusOK, "")
	_ = cloneAns
	x.do(call{method: "DELETE", path: "/zones/two.alpha.example", session: ta, ifMatch: etagOf(z2Info)}).want(http.StatusNoContent, "")

	// Extended token creation over HTTP (views + record_groups).
	tokView := x.do(call{
		method: "POST", path: "/tokens", session: ta,
		body: map[string]any{
			"name":       "alpha-corp-tok",
			"role":       "editor",
			"zones":      []string{"one.alpha.example"},
			"views":      []any{map[string]any{"zone": "one.alpha.example", "views": []string{"corp"}}},
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
		},
	}).want(http.StatusCreated, "")
	viewSecret, _ := tokView.body["secret"].(string)
	x.do(call{method: "GET", path: "/zones/one.alpha.example/rrsets", token: viewSecret}).want(http.StatusForbidden, "view_access_denied")
	x.do(call{method: "GET", path: "/zones/one.alpha.example/rrsets?view=corp", token: viewSecret}).want(http.StatusOK, "")

	tokGrp := x.do(call{
		method: "POST", path: "/tokens", session: ta,
		body: map[string]any{
			"name":          "alpha-grp-tok",
			"role":          "editor",
			"zones":         []string{},
			"record_groups": []string{"alpha-g1"},
			"acme_only":     false,
			"acme_name":     nil,
			"expires_at":    nil,
		},
	}).want(http.StatusCreated, "")
	grpSecret, _ := tokGrp.body["secret"].(string)
	x.do(call{method: "GET", path: "/record-groups/alpha-g1/rrsets", token: grpSecret}).want(http.StatusOK, "")
	x.do(call{method: "GET", path: "/zones/one.alpha.example", token: grpSecret}).want(http.StatusNotFound, "not_found")

	// DeleteTenant: t-alpha has resources (409 even with force=true); t-beta has only member (409 without force, 204 with force=true).
	x.do(call{method: "DELETE", path: "/tenants/t-alpha?force=true", session: admin, ifMatch: etagOf(tAlpha)}).want(http.StatusConflict, "tenant_in_use")
	x.do(call{method: "DELETE", path: "/tenants/t-beta", session: admin, ifMatch: etagOf(tBeta)}).want(http.StatusConflict, "tenant_in_use")
	x.do(call{method: "DELETE", path: "/tenants/t-beta?force=true", session: admin, ifMatch: etagOf(tBeta)}).want(http.StatusNoContent, "")

	// Verify audit_log recorded all new F19 mutation actions.
	auditPage, err := x.store.ListAudit(t.Context(), store.AuditFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]bool{}
	for _, e := range auditPage.Items {
		actions[e.Action] = true
	}
	for _, want := range []string{"tenant.create", "tenant.update", "tenant.delete", "tenant_member.set", "group_permission.set", "group_permission.delete"} {
		if !actions[want] {
			t.Errorf("missing expected audit action %q (seen: %v)", want, actions)
		}
	}
}

func TestF19SecurityReviewRegressions(t *testing.T) {
	t.Run("ALTO2/group-mutations-zero-hidden-view-or-cross-tenant-leak", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)
		scoped := x.signedIn("scoped", false, false)

		x.addZone("example.com")
		x.do(call{
			method: "POST", path: "/zones/example.com/views", session: admin,
			body: map[string]any{"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"}},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "POST", path: "/zones/example.com/views", session: admin,
			body: map[string]any{"name": "external", "priority": 20, "networks": []string{"198.51.100.0/24"}},
		}).want(http.StatusCreated, "")

		// Another tenant + zone completely hidden from scoped.
		x.do(call{
			method: "POST", path: "/tenants", session: admin,
			body: map[string]any{"slug": "t-secret", "name": "Secret"},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "POST", path: "/zones", session: admin,
			body: map[string]any{
				"names":       []string{"secret.other"},
				"nameservers": []string{"ns1.example.net."},
				"contact":     "hostmaster.example.net.",
				"tenant_id":   "t-secret",
			},
		}).want(http.StatusCreated, "")

		// Record group attached ONLY to hidden view (example.com, external) and hidden cross-tenant zone (secret.other).
		grpAns := x.do(call{
			method: "POST", path: "/record-groups", session: admin,
			body: map[string]any{"name": "grp-leak", "description": "shared"},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "POST", path: "/record-groups/grp-leak/attach", session: admin,
			body: map[string]any{"targets": []any{
				map[string]any{"zone": "example.com", "view": "external"},
				map[string]any{"zone": "secret.other"},
			}},
		}).want(http.StatusOK, "")

		// Grant scoped: only view "internal" (viewer) on example.com (@default: none) + group_admin on grp-leak.
		x.do(call{
			method: "PUT", path: "/users/scoped/permissions/example.com", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body: map[string]any{
				"role":       "none",
				"views_mode": "explicit",
				"views": []any{
					map[string]any{"view": "@default", "role": "none"},
					map[string]any{"view": "internal", "role": "viewer"},
				},
			},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/users/scoped/group-permissions/grp-leak", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "group_admin"},
		}).want(http.StatusOK, "")

		checkNoLeak := func(label string, ans *answer) {
			t.Helper()
			s := string(ans.raw)
			if strings.Contains(s, "external") || strings.Contains(s, "secret.other") {
				t.Fatalf("%s leaked hidden view or cross-tenant zone: %s", label, s)
			}
		}

		// 1. DELETE /record-groups/grp-leak -> 409 group_in_use with zone_count=0 and zones=[].
		delAns := x.do(call{
			method: "DELETE", path: "/record-groups/grp-leak", session: scoped, ifMatch: etagOf(grpAns),
		}).want(http.StatusConflict, "group_in_use")
		checkNoLeak("DELETE group_in_use", delAns)
		if zc, _ := delAns.body["zone_count"].(float64); int(zc) != 0 {
			t.Fatalf("DELETE group_in_use zone_count = %v, want 0 (body=%s)", delAns.body["zone_count"], delAns.raw)
		}
		if zs, _ := delAns.body["zones"].([]any); len(zs) != 0 {
			t.Fatalf("DELETE group_in_use zones = %v, want empty", zs)
		}

		// 2. PUT /record-groups/grp-leak/rrsets/app/A -> impacted_zones_count=0, impacted_zones=[].
		putAns := x.do(call{
			method: "PUT", path: "/record-groups/grp-leak/rrsets/app/A", session: scoped,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"records": []string{"192.0.2.10"}},
		}).want(http.StatusOK, "")
		checkNoLeak("PUT group rrset", putAns)
		if cnt, _ := putAns.body["impacted_zones_count"].(float64); int(cnt) != 0 {
			t.Fatalf("PUT group rrset impacted_zones_count = %v, want 0", putAns.body["impacted_zones_count"])
		}
		if imps, _ := putAns.body["impacted_zones"].([]any); len(imps) != 0 {
			t.Fatalf("PUT group rrset impacted_zones = %v, want empty", imps)
		}
		firstBatch, _ := putAns.body["batch"].(string)

		// 3. POST /record-groups/grp-leak/batches -> impacted_zones_count=0, impacted_zones=[].
		batchAns := x.do(call{
			method: "POST", path: "/record-groups/grp-leak/batches", session: scoped,
			body: map[string]any{"changes": []any{
				map[string]any{"op": "put", "name": "api", "type": "A", "records": []string{"192.0.2.11"}, "version": nil},
			}},
		}).want(http.StatusOK, "")
		checkNoLeak("POST group batch", batchAns)
		if cnt, _ := batchAns.body["impacted_zones_count"].(float64); int(cnt) != 0 {
			t.Fatalf("POST group batch impacted_zones_count = %v, want 0", batchAns.body["impacted_zones_count"])
		}
		if imps, _ := batchAns.body["impacted_zones"].([]any); len(imps) != 0 {
			t.Fatalf("POST group batch impacted_zones = %v, want empty", imps)
		}
		contentVer, _ := batchAns.body["content_version"].(string)

		// 4. POST /record-groups/grp-leak/restore -> impacted_zones_count=0, impacted_zones=[].
		restAns := x.do(call{
			method: "POST", path: "/record-groups/grp-leak/restore", session: scoped, ifMatch: contentVer,
			body: map[string]any{"scope": "instant", "batch": firstBatch},
		}).want(http.StatusOK, "")
		checkNoLeak("POST group restore", restAns)
		if cnt, _ := restAns.body["impacted_zones_count"].(float64); int(cnt) != 0 {
			t.Fatalf("POST group restore impacted_zones_count = %v, want 0", restAns.body["impacted_zones_count"])
		}
		if imps, _ := restAns.body["impacted_zones"].([]any); len(imps) != 0 {
			t.Fatalf("POST group restore impacted_zones = %v, want empty", imps)
		}

		// 5. Direct unit verification: viewGroupBatchResult strips hidden Warnings and hidden-only NotSigned.
		caller, err := x.Auth.Session(t.Context(), secretOf(scoped))
		if err != nil {
			t.Fatalf("Session(scoped): %v", err)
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
		res, err := x.viewGroupBatchResult(req, "grp-leak", br, nil)
		if err != nil {
			t.Fatalf("viewGroupBatchResult: %v", err)
		}
		if res.ImpactedZonesCount != 0 || len(res.ImpactedZones) != 0 || len(res.Warnings) != 0 {
			t.Fatalf("hidden warnings/not_signed/impacts leaked: %+v", res)
		}
		// When a visible view (example.com, internal) has a warning/not_signed, ONLY it survives.
		br.Warnings = append(br.Warnings, store.ZoneProblem{Zone: store.ZoneViewKey(zEx, "internal"), Problem: dns.Problem{Err: errors.New("vis-int-warn")}})
		br.NotSigned = append(br.NotSigned, store.NotSigned{Zone: store.ZoneViewKey(zEx, "internal"), Err: errors.New("vis-int-notsigned")})
		br.ImpactedZones = append(br.ImpactedZones, store.GroupZoneImpact{Zone: zEx, View: "internal"})
		br.ImpactedZonesCount = 3
		res2, err := x.viewGroupBatchResult(req, "grp-leak", br, nil)
		if err != nil {
			t.Fatalf("viewGroupBatchResult (mixed): %v", err)
		}
		if res2.ImpactedZonesCount != 1 || len(res2.ImpactedZones) != 1 || res2.ImpactedZones[0].View == nil || *res2.ImpactedZones[0].View != "internal" {
			t.Fatalf("expected only internal impact, got %+v", res2)
		}
		if len(res2.Warnings) != 2 {
			t.Fatalf("expected exactly 2 warnings (1 visible warn + 1 visible not_signed), got %+v", res2.Warnings)
		}
		for _, w := range res2.Warnings {
			if strings.Contains(w.Detail, "secret.other") || strings.Contains(w.Detail, "hidden-") {
				t.Fatalf("leaked hidden warning detail: %+v", w)
			}
		}
	})

	t.Run("MEDIO2/tenant-admin-member-endpoints-anti-oracle", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)
		ta := x.signedIn("m2admin", false, false)
		tuser := x.signedIn("m2user", false, false)
		outsider := x.signedIn("m2outsider", false, false)
		_ = tuser
		_ = outsider

		x.do(call{method: "POST", path: "/tenants", session: admin, body: map[string]any{"slug": "t-alpha", "name": "Alpha"}}).want(http.StatusCreated, "")
		x.do(call{method: "POST", path: "/tenants", session: admin, body: map[string]any{"slug": "t-beta", "name": "Beta"}}).want(http.StatusCreated, "")

		x.do(call{method: "PUT", path: "/tenants/t-alpha/members/m2admin", session: admin, header: http.Header{"If-None-Match": {"*"}}, body: map[string]any{"role": "tenant_admin"}}).want(http.StatusOK, "")
		memUser := x.do(call{method: "PUT", path: "/tenants/t-alpha/members/m2user", session: admin, header: http.Header{"If-None-Match": {"*"}}, body: map[string]any{"role": "tenant_viewer"}}).want(http.StatusOK, "")
		x.do(call{method: "PUT", path: "/tenants/t-alpha/members/admin", session: admin, header: http.Header{"If-None-Match": {"*"}}, body: map[string]any{"role": "tenant_admin"}}).want(http.StatusOK, "")
		x.do(call{method: "PUT", path: "/tenants/t-beta/members/m2outsider", session: admin, header: http.Header{"If-None-Match": {"*"}}, body: map[string]any{"role": "tenant_viewer"}}).want(http.StatusOK, "")

		// List members as ta does NOT leak Global Admin.
		listTA := x.do(call{method: "GET", path: "/tenants/t-alpha/members", session: ta}).want(http.StatusOK, "")
		if strings.Contains(string(listTA.raw), `"admin"`) {
			t.Fatalf("tenant_admin member list leaked Global Admin: %s", listTA.raw)
		}

		// Indistinguishable 404 not_found for ghost, outsider (other tenant), and Global Admin.
		for _, u := range []string{"ghost", "m2outsider", "admin"} {
			x.do(call{method: "GET", path: "/tenants/t-alpha/members/" + u, session: ta}).want(http.StatusNotFound, "not_found")
			x.do(call{
				method: "PUT", path: "/tenants/t-alpha/members/" + u, session: ta,
				header: http.Header{"If-None-Match": {"*"}},
				body:   map[string]any{"role": "tenant_editor"},
			}).want(http.StatusNotFound, "not_found")
			x.do(call{
				method: "DELETE", path: "/tenants/t-alpha/members/" + u, session: ta,
				ifMatch: etagOf(memUser),
			}).want(http.StatusNotFound, "not_found")
		}

		// ta CAN update role & remove existing non-admin member m2user; Global Admin CAN add m2outsider.
		updUser := x.do(call{
			method: "PUT", path: "/tenants/t-alpha/members/m2user", session: ta, ifMatch: etagOf(memUser),
			body: map[string]any{"role": "tenant_editor"},
		}).want(http.StatusOK, "")
		x.do(call{method: "DELETE", path: "/tenants/t-alpha/members/m2user", session: ta, ifMatch: etagOf(updUser)}).want(http.StatusNoContent, "")
		x.do(call{
			method: "PUT", path: "/tenants/t-alpha/members/m2outsider", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "tenant_viewer"},
		}).want(http.StatusOK, "")
	})

	t.Run("BAIXO2/default-view-none-hides-metadata-and-blocks-catalog-members", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)
		viewonly := x.signedIn("viewonly", false, false)

		x.addZone("example.com")
		zInfo := x.do(call{method: "GET", path: "/zones/example.com", session: admin}).want(http.StatusOK, "")
		zInfo = x.do(call{
			method: "PUT", path: "/zones/example.com/transfer", session: admin, ifMatch: etagOf(zInfo),
			body: map[string]any{"transfer": map[string]any{"zonemd_validation": "enforce"}},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/zones/example.com/options", session: admin, ifMatch: etagOf(zInfo),
			body: map[string]any{"report_channel": "reports.example.net"},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "POST", path: "/zones/example.com/views", session: admin,
			body: map[string]any{"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"}},
		}).want(http.StatusCreated, "")

		// Create a catalog producer zone; grant viewonly explicit views (@default: none, internal: viewer)
		// so SeeZone succeeds while @default is denied -> GET /catalog-members must return 403 view_access_denied!
		x.do(call{
			method: "POST", path: "/zones", session: admin,
			body: map[string]any{
				"names":       []string{"cat.example"},
				"kind":        "catalog",
				"nameservers": []string{"ns1.example.net."},
				"contact":     "hostmaster.example.net.",
			},
		}).want(http.StatusCreated, "")

		for _, zn := range []string{"example.com", "cat.example"} {
			x.do(call{
				method: "PUT", path: "/users/viewonly/permissions/" + zn, session: admin,
				header: http.Header{"If-None-Match": {"*"}},
				body: map[string]any{
					"role":       "none",
					"views_mode": "explicit",
					"views": []any{
						map[string]any{"view": "@default", "role": "none"},
						map[string]any{"view": "internal", "role": "viewer"},
					},
				},
			}).want(http.StatusOK, "")
		}

		// GET /zones/example.com hides transfer, alias_of, template, report_channel when @default == none!
		zv := x.do(call{method: "GET", path: "/zones/example.com", session: viewonly}).want(http.StatusOK, "")
		if zv.body["default_view_role"] != nil {
			t.Fatalf("expected default_view_role == nil, got %v", zv.body["default_view_role"])
		}
		for _, field := range []string{"transfer", "alias_of", "template", "report_channel"} {
			if zv.body[field] != nil {
				t.Fatalf("GET /zones/example.com leaked %s=%v when @default == none", field, zv.body[field])
			}
		}

		// GET /zones/example.com/catalog-members returns 403 view_access_denied when @default == none
		// (instead of leaking zone kind via 422 "Zone is not a catalog producer"), and on a catalog zone
		// with no accessible existing views findZone returns 404 not_found.
		x.do(call{method: "GET", path: "/zones/example.com/catalog-members", session: viewonly}).want(http.StatusForbidden, "view_access_denied")
		x.do(call{method: "GET", path: "/zones/cat.example/catalog-members", session: viewonly}).want(http.StatusNotFound, "not_found")
		// Admin (with @default access) reads catalog-members normally.
		x.do(call{method: "GET", path: "/zones/cat.example/catalog-members", session: admin}).want(http.StatusOK, "")
	})

	t.Run("MEDIO4/restricted-global-admin-token-filters-record-groups-by-token-scope", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)

		x.addZone("cliente-a.com")
		x.addZone("cliente-b.com")
		x.do(call{
			method: "POST", path: "/zones/cliente-a.com/views", session: admin,
			body: map[string]any{"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"}},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "POST", path: "/zones/cliente-a.com/views", session: admin,
			body: map[string]any{"name": "external", "priority": 20, "networks": []string{"198.51.100.0/24"}},
		}).want(http.StatusCreated, "")

		grpAns := x.do(call{
			method: "POST", path: "/record-groups", session: admin,
			body: map[string]any{"name": "g-adm", "description": "shared"},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "POST", path: "/record-groups/g-adm/attach", session: admin,
			body: map[string]any{"targets": []any{
				map[string]any{"zone": "cliente-a.com", "view": "internal"},
				map[string]any{"zone": "cliente-a.com", "view": "external"},
				map[string]any{"zone": "cliente-b.com"},
			}},
		}).want(http.StatusOK, "")

		// Global Admin creates a restricted token scoped ONLY to (cliente-a.com, view internal) + group g-adm.
		tokAns := x.do(call{
			method: "POST", path: "/tokens", session: admin,
			body: map[string]any{
				"name":          "scoped-global-admin-tok",
				"role":          "zone_admin",
				"zones":         []string{"cliente-a.com"},
				"views":         []any{map[string]any{"zone": "cliente-a.com", "views": []string{"internal"}}},
				"record_groups": []string{"g-adm"},
				"acme_only":     false,
				"acme_name":     nil,
				"expires_at":    nil,
			},
		}).want(http.StatusCreated, "")
		tok, _ := tokAns.body["secret"].(string)

		checkScoped := func(label string, ans *answer) {
			t.Helper()
			s := string(ans.raw)
			if strings.Contains(s, "external") || strings.Contains(s, "cliente-b.com") {
				t.Fatalf("%s leaked out-of-scope view or zone to restricted Global Admin token: %s", label, s)
			}
		}

		// 1. GET /record-groups/g-adm -> zone_count=1 (only cliente-a.com/internal).
		getAns := x.do(call{method: "GET", path: "/record-groups/g-adm", token: tok}).want(http.StatusOK, "")
		checkScoped("GET record-group", getAns)
		if zc, _ := getAns.body["zone_count"].(float64); int(zc) != 1 {
			t.Fatalf("GET record-group zone_count = %v, want 1", getAns.body["zone_count"])
		}

		// 2. DELETE /record-groups/g-adm -> 409 group_in_use with zone_count=1 and only (cliente-a.com, internal).
		delAns := x.do(call{
			method: "DELETE", path: "/record-groups/g-adm", token: tok, ifMatch: etagOf(grpAns),
		}).want(http.StatusConflict, "group_in_use")
		checkScoped("DELETE group_in_use", delAns)
		if zc, _ := delAns.body["zone_count"].(float64); int(zc) != 1 {
			t.Fatalf("DELETE group_in_use zone_count = %v, want 1 (%s)", delAns.body["zone_count"], delAns.raw)
		}

		// 3. PUT /record-groups/g-adm/rrsets/web/A -> impacted_zones_count=1.
		putAns := x.do(call{
			method: "PUT", path: "/record-groups/g-adm/rrsets/web/A", token: tok,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"records": []string{"192.0.2.50"}},
		}).want(http.StatusOK, "")
		checkScoped("PUT group rrset", putAns)
		if cnt, _ := putAns.body["impacted_zones_count"].(float64); int(cnt) != 1 {
			t.Fatalf("PUT impacted_zones_count = %v, want 1 (%s)", putAns.body["impacted_zones_count"], putAns.raw)
		}
		firstBatch, _ := putAns.body["batch"].(string)

		// 4. POST /record-groups/g-adm/batches -> impacted_zones_count=1.
		batchAns := x.do(call{
			method: "POST", path: "/record-groups/g-adm/batches", token: tok,
			body: map[string]any{"changes": []any{
				map[string]any{"op": "put", "name": "api", "type": "A", "records": []string{"192.0.2.51"}, "version": nil},
			}},
		}).want(http.StatusOK, "")
		checkScoped("POST group batch", batchAns)
		if cnt, _ := batchAns.body["impacted_zones_count"].(float64); int(cnt) != 1 {
			t.Fatalf("POST batch impacted_zones_count = %v, want 1 (%s)", batchAns.body["impacted_zones_count"], batchAns.raw)
		}
		contentVer, _ := batchAns.body["content_version"].(string)

		// 5. POST /record-groups/g-adm/restore -> impacted_zones_count=1.
		restAns := x.do(call{
			method: "POST", path: "/record-groups/g-adm/restore", token: tok, ifMatch: contentVer,
			body: map[string]any{"scope": "instant", "batch": firstBatch},
		}).want(http.StatusOK, "")
		checkScoped("POST group restore", restAns)
		if cnt, _ := restAns.body["impacted_zones_count"].(float64); int(cnt) != 1 {
			t.Fatalf("POST restore impacted_zones_count = %v, want 1 (%s)", restAns.body["impacted_zones_count"], restAns.raw)
		}
	})
}

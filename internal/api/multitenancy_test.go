package api

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/auth"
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

func TestF19RoleFieldsAndUserTenants(t *testing.T) {
	t.Run("record-group-role", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)
		gAdmin := x.signedIn("gadmin", false, false)
		gEditor := x.signedIn("geditor", false, false)
		tViewer := x.signedIn("tviewer", false, false)
		tAdmin := x.signedIn("tadmin", false, false)

		x.do(call{
			method: "POST", path: "/tenants", session: admin,
			body: map[string]any{"slug": "t-acme", "name": "Acme"},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "PUT", path: "/tenants/t-acme/members/tviewer", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "tenant_viewer"},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/tenants/t-acme/members/tadmin", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "tenant_admin"},
		}).want(http.StatusOK, "")

		// Global Admin POST / PUT / GET / list / 412 -> role == "group_admin".
		created := x.do(call{
			method: "POST", path: "/record-groups", session: admin,
			body: map[string]any{"name": "grp-shared", "description": "shared", "tenant_id": "t-acme"},
		}).want(http.StatusCreated, "")
		if created.body["role"] != "group_admin" {
			t.Fatalf("POST /record-groups admin role = %v, want group_admin", created.body["role"])
		}
		staleVer := etagOf(created)
		updated := x.do(call{
			method: "PUT", path: "/record-groups/grp-shared", session: admin, ifMatch: staleVer,
			body: map[string]any{"description": "shared v2"},
		}).want(http.StatusOK, "")
		if updated.body["role"] != "group_admin" {
			t.Fatalf("PUT /record-groups/grp-shared admin role = %v, want group_admin", updated.body["role"])
		}
		conf := x.do(call{
			method: "PUT", path: "/record-groups/grp-shared", session: admin, ifMatch: staleVer,
			body: map[string]any{"description": "conflict"},
		}).want(http.StatusPreconditionFailed, "version_conflict")
		if cur, _ := conf.body["current"].(map[string]any); cur["role"] != "group_admin" {
			t.Fatalf("412 current.role = %v, want group_admin", cur["role"])
		}

		// tenant_admin creating a new group in own tenant -> role == "group_admin".
		taCreated := x.do(call{
			method: "POST", path: "/record-groups", session: tAdmin,
			body: map[string]any{"name": "grp-ta", "description": "by ta", "tenant_id": "t-acme"},
		}).want(http.StatusCreated, "")
		if taCreated.body["role"] != "group_admin" {
			t.Fatalf("POST /record-groups tenant_admin role = %v, want group_admin", taCreated.body["role"])
		}

		// Direct group_admin and direct editor permissions on grp-shared.
		x.do(call{
			method: "PUT", path: "/users/gadmin/group-permissions/grp-shared", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "group_admin"},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/users/geditor/group-permissions/grp-shared", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "editor"},
		}).want(http.StatusOK, "")

		// Reduced-scope tokens from Global Admin (administrator/group-only, editor) and direct group_admin (viewer),
		// plus tenant_admin token with explicit record_groups: [] (zero groups visible).
		tokAdmGrpAns := x.do(call{
			method: "POST", path: "/tokens", session: admin,
			body: map[string]any{
				"name": "grp-adm-tok", "role": "administrator", "zones": []string{},
				"record_groups": []string{"grp-shared"},
				"acme_only":     false, "acme_name": nil, "expires_at": nil,
			},
		}).want(http.StatusCreated, "")
		tokAdmGrp, _ := tokAdmGrpAns.body["secret"].(string)

		tokEdAns := x.do(call{
			method: "POST", path: "/tokens", session: admin,
			body: map[string]any{
				"name": "grp-ed-tok", "role": "editor", "zones": []string{},
				"record_groups": []string{"grp-shared"},
				"acme_only":     false, "acme_name": nil, "expires_at": nil,
			},
		}).want(http.StatusCreated, "")
		tokEd, _ := tokEdAns.body["secret"].(string)

		tokViewAns := x.do(call{
			method: "POST", path: "/tokens", session: gAdmin,
			body: map[string]any{
				"name": "grp-view-tok", "role": "viewer", "zones": []string{},
				"record_groups": []string{"grp-shared"},
				"acme_only":     false, "acme_name": nil, "expires_at": nil,
			},
		}).want(http.StatusCreated, "")
		tokView, _ := tokViewAns.body["secret"].(string)

		taNoGrpTokAns := x.do(call{
			method: "POST", path: "/tokens", session: tAdmin,
			body: map[string]any{
				"name": "ta-nogrp-tok", "role": "zone_admin", "zones": nil,
				"record_groups": []string{},
				"acme_only":     false, "acme_name": nil, "expires_at": nil,
			},
		}).want(http.StatusCreated, "")
		taNoGrpTok, _ := taNoGrpTokAns.body["secret"].(string)

		checkGroupRole := func(label string, sess, tok, want string) {
			t.Helper()
			got := x.do(call{method: "GET", path: "/record-groups/grp-shared", session: sess, token: tok}).want(http.StatusOK, "")
			if got.body["role"] != want {
				t.Fatalf("%s GET /record-groups/grp-shared role = %v, want %q", label, got.body["role"], want)
			}
			list := x.do(call{method: "GET", path: "/record-groups", session: sess, token: tok}).want(http.StatusOK, "")
			items, _ := list.body["items"].([]any)
			found := false
			for _, it := range items {
				m, _ := it.(map[string]any)
				if m["name"] == "grp-shared" {
					found = true
					if m["role"] != want {
						t.Fatalf("%s GET /record-groups item role = %v, want %q", label, m["role"], want)
					}
				}
			}
			if !found {
				t.Fatalf("%s GET /record-groups missing grp-shared", label)
			}
		}

		checkGroupRole("global-admin", admin, "", "group_admin")
		checkGroupRole("direct-group-admin", gAdmin, "", "group_admin")
		checkGroupRole("direct-editor", gEditor, "", "editor")
		checkGroupRole("tenant-viewer", tViewer, "", "viewer")
		checkGroupRole("token-admin-group-only", "", tokAdmGrp, "group_admin")
		checkGroupRole("token-editor", "", tokEd, "editor")
		checkGroupRole("token-viewer", "", tokView, "viewer")

		// tenant_admin token with explicit record_groups: [] sees zero groups and gets 404 anti-oracle.
		noGrpList := x.do(call{method: "GET", path: "/record-groups", token: taNoGrpTok}).want(http.StatusOK, "")
		if items, _ := noGrpList.body["items"].([]any); len(items) != 0 {
			t.Fatalf("ta-nogrp-tok GET /record-groups = %v, want empty", items)
		}
		x.do(call{method: "GET", path: "/record-groups/grp-shared", token: taNoGrpTok}).want(http.StatusNotFound, "not_found")

		// Direct group_admin PUT /record-groups/grp-shared also returns role == "group_admin".
		gaPut := x.do(call{
			method: "PUT", path: "/record-groups/grp-shared", session: gAdmin, ifMatch: etagOf(updated),
			body: map[string]any{"description": "by gadmin"},
		}).want(http.StatusOK, "")
		if gaPut.body["role"] != "group_admin" {
			t.Fatalf("PUT /record-groups/grp-shared gadmin role = %v, want group_admin", gaPut.body["role"])
		}
	})

	t.Run("view-role", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)
		zAdmin := x.signedIn("zadmin", false, false)
		edViews := x.signedIn("edviews", false, false)
		mixed := x.signedIn("mixed", false, false)
		x.addZone("example.com")

		// Global Admin POST / PUT / GET / 412 -> role == "zone_admin" (maps Administrator -> DefaultViewRole zone_admin).
		vInt := x.do(call{
			method: "POST", path: "/zones/example.com/views", session: admin,
			body: map[string]any{"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"}},
		}).want(http.StatusCreated, "")
		if vInt.body["role"] != "zone_admin" {
			t.Fatalf("POST /views admin role = %v, want zone_admin", vInt.body["role"])
		}
		staleVer := etagOf(vInt)
		vIntUpd := x.do(call{
			method: "PUT", path: "/zones/example.com/views/internal", session: admin, ifMatch: staleVer,
			body: map[string]any{"priority": 11, "networks": []string{"10.0.0.0/8"}},
		}).want(http.StatusOK, "")
		if vIntUpd.body["role"] != "zone_admin" {
			t.Fatalf("PUT /views/internal admin role = %v, want zone_admin", vIntUpd.body["role"])
		}
		vConf := x.do(call{
			method: "PUT", path: "/zones/example.com/views/internal", session: admin, ifMatch: staleVer,
			body: map[string]any{"priority": 12, "networks": []string{"10.0.0.0/8"}},
		}).want(http.StatusPreconditionFailed, "version_conflict")
		if cur, _ := vConf.body["current"].(map[string]any); cur["role"] != "zone_admin" {
			t.Fatalf("412 view current.role = %v, want zone_admin", cur["role"])
		}

		// zone_admin creates staging view and sees role == "zone_admin" on POST/PUT/GET/list.
		x.do(call{
			method: "PUT", path: "/users/zadmin/permissions/example.com", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "zone_admin"},
		}).want(http.StatusOK, "")
		vStg := x.do(call{
			method: "POST", path: "/zones/example.com/views", session: zAdmin,
			body: map[string]any{"name": "staging", "priority": 20, "networks": []string{"172.16.0.0/12"}},
		}).want(http.StatusCreated, "")
		if vStg.body["role"] != "zone_admin" {
			t.Fatalf("POST /views zadmin role = %v, want zone_admin", vStg.body["role"])
		}
		vStg = x.do(call{
			method: "PUT", path: "/zones/example.com/views/staging", session: zAdmin, ifMatch: etagOf(vStg),
			body: map[string]any{"priority": 21, "networks": []string{"172.16.0.0/12"}},
		}).want(http.StatusOK, "")
		if vStg.body["role"] != "zone_admin" {
			t.Fatalf("PUT /views/staging zadmin role = %v, want zone_admin", vStg.body["role"])
		}
		// Third hidden view to verify isolation.
		x.do(call{
			method: "POST", path: "/zones/example.com/views", session: admin,
			body: map[string]any{"name": "secret", "priority": 30, "networks": []string{"198.51.100.0/24"}},
		}).want(http.StatusCreated, "")

		// mixed has distinct per-view roles: internal=viewer, staging=editor, @default=none, secret omitted.
		x.do(call{
			method: "PUT", path: "/users/mixed/permissions/example.com", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body: map[string]any{
				"role":       "none",
				"views_mode": "explicit",
				"views": []any{
					map[string]any{"view": "@default", "role": "none"},
					map[string]any{"view": "internal", "role": "viewer"},
					map[string]any{"view": "staging", "role": "editor"},
				},
			},
		}).want(http.StatusOK, "")

		lvMixed := x.do(call{method: "GET", path: "/zones/example.com/views", session: mixed}).want(http.StatusOK, "")
		items, _ := lvMixed.body["items"].([]any)
		if len(items) != 2 {
			t.Fatalf("mixed GET /views returned %d items, want 2: %s", len(items), lvMixed.raw)
		}
		gotRoles := map[string]any{}
		for _, it := range items {
			m, _ := it.(map[string]any)
			name, _ := m["name"].(string)
			gotRoles[name] = m["role"]
		}
		if gotRoles["internal"] != "viewer" || gotRoles["staging"] != "editor" {
			t.Fatalf("mixed GET /views roles = %v, want internal=viewer staging=editor", gotRoles)
		}
		if g := x.do(call{method: "GET", path: "/zones/example.com/views/internal", session: mixed}).want(http.StatusOK, ""); g.body["role"] != "viewer" {
			t.Fatalf("mixed GET /views/internal role = %v, want viewer", g.body["role"])
		}
		if g := x.do(call{method: "GET", path: "/zones/example.com/views/staging", session: mixed}).want(http.StatusOK, ""); g.body["role"] != "editor" {
			t.Fatalf("mixed GET /views/staging role = %v, want editor", g.body["role"])
		}
		x.do(call{method: "GET", path: "/zones/example.com/views/secret", session: mixed}).want(http.StatusNotFound, "not_found")

		// Token restricted to a single view with reduced role (zone_admin -> viewer on staging only).
		tokAns := x.do(call{
			method: "POST", path: "/tokens", session: zAdmin,
			body: map[string]any{
				"name":      "staging-ro",
				"role":      "viewer",
				"zones":     []string{"example.com"},
				"views":     []any{map[string]any{"zone": "example.com", "views": []string{"staging"}}},
				"acme_only": false, "acme_name": nil, "expires_at": nil,
			},
		}).want(http.StatusCreated, "")
		tok, _ := tokAns.body["secret"].(string)
		lvTok := x.do(call{method: "GET", path: "/zones/example.com/views", token: tok}).want(http.StatusOK, "")
		tokItems, _ := lvTok.body["items"].([]any)
		if len(tokItems) != 1 {
			t.Fatalf("view-restricted token GET /views returned %d items, want 1: %s", len(tokItems), lvTok.raw)
		}
		if m, _ := tokItems[0].(map[string]any); m["name"] != "staging" || m["role"] != "viewer" {
			t.Fatalf("view-restricted token view item = %v, want staging/viewer", m)
		}
		if g := x.do(call{method: "GET", path: "/zones/example.com/views/staging", token: tok}).want(http.StatusOK, ""); g.body["role"] != "viewer" {
			t.Fatalf("view-restricted token GET /views/staging role = %v, want viewer", g.body["role"])
		}
		x.do(call{method: "GET", path: "/zones/example.com/views/internal", token: tok}).want(http.StatusNotFound, "not_found")

		// Editor with manage_views capability creating and updating a view receives role == "editor".
		x.do(call{
			method: "PUT", path: "/users/edviews/permissions/example.com", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body: map[string]any{
				"role":         "editor",
				"capabilities": map[string]any{"manage_views": true},
			},
		}).want(http.StatusOK, "")
		vEd := x.do(call{
			method: "POST", path: "/zones/example.com/views", session: edViews,
			body: map[string]any{"name": "edview", "priority": 40, "networks": []string{"203.0.113.0/24"}},
		}).want(http.StatusCreated, "")
		if vEd.body["role"] != "editor" {
			t.Fatalf("POST /views editor+manage_views role = %v, want editor", vEd.body["role"])
		}
		vEdUpd := x.do(call{
			method: "PUT", path: "/zones/example.com/views/edview", session: edViews, ifMatch: etagOf(vEd),
			body: map[string]any{"priority": 41, "networks": []string{"203.0.113.0/24"}},
		}).want(http.StatusOK, "")
		if vEdUpd.body["role"] != "editor" {
			t.Fatalf("PUT /views/edview editor+manage_views role = %v, want editor", vEdUpd.body["role"])
		}

		// Global Admin token restricted to a single view still maps Administrator -> DefaultViewRole "zone_admin".
		admViewTokAns := x.do(call{
			method: "POST", path: "/tokens", session: admin,
			body: map[string]any{
				"name":      "adm-int-only",
				"role":      "administrator",
				"zones":     []string{"example.com"},
				"views":     []any{map[string]any{"zone": "example.com", "views": []string{"internal"}}},
				"acme_only": false, "acme_name": nil, "expires_at": nil,
			},
		}).want(http.StatusCreated, "")
		admViewTok, _ := admViewTokAns.body["secret"].(string)
		lvAdmTok := x.do(call{method: "GET", path: "/zones/example.com/views", token: admViewTok}).want(http.StatusOK, "")
		admTokItems, _ := lvAdmTok.body["items"].([]any)
		if len(admTokItems) != 1 {
			t.Fatalf("admin view-restricted token GET /views returned %d items, want 1: %s", len(admTokItems), lvAdmTok.raw)
		}
		if m, _ := admTokItems[0].(map[string]any); m["name"] != "internal" || m["role"] != "zone_admin" {
			t.Fatalf("admin view-restricted token item = %v, want internal/zone_admin", m)
		}
		if g := x.do(call{method: "GET", path: "/zones/example.com/views/internal", token: admViewTok}).want(http.StatusOK, ""); g.body["role"] != "zone_admin" {
			t.Fatalf("admin view-restricted token GET /views/internal role = %v, want zone_admin", g.body["role"])
		}
		x.do(call{method: "GET", path: "/zones/example.com/views/staging", token: admViewTok}).want(http.StatusNotFound, "not_found")
	})

	t.Run("user-tenants-and-isolation", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)
		_ = x.signedIn("admin2", true, false)
		taAlpha := x.signedIn("taalpha", false, false)
		_ = x.signedIn("multi", false, false)
		_ = x.signedIn("betaonly", false, false)
		_ = x.signedIn("solo", false, false)
		x.addZone("example.com")

		x.do(call{
			method: "POST", path: "/tenants", session: admin,
			body: map[string]any{"slug": "t-beta", "name": "Tenant Beta"},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "POST", path: "/tenants", session: admin,
			body: map[string]any{"slug": "t-alpha", "name": "Tenant Alpha"},
		}).want(http.StatusCreated, "")

		x.do(call{
			method: "PUT", path: "/tenants/t-beta/members/multi", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "tenant_editor"},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/tenants/t-alpha/members/multi", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "tenant_viewer"},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/tenants/t-alpha/members/taalpha", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "tenant_admin"},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/tenants/t-alpha/members/admin2", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "tenant_admin"},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/tenants/t-beta/members/betaonly", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "tenant_viewer"},
		}).want(http.StatusOK, "")

		checkMultiTenants := func(label string, obj map[string]any) {
			t.Helper()
			ts, _ := obj["tenants"].([]any)
			if len(ts) != 2 {
				t.Fatalf("%s tenants = %v, want 2 entries", label, obj["tenants"])
			}
			first, _ := ts[0].(map[string]any)
			second, _ := ts[1].(map[string]any)
			if first["slug"] != "t-alpha" || first["name"] != "Tenant Alpha" || first["role"] != "tenant_viewer" ||
				second["slug"] != "t-beta" || second["name"] != "Tenant Beta" || second["role"] != "tenant_editor" {
				t.Fatalf("%s tenants mismatch (want sorted t-alpha, t-beta): %v", label, ts)
			}
		}

		// Global Admin GET /users/{user}, GET /users, POST /users, PATCH /users/{user}, and 412 conflict.
		gotMulti := x.do(call{method: "GET", path: "/users/multi", session: admin}).want(http.StatusOK, "")
		checkMultiTenants("GET /users/multi", gotMulti.body)

		gotSolo := x.do(call{method: "GET", path: "/users/solo", session: admin}).want(http.StatusOK, "")
		if _, has := gotSolo.body["tenants"]; has {
			t.Fatalf("GET /users/solo expected tenants omitted when empty, got %v", gotSolo.body["tenants"])
		}

		listAns := x.do(call{method: "GET", path: "/users", session: admin}).want(http.StatusOK, "")
		listItems, _ := listAns.body["items"].([]any)
		for _, it := range listItems {
			m, _ := it.(map[string]any)
			switch m["username"] {
			case "multi":
				checkMultiTenants("GET /users [multi]", m)
			case "solo":
				if _, has := m["tenants"]; has {
					t.Fatalf("GET /users [solo] expected tenants omitted, got %v", m["tenants"])
				}
			}
		}

		createdUser := x.do(call{
			method: "POST", path: "/users", session: admin,
			body: map[string]any{"username": "fresh", "email": nil, "administrator": false, "password": testPassword},
		}).want(http.StatusCreated, "")
		if _, has := createdUser.body["tenants"]; has {
			t.Fatalf("POST /users expected tenants omitted, got %v", createdUser.body["tenants"])
		}

		staleMultiVer := etagOf(gotMulti)
		patchedMulti := x.do(call{
			method: "PATCH", path: "/users/multi", session: admin, ifMatch: staleMultiVer,
			body: map[string]any{"email": "multi@example.com"},
		}).want(http.StatusOK, "")
		checkMultiTenants("PATCH /users/multi", patchedMulti.body)

		confMulti := x.do(call{
			method: "PATCH", path: "/users/multi", session: admin, ifMatch: staleMultiVer,
			body: map[string]any{"active": false},
		}).want(http.StatusPreconditionFailed, "version_conflict")
		curMulti, _ := confMulti.body["current"].(map[string]any)
		checkMultiTenants("412 PATCH /users/multi current", curMulti)

		// Full Global Admin token also sees tenants on GET /users and GET /users/multi.
		fullTokAns := x.do(call{
			method: "POST", path: "/tokens", session: admin,
			body: map[string]any{
				"name": "full-adm", "role": "administrator", "zones": nil,
				"acme_only": false, "acme_name": nil, "expires_at": nil,
			},
		}).want(http.StatusCreated, "")
		fullTok, _ := fullTokAns.body["secret"].(string)
		checkMultiTenants("GET /users/multi full token", x.do(call{method: "GET", path: "/users/multi", token: fullTok}).want(http.StatusOK, "").body)

		// tenant_admin and restricted Global Admin tokens (without ManageServer) are refused 403 on GET /users*.
		x.do(call{method: "GET", path: "/users", session: taAlpha}).want(http.StatusForbidden, "forbidden")
		x.do(call{method: "GET", path: "/users/multi", session: taAlpha}).want(http.StatusForbidden, "forbidden")

		restrTokAns := x.do(call{
			method: "POST", path: "/tokens", session: admin,
			body: map[string]any{
				"name": "restr-adm", "role": "administrator", "zones": []string{"example.com"},
				"acme_only": false, "acme_name": nil, "expires_at": nil,
			},
		}).want(http.StatusCreated, "")
		restrTok, _ := restrTokAns.body["secret"].(string)
		x.do(call{method: "GET", path: "/users", token: restrTok}).want(http.StatusForbidden, "forbidden")
		x.do(call{method: "GET", path: "/users/multi", token: restrTok}).want(http.StatusForbidden, "forbidden")

		// Defense in depth: viewUserFor called with tenant_admin of t-alpha NEVER leaks t-beta,
		// and called with restricted Global Admin token leaks zero tenants.
		multiAcc, err := x.Auth.Account(t.Context(), x.Auth.Operator(), "multi")
		if err != nil {
			t.Fatalf("Account(multi): %v", err)
		}
		taCaller, err := x.Auth.Session(t.Context(), secretOf(taAlpha))
		if err != nil {
			t.Fatalf("Session(taalpha): %v", err)
		}
		uForTA, err := x.viewUserFor(&request{Context: t.Context(), caller: taCaller}, multiAcc)
		if err != nil {
			t.Fatalf("viewUserFor(taalpha): %v", err)
		}
		if len(uForTA.Tenants) != 1 || uForTA.Tenants[0].Slug != "t-alpha" || uForTA.Tenants[0].Role != "tenant_viewer" {
			t.Fatalf("viewUserFor(taalpha) leaked or missed tenants: %+v", uForTA.Tenants)
		}
		// Anti-oracle in viewUserFor: taAlpha sees zero tenants for Global Admin (even in t-alpha) and for betaonly.
		for _, target := range []string{"admin2", "betaonly"} {
			acc, err := x.Auth.Account(t.Context(), x.Auth.Operator(), target)
			if err != nil {
				t.Fatalf("Account(%s): %v", target, err)
			}
			u, err := x.viewUserFor(&request{Context: t.Context(), caller: taCaller}, acc)
			if err != nil {
				t.Fatalf("viewUserFor(taalpha, %s): %v", target, err)
			}
			if len(u.Tenants) != 0 {
				t.Fatalf("viewUserFor(taalpha, %s) leaked tenants: %+v", target, u.Tenants)
			}
		}
		restrCaller, err := x.Auth.Token(t.Context(), secretOf(restrTok), store.SourceAPI)
		if err != nil {
			t.Fatalf("Token(restrTok): %v", err)
		}
		uForRestr, err := x.viewUserFor(&request{Context: t.Context(), caller: restrCaller}, multiAcc)
		if err != nil {
			t.Fatalf("viewUserFor(restrTok): %v", err)
		}
		if len(uForRestr.Tenants) != 0 {
			t.Fatalf("viewUserFor(restrTok) leaked tenants: %+v", uForRestr.Tenants)
		}
	})
}

func TestF19HistoryDefaultViewScopeAndRestore(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	edAll := x.signedIn("edall", false, false)
	viewop := x.signedIn("viewop", false, false)
	x.addZone("example.com")

	x.do(call{
		method: "POST", path: "/zones/example.com/views", session: admin,
		body: map[string]any{"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"}},
	}).want(http.StatusCreated, "")
	x.do(call{
		method: "POST", path: "/zones/example.com/views", session: admin,
		body: map[string]any{"name": "external", "priority": 20, "networks": []string{"198.51.100.0/24"}},
	}).want(http.StatusCreated, "")

	// edAll has access to @default + all named views (views_mode: all).
	x.do(call{
		method: "PUT", path: "/users/edall/permissions/example.com", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"role": "editor", "views_mode": "all"},
	}).want(http.StatusOK, "")

	// viewop has @default: none, internal: editor, external omitted (fail-closed).
	x.do(call{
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

	// Edit www A twice in @default, then twice in internal, then once in external.
	def1 := x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/www/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"records": []string{"192.0.2.1"}},
	}).want(http.StatusOK, "")
	def2 := x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/www/A", session: admin,
		ifMatch: etagOf(def1),
		body:    map[string]any{"records": []string{"192.0.2.2"}},
	}).want(http.StatusOK, "")
	int1 := x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/www/A?view=internal", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"records": []string{"10.0.0.1"}},
	}).want(http.StatusOK, "")
	int2 := x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/www/A?view=internal", session: admin,
		ifMatch: etagOf(int1),
		body:    map[string]any{"records": []string{"10.0.0.2"}},
	}).want(http.StatusOK, "")
	ext1 := x.do(call{
		method: "PUT", path: "/zones/example.com/rrsets/www/A?view=external", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   map[string]any{"records": []string{"198.51.100.1"}},
	}).want(http.StatusOK, "")

	defBatch1, defBatch2 := def1.text("batch"), def2.text("batch")
	intBatch1, intBatch2 := int1.text("batch"), int2.text("batch")
	extBatch1 := ext1.text("batch")

	batchIDs := func(a *answer) []string {
		var ids []string
		for _, it := range a.items() {
			id, _ := it["id"].(string)
			ids = append(ids, id)
		}
		return ids
	}

	// 1. Accounts with access to @default + named views (admin & edAll) see ONLY @default when view is omitted,
	//    and ONLY internal when ?view=internal is supplied.
	for _, actor := range []struct {
		name string
		sess string
	}{
		{"admin", admin},
		{"edall", edAll},
	} {
		defHist := x.do(call{method: "GET", path: "/zones/example.com/history?name=www", session: actor.sess}).want(http.StatusOK, "")
		defIDs := batchIDs(defHist)
		if len(defIDs) != 2 || defIDs[0] != defBatch2 || defIDs[1] != defBatch1 {
			t.Fatalf("%s GET /history?name=www ids = %v, want [%s %s] (raw=%s)", actor.name, defIDs, defBatch2, defBatch1, defHist.raw)
		}
		if strings.Contains(string(defHist.raw), "10.0.0.") || strings.Contains(string(defHist.raw), "198.51.100.") {
			t.Fatalf("%s GET /history?name=www leaked named view records: %s", actor.name, defHist.raw)
		}

		allDefHist := x.do(call{method: "GET", path: "/zones/example.com/history", session: actor.sess}).want(http.StatusOK, "")
		if strings.Contains(string(allDefHist.raw), intBatch1) || strings.Contains(string(allDefHist.raw), intBatch2) ||
			strings.Contains(string(allDefHist.raw), extBatch1) || strings.Contains(string(allDefHist.raw), "10.0.0.") ||
			strings.Contains(string(allDefHist.raw), "198.51.100.") {
			t.Fatalf("%s GET /history (no view) leaked named view batches: %s", actor.name, allDefHist.raw)
		}
		if !strings.Contains(string(allDefHist.raw), defBatch2) || !strings.Contains(string(allDefHist.raw), defBatch1) {
			t.Fatalf("%s GET /history (no view) missing default batches: %s", actor.name, allDefHist.raw)
		}

		intHist := x.do(call{method: "GET", path: "/zones/example.com/history?view=internal&name=www", session: actor.sess}).want(http.StatusOK, "")
		intIDs := batchIDs(intHist)
		if len(intIDs) != 2 || intIDs[0] != intBatch2 || intIDs[1] != intBatch1 {
			t.Fatalf("%s GET /history?view=internal&name=www ids = %v, want [%s %s] (raw=%s)", actor.name, intIDs, intBatch2, intBatch1, intHist.raw)
		}
		if strings.Contains(string(intHist.raw), "192.0.2.") || strings.Contains(string(intHist.raw), "198.51.100.") {
			t.Fatalf("%s GET /history?view=internal&name=www leaked other views: %s", actor.name, intHist.raw)
		}

		intAllHist := x.do(call{method: "GET", path: "/zones/example.com/history?view=internal", session: actor.sess}).want(http.StatusOK, "")
		intAllIDs := batchIDs(intAllHist)
		if len(intAllIDs) != 2 || intAllIDs[0] != intBatch2 || intAllIDs[1] != intBatch1 {
			t.Fatalf("%s GET /history?view=internal ids = %v, want [%s %s]", actor.name, intAllIDs, intBatch2, intBatch1)
		}
	}

	// 2. Restoring the first batch returned by GET /history (default and ?view=internal) succeeds in both dry-run and real mode,
	//    while cross-view batch IDs are rejected with 404 not_found.
	defHist := x.do(call{method: "GET", path: "/zones/example.com/history?name=www", session: admin}).want(http.StatusOK, "")
	firstDefBatch := batchIDs(defHist)[0]
	prevDef := x.do(call{
		method: "POST", path: "/zones/example.com/restore?dry_run=true", session: admin,
		body: map[string]any{"scope": "batch", "batch": firstDefBatch},
	}).want(http.StatusOK, "")
	x.do(call{
		method: "POST", path: "/zones/example.com/restore", session: admin, ifMatch: prevDef.text("content_version"),
		body: map[string]any{"scope": "batch", "batch": firstDefBatch},
	}).want(http.StatusOK, "")

	defRec := x.do(call{method: "GET", path: "/zones/example.com/rrsets/www/A", session: admin}).want(http.StatusOK, "")
	if !strings.Contains(string(defRec.raw), "192.0.2.1") || strings.Contains(string(defRec.raw), "192.0.2.2") {
		t.Fatalf("default www A after restore = %s, want 192.0.2.1", defRec.raw)
	}
	intRecStill := x.do(call{method: "GET", path: "/zones/example.com/rrsets/www/A?view=internal", session: admin}).want(http.StatusOK, "")
	if !strings.Contains(string(intRecStill.raw), "10.0.0.2") {
		t.Fatalf("internal www A unexpectedly altered by default restore: %s", intRecStill.raw)
	}

	// Cross-view batch restore returns 404 not_found.
	x.do(call{
		method: "POST", path: "/zones/example.com/restore?dry_run=true", session: admin,
		body: map[string]any{"scope": "batch", "batch": intBatch2},
	}).want(http.StatusNotFound, "not_found")
	x.do(call{
		method: "POST", path: "/zones/example.com/restore?view=internal&dry_run=true", session: admin,
		body: map[string]any{"scope": "batch", "batch": defBatch2},
	}).want(http.StatusNotFound, "not_found")

	intHist := x.do(call{method: "GET", path: "/zones/example.com/history?view=internal&name=www", session: admin}).want(http.StatusOK, "")
	firstIntBatch := batchIDs(intHist)[0]
	prevInt := x.do(call{
		method: "POST", path: "/zones/example.com/restore?view=internal&dry_run=true", session: admin,
		body: map[string]any{"scope": "batch", "batch": firstIntBatch},
	}).want(http.StatusOK, "")
	x.do(call{
		method: "POST", path: "/zones/example.com/restore?view=internal", session: admin, ifMatch: prevInt.text("content_version"),
		body: map[string]any{"scope": "batch", "batch": firstIntBatch},
	}).want(http.StatusOK, "")

	intRecAfter := x.do(call{method: "GET", path: "/zones/example.com/rrsets/www/A?view=internal", session: admin}).want(http.StatusOK, "")
	if !strings.Contains(string(intRecAfter.raw), "10.0.0.1") || strings.Contains(string(intRecAfter.raw), "10.0.0.2") {
		t.Fatalf("internal www A after restore = %s, want 10.0.0.1", intRecAfter.raw)
	}

	// 3. viewop (@default: none, internal: editor) without ?view= continues seeing ONLY internal (zero @default/external/zone leak).
	for _, path := range []string{
		"/zones/example.com/history",
		"/zones/example.com/history?name=www",
		"/zones/example.com/history?view=internal&name=www",
	} {
		vh := x.do(call{method: "GET", path: path, session: viewop}).want(http.StatusOK, "")
		if strings.Contains(string(vh.raw), defBatch1) || strings.Contains(string(vh.raw), defBatch2) ||
			strings.Contains(string(vh.raw), extBatch1) || strings.Contains(string(vh.raw), "192.0.2.") ||
			strings.Contains(string(vh.raw), "198.51.100.") || strings.Contains(string(vh.raw), `"zone"`) {
			t.Fatalf("viewop GET %s leaked @default/external/zone: %s", path, vh.raw)
		}
		if !strings.Contains(string(vh.raw), intBatch1) || !strings.Contains(string(vh.raw), intBatch2) {
			t.Fatalf("viewop GET %s missing internal batches: %s", path, vh.raw)
		}
	}
	x.do(call{method: "GET", path: "/zones/example.com/history?view=external", session: viewop}).want(http.StatusNotFound, "not_found")
}

func TestF19HotpathZoneOfAndPickRegressions(t *testing.T) {
	t.Run("listZones-and-zoneOf-empty-vs-named-views", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)
		viewer := x.signedIn("viewer", false, false)
		viewonly := x.signedIn("viewonly", false, false)

		x.addZone("plain.example")
		x.addZone("viewed.example")

		// Seed viewed.example with @default RRsets and two named views (internal & external).
		x.do(call{
			method: "PUT", path: "/zones/viewed.example/rrsets/defrec/A", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"records": []string{"192.0.2.1"}},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "POST", path: "/zones/viewed.example/views", session: admin,
			body: map[string]any{"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"}},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "POST", path: "/zones/viewed.example/views", session: admin,
			body: map[string]any{"name": "external", "priority": 20, "networks": []string{"198.51.100.0/24"}},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "PUT", path: "/zones/viewed.example/rrsets/int1/A?view=internal", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"records": []string{"10.0.0.1"}},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/zones/viewed.example/rrsets/int2/A?view=internal", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"records": []string{"10.0.0.2"}},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/zones/viewed.example/rrsets/ext1/A?view=external", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"records": []string{"198.51.100.1"}},
		}).want(http.StatusOK, "")

		// viewer sees @default on both zones.
		for _, zn := range []string{"plain.example", "viewed.example"} {
			x.do(call{
				method: "PUT", path: "/users/viewer/permissions/" + zn, session: admin,
				header: http.Header{"If-None-Match": {"*"}},
				body:   map[string]any{"role": "viewer"},
			}).want(http.StatusOK, "")
		}
		// viewonly has @default: none, internal: viewer on BOTH zones (plain.example has NO views at all!).
		for _, zn := range []string{"plain.example", "viewed.example"} {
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

		// Admin and normal viewer see both zones; plain.example has non-null empty accessible_views [].
		for _, actor := range []struct {
			name    string
			sess    string
			defRole string
		}{
			{"admin", admin, "zone_admin"},
			{"viewer", viewer, "viewer"},
		} {
			lz := x.do(call{method: "GET", path: "/zones", session: actor.sess}).want(http.StatusOK, "")
			items := lz.items()
			if len(items) != 2 {
				t.Fatalf("%s GET /zones returned %d items, want 2: %s", actor.name, len(items), lz.raw)
			}
			byName := map[string]map[string]any{}
			for _, it := range items {
				name, _ := it["name"].(string)
				byName[name] = it
			}
			plain := byName["plain.example"]
			if plain == nil {
				t.Fatalf("%s GET /zones missing plain.example", actor.name)
			}
			accPlain, ok := plain["accessible_views"].([]any)
			if !ok || len(accPlain) != 0 {
				t.Fatalf("%s plain.example accessible_views = %#v, want non-nil empty []", actor.name, plain["accessible_views"])
			}
			if plain["default_view_role"] != actor.defRole {
				t.Fatalf("%s plain.example default_view_role = %v, want %s", actor.name, plain["default_view_role"], actor.defRole)
			}
			viewed := byName["viewed.example"]
			accViewed, _ := viewed["accessible_views"].([]any)
			if len(accViewed) != 2 || accViewed[0] != "external" || accViewed[1] != "internal" {
				t.Fatalf("%s viewed.example accessible_views = %v, want [external internal]", actor.name, accViewed)
			}
		}

		// viewonly (@default: none) MUST NOT see plain.example (no views -> ZoneSummary non-nil emptyViewNames -> visible=false)
		// and MUST see ONLY viewed.example with rrset_count=2 (internal only) and accessible_views=["internal"].
		lzVO := x.do(call{method: "GET", path: "/zones", session: viewonly}).want(http.StatusOK, "")
		voItems := lzVO.items()
		if len(voItems) != 1 || voItems[0]["name"] != "viewed.example" {
			t.Fatalf("viewonly GET /zones = %s, want only viewed.example", lzVO.raw)
		}
		if voItems[0]["default_view_role"] != nil {
			t.Fatalf("viewonly default_view_role = %v, want nil", voItems[0]["default_view_role"])
		}
		if rc, _ := voItems[0]["rrset_count"].(float64); int(rc) != 2 {
			t.Fatalf("viewonly rrset_count = %v, want 2 (internal only)", voItems[0]["rrset_count"])
		}
		voAcc, _ := voItems[0]["accessible_views"].([]any)
		if len(voAcc) != 1 || voAcc[0] != "internal" {
			t.Fatalf("viewonly accessible_views = %v, want [internal]", voAcc)
		}
		x.do(call{method: "GET", path: "/zones/plain.example", session: viewonly}).want(http.StatusNotFound, "not_found")

		// Direct unit verification of zoneOf when len(views)==0 and defRole=="" (zero viewInactive allocation path).
		voCaller, err := x.Auth.Session(t.Context(), secretOf(viewonly))
		if err != nil {
			t.Fatalf("Session(viewonly): %v", err)
		}
		plainZI, ok := x.store.ZoneInfo(store.ZoneKey(mustName("plain.example")))
		if !ok {
			t.Fatal("missing plain.example ZoneInfo")
		}
		zv, err := x.zoneOf(&request{Context: t.Context(), caller: voCaller}, plainZI, auth.Viewer)
		if err != nil {
			t.Fatalf("zoneOf(plain.example, viewonly): %v", err)
		}
		if zv.DefaultViewRole != nil || zv.Sets != 0 || zv.Inactive != 0 || zv.AccessibleViews == nil || len(zv.AccessibleViews) != 0 {
			t.Fatalf("zoneOf(plain.example, viewonly) = %+v, want nil DefaultViewRole, 0 sets/inactive, non-nil empty AccessibleViews", zv)
		}
	})

	t.Run("pick-listRRsets-export-without-and-with-record-rules", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)
		viewer := x.signedIn("viewer", false, false)
		viewonly := x.signedIn("viewonly", false, false)
		ruleuser := x.signedIn("ruleuser", false, false)
		x.addZone("example.com")

		// Seed @default RRsets including ACME challenges and non-matching records.
		for _, rec := range []struct {
			name, typ, val string
		}{
			{"www", "A", "192.0.2.1"},
			{"secret", "A", "192.0.2.2"},
			{"web.sub", "A", "192.0.2.3"},
			{"_acme-challenge.app", "TXT", `"tok-app"`},
			{"_acme-challenge.other", "TXT", `"tok-other"`},
		} {
			x.do(call{
				method: "PUT", path: "/zones/example.com/rrsets/" + rec.name + "/" + rec.typ, session: admin,
				header: http.Header{"If-None-Match": {"*"}},
				body:   map[string]any{"records": []string{rec.val}},
			}).want(http.StatusOK, "")
		}

		// Named views: internal and external.
		x.do(call{
			method: "POST", path: "/zones/example.com/views", session: admin,
			body: map[string]any{"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"}},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "POST", path: "/zones/example.com/views", session: admin,
			body: map[string]any{"name": "external", "priority": 20, "networks": []string{"198.51.100.0/24"}},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "PUT", path: "/zones/example.com/rrsets/int1/A?view=internal", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"records": []string{"10.0.0.1"}},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/zones/example.com/rrsets/ext1/A?view=external", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"records": []string{"198.51.100.1"}},
		}).want(http.StatusOK, "")

		// Record group attached to default view and internal view to exercise include_inherited.
		x.do(call{
			method: "POST", path: "/record-groups", session: admin,
			body: map[string]any{"name": "g-pub", "description": "shared"},
		}).want(http.StatusCreated, "")
		x.do(call{
			method: "PUT", path: "/record-groups/g-pub/rrsets/grp.sub/A", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"records": []string{"192.0.2.50"}},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/record-groups/g-pub/rrsets/grphidden/A", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"records": []string{"192.0.2.51"}},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "POST", path: "/record-groups/g-pub/attach", session: admin,
			body: map[string]any{"targets": []any{
				map[string]any{"zone": "example.com"},
				map[string]any{"zone": "example.com", "view": "internal"},
			}},
		}).want(http.StatusOK, "")

		// Permissions:
		// - viewer: plain viewer on @default + views (no record_rules)
		// - viewonly: @default: none, internal: viewer, external omitted (no record_rules)
		// - ruleuser: editor with account-level record_rules (*.sub.example.com A) + viewer on g-pub
		x.do(call{
			method: "PUT", path: "/users/viewer/permissions/example.com", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "viewer"},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/users/viewonly/permissions/example.com", session: admin,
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
			method: "PUT", path: "/users/viewonly/group-permissions/g-pub", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "viewer"},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/users/ruleuser/permissions/example.com", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body: map[string]any{
				"role": "editor",
				"record_rules": []any{
					map[string]any{"pattern": "*.sub.example.com", "types": []string{"A"}},
				},
			},
		}).want(http.StatusOK, "")
		x.do(call{
			method: "PUT", path: "/users/ruleuser/group-permissions/g-pub", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "viewer"},
		}).want(http.StatusOK, "")

		// ACMEOnly token scoped to app.example.com, and granular rule token scoped to www.example.com A.
		acmeTok := x.do(call{
			method: "POST", path: "/tokens", session: admin,
			body: map[string]any{
				"name": "acme-app", "role": "editor", "zones": []string{"example.com"},
				"acme_only": true, "acme_name": "app.example.com", "expires_at": nil,
			},
		}).want(http.StatusCreated, "").text("secret")
		ruleTok := x.do(call{
			method: "POST", path: "/tokens", session: admin,
			body: map[string]any{
				"name": "www-only", "role": "viewer", "zones": []string{"example.com"},
				"acme_only": false, "acme_name": nil, "expires_at": nil,
				"rules": []any{map[string]any{"pattern": "www.example.com", "types": []string{"A"}}},
			},
		}).want(http.StatusCreated, "").text("secret")

		zName := mustName("example.com")
		defZI, ok := x.store.ZoneInfo(store.ZoneKey(zName))
		if !ok {
			t.Fatal("missing default ZoneInfo")
		}
		intZI, ok := x.store.ZoneInfo(store.ZoneViewKey(zName, "internal"))
		if !ok {
			t.Fatal("missing internal ZoneInfo")
		}
		extZI, ok := x.store.ZoneInfo(store.ZoneViewKey(zName, "external"))
		if !ok {
			t.Fatal("missing external ZoneInfo")
		}

		// 1. Direct r.pick with nil caller returns all default sets.
		nilReq := &request{Context: t.Context(), zone: zName}
		allIDs, err := nilReq.pick(defZI, "", store.SetID{}, setFilter{}, 100)
		if err != nil || len(allIDs) < 7 {
			t.Fatalf("r.pick(nil caller) = %d items (err=%v), want >= 7", len(allIDs), err)
		}

		// 2. Direct r.pick without record_rules: allowed view returns sets, denied view returns empty immediately.
		viewerCaller, err := x.Auth.Session(t.Context(), secretOf(viewer))
		if err != nil {
			t.Fatalf("Session(viewer): %v", err)
		}
		voCaller, err := x.Auth.Session(t.Context(), secretOf(viewonly))
		if err != nil {
			t.Fatalf("Session(viewonly): %v", err)
		}
		viewerReq := &request{Context: t.Context(), zone: zName, caller: viewerCaller}
		vIDs, err := viewerReq.pick(defZI, "", store.SetID{}, setFilter{}, 100)
		if err != nil || len(vIDs) != len(allIDs) {
			t.Fatalf("r.pick(viewer, default) = %d (err=%v), want %d", len(vIDs), err, len(allIDs))
		}
		voReq := &request{Context: t.Context(), zone: zName, caller: voCaller}
		voIntIDs, err := voReq.pick(intZI, "internal", store.SetID{}, setFilter{}, 100)
		if err != nil || len(voIntIDs) != 1 || relativeText(voIntIDs[0].Name, zName) != "int1" {
			t.Fatalf("r.pick(viewonly, internal) = %v (err=%v), want [int1 A]", voIntIDs, err)
		}
		voDefIDs, err := voReq.pick(defZI, "", store.SetID{}, setFilter{}, 100)
		if err != nil || len(voDefIDs) != 0 {
			t.Fatalf("r.pick(viewonly, default) = %v (err=%v), want empty (denied view)", voDefIDs, err)
		}
		voExtIDs, err := voReq.pick(extZI, "external", store.SetID{}, setFilter{}, 100)
		if err != nil || len(voExtIDs) != 0 {
			t.Fatalf("r.pick(viewonly, external) = %v (err=%v), want empty (denied view)", voExtIDs, err)
		}

		// 3. Direct r.pick WITH record_rules (account-level, ACMEOnly token, granular rule token).
		ruleCaller, err := x.Auth.Session(t.Context(), secretOf(ruleuser))
		if err != nil {
			t.Fatalf("Session(ruleuser): %v", err)
		}
		ruleIdent, err := ruleCaller.Identity(t.Context())
		if err != nil {
			t.Fatalf("Identity(ruleuser): %v", err)
		}
		ruleIDs, err := (&request{Context: t.Context(), zone: zName, caller: ruleCaller, identity: ruleIdent}).pick(defZI, "", store.SetID{}, setFilter{}, 100)
		if err != nil || len(ruleIDs) != 1 || relativeText(ruleIDs[0].Name, zName) != "web.sub" || ruleIDs[0].Type != dns.TypeA {
			t.Fatalf("r.pick(ruleuser) = %v (err=%v), want [web.sub A]", ruleIDs, err)
		}

		acmeCaller, err := x.Auth.Token(t.Context(), secretOf(acmeTok), store.SourceAPI)
		if err != nil {
			t.Fatalf("Token(acmeTok): %v", err)
		}
		acmeIdent, err := acmeCaller.Identity(t.Context())
		if err != nil {
			t.Fatalf("Identity(acmeTok): %v", err)
		}
		acmeIDs, err := (&request{Context: t.Context(), zone: zName, caller: acmeCaller, identity: acmeIdent}).pick(defZI, "", store.SetID{}, setFilter{}, 100)
		if err != nil || len(acmeIDs) != 1 || relativeText(acmeIDs[0].Name, zName) != "_acme-challenge.app" || acmeIDs[0].Type != dns.TypeTXT {
			t.Fatalf("r.pick(acmeTok) = %v (err=%v), want [_acme-challenge.app TXT]", acmeIDs, err)
		}

		rtokCaller, err := x.Auth.Token(t.Context(), secretOf(ruleTok), store.SourceAPI)
		if err != nil {
			t.Fatalf("Token(ruleTok): %v", err)
		}
		rtokIdent, err := rtokCaller.Identity(t.Context())
		if err != nil {
			t.Fatalf("Identity(ruleTok): %v", err)
		}
		rtokIDs, err := (&request{Context: t.Context(), zone: zName, caller: rtokCaller, identity: rtokIdent}).pick(defZI, "", store.SetID{}, setFilter{}, 100)
		if err != nil || len(rtokIDs) != 1 || relativeText(rtokIDs[0].Name, zName) != "www" || rtokIDs[0].Type != dns.TypeA {
			t.Fatalf("r.pick(ruleTok) = %v (err=%v), want [www A]", rtokIDs, err)
		}

		// 4. HTTP GET /rrsets & include_inherited=true & export preserve exact rule & view isolation.
		acmeList := x.do(call{method: "GET", path: "/zones/example.com/rrsets", token: acmeTok}).want(http.StatusOK, "")
		if !strings.Contains(string(acmeList.raw), "_acme-challenge.app") ||
			strings.Contains(string(acmeList.raw), "_acme-challenge.other") ||
			strings.Contains(string(acmeList.raw), `"secret"`) ||
			strings.Contains(string(acmeList.raw), `"www"`) {
			t.Fatalf("ACMEOnly GET /rrsets leaked records: %s", acmeList.raw)
		}

		rtokList := x.do(call{method: "GET", path: "/zones/example.com/rrsets", token: ruleTok}).want(http.StatusOK, "")
		if !strings.Contains(string(rtokList.raw), `"www"`) || strings.Contains(string(rtokList.raw), `"secret"`) {
			t.Fatalf("ruleTok GET /rrsets leaked records: %s", rtokList.raw)
		}

		// Account-level record_rules with include_inherited=true keeps per-RRset rule filtering!
		ruleInh := x.do(call{method: "GET", path: "/zones/example.com/rrsets?include_inherited=true", session: ruleuser}).want(http.StatusOK, "")
		if !strings.Contains(string(ruleInh.raw), `"web.sub"`) || !strings.Contains(string(ruleInh.raw), `"grp.sub"`) ||
			strings.Contains(string(ruleInh.raw), `"secret"`) || strings.Contains(string(ruleInh.raw), `"grphidden"`) {
			t.Fatalf("ruleuser include_inherited leaked or missed records: %s", ruleInh.raw)
		}

		// viewonly (!hasRules) with include_inherited=true on internal view sees int1 + g-pub without @default leak.
		voInh := x.do(call{method: "GET", path: "/zones/example.com/rrsets?view=internal&include_inherited=true", session: viewonly}).want(http.StatusOK, "")
		if !strings.Contains(string(voInh.raw), `"int1"`) || !strings.Contains(string(voInh.raw), `"grp.sub"`) ||
			strings.Contains(string(voInh.raw), `"secret"`) || strings.Contains(string(voInh.raw), `"ext1"`) {
			t.Fatalf("viewonly include_inherited unexpected: %s", voInh.raw)
		}

		// Export without rules (admin & viewonly) vs with account record_rules (ruleuser).
		expRule := x.do(call{method: "GET", path: "/zones/example.com/export", session: ruleuser}).want(http.StatusOK, "")
		if !strings.Contains(string(expRule.raw), "web.sub") || strings.Contains(string(expRule.raw), "secret") {
			t.Fatalf("ruleuser GET /export leaked records: %s", expRule.raw)
		}
		expVO := x.do(call{method: "GET", path: "/zones/example.com/export?view=internal", session: viewonly}).want(http.StatusOK, "")
		if !strings.Contains(string(expVO.raw), "int1") || strings.Contains(string(expVO.raw), "secret") {
			t.Fatalf("viewonly GET /export?view=internal unexpected: %s", expVO.raw)
		}

		// Multi-item batch exercises viewResult canSee hoist (!hasRules for admin, hasRules for ruleuser).
		batchAdm := x.do(call{
			method: "POST", path: "/zones/example.com/batches", session: admin,
			body: map[string]any{"changes": []any{
				map[string]any{"op": "put", "name": "b1", "type": "A", "records": []string{"192.0.2.101"}, "version": nil},
				map[string]any{"op": "put", "name": "b2", "type": "A", "records": []string{"192.0.2.102"}, "version": nil},
			}},
		}).want(http.StatusOK, "")
		if ch, _ := batchAdm.body["changes"].([]any); len(ch) != 2 {
			t.Fatalf("admin batch changes len = %d, want 2: %s", len(ch), batchAdm.raw)
		}
		batchRule := x.do(call{
			method: "POST", path: "/zones/example.com/batches", session: ruleuser,
			body: map[string]any{"changes": []any{
				map[string]any{"op": "put", "name": "r1.sub", "type": "A", "records": []string{"192.0.2.103"}, "version": nil},
				map[string]any{"op": "put", "name": "r2.sub", "type": "A", "records": []string{"192.0.2.104"}, "version": nil},
			}},
		}).want(http.StatusOK, "")
		if ch, _ := batchRule.body["changes"].([]any); len(ch) != 2 {
			t.Fatalf("ruleuser batch changes len = %d, want 2: %s", len(ch), batchRule.raw)
		}
	})
}

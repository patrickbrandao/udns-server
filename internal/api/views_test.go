package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/geoip"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type staticGeoIP struct {
	mu     sync.Mutex
	status geoip.Status
}

func (g *staticGeoIP) Status() geoip.Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.status
}

func (g *staticGeoIP) set(st geoip.Status) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.status = st
}

func TestViewsCRUDAndOrdering(t *testing.T) {
	t.Parallel()
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("editor", false, false)
	viewer := x.signedIn("viewer", false, false)
	outsider := x.signedIn("outsider", false, false)
	x.addZone("example.com")
	caps := auth.DefaultZoneCapabilities(auth.Editor)
	caps.ManageViews = true
	x.permitScoped("editor", "example.com", auth.PermissionInput{Role: auth.Editor, Capabilities: &caps})
	x.permit("viewer", "example.com", auth.Viewer)

	// Empty list initially.
	got := x.do(call{method: http.MethodGet, path: "/zones/example.com/views", session: viewer}).want(200, "")
	if len(got.items()) != 0 {
		t.Fatalf("expected 0 views, got %d", len(got.items()))
	}

	// Outsider cannot see the zone -> 404.
	x.do(call{method: http.MethodGet, path: "/zones/example.com/views", session: outsider}).want(404, "not_found")

	// Viewer cannot create a view -> 403.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/views",
		session: viewer,
		body:    map[string]any{"name": "internal", "priority": 10, "networks": []string{"192.0.2.0/24"}},
	}).want(403, "forbidden")

	// Create views with non-canonical CIDR, duplicate entries, lowercase country codes, and same priorities to check ordering.
	c1 := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/views",
		session: editor,
		body: map[string]any{
			"name":      "zeta",
			"priority":  20,
			"networks":  []string{"192.0.2.5/24", "192.0.2.9/24", "2001:db8:0:0::1/32"},
			"countries": []string{},
		},
	}).want(201, "")
	if c1.header.Get("ETag") == "" {
		t.Fatal("POST /views must return ETag")
	}
	if c1.text("name") != "zeta" {
		t.Fatalf("name = %q, want zeta", c1.text("name"))
	}
	wantNets := []any{"192.0.2.0/24", "2001:db8::/32"}
	if !slices.Equal(arrayOf(c1.body["networks"]), wantNets) {
		t.Fatalf("networks = %v, want %v", c1.body["networks"], wantNets)
	}
	if countries := arrayOf(c1.body["countries"]); countries == nil || len(countries) != 0 {
		t.Fatalf("countries = %#v, want empty non-nil array", c1.body["countries"])
	}

	c2 := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/views",
		session: editor,
		body: map[string]any{
			"name":      "alpha",
			"priority":  20,
			"countries": []string{"us", "br", "BR"},
		},
	}).want(201, "")
	if !slices.Equal(arrayOf(c2.body["countries"]), []any{"BR", "US"}) {
		t.Fatalf("countries = %v, want [BR US]", c2.body["countries"])
	}
	if nets := arrayOf(c2.body["networks"]); nets == nil || len(nets) != 0 {
		t.Fatalf("networks = %#v, want empty non-nil array", c2.body["networks"])
	}

	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/views",
		session: editor,
		body: map[string]any{
			"name":     "top",
			"priority": 5,
			"networks": []string{"198.51.100.0/24"},
		},
	}).want(201, "")

	// List order must be (priority ASC, name ASC): top (5), alpha (20), zeta (20).
	listed := x.do(call{method: http.MethodGet, path: "/zones/example.com/views", session: viewer}).want(200, "")
	var order []string
	for _, item := range listed.items() {
		name, _ := item["name"].(string)
		order = append(order, name)
	}
	if !slices.Equal(order, []string{"top", "alpha", "zeta"}) {
		t.Fatalf("view order = %v, want [top alpha zeta]", order)
	}

	// GET single view returns ETag and full View schema.
	g1 := x.do(call{method: http.MethodGet, path: "/zones/example.com/views/zeta", session: viewer}).want(200, "")
	ver1 := g1.text("version")
	if g1.header.Get("ETag") != `"`+ver1+`"` {
		t.Fatalf("ETag = %q, want %q", g1.header.Get("ETag"), `"`+ver1+`"`)
	}

	// GET missing or invalid view name -> 404.
	x.do(call{method: http.MethodGet, path: "/zones/example.com/views/missing", session: viewer}).want(404, "not_found")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/views/default", session: viewer}).want(404, "not_found")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/views/INVALID", session: viewer}).want(404, "not_found")

	// PUT updates priority, networks, and countries with If-Match.
	u1 := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/views/zeta",
		session: editor,
		ifMatch: ver1,
		body: map[string]any{
			"priority":  1,
			"networks":  []string{"203.0.113.0/24"},
			"countries": []string{"DE"},
		},
	}).want(200, "")
	ver2 := u1.text("version")
	if ver2 == ver1 {
		t.Fatal("PUT /views/{view} must change version")
	}
	if u1.header.Get("ETag") != `"`+ver2+`"` {
		t.Fatalf("ETag = %q, want %q", u1.header.Get("ETag"), `"`+ver2+`"`)
	}

	// PUT with stale If-Match -> 412 version_conflict with current view.
	stale := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/views/zeta",
		session: editor,
		ifMatch: ver1,
		body:    map[string]any{"priority": 2, "networks": []string{"203.0.113.0/24"}},
	}).want(412, "version_conflict")
	cur := objectOf(stale.body["current"])
	if cur["version"] != ver2 || cur["name"] != "zeta" {
		t.Fatalf("412 current = %v, want zeta at version %s", cur, ver2)
	}

	// PUT on missing or invalid view -> 404.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/views/missing",
		session: editor,
		ifMatch: ver2,
		body:    map[string]any{"priority": 2, "networks": []string{"203.0.113.0/24"}},
	}).want(404, "not_found")
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/views/default",
		session: editor,
		ifMatch: ver2,
		body:    map[string]any{"priority": 2, "networks": []string{"203.0.113.0/24"}},
	}).want(404, "not_found")

	// DELETE with stale If-Match -> 412 with current view.
	x.do(call{
		method:  http.MethodDelete,
		path:    "/zones/example.com/views/zeta",
		session: editor,
		ifMatch: ver1,
	}).want(412, "version_conflict")

	// DELETE with current If-Match -> 204.
	x.do(call{
		method:  http.MethodDelete,
		path:    "/zones/example.com/views/zeta",
		session: editor,
		ifMatch: ver2,
	}).want(204, "")

	// DELETE again or invalid view name -> 404.
	x.do(call{method: http.MethodDelete, path: "/zones/example.com/views/zeta", session: editor, ifMatch: ver2}).want(404, "not_found")
	x.do(call{method: http.MethodDelete, path: "/zones/example.com/views/default", session: editor, ifMatch: ver2}).want(404, "not_found")

	// Audit log contains view.create, view.update, view.delete.
	audit := x.do(call{method: http.MethodGet, path: "/audit", session: admin}).want(200, "")
	var actions []string
	for _, entry := range audit.items() {
		if target, _ := entry["target"].(string); target == "example.com/zeta" {
			action, _ := entry["action"].(string)
			actions = append(actions, action)
		}
	}
	for _, want := range []string{"view.create", "view.update", "view.delete"} {
		if !slices.Contains(actions, want) {
			t.Errorf("audit actions for example.com/zeta = %v, missing %q", actions, want)
		}
	}
}

func TestViewsValidationLimitsAndErrors(t *testing.T) {
	t.Parallel()
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("example.com")

	invalidBodies := []struct {
		name string
		body map[string]any
	}{
		{"reserved default", map[string]any{"name": "default", "priority": 10, "networks": []string{"192.0.2.0/24"}}},
		{"uppercase name", map[string]any{"name": "Internal", "priority": 10, "networks": []string{"192.0.2.0/24"}}},
		{"leading hyphen", map[string]any{"name": "-internal", "priority": 10, "networks": []string{"192.0.2.0/24"}}},
		{"dot in name", map[string]any{"name": "a.b", "priority": 10, "networks": []string{"192.0.2.0/24"}}},
		{"too long name", map[string]any{"name": strings.Repeat("a", 64), "priority": 10, "networks": []string{"192.0.2.0/24"}}},
		{"priority zero", map[string]any{"name": "v1", "priority": 0, "networks": []string{"192.0.2.0/24"}}},
		{"priority too high", map[string]any{"name": "v1", "priority": 10001, "networks": []string{"192.0.2.0/24"}}},
		{"priority string", map[string]any{"name": "v1", "priority": "10", "networks": []string{"192.0.2.0/24"}}},
		{"missing conditions", map[string]any{"name": "v1", "priority": 10}},
		{"empty conditions", map[string]any{"name": "v1", "priority": 10, "networks": []string{}, "countries": []string{}}},
		{"invalid cidr", map[string]any{"name": "v1", "priority": 10, "networks": []string{"192.0.2.1"}}},
		{"cidr with zone", map[string]any{"name": "v1", "priority": 10, "networks": []string{"fe80::1%eth0/64"}}},
		{"networks not array", map[string]any{"name": "v1", "priority": 10, "networks": "192.0.2.0/24"}},
		{"networks non-string item", map[string]any{"name": "v1", "priority": 10, "networks": []any{123}}},
		{"invalid country short", map[string]any{"name": "v1", "priority": 10, "countries": []string{"B"}}},
		{"invalid country digits", map[string]any{"name": "v1", "priority": 10, "countries": []string{"12"}}},
		{"countries not array", map[string]any{"name": "v1", "priority": 10, "countries": "BR"}},
		{"countries non-string item", map[string]any{"name": "v1", "priority": 10, "countries": []any{true}}},
		{"unknown field", map[string]any{"name": "v1", "priority": 10, "networks": []string{"192.0.2.0/24"}, "extra": 1}},
	}
	for _, tc := range invalidBodies {
		t.Run(tc.name, func(t *testing.T) {
			x.do(call{method: http.MethodPost, path: "/zones/example.com/views", session: admin, body: tc.body}).want(422, "invalid_request")
		})
	}

	// Empty strings inside networks or countries must be rejected with 422 invalid_request and their array index,
	// never skipped silently (regression check against OpenAPI pattern contract).
	emptyItemCases := []struct {
		name      string
		body      map[string]any
		wantField string
		wantIndex float64
	}{
		{
			name:      "empty network alongside valid cidr",
			body:      map[string]any{"name": "empty-net-mix", "priority": 10, "networks": []string{"", "192.0.2.0/24"}},
			wantField: "networks",
			wantIndex: 0,
		},
		{
			name:      "only empty network",
			body:      map[string]any{"name": "empty-net-only", "priority": 10, "networks": []string{""}},
			wantField: "networks",
			wantIndex: 0,
		},
		{
			name:      "empty country alongside valid country",
			body:      map[string]any{"name": "empty-country-mix", "priority": 10, "countries": []string{"", "BR"}},
			wantField: "countries",
			wantIndex: 0,
		},
		{
			name:      "only empty country",
			body:      map[string]any{"name": "empty-country-only", "priority": 10, "countries": []string{""}},
			wantField: "countries",
			wantIndex: 0,
		},
		{
			name:      "empty network at index 1 after non-string at index 0",
			body:      map[string]any{"name": "nonstring-and-empty", "priority": 10, "networks": []any{123, ""}},
			wantField: "networks",
			wantIndex: 1,
		},
	}
	for _, tc := range emptyItemCases {
		t.Run(tc.name, func(t *testing.T) {
			ans := x.do(call{method: http.MethodPost, path: "/zones/example.com/views", session: admin, body: tc.body}).want(422, "invalid_request")
			matched := false
			for _, raw := range arrayOf(ans.body["errors"]) {
				e := objectOf(raw)
				if e["field"] == tc.wantField && e["index"] == tc.wantIndex {
					matched = true
				}
			}
			if !matched {
				t.Fatalf("errors = %v, want finding with field=%q index=%v", ans.body["errors"], tc.wantField, tc.wantIndex)
			}
		})
	}

	// Duplicate view name -> 409 name_in_use.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/views",
		session: admin,
		body:    map[string]any{"name": "dup", "priority": 10, "networks": []string{"192.0.2.0/24"}},
	}).want(201, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/views",
		session: admin,
		body:    map[string]any{"name": "dup", "priority": 20, "networks": []string{"198.51.100.0/24"}},
	}).want(409, "name_in_use")

	// Fill up to 32 views; the 33rd must return 409 limit_reached.
	for i := 1; i < store.MaxViewsPerZone; i++ {
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones/example.com/views",
			session: admin,
			body:    map[string]any{"name": fmt.Sprintf("v-%02d", i), "priority": i + 1, "networks": []string{"192.0.2.0/24"}},
		}).want(201, "")
	}
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/views",
		session: admin,
		body:    map[string]any{"name": "overflow", "priority": 99, "networks": []string{"192.0.2.0/24"}},
	}).want(409, "limit_reached")

	// ACME-only token is refused on all /views routes with 403 credential_not_accepted.
	_, acmeTok := x.addToken(admin, auth.NewToken{
		Name:  "acme",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true},
	})
	vInfo, ok := x.store.ViewInfo(mustName("example.com"), "dup")
	if !ok {
		t.Fatal("expected view dup to exist")
	}
	x.do(call{method: http.MethodGet, path: "/zones/example.com/views", token: acmeTok}).want(403, "credential_not_accepted")
	x.do(call{method: http.MethodPost, path: "/zones/example.com/views", token: acmeTok,
		body: map[string]any{"name": "a1", "priority": 1, "networks": []string{"192.0.2.0/24"}}}).want(403, "credential_not_accepted")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/views/dup", token: acmeTok}).want(403, "credential_not_accepted")
	x.do(call{method: http.MethodPut, path: "/zones/example.com/views/dup", token: acmeTok, ifMatch: vInfo.Version.String(),
		body: map[string]any{"priority": 1, "networks": []string{"192.0.2.0/24"}}}).want(403, "credential_not_accepted")
	x.do(call{method: http.MethodDelete, path: "/zones/example.com/views/dup", token: acmeTok, ifMatch: vInfo.Version.String()}).want(403, "credential_not_accepted")

	// Storage read error on listViews -> 503 storage_unavailable.
	x.store.set(store.ErrIO, nil)
	x.do(call{method: http.MethodGet, path: "/zones/example.com/views", session: admin}).want(503, "storage_unavailable")
	x.store.set(nil, nil)
}

func TestRRsetsAndBatchesWithViewQuery(t *testing.T) {
	t.Parallel()
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("editor", false, false)
	viewer := x.signedIn("viewer", false, false)
	x.addZone("example.com")
	caps := auth.DefaultZoneCapabilities(auth.Editor)
	caps.ManageViews = true
	x.permitScoped("editor", "example.com", auth.PermissionInput{Role: auth.Editor, Capabilities: &caps})
	x.permit("viewer", "example.com", auth.Viewer)

	// Default view has www A -> 203.0.113.1 and api A -> 203.0.113.2.
	x.put("example.com", "www", "A", "203.0.113.1")
	x.put("example.com", "api", "A", "203.0.113.2")
	x.addView("example.com", "internal", 10, []string{"192.0.2.0/24"}, nil)

	// Initially the named view has 0 overrides.
	empty := x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets?view=internal", session: viewer}).want(200, "")
	if len(empty.items()) != 0 {
		t.Fatalf("expected 0 overrides in view, got %d", len(empty.items()))
	}

	// GET a record that exists only in the default view returns 404 when queried in the named view.
	x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets/www/A?view=internal", session: viewer}).want(404, "not_found")

	// PUT override in view internal.
	putRes := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/rrsets/www/A?view=internal",
		session: editor,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 60, "records": []string{"192.0.2.10"}},
	}).want(200, "")
	ver1 := putRes.text("batch")

	// Default view still has 203.0.113.1; internal view has 192.0.2.10 and lists only its override.
	defGet := x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets/www/A", session: viewer}).want(200, "")
	if !slices.Equal(arrayOf(defGet.body["records"]), []any{"203.0.113.1"}) {
		t.Fatalf("default view records = %v, want [203.0.113.1]", defGet.body["records"])
	}
	viewGet := x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets/www/A?view=internal", session: viewer}).want(200, "")
	if !slices.Equal(arrayOf(viewGet.body["records"]), []any{"192.0.2.10"}) {
		t.Fatalf("view records = %v, want [192.0.2.10]", viewGet.body["records"])
	}
	viewList := x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets?view=internal", session: viewer}).want(200, "")
	if len(viewList.items()) != 1 || viewList.items()[0]["name"] != "www" {
		t.Fatalf("view rrsets = %v, want only www", viewList.items())
	}

	// View metadata reflects sets=1.
	vMeta := x.do(call{method: http.MethodGet, path: "/zones/example.com/views/internal", session: viewer}).want(200, "")
	if vMeta.body["sets"] != float64(1) {
		t.Fatalf("view sets = %v, want 1", vMeta.body["sets"])
	}

	// Update override in view with stale If-Match -> 412 with current override from the view.
	put2 := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/rrsets/www/A?view=internal",
		session: editor,
		ifMatch: ver1,
		body:    map[string]any{"ttl": 60, "records": []string{"192.0.2.11"}},
	}).want(200, "")
	ver2 := put2.text("batch")
	conf := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/rrsets/www/A?view=internal",
		session: editor,
		ifMatch: ver1,
		body:    map[string]any{"ttl": 60, "records": []string{"192.0.2.12"}},
	}).want(412, "version_conflict")
	if cur := objectOf(conf.body["current"]); !slices.Equal(arrayOf(cur["records"]), []any{"192.0.2.11"}) {
		t.Fatalf("412 current = %v, want 192.0.2.11", cur)
	}

	// POST /batches?view=internal with dry_run=true and then real commit, plus conflict.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/batches?dry_run=true&view=internal",
		session: editor,
		body: map[string]any{
			"changes": []any{
				map[string]any{"op": "put", "name": "api", "type": "A", "ttl": 60, "records": []string{"192.0.2.20"}, "version": nil},
			},
		},
	}).want(200, "")
	// Dry run must not write.
	x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets/api/A?view=internal", session: viewer}).want(404, "not_found")

	batchRes := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/batches?view=internal",
		session: editor,
		body: map[string]any{
			"changes": []any{
				map[string]any{"op": "put", "name": "api", "type": "A", "ttl": 60, "records": []string{"192.0.2.20"}, "version": nil},
				map[string]any{"op": "delete", "name": "www", "type": "A", "version": ver2},
			},
		},
	}).want(200, "")
	apiVer := batchRes.text("batch")

	// Stale batch conflict reports current override in the view.
	bConf := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/batches?view=internal",
		session: editor,
		body: map[string]any{
			"changes": []any{
				map[string]any{"op": "put", "name": "api", "type": "A", "ttl": 60, "records": []string{"192.0.2.21"}, "version": nil},
			},
		},
	}).want(412, "version_conflict")
	if conflicts := arrayOf(bConf.body["conflicts"]); len(conflicts) != 1 || objectOf(conflicts[0])["name"] != "api" {
		t.Fatalf("batch conflicts = %v, want api conflict", conflicts)
	}

	// DELETE override in view does not touch the default view.
	x.do(call{
		method:  http.MethodDelete,
		path:    "/zones/example.com/rrsets/api/A?view=internal",
		session: editor,
		ifMatch: apiVer,
	}).want(204, "")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets/api/A?view=internal", session: viewer}).want(404, "not_found")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets/api/A", session: viewer}).want(200, "")

	// Forbidden types in named views: SOA and DNSSEC types -> 422 invalid_request.
	for _, typ := range []string{"SOA", "DNSKEY", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM"} {
		x.do(call{
			method:  http.MethodPut,
			path:    "/zones/example.com/rrsets/@/" + typ + "?view=internal",
			session: editor,
			header:  http.Header{"If-None-Match": {"*"}},
			body:    map[string]any{"ttl": 300, "records": []string{"ns.example.net. admin.example.net. 1 3600 600 86400 300"}},
		}).want(422, "invalid_request")
		x.do(call{
			method:  http.MethodDelete,
			path:    "/zones/example.com/rrsets/@/" + typ + "?view=internal",
			session: editor,
			ifMatch: ver1,
		}).want(422, "invalid_request")
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones/example.com/batches?view=internal",
			session: editor,
			body: map[string]any{
				"changes": []any{
					map[string]any{"op": "put", "name": "@", "type": typ, "ttl": 300, "records": []string{"ns.example.net. admin.example.net. 1 3600 600 86400 300"}, "version": nil},
				},
			},
		}).want(422, "invalid_request")
	}

	// Nonexistent view -> 404 across all 5 endpoints.
	x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets?view=nope", session: viewer}).want(404, "not_found")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets/www/A?view=nope", session: viewer}).want(404, "not_found")
	x.do(call{method: http.MethodPut, path: "/zones/example.com/rrsets/www/A?view=nope", session: editor,
		header: http.Header{"If-None-Match": {"*"}}, body: map[string]any{"records": []string{"192.0.2.1"}}}).want(404, "not_found")
	x.do(call{method: http.MethodDelete, path: "/zones/example.com/rrsets/www/A?view=nope", session: editor, ifMatch: ver1}).want(404, "not_found")
	x.do(call{method: http.MethodPost, path: "/zones/example.com/batches?view=nope", session: editor,
		body: map[string]any{"changes": []any{map[string]any{"op": "put", "name": "www", "type": "A", "records": []string{"192.0.2.1"}, "version": nil}}}}).want(404, "not_found")

	// Invalid view query param -> 400 malformed_request.
	for _, bad := range []string{"default", "UPPER", "-bad", ""} {
		x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets?view=" + bad, session: viewer}).want(400, "malformed_request")
	}

	// ACME-only token cannot access named views, even for _acme-challenge TXT -> 403 credential_not_accepted.
	_, acmeTok := x.addToken(admin, auth.NewToken{
		Name:  "acme-views",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true},
	})
	x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets?view=internal", token: acmeTok}).want(403, "credential_not_accepted")
	x.do(call{method: http.MethodGet, path: "/zones/example.com/rrsets/_acme-challenge/TXT?view=internal", token: acmeTok}).want(403, "credential_not_accepted")
	x.do(call{method: http.MethodPut, path: "/zones/example.com/rrsets/_acme-challenge/TXT?view=internal", token: acmeTok,
		header: http.Header{"If-None-Match": {"*"}}, body: map[string]any{"records": []string{"tok"}}}).want(403, "credential_not_accepted")
	x.do(call{method: http.MethodDelete, path: "/zones/example.com/rrsets/_acme-challenge/TXT?view=internal", token: acmeTok,
		ifMatch: ver1}).want(403, "credential_not_accepted")
	x.do(call{method: http.MethodPost, path: "/zones/example.com/batches?view=internal", token: acmeTok,
		body: map[string]any{"changes": []any{map[string]any{"op": "put", "name": "_acme-challenge", "type": "TXT", "records": []string{"tok"}, "version": nil}}}}).want(403, "credential_not_accepted")

	// Concurrent view deletion during PUT/batch returns 404 not_found.
	vDel := x.addView("example.com", "ephemeral", 30, []string{"192.0.2.0/24"}, nil)
	x.store.onCommit = func() {
		must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(
			store.EditItem{Key: store.ZoneViewKey(mustName("example.com"), "ephemeral"), Base: vDel},
		)))
	}
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/rrsets/www/A?view=ephemeral",
		session: editor,
		ifMatch: ver1,
		body:    map[string]any{"records": []string{"192.0.2.99"}},
	}).want(404, "not_found")
}

func TestStatusGeoIPAndUnavailableWarning(t *testing.T) {
	t.Parallel()
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("editor", false, false)
	viewer := x.signedIn("viewer", false, false)
	x.addZone("example.com")
	caps := auth.DefaultZoneCapabilities(auth.Editor)
	caps.ManageViews = true
	x.permitScoped("editor", "example.com", auth.PermissionInput{Role: auth.Editor, Capabilities: &caps})
	x.permit("viewer", "example.com", auth.Viewer)

	hasGeoWarning := func(ans *answer) (bool, string) {
		for _, raw := range arrayOf(ans.body["warnings"]) {
			w := objectOf(raw)
			if w["code"] == "geoip_unavailable" {
				d, _ := w["detail"].(string)
				return true, d
			}
		}
		return false, ""
	}

	// 1. Default: GeoIP provider is nil, no country views -> configured=false, loaded=false, updated_at=null, no warning.
	s1 := x.do(call{method: http.MethodGet, path: "/status", session: admin}).want(200, "")
	g1 := objectOf(s1.body["geoip"])
	if g1["configured"] != false || g1["loaded"] != false || g1["updated_at"] != nil {
		t.Fatalf("status.geoip = %v, want {false, false, null}", g1)
	}
	if has, _ := hasGeoWarning(s1); has {
		t.Fatal("geoip_unavailable should not be emitted when no country views exist")
	}

	// 2. Network-only view still does not emit geoip_unavailable.
	x.addView("example.com", "net-only", 10, []string{"192.0.2.0/24"}, nil)
	s2 := x.do(call{method: http.MethodGet, path: "/status", session: admin}).want(200, "")
	if has, _ := hasGeoWarning(s2); has {
		t.Fatal("geoip_unavailable should not be emitted for network-only views")
	}

	// 3. Adding a country view with no GeoIP database loaded emits geoip_unavailable to administrators only.
	brVer := x.addView("example.com", "br-view", 20, nil, []string{"BR"})
	s3 := x.do(call{method: http.MethodGet, path: "/status", session: admin}).want(200, "")
	if has, _ := hasGeoWarning(s3); !has {
		t.Fatalf("expected geoip_unavailable warning for admin, got %v", s3.body["warnings"])
	}
	for _, nonAdmin := range []struct {
		name string
		sess string
	}{{"editor", editor}, {"viewer", viewer}} {
		sNon := x.do(call{method: http.MethodGet, path: "/status", session: nonAdmin.sess}).want(200, "")
		if len(arrayOf(sNon.body["warnings"])) != 0 || sNon.body["missing_secrets"] != 0.0 {
			t.Fatalf("%s must receive empty warnings and missing_secrets=0, got %s", nonAdmin.name, string(sNon.raw))
		}
	}

	// 4. Configured GeoIP provider failing to load -> configured=true, loaded=false;
	// administrator receives geoip_unavailable WITHOUT leaking filesystem paths, while viewer/editor do not receive it.
	const dbPath = "/etc/udns/private-geoip.mmdb"
	prov := &staticGeoIP{status: geoip.Status{
		Configured: true,
		Loaded:     false,
		Err:        errors.New("stat " + dbPath + ": no such file or directory"),
	}}
	x.GeoIP = prov
	s4 := x.do(call{method: http.MethodGet, path: "/status", session: admin}).want(200, "")
	g4 := objectOf(s4.body["geoip"])
	if g4["configured"] != true || g4["loaded"] != false || g4["updated_at"] != nil {
		t.Fatalf("status.geoip = %v, want {true, false, null}", g4)
	}
	has, detail := hasGeoWarning(s4)
	if !has || detail == "" {
		t.Fatalf("expected geoip_unavailable with safe detail for admin, got has=%v detail=%q", has, detail)
	}
	if strings.Contains(detail, dbPath) || strings.Contains(detail, ".mmdb") {
		t.Fatalf("geoip_unavailable detail leaked server file path: %q", detail)
	}
	for _, nonAdmin := range []struct {
		name string
		sess string
	}{{"editor", editor}, {"viewer", viewer}} {
		sNon := x.do(call{method: http.MethodGet, path: "/status", session: nonAdmin.sess}).want(200, "")
		if len(arrayOf(sNon.body["warnings"])) != 0 || sNon.body["missing_secrets"] != 0.0 {
			t.Fatalf("%s must receive empty warnings and missing_secrets=0, got %s", nonAdmin.name, string(sNon.raw))
		}
		if strings.Contains(string(sNon.raw), dbPath) || strings.Contains(string(sNon.raw), ".mmdb") {
			t.Fatalf("%s /status response leaked GeoIP path: %s", nonAdmin.name, string(sNon.raw))
		}
	}

	// 5. Loaded GeoIP database -> configured=true, loaded=true, updated_at set, warning cleared.
	updated := time.Date(2026, 5, 10, 12, 30, 0, 0, time.UTC)
	prov.set(geoip.Status{Configured: true, Loaded: true, UpdatedAt: updated})
	s5 := x.do(call{method: http.MethodGet, path: "/status", session: admin}).want(200, "")
	g5 := objectOf(s5.body["geoip"])
	if g5["configured"] != true || g5["loaded"] != true || g5["updated_at"] != "2026-05-10T12:30:00Z" {
		t.Fatalf("status.geoip = %v, want loaded with updated_at", g5)
	}
	if has, _ := hasGeoWarning(s5); has {
		t.Fatal("geoip_unavailable must clear when GeoIP database is loaded")
	}

	// 6. Unloaded again and country view removed -> warning clears.
	prov.set(geoip.Status{Configured: false, Loaded: false})
	x.do(call{method: http.MethodDelete, path: "/zones/example.com/views/br-view", session: admin, ifMatch: brVer.String()}).want(204, "")
	s6 := x.do(call{method: http.MethodGet, path: "/status", session: admin}).want(200, "")
	if has, _ := hasGeoWarning(s6); has {
		t.Fatal("geoip_unavailable must clear when no country views remain")
	}
}

func TestViews4In6PrefixNormalization(t *testing.T) {
	t.Parallel()
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("example.com")

	// POST with IPv4-mapped IPv6 CIDRs (96 <= N <= 128 normalized to IPv4 and deduplicated; N < 96 kept as IPv6).
	created := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/example.com/views",
		session: admin,
		body: map[string]any{
			"name":     "v4in6",
			"priority": 10,
			"networks": []string{
				"::ffff:198.51.100.42/120",
				"198.51.100.9/24",
				"::ffff:0.0.0.0/96",
				"::ffff:0.0.0.0/95",
			},
		},
	}).want(201, "")
	wantCreated := []any{"0.0.0.0/0", "198.51.100.0/24", "::fffe:0:0/95"}
	if !slices.Equal(arrayOf(created.body["networks"]), wantCreated) {
		t.Fatalf("POST networks = %v, want %v", created.body["networks"], wantCreated)
	}

	got := x.do(call{method: http.MethodGet, path: "/zones/example.com/views/v4in6", session: admin}).want(200, "")
	if !slices.Equal(arrayOf(got.body["networks"]), wantCreated) {
		t.Fatalf("GET networks = %v, want %v", got.body["networks"], wantCreated)
	}

	// PUT replacing with a single ::ffff:203.0.113.5/120 normalizes to 203.0.113.0/24 and matches real IPv4 clients.
	updated := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/example.com/views/v4in6",
		session: admin,
		ifMatch: created.text("version"),
		body: map[string]any{
			"priority": 10,
			"networks": []string{"::ffff:203.0.113.5/120"},
		},
	}).want(200, "")
	if !slices.Equal(arrayOf(updated.body["networks"]), []any{"203.0.113.0/24"}) {
		t.Fatalf("PUT networks = %v, want [203.0.113.0/24]", updated.body["networks"])
	}

	rules := x.store.ServedSnapshot().Views(mustName("example.com"))
	if len(rules) != 1 || !rules[0].Match(netip.MustParseAddr("203.0.113.99"), "") {
		t.Fatalf("compiled view rule did not match IPv4 client 203.0.113.99: %+v", rules)
	}
	if rules[0].Match(netip.MustParseAddr("198.51.100.1"), "") {
		t.Fatal("compiled view rule unexpectedly matched 198.51.100.1")
	}
}

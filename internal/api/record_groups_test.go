package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestRecordGroupsCRUDAndInUse(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("alpha.example", "beta.example")

	// Empty list initially.
	list := x.do(call{method: http.MethodGet, path: "/record-groups", session: admin}).want(200, "")
	if len(list.items()) != 0 {
		t.Fatalf("expected empty list, got %d", len(list.items()))
	}

	// Create three groups for search and pagination.
	created := x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups",
		session: admin,
		body: map[string]any{
			"name":          "shared-web",
			"description":   "Web frontends",
			"disabled":      false,
			"allow_apex_ns": false,
		},
	}).want(201, "")
	etag := strings.Trim(created.header.Get("ETag"), `"`)
	if etag == "" || etag != created.text("version") {
		t.Fatalf("ETag %q != version %q", etag, created.text("version"))
	}
	if created.text("name") != "shared-web" || created.text("description") != "Web frontends" {
		t.Fatalf("unexpected created group: %s", created.raw)
	}

	// Duplicate name -> 409 name_in_use.
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups",
		session: admin,
		body:    map[string]any{"name": "shared-web"},
	}).want(409, "name_in_use")

	// Invalid name / description control char -> 422 invalid_request.
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups",
		session: admin,
		body:    map[string]any{"name": "BAD_NAME"},
	}).want(422, "invalid_request")
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups",
		session: admin,
		body:    map[string]any{"name": "valid-ctrl", "description": "bad\nline"},
	}).want(422, "invalid_request")

	x.addGroup("mail-defaults")
	x.addGroup("z-edge")

	// Search filter.
	found := x.do(call{method: http.MethodGet, path: "/record-groups?search=mail", session: admin}).want(200, "")
	if len(found.items()) != 1 || found.items()[0]["name"] != "mail-defaults" {
		t.Fatalf("unexpected search results: %s", found.raw)
	}

	// Pagination across 3 groups with limit=2.
	p1 := x.do(call{method: http.MethodGet, path: "/record-groups?limit=2", session: admin}).want(200, "")
	if len(p1.items()) != 2 || p1.text("next_cursor") == "" {
		t.Fatalf("expected 2 items and cursor, got: %s", p1.raw)
	}
	p2 := x.do(call{method: http.MethodGet, path: "/record-groups?limit=2" + p1.after(""), session: admin}).want(200, "")
	if len(p2.items()) != 1 || p2.text("next_cursor") != "" {
		t.Fatalf("expected 1 final item, got: %s", p2.raw)
	}

	// GET single group + 404 on unknown / invalid name.
	got := x.do(call{method: http.MethodGet, path: "/record-groups/shared-web", session: admin}).want(200, "")
	if got.text("version") != etag {
		t.Fatalf("version mismatch: %s vs %s", got.text("version"), etag)
	}
	x.do(call{method: http.MethodGet, path: "/record-groups/does-not-exist", session: admin}).want(404, "not_found")
	x.do(call{method: http.MethodGet, path: "/record-groups/INVALID!", session: admin}).want(404, "not_found")

	// Update group with If-Match.
	updated := x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/shared-web",
		session: admin,
		ifMatch: etag,
		body: map[string]any{
			"description":   "Updated web",
			"disabled":      true,
			"allow_apex_ns": true,
		},
	}).want(200, "")
	newVer := updated.text("version")
	if newVer == etag || updated.text("description") != "Updated web" || updated.body["disabled"] != true || updated.body["allow_apex_ns"] != true {
		t.Fatalf("unexpected update result: %s", updated.raw)
	}

	// Stale If-Match -> 412 version_conflict with current object.
	conflictAns := x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/shared-web",
		session: admin,
		ifMatch: etag,
		body:    map[string]any{"disabled": false},
	}).want(412, "version_conflict")
	if cur := objectOf(conflictAns.body["current"]); cur["version"] != newVer {
		t.Fatalf("expected current version %s, got %s", newVer, conflictAns.raw)
	}

	// Re-enable and attach to alpha.example so DELETE without force fails with 409 group_in_use.
	reEnabled := x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/shared-web",
		session: admin,
		ifMatch: newVer,
		body:    map[string]any{"disabled": false},
	}).want(200, "")
	curVer := reEnabled.text("version")
	x.attachGroup("shared-web", "alpha.example", "")

	inUse := x.do(call{
		method:  http.MethodDelete,
		path:    "/record-groups/shared-web",
		session: admin,
		ifMatch: curVer,
	}).want(409, "group_in_use")
	if zc, _ := inUse.body["zone_count"].(float64); int(zc) != 1 {
		t.Fatalf("expected zone_count 1, got %s", inUse.raw)
	}
	zones := arrayOf(inUse.body["zones"])
	if len(zones) != 1 || objectOf(zones[0])["zone"] != "alpha.example" {
		t.Fatalf("unexpected zones in group_in_use: %s", inUse.raw)
	}

	// DELETE with force=true detaches from alpha.example and deletes group.
	x.do(call{
		method:  http.MethodDelete,
		path:    "/record-groups/shared-web?force=true",
		session: admin,
		ifMatch: curVer,
	}).want(204, "")
	x.do(call{method: http.MethodGet, path: "/record-groups/shared-web", session: admin}).want(404, "not_found")
	if len(x.zone("alpha.example").RecordGroups) != 0 {
		t.Fatalf("expected alpha.example record_groups cleared after force delete, got %v", x.zone("alpha.example").RecordGroups)
	}
}

func TestRecordGroupRRsetsBatchAndValidation(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("site1.example", "site2.example")
	x.addGroup("web")
	x.attachGroup("web", "site1.example", "")
	x.attachGroup("web", "site2.example", "")

	// Apex NS forbidden when allow_apex_ns=false -> 422 group_apex_ns_forbidden.
	x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/web/rrsets/@/NS",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{"ns1.example.net."}},
	}).want(422, "group_apex_ns_forbidden")

	// Merge on singleton CNAME -> 422 group_merge_singleton.
	x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/web/rrsets/alias/CNAME",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{"www.{{zone_fqdn}}"}, "merge": true},
	}).want(422, "group_merge_singleton")

	// SOA forbidden in group -> 422 invalid_request.
	x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/web/rrsets/@/SOA",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{"ns1.example.net. admin.example.net. 1 3600 600 86400 300"}},
	}).want(422, "invalid_request")

	// Create RRset with metadata, placeholders, weights, comment, expires_at.
	putAns := x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/web/rrsets/www/A",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body: map[string]any{
			"ttl":        600,
			"records":    []string{"192.0.2.10", "192.0.2.20"},
			"merge":      true,
			"comment":    "edge pool",
			"weights":    []int{3, 1},
			"expires_at": "2030-01-01T00:00:00Z",
		},
	}).want(200, "")
	if ic, _ := putAns.body["impacted_zones_count"].(float64); int(ic) != 2 {
		t.Fatalf("expected 2 impacted zones, got %s", putAns.raw)
	}
	if len(arrayOf(putAns.body["impacted_zones"])) != 2 {
		t.Fatalf("expected 2 visible impacted zones, got %s", putAns.raw)
	}

	// Put TXT with {{zone}} placeholder and unquoted space warning.
	txtPut := x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/web/rrsets/@/TXT",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{"v=spf1 include:_spf.{{zone}} ~all"}},
	}).want(200, "")
	if len(arrayOf(txtPut.body["warnings"])) == 0 {
		t.Fatalf("expected unquoted TXT warning, got %s", txtPut.raw)
	}

	// List group RRsets with search and type filters.
	allSets := x.do(call{method: http.MethodGet, path: "/record-groups/web/rrsets", session: admin}).want(200, "")
	if len(allSets.items()) != 2 {
		t.Fatalf("expected 2 rrsets, got %s", allSets.raw)
	}
	onlyA := x.do(call{method: http.MethodGet, path: "/record-groups/web/rrsets?type=A&search=www", session: admin}).want(200, "")
	if len(onlyA.items()) != 1 || onlyA.items()[0]["name"] != "www" || onlyA.items()[0]["merge"] != true {
		t.Fatalf("unexpected filtered rrsets: %s", onlyA.raw)
	}
	wwwVer, _ := onlyA.items()[0]["version"].(string)

	// Stale PUT -> 412 version_conflict.
	x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/web/rrsets/www/A",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"records": []string{"192.0.2.30"}},
	}).want(412, "version_conflict")

	// Dry-run batch previews changes without committing.
	dry := x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/web/batches?dry_run=true",
		session: admin,
		body: map[string]any{
			"changes": []any{
				map[string]any{"op": "put", "name": "api", "type": "A", "ttl": 300, "records": []string{"192.0.2.50"}, "version": nil},
				map[string]any{"op": "delete", "name": "www", "type": "A", "version": wwwVer},
			},
		},
	}).want(200, "")
	if dry.body["batch"] != nil {
		t.Fatalf("expected null batch on dry_run, got %s", dry.raw)
	}
	if len(arrayOf(dry.body["changes"])) != 2 {
		t.Fatalf("expected 2 preview changes, got %s", dry.raw)
	}
	// Verify nothing committed.
	afterDry := x.do(call{method: http.MethodGet, path: "/record-groups/web/rrsets?search=api", session: admin}).want(200, "")
	if len(afterDry.items()) != 0 {
		t.Fatalf("dry_run committed unexpectedly: %s", afterDry.raw)
	}

	// Real batch commit.
	committed := x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/web/batches",
		session: admin,
		body: map[string]any{
			"changes": []any{
				map[string]any{"op": "put", "name": "api", "type": "A", "ttl": 300, "records": []string{"192.0.2.50"}, "version": nil},
				map[string]any{"op": "delete", "name": "www", "type": "A", "version": wwwVer},
			},
		},
	}).want(200, "")
	if committed.text("batch") == "" {
		t.Fatalf("expected batch id, got %s", committed.raw)
	}

	// Batch conflict with stale version -> 412 with conflicts array.
	conf := x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/web/batches",
		session: admin,
		body: map[string]any{
			"changes": []any{
				map[string]any{"op": "put", "name": "api", "type": "A", "ttl": 300, "records": []string{"192.0.2.51"}, "version": nil},
			},
		},
	}).want(412, "version_conflict")
	if len(arrayOf(conf.body["conflicts"])) != 1 {
		t.Fatalf("expected 1 conflict entry, got %s", conf.raw)
	}

	// Single DELETE of api/A.
	apiSets := x.do(call{method: http.MethodGet, path: "/record-groups/web/rrsets?search=api", session: admin}).want(200, "")
	apiVer, _ := apiSets.items()[0]["version"].(string)
	x.do(call{
		method:  http.MethodDelete,
		path:    "/record-groups/web/rrsets/api/A",
		session: admin,
		ifMatch: apiVer,
	}).want(204, "")
	// Deleting again with stale version -> 404 not_found (already absent).
	x.do(call{
		method:  http.MethodDelete,
		path:    "/record-groups/web/rrsets/api/A",
		session: admin,
		ifMatch: apiVer,
	}).want(404, "not_found")

	// Enable allow_apex_ns and verify @ NS is now accepted.
	gVer := x.groupInfo("web").Version.String()
	x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/web",
		session: admin,
		ifMatch: gVer,
		body:    map[string]any{"allow_apex_ns": true},
	}).want(200, "")
	x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/web/rrsets/@/NS",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{"ns1.example.net.", "ns2.example.net."}},
	}).want(200, "")
}

func TestRecordGroupsCrossTenantIsolationAndAttachDetach(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("editor", false, false)
	viewer := x.signedIn("viewer", false, false)
	noZones := x.signedIn("nozones", false, false)

	x.addZone("visible.example", "readonly.example", "secret.example")
	x.addView("visible.example", "internal", 10, []string{"10.0.0.0/8"}, nil)

	x.permit("editor", "visible.example", auth.Editor)
	x.permit("editor", "readonly.example", auth.Viewer)
	x.permit("viewer", "visible.example", auth.Viewer)

	x.addGroup("shared")
	x.putGroupRRset("shared", "app", "A", "192.0.2.99")
	x.putGroupRRset("shared", "@", "TXT", `"domain={{zone}}"`)
	x.attachGroup("shared", "visible.example", "")
	x.attachGroup("shared", "secret.example", "")

	// Under F19 (specs/022 §1.C), accounts without explicit KindGroupPermission see zero groups
	// in GET /record-groups and receive 404 not_found (anti-oracle) on group item routes.
	noList := x.do(call{method: http.MethodGet, path: "/record-groups", session: noZones}).want(200, "")
	if len(noList.items()) != 0 {
		t.Fatalf("noZones should see 0 record groups, got %s", noList.raw)
	}
	for _, path := range []string{
		"/record-groups/shared",
		"/record-groups/shared/rrsets",
		"/record-groups/shared/zones",
		"/record-groups/shared/history",
	} {
		x.do(call{method: http.MethodGet, path: path, session: noZones}).want(404, "not_found")
		// Even a zone viewer without explicit KindGroupPermission gets 404 (no implicit group access!).
		x.do(call{method: http.MethodGet, path: path, session: viewer}).want(404, "not_found")
	}
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/shared/attach",
		session: noZones,
		body:    map[string]any{"targets": []any{map[string]any{"zone": "visible.example"}}},
	}).want(404, "not_found")

	// Grant explicit F19 GroupViewer permissions on "shared" to editor and viewer.
	x.permitGroup("editor", "shared", auth.GroupViewer)
	x.permitGroup("viewer", "shared", auth.GroupViewer)

	// Granular rules token is refused on record-group routes and on include_inherited=true.
	_, rulesTok := x.addToken(admin, auth.NewToken{
		Name: "rules-tok",
		Scope: auth.Scope{
			Role:  auth.Editor,
			Zones: []dns.Name{mustName("visible.example")},
			Rules: []auth.Rule{{Pattern: "*.visible.example", Types: []dns.Type{dns.TypeA}}},
		},
	})
	x.do(call{method: http.MethodGet, path: "/record-groups", token: rulesTok}).want(403, "forbidden")
	x.do(call{method: http.MethodGet, path: "/zones/visible.example/rrsets?include_inherited=true", token: rulesTok}).want(403, "forbidden")

	// ACME-only token is refused on include_inherited=true.
	_, acmeTok := x.addToken(admin, auth.NewToken{
		Name: "acme-tok",
		Scope: auth.Scope{
			Role:     auth.Editor,
			AllZones: true,
			ACMEOnly: true,
		},
	})
	x.do(call{method: http.MethodGet, path: "/zones/visible.example/rrsets?include_inherited=true", token: acmeTok}).want(403, "credential_not_accepted")

	// Viewer sees ONLY visible.example in GET /record-groups/shared/zones (zero cross-tenant leak!).
	vZones := x.do(call{method: http.MethodGet, path: "/record-groups/shared/zones", session: viewer}).want(200, "")
	if len(vZones.items()) != 1 || vZones.items()[0]["zone"] != "visible.example" {
		t.Fatalf("cross-tenant leak or missing visible zone: %s", vZones.raw)
	}
	if strings.Contains(string(vZones.raw), "secret.example") {
		t.Fatalf("secret.example leaked to viewer: %s", vZones.raw)
	}

	// Admin sees both linked zones in GET /record-groups/shared/zones.
	aZones := x.do(call{method: http.MethodGet, path: "/record-groups/shared/zones", session: admin}).want(200, "")
	if len(aZones.items()) != 2 {
		t.Fatalf("expected 2 zones for admin, got %s", aZones.raw)
	}

	// Editor attach/detach checks:
	// 0. Without group permission on "extra" -> 404 not_found (anti-oracle).
	x.addGroup("extra")
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/extra/attach",
		session: editor,
		body:    map[string]any{"targets": []any{map[string]any{"zone": "visible.example"}}},
	}).want(404, "not_found")
	x.permitGroup("editor", "extra", auth.GroupViewer)
	// 1. Invisible zone -> 404 not_found (anti-oracle).
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/extra/attach",
		session: editor,
		body:    map[string]any{"targets": []any{map[string]any{"zone": "secret.example"}}},
	}).want(404, "not_found")
	// 2. Read-only (viewer) zone -> 403 forbidden.
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/extra/attach",
		session: editor,
		body:    map[string]any{"targets": []any{map[string]any{"zone": "readonly.example"}}},
	}).want(403, "forbidden")
	// 3. Editable zone + named view + position=0 -> 200 OK.
	att := x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/extra/attach",
		session: editor,
		body: map[string]any{
			"position": 0,
			"targets": []any{
				map[string]any{"zone": "visible.example"},
				map[string]any{"zone": "visible.example", "view": "internal"},
			},
		},
	}).want(200, "")
	targets := arrayOf(att.body["targets"])
	if len(targets) != 2 {
		t.Fatalf("expected 2 target outcomes, got %s", att.raw)
	}
	if gotGroups := arrayOf(objectOf(targets[0])["record_groups"]); len(gotGroups) != 2 || gotGroups[0] != "extra" || gotGroups[1] != "shared" {
		t.Fatalf("expected [extra, shared] after position=0 attach, got %s", att.raw)
	}
	// Duplicate attach -> 409 duplicate_record_group.
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/extra/attach",
		session: editor,
		body:    map[string]any{"targets": []any{map[string]any{"zone": "visible.example"}}},
	}).want(409, "duplicate_record_group")

	// Secondary zone -> 409 zone_read_only.
	sec := mustName("sec.example")
	zd := store.ZoneData{Kind: store.ZoneKindSecondary, Transfer: &store.ZoneTransferConfig{
		Primaries: []store.PrimaryEndpoint{{Address: "192.0.2.10", Port: 53, Transport: "tcp"}},
	}}
	must[store.Result](t)(x.store.Store.Commit(t.Context(), store.Edit{
		Author: "test", Source: store.SourceCLI,
		Items: []store.EditItem{{Key: store.ZoneKey(sec), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
	}))
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/extra/attach",
		session: admin,
		body:    map[string]any{"targets": []any{map[string]any{"zone": "sec.example"}}},
	}).want(409, "zone_read_only")

	// Detach shared from visible.example with materialize=true copies app/A and expanded @/TXT into zone's own RRsets.
	det := x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/shared/detach",
		session: editor,
		body: map[string]any{
			"materialize": true,
			"targets":     []any{map[string]any{"zone": "visible.example"}},
		},
	}).want(200, "")
	if det.body["materialized"] != true {
		t.Fatalf("expected materialized=true, got %s", det.raw)
	}
	// Own RRsets on visible.example (include_inherited=false) now include app/A and expanded @/TXT.
	own := x.do(call{method: http.MethodGet, path: "/zones/visible.example/rrsets", session: editor}).want(200, "")
	foundApp, foundTXT := false, false
	for _, it := range own.items() {
		if it["name"] == "app" && it["type"] == "A" {
			foundApp = true
		}
		if it["name"] == "@" && it["type"] == "TXT" {
			recs := arrayOf(it["records"])
			if len(recs) == 1 && recs[0] == `"domain=visible.example"` {
				foundTXT = true
			}
		}
	}
	if !foundApp || !foundTXT {
		t.Fatalf("expected materialized app/A and expanded @/TXT, got %s", own.raw)
	}
}

func TestZoneViewOptionsEffectiveRRsetsAndOverrideGroups(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("shop.example")
	x.addGroup("g1")
	x.addGroup("g2")

	// g1 has www/A (merge=true), mail/A (merge=false), @/TXT with {{zone}}.
	x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/g1/rrsets/www/A",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{"192.0.2.1"}, "merge": true},
	}).want(200, "")
	x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/g1/rrsets/mail/A",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{"192.0.2.50"}},
	}).want(200, "")
	x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/g1/rrsets/@/TXT",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{`"zone={{zone}}"`}},
	}).want(200, "")
	// g2 has www/A (merge=true) with another IP.
	x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/g2/rrsets/www/A",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{"192.0.2.2"}, "merge": true},
	}).want(200, "")

	// Set record_groups via PUT /zones/shop.example/options.
	zVer := x.zone("shop.example").Version.String()
	// Duplicate group -> 409 duplicate_record_group.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/shop.example/options",
		session: admin,
		ifMatch: zVer,
		body:    map[string]any{"record_groups": []string{"g1", "g1"}},
	}).want(409, "duplicate_record_group")
	// More than 32 groups -> 422 too_many_record_groups.
	tooMany := make([]string, 33)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("grp-%02d", i)
	}
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/shop.example/options",
		session: admin,
		ifMatch: zVer,
		body:    map[string]any{"record_groups": tooMany},
	}).want(422, "too_many_record_groups")
	// Nonexistent group -> 404 not_found.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/shop.example/options",
		session: admin,
		ifMatch: zVer,
		body:    map[string]any{"record_groups": []string{"nonexistent"}},
	}).want(404, "not_found")

	// Valid options update attaches [g1, g2].
	optAns := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/shop.example/options",
		session: admin,
		ifMatch: zVer,
		body:    map[string]any{"record_groups": []string{"g1", "g2"}},
	}).want(200, "")
	if rg := arrayOf(optAns.body["record_groups"]); len(rg) != 2 || rg[0] != "g1" || rg[1] != "g2" {
		t.Fatalf("unexpected record_groups on zone options response: %s", optAns.raw)
	}

	// GET /zones/shop.example exposes record_groups.
	zGet := x.do(call{method: http.MethodGet, path: "/zones/shop.example", session: admin}).want(200, "")
	if rg := arrayOf(zGet.body["record_groups"]); len(rg) != 2 || rg[0] != "g1" || rg[1] != "g2" {
		t.Fatalf("unexpected record_groups on GET zone: %s", zGet.raw)
	}

	// Add own www/A without override_groups (merges with g1+g2) and own mail/A with override_groups=true.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/shop.example/rrsets/www/A",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{"192.0.2.3"}},
	}).want(200, "")
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/shop.example/rrsets/mail/A",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{"192.0.2.99"}, "override_groups": true},
	}).want(200, "")
	mailGet := x.do(call{
		method:  http.MethodGet,
		path:    "/zones/shop.example/rrsets/mail/A",
		session: admin,
	}).want(200, "")
	if mailGet.body["override_groups"] != true {
		t.Fatalf("expected override_groups=true on GET rrset response, got %s", mailGet.raw)
	}

	// Default GET /zones/shop.example/rrsets (include_inherited=false) omits inherited @/TXT.
	ownOnly := x.do(call{method: http.MethodGet, path: "/zones/shop.example/rrsets", session: admin}).want(200, "")
	for _, it := range ownOnly.items() {
		if it["name"] == "@" && it["type"] == "TXT" {
			t.Fatalf("expected inherited @/TXT omitted when include_inherited is false: %s", ownOnly.raw)
		}
	}

	// GET /zones/shop.example/rrsets?include_inherited=true returns merged www/A, own mail/A, inherited @/TXT.
	eff := x.do(call{method: http.MethodGet, path: "/zones/shop.example/rrsets?include_inherited=true", session: admin}).want(200, "")
	var sawMergedWWW, sawOwnMail, sawInheritedTXT bool
	for _, it := range eff.items() {
		switch {
		case it["name"] == "www" && it["type"] == "A":
			if it["origin"] == "direct" && it["merge"] == true && len(arrayOf(it["records"])) == 3 && len(arrayOf(it["merged_from"])) == 2 {
				sawMergedWWW = true
			}
		case it["name"] == "mail" && it["type"] == "A" && it["origin"] == "direct":
			if it["override_groups"] == true {
				sawOwnMail = true
			}
		case it["name"] == "@" && it["type"] == "TXT":
			if it["origin"] == "group" && it["source_group"] == "g1" {
				sawInheritedTXT = true
			}
		}
	}
	if !sawMergedWWW || !sawOwnMail || !sawInheritedTXT {
		t.Fatalf("unexpected effective rrsets (merged=%t mail=%t txt=%t): %s", sawMergedWWW, sawOwnMail, sawInheritedTXT, eff.raw)
	}

	// Named view with record_groups and PUT preserving record_groups when omitted.
	vCreate := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/shop.example/views",
		session: admin,
		body: map[string]any{
			"name":          "eu",
			"priority":      10,
			"networks":      []string{"198.51.100.0/24"},
			"record_groups": []string{"g2"},
		},
	}).want(201, "")
	if rg := arrayOf(vCreate.body["record_groups"]); len(rg) != 1 || rg[0] != "g2" {
		t.Fatalf("expected [g2] on created view, got %s", vCreate.raw)
	}
	vVer := vCreate.text("version")
	vPut := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/shop.example/views/eu",
		session: admin,
		ifMatch: vVer,
		body: map[string]any{
			"priority": 20,
			"networks": []string{"198.51.100.0/24"},
		},
	}).want(200, "")
	if rg := arrayOf(vPut.body["record_groups"]); len(rg) != 1 || rg[0] != "g2" {
		t.Fatalf("expected PUT view without record_groups to preserve [g2], got %s", vPut.raw)
	}

	// Batch with override_groups on named view.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/shop.example/batches?view=eu",
		session: admin,
		body: map[string]any{
			"changes": []any{
				map[string]any{
					"op":              "put",
					"name":            "www",
					"type":            "A",
					"ttl":             300,
					"records":         []string{"198.51.100.9"},
					"override_groups": true,
					"version":         nil,
				},
			},
		},
	}).want(200, "")
	euEff := x.do(call{method: http.MethodGet, path: "/zones/shop.example/rrsets?view=eu&include_inherited=true", session: admin}).want(200, "")
	sawEUWWW := false
	for _, it := range euEff.items() {
		if it["name"] == "www" && it["type"] == "A" && it["origin"] == "direct" && it["overridden"] != true {
			sawEUWWW = true
			if len(arrayOf(it["records"])) != 1 || arrayOf(it["records"])[0] != "198.51.100.9" || it["override_groups"] != true {
				t.Fatalf("expected view override_groups=true to prevent merge, got %s", euEff.raw)
			}
		}
	}
	if !sawEUWWW {
		t.Fatalf("expected direct www/A in eu view, got %s", euEff.raw)
	}

	// Group CNAME colliding with zone A generates group_warnings on GET /zones/shop.example.
	x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/g2/rrsets/mail/CNAME",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{"mx.example.net."}},
	}).want(200, "")
	zWarn := x.do(call{method: http.MethodGet, path: "/zones/shop.example", session: admin}).want(200, "")
	if len(arrayOf(zWarn.body["group_warnings"])) == 0 {
		t.Fatalf("expected group_warnings on GET zone for CNAME/A conflict, got %s", zWarn.raw)
	}

	// View validation errors for record_groups.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/shop.example/views",
		session: admin,
		body:    map[string]any{"name": "bad-dup", "priority": 50, "networks": []string{"203.0.113.0/24"}, "record_groups": []string{"g1", "g1"}},
	}).want(409, "duplicate_record_group")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/shop.example/views",
		session: admin,
		body:    map[string]any{"name": "bad-missing", "priority": 50, "networks": []string{"203.0.113.0/24"}, "record_groups": []string{"no-such-group"}},
	}).want(404, "not_found")
}

func TestRecordGroupHistoryRestoreAndAudit(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("hist.example")

	// Create group via HTTP so audit log records record_group.create.
	cr := x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups",
		session: admin,
		body:    map[string]any{"name": "hist-grp", "description": "v1"},
	}).want(201, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/hist-grp/attach",
		session: admin,
		body:    map[string]any{"targets": []any{map[string]any{"zone": "hist.example"}}},
	}).want(200, "")

	b1 := x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/hist-grp/rrsets/www/A",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"ttl": 300, "records": []string{"192.0.2.1"}},
	}).want(200, "")
	v1 := b1.text("batch")

	b2 := x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/hist-grp/rrsets/www/A",
		session: admin,
		ifMatch: v1,
		body:    map[string]any{"ttl": 300, "records": []string{"192.0.2.2"}},
	}).want(200, "")
	v2 := b2.text("batch")

	// History list with pagination & name/type filter.
	h1 := x.do(call{method: http.MethodGet, path: "/record-groups/hist-grp/history?limit=1", session: admin}).want(200, "")
	if len(h1.items()) != 1 || h1.text("next_cursor") == "" {
		t.Fatalf("expected 1 history item + cursor, got %s", h1.raw)
	}
	hFiltered := x.do(call{method: http.MethodGet, path: "/record-groups/hist-grp/history?name=www&type=A", session: admin}).want(200, "")
	if len(hFiltered.items()) != 2 {
		t.Fatalf("expected 2 history items for www/A, got %s", hFiltered.raw)
	}

	// Dry-run restore of batch v2 (reverts www/A back to 192.0.2.1).
	dry := x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/hist-grp/restore?dry_run=true",
		session: admin,
		body:    map[string]any{"scope": "batch", "batch": v2},
	}).want(200, "")
	if ic, _ := dry.body["impacted_zones_count"].(float64); dry.body["batch"] != nil || int(ic) != 1 {
		t.Fatalf("unexpected dry_run restore response: %s", dry.raw)
	}

	// Stale If-Match on real restore -> 412 version_conflict.
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/hist-grp/restore",
		session: admin,
		ifMatch: cr.text("version"),
		body:    map[string]any{"scope": "batch", "batch": v2},
	}).want(412, "version_conflict")

	// Real restore with current content_version v2.
	restored := x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/hist-grp/restore",
		session: admin,
		ifMatch: v2,
		body:    map[string]any{"scope": "batch", "batch": v2},
	}).want(200, "")
	if restored.text("batch") == "" {
		t.Fatalf("expected restore batch id, got %s", restored.raw)
	}
	// Verify www/A is back to 192.0.2.1.
	sets := x.do(call{method: http.MethodGet, path: "/record-groups/hist-grp/rrsets?type=A", session: admin}).want(200, "")
	if recs := arrayOf(sets.items()[0]["records"]); len(recs) != 1 || recs[0] != "192.0.2.1" {
		t.Fatalf("expected restored 192.0.2.1, got %s", sets.raw)
	}

	// Verify audit entries were recorded.
	auditAns := x.do(call{method: http.MethodGet, path: "/audit?limit=50", session: admin}).want(200, "")
	var actions []string
	for _, item := range auditAns.items() {
		if a, ok := item["action"].(string); ok {
			actions = append(actions, a)
		}
	}
	for _, wantAction := range []string{
		"record_group.create",
		"record_group.attach",
		"record_group.rrset.put",
		"record_group.restore",
	} {
		if !slices.Contains(actions, wantAction) {
			t.Errorf("missing audit action %q in %v", wantAction, actions)
		}
	}
}

type manyGroupZonesStore struct {
	Store
	zones []store.GroupZoneRef
}

func (m *manyGroupZonesStore) GroupZones(string) []store.GroupZoneRef { return m.zones }

func TestRecordGroupTruncationAtMaxFindings(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addGroup("big-grp")
	b1 := x.putGroupRRset("big-grp", "www", "A", "192.0.2.1")

	const total = maxFindings + 205
	refs := make([]store.GroupZoneRef, total)
	inUseKeys := make([]store.Key, total)
	impacts := make([]store.GroupZoneImpact, total)
	warns := make([]dns.CompositionWarning, total)
	probs := make([]store.ZoneProblem, total)
	for i := range total {
		zn := mustName(fmt.Sprintf("z%04d.example", i))
		refs[i] = store.GroupZoneRef{Zone: zn, Position: 0}
		inUseKeys[i] = store.ZoneKey(zn)
		impacts[i] = store.GroupZoneImpact{Zone: zn}
		warns[i] = dns.CompositionWarning{
			Code:        dns.WarningCNAMEConflictSuppressed,
			RelOwner:    "www",
			Type:        dns.TypeCNAME,
			SourceGroup: "big-grp",
			Message:     "conflict",
		}
		probs[i] = store.ZoneProblem{
			Problem: dns.Problem{Name: zn, Type: dns.TypeA, Err: dns.ErrCNAMEAlone},
		}
	}
	impacts[0].Warnings = warns
	impacts[0].Problems = probs

	// 1. problemOf truncates group_in_use.zones to maxFindings while preserving TotalZones.
	prob := problemOf(&store.GroupInUseError{Group: "big-grp", TotalZones: total, Zones: inUseKeys}, true)
	if prob.code != "group_in_use" {
		t.Fatalf("code = %q, want group_in_use", prob.code)
	}
	if zc, _ := prob.extra["zone_count"].(int); zc != total {
		t.Fatalf("zone_count = %d, want %d", zc, total)
	}
	if zs, _ := prob.extra["zones"].([]groupZoneRefView); len(zs) != maxFindings {
		t.Fatalf("len(zones) = %d, want %d", len(zs), maxFindings)
	}

	// 2. viewGroupBatchResult truncates impacted_zones, warnings, and problems to maxFindings while preserving ImpactedZonesCount.
	res, err := x.viewGroupBatchResult(nil, "big-grp", store.GroupBatchResult{
		Result:             store.Result{Version: b1},
		ImpactedZonesCount: total,
		ImpactedZones:      impacts,
	}, nil)
	if err != nil {
		t.Fatalf("viewGroupBatchResult: %v", err)
	}
	if res.ImpactedZonesCount != total {
		t.Fatalf("ImpactedZonesCount = %d, want %d", res.ImpactedZonesCount, total)
	}
	if len(res.ImpactedZones) != maxFindings {
		t.Fatalf("len(ImpactedZones) = %d, want %d", len(res.ImpactedZones), maxFindings)
	}
	if len(res.ImpactedZones[0].Warnings) != maxFindings {
		t.Fatalf("len(ImpactedZones[0].Warnings) = %d, want %d", len(res.ImpactedZones[0].Warnings), maxFindings)
	}
	if len(res.ImpactedZones[0].Problems) != maxFindings {
		t.Fatalf("len(ImpactedZones[0].Problems) = %d, want %d", len(res.ImpactedZones[0].Problems), maxFindings)
	}

	// 3. End-to-end HTTP restore?dry_run=true with >1000 visible linked zones passes OpenAPI contract validation (maxItems: 1000).
	x.Store = &manyGroupZonesStore{Store: x.Store, zones: refs}
	dry := x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/big-grp/restore?dry_run=true",
		session: admin,
		body:    map[string]any{"scope": "batch", "batch": b1.String()},
	}).want(200, "")
	if ic, _ := dry.body["impacted_zones_count"].(float64); int(ic) != total {
		t.Fatalf("restore impacted_zones_count = %v, want %d", dry.body["impacted_zones_count"], total)
	}
	if gotImpacts := arrayOf(dry.body["impacted_zones"]); len(gotImpacts) != maxFindings {
		t.Fatalf("restore len(impacted_zones) = %d, want %d", len(gotImpacts), maxFindings)
	}
}

func TestRecordGroupAtomicityAndMissingIfMatch(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("editor", false, false)

	x.addZone("visible.example", "readonly.example", "secret.example")
	x.permit("editor", "visible.example", auth.Editor)
	x.permit("editor", "readonly.example", auth.Viewer)
	x.addGroup("atomic-grp")
	x.permitGroup("editor", "atomic-grp", auth.GroupViewer)

	// Missing If-Match -> 428 version_required on PUT and DELETE /record-groups/{group}.
	x.do(call{
		method:  http.MethodPut,
		path:    "/record-groups/atomic-grp",
		session: admin,
		body:    map[string]any{"description": "missing etag"},
	}).want(428, "version_required")
	x.do(call{
		method:  http.MethodDelete,
		path:    "/record-groups/atomic-grp",
		session: admin,
	}).want(428, "version_required")

	// Multi-target attach atomicity: [visible, secret] -> 404 and visible.example stays unattached.
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/atomic-grp/attach",
		session: editor,
		body: map[string]any{
			"targets": []any{
				map[string]any{"zone": "visible.example"},
				map[string]any{"zone": "secret.example"},
			},
		},
	}).want(404, "not_found")
	if len(x.zone("visible.example").RecordGroups) != 0 {
		t.Fatalf("partial attach leaked to visible.example: %v", x.zone("visible.example").RecordGroups)
	}

	// Multi-target attach atomicity: [visible, readonly] -> 403 and visible.example stays unattached.
	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/atomic-grp/attach",
		session: editor,
		body: map[string]any{
			"targets": []any{
				map[string]any{"zone": "visible.example"},
				map[string]any{"zone": "readonly.example"},
			},
		},
	}).want(403, "forbidden")
	if len(x.zone("visible.example").RecordGroups) != 0 {
		t.Fatalf("partial attach leaked to visible.example: %v", x.zone("visible.example").RecordGroups)
	}

	// Attach atomic-grp to all three zones as admin, then verify multi-target detach atomicity.
	x.attachGroup("atomic-grp", "visible.example", "")
	x.attachGroup("atomic-grp", "readonly.example", "")
	x.attachGroup("atomic-grp", "secret.example", "")

	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/atomic-grp/detach",
		session: editor,
		body: map[string]any{
			"targets": []any{
				map[string]any{"zone": "visible.example"},
				map[string]any{"zone": "secret.example"},
			},
		},
	}).want(404, "not_found")
	if !slices.Contains(x.zone("visible.example").RecordGroups, "atomic-grp") {
		t.Fatalf("partial detach modified visible.example: %v", x.zone("visible.example").RecordGroups)
	}

	x.do(call{
		method:  http.MethodPost,
		path:    "/record-groups/atomic-grp/detach",
		session: editor,
		body: map[string]any{
			"targets": []any{
				map[string]any{"zone": "visible.example"},
				map[string]any{"zone": "readonly.example"},
			},
		},
	}).want(403, "forbidden")
	if !slices.Contains(x.zone("visible.example").RecordGroups, "atomic-grp") {
		t.Fatalf("partial detach modified visible.example: %v", x.zone("visible.example").RecordGroups)
	}
}

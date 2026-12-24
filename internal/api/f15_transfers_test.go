package api

import (
	"net/http"
	"testing"
)

func TestF15SecondaryReadOnlyAndTransferAndCatalogEndpoints(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	// 1. Create a Secondary zone via POST /zones without nameservers/contact.
	created := x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{"sec.example"},
			"kind":  "secondary",
			"transfer": map[string]any{
				"primaries":         []any{map[string]any{"address": "192.0.2.10", "port": 53, "transport": "tcp"}},
				"zonemd_validation": "enforce",
				"minimum_refresh":   60,
			},
		},
	}).want(http.StatusCreated, "")
	items, _ := created.body["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("created items = %v", created.body)
	}
	secObj, _ := items[0].(map[string]any)
	if secObj["kind"] != "secondary" || secObj["dnssec"] != "unsigned" {
		t.Fatalf("unexpected secondary zone view: %v", secObj)
	}
	secVer := x.zone("sec.example").Version.String()

	// 2. Direct RRset, batch, import, restore, DNSSEC, and view edits on secondary MUST return 409 zone_read_only!
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/sec.example/rrsets/www/A",
		session: admin,
		header:  http.Header{"If-None-Match": {"*"}},
		body:    map[string]any{"records": []string{"192.0.2.1"}},
	}).want(http.StatusConflict, "zone_read_only")
	x.do(call{
		method:  http.MethodDelete,
		path:    "/zones/sec.example/rrsets/www/A",
		session: admin,
		ifMatch: secVer,
	}).want(http.StatusConflict, "zone_read_only")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/sec.example/batches",
		session: admin,
		body: map[string]any{"changes": []any{map[string]any{
			"op": "put", "name": "www", "type": "A", "records": []string{"192.0.2.1"}, "version": nil,
		}}},
	}).want(http.StatusConflict, "zone_read_only")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/sec.example/import",
		session: admin,
		body:    map[string]any{"format": "bind", "content": "www 300 IN A 192.0.2.1\n"},
	}).want(http.StatusConflict, "zone_read_only")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/sec.example/restore",
		session: admin,
		ifMatch: secVer,
		body:    map[string]any{"scope": "batch", "batch": secVer},
	}).want(http.StatusConflict, "zone_read_only")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/sec.example/dnssec/enable",
		session: admin,
		ifMatch: x.dnssec("sec.example").DNSSEC.Version.String(),
		body:    map[string]any{},
	}).want(http.StatusConflict, "zone_read_only")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/sec.example/views",
		session: admin,
		body:    map[string]any{"name": "eu", "priority": 10, "networks": []string{"192.0.2.0/24"}},
	}).want(http.StatusConflict, "zone_read_only")

	// 3. Transfer status, resync, and notify refusal on secondary.
	st := x.do(call{method: http.MethodGet, path: "/zones/sec.example/transfer-status", session: admin}).want(http.StatusOK, "")
	if st.body["kind"] != "secondary" || st.body["state"] != "pending" {
		t.Fatalf("unexpected secondary transfer-status: %v", st.body)
	}
	x.do(call{method: http.MethodPost, path: "/zones/sec.example/resync", session: admin}).want(http.StatusOK, "")
	x.do(call{method: http.MethodPost, path: "/zones/sec.example/notify", session: admin}).want(http.StatusConflict, "zone_read_only")

	// 4. Update transfer config via PUT /zones/{zone}/transfer.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/sec.example/transfer",
		session: admin,
		ifMatch: secVer,
		body: map[string]any{
			"transfer": map[string]any{
				"primaries":         []any{map[string]any{"address": "192.0.2.20", "port": 853, "transport": "dot"}},
				"zonemd_validation": "warn",
				"group_profiles": []any{map[string]any{
					"group": "fast", "minimum_refresh": 60,
				}},
			},
		},
	}).want(http.StatusOK, "")

	// 5. Create Catalog Producer zone and manage members via /catalog-members.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{"cat.example"},
			"kind":  "catalog",
		},
	}).want(http.StatusCreated, "")

	catVer := x.zone("cat.example").Version.String()
	added := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/cat.example/catalog-members",
		session: admin,
		ifMatch: catVer,
		body:    map[string]any{"zone": "m1.example", "group": "eu", "coo": "newcat.example"},
	}).want(http.StatusOK, "")
	if added.body["coo"] != "newcat.example" {
		t.Fatalf("catalog coo = %v, want newcat.example", added.body["coo"])
	}
	listed := x.do(call{method: http.MethodGet, path: "/zones/cat.example/catalog-members", session: admin}).want(http.StatusOK, "")
	if mItems, _ := listed.body["items"].([]any); len(mItems) != 1 {
		t.Fatalf("catalog members = %v, want 1", listed.body)
	}
	catVer2 := x.zone("cat.example").Version.String()
	x.do(call{
		method:  http.MethodDelete,
		path:    "/zones/cat.example/catalog-members/m1.example",
		session: admin,
		ifMatch: catVer2,
	}).want(http.StatusNoContent, "")

	// Manual NOTIFY on catalog producer succeeds.
	x.do(call{method: http.MethodPost, path: "/zones/cat.example/notify", session: admin}).want(http.StatusOK, "")
}

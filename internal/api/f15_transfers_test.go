package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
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

func TestAudit007TransferInputProtectionAndGroupValidation(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	// 1. POST /zones rejects owner_catalog and catalog_uid in transfer input.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{"badcat1.example"},
			"kind":  "secondary",
			"transfer": map[string]any{
				"owner_catalog": "cat.example",
			},
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{"badcat2.example"},
			"kind":  "secondary",
			"transfer": map[string]any{
				"catalog_uid": "uid-forged",
			},
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	// 2. PUT /zones/{zone}/transfer rejects owner_catalog, catalog_uid, invalid group_profiles, and out-of-bounds values.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{"sec007.example"},
			"kind":  "secondary_catalog",
		},
	}).want(http.StatusCreated, "")
	ver := x.zone("sec007.example").Version.String()

	for _, body := range []map[string]any{
		{"transfer": map[string]any{"owner_catalog": "evil.example"}},
		{"transfer": map[string]any{"catalog_uid": "evil-uid"}},
		{"transfer": map[string]any{"primaries": []any{map[string]any{"address": "192.0.2.1", "port": 70000}}}},
		{"transfer": map[string]any{"update_forwarding": map[string]any{"enabled": true, "require_tsig": true, "timeout_seconds": 301}}},
		{"transfer": map[string]any{"group_profiles": []any{map[string]any{
			"group":          "g1",
			"allow_transfer": []any{map[string]any{"transports": []string{"tcp"}}},
		}}}},
		{"transfer": map[string]any{"group_profiles": []any{map[string]any{
			"group":             "g1",
			"zonemd_validation": "strict",
		}}}},
		{"transfer": map[string]any{"group_profiles": []any{
			map[string]any{"group": "dup"},
			map[string]any{"group": "dup"},
		}}},
	} {
		x.do(call{
			method:  http.MethodPut,
			path:    "/zones/sec007.example/transfer",
			session: admin,
			ifMatch: ver,
			body:    body,
		}).want(http.StatusUnprocessableEntity, "invalid_request")
	}

	// 3. Server-managed owner_catalog and catalog_uid are preserved across PUT /zones/{zone}/transfer (including transfer: null).
	ctx := t.Context()
	memName, _ := dns.ParseName("owned007.example.")
	if _, err := x.store.Store.Commit(ctx, store.Edit{
		Author: "catalog:cat007.example",
		Source: store.SourceServer,
		Items: []store.EditItem{{
			Key: store.ZoneKey(memName),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					OwnerCatalog: "cat007.example",
					CatalogUID:   "uid-007",
				},
			})},
		}},
	}); err != nil {
		t.Fatalf("seed catalog-owned secondary: %v", err)
	}
	memVer := x.zone("owned007.example").Version.String()
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/owned007.example/transfer",
		session: admin,
		ifMatch: memVer,
		body: map[string]any{
			"transfer": map[string]any{
				"zonemd_validation": "enforce",
			},
		},
	}).want(http.StatusOK, "")
	zi, ok := x.store.Store.ZoneInfo(store.ZoneKey(memName))
	if !ok || zi.Transfer == nil || zi.Transfer.OwnerCatalog != "cat007.example" || zi.Transfer.CatalogUID != "uid-007" || zi.Transfer.ZoneMDValidation != "enforce" {
		t.Fatalf("after PUT transfer: got %+v, want preserved owner_catalog/catalog_uid", zi.Transfer)
	}
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/owned007.example/transfer",
		session: admin,
		ifMatch: zi.Version.String(),
		body:    map[string]any{"transfer": nil},
	}).want(http.StatusOK, "")
	zi2, ok := x.store.Store.ZoneInfo(store.ZoneKey(memName))
	if !ok || zi2.Transfer == nil || zi2.Transfer.OwnerCatalog != "cat007.example" || zi2.Transfer.CatalogUID != "uid-007" {
		t.Fatalf("after PUT transfer:null: got %+v, want preserved owner_catalog/catalog_uid", zi2.Transfer)
	}

	// 4. Oversized (> 2000 char) invalid strings and unknown fields must satisfy OpenAPI Detail.maxLength
	//    and never echo arbitrary raw request input in 422 responses (both PUT /transfer and POST /zones).
	huge := strings.Repeat("x", 2500)
	for _, transferBody := range []map[string]any{
		{huge: true},
		{"group_profiles": []any{map[string]any{"group": huge}}},
		{"group_profiles": []any{map[string]any{"group": huge}, map[string]any{"group": huge}}},
		{"allow_transfer": []any{map[string]any{"tsig_key_names": []string{huge}}}},
		{"zonemd_validation": huge},
	} {
		putRes := x.do(call{
			method:  http.MethodPut,
			path:    "/zones/sec007.example/transfer",
			session: admin,
			ifMatch: ver,
			body:    map[string]any{"transfer": transferBody},
		}).want(http.StatusUnprocessableEntity, "invalid_request")
		if strings.Contains(string(putRes.raw), huge[:200]) {
			t.Fatalf("PUT /transfer echoed raw untrusted input in 422 response: %s", putRes.raw)
		}

		postRes := x.do(call{
			method:  http.MethodPost,
			path:    "/zones",
			session: admin,
			body: map[string]any{
				"names":    []string{"huge007.example"},
				"kind":     "secondary",
				"transfer": transferBody,
			},
		}).want(http.StatusUnprocessableEntity, "invalid_request")
		if strings.Contains(string(postRes.raw), huge[:200]) {
			t.Fatalf("POST /zones echoed raw untrusted input in 422 response: %s", postRes.raw)
		}
	}
}

func TestAudit008RejectOpenUpdateForwardingAPI(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{"open008.example"},
			"kind":  "secondary",
			"transfer": map[string]any{
				"update_forwarding": map[string]any{"enabled": true},
			},
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{"open008cat.example"},
			"kind":  "secondary_catalog",
			"transfer": map[string]any{
				"group_profiles": []any{map[string]any{
					"group":             "g1",
					"update_forwarding": map[string]any{"enabled": true},
				}},
			},
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	// Also verify PUT /zones/{zone}/transfer rejects open update_forwarding at root and in group_profiles.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body:    map[string]any{"names": []string{"put008.example"}, "kind": "secondary_catalog"},
	}).want(http.StatusCreated, "")
	ver := x.zone("put008.example").Version.String()
	for _, transferBody := range []map[string]any{
		{"update_forwarding": map[string]any{"enabled": true}},
		{"group_profiles": []any{map[string]any{"group": "g1", "update_forwarding": map[string]any{"enabled": true}}}},
	} {
		x.do(call{
			method:  http.MethodPut,
			path:    "/zones/put008.example/transfer",
			session: admin,
			ifMatch: ver,
			body:    map[string]any{"transfer": transferBody},
		}).want(http.StatusUnprocessableEntity, "invalid_request")
	}
}

func TestAudit030BoundedTransferConfigJSON(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body:    map[string]any{"names": []string{"t030.example"}, "kind": "secondary_catalog"},
	}).want(http.StatusCreated, "")
	ver := x.zone("t030.example").Version.String()

	const (
		manyObjects     = 200_000
		manyStrings     = 200_000
		maxAllowedAlloc = 12 << 20
	)
	manyEmptyObjs := "[" + strings.Repeat("{},", manyObjects-1) + "{}]" // ~600 KiB
	manyStrs := "[" + strings.Repeat(`"a",`, manyStrings-1) + `"a"]`    // ~800 KiB

	transferPayloads := []struct {
		name     string
		transfer string
		wantText string
	}{
		{
			name:     "200k_group_profiles",
			transfer: `{"group_profiles":` + manyEmptyObjs + `}`,
			wantText: "group_profiles exceeds 64 entries",
		},
		{
			name:     "200k_allow_transfer",
			transfer: `{"allow_transfer":` + manyEmptyObjs + `}`,
			wantText: "allow_transfer exceeds 64 entries",
		},
		{
			name:     "200k_primaries",
			transfer: `{"primaries":` + manyEmptyObjs + `}`,
			wantText: "primaries exceeds 32 entries",
		},
		{
			name:     "200k_also_notify",
			transfer: `{"also_notify":` + manyEmptyObjs + `}`,
			wantText: "also_notify exceeds 64 entries",
		},
		{
			name:     "200k_allow_notify",
			transfer: `{"allow_notify":` + manyEmptyObjs + `}`,
			wantText: "allow_notify exceeds 64 entries",
		},
		{
			name:     "200k_nested_group_profile_cidrs",
			transfer: `{"group_profiles":[{"group":"g1","allow_transfer":[{"cidrs":` + manyStrs + `}]}]}`,
			wantText: "allow_transfer cidrs exceeds 256 entries",
		},
		{
			name:     "200k_update_forwarding_allow_cidrs",
			transfer: `{"update_forwarding":{"enabled":true,"allow_cidrs":` + manyStrs + `}}`,
			wantText: "update_forwarding allow_cidrs exceeds 256 entries",
		},
	}

	for _, tc := range transferPayloads {
		for _, ep := range []struct {
			label string
			req   call
		}{
			{
				label: "PUT_transfer",
				req: call{
					method:  http.MethodPut,
					path:    "/zones/t030.example/transfer",
					session: admin,
					ifMatch: ver,
					body:    `{"transfer":` + tc.transfer + `}`,
				},
			},
			{
				label: "POST_zones",
				req: call{
					method:  http.MethodPost,
					path:    "/zones",
					session: admin,
					body:    `{"names":["new030.example"],"kind":"secondary_catalog","transfer":` + tc.transfer + `}`,
				},
			},
		} {
			t.Run(tc.name+"/"+ep.label, func(t *testing.T) {
				x.clock = x.clock.Add(time.Second)
				h := ep.req.request(t)
				var status int
				var body map[string]any
				allocBytes := measureAPIAllocsBytes(func() {
					status, body = x.serveRaw(h)
				})
				if status != http.StatusUnprocessableEntity || body["code"] != "invalid_request" {
					t.Fatalf("status=%d body=%v, want 422 invalid_request", status, body)
				}
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatalf("marshal response: %v", err)
				}
				if !strings.Contains(string(raw), tc.wantText) {
					t.Errorf("response missing %q: %s", tc.wantText, raw)
				}
				if allocBytes > maxAllowedAlloc {
					t.Fatalf("allocated %d bytes (%.2f MiB), exceeds %d MiB cap",
						allocBytes, float64(allocBytes)/(1<<20), maxAllowedAlloc>>20)
				}
			})
		}
	}
}

func TestAudit027TransferTSIGValidationAndNoCrossZoneOracle(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("attacker.example", "victim.example")

	addKey := func(zone, label string, acmeOnly bool) {
		x.t.Helper()
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones/" + zone + "/tsig-keys",
			session: admin,
			body: map[string]any{
				"name":       label,
				"algorithm":  "hmac-sha256",
				"acme_only":  acmeOnly,
				"acme_name":  nil,
				"expires_at": nil,
			},
		}).want(http.StatusCreated, "")
	}
	addKey("victim.example", "secret", false)
	addKey("attacker.example", "acme", true)
	addKey("attacker.example", "xfr", false)

	// Zone-scoped administrator token restricted ONLY to attacker.example.
	_, scopedTok := x.addToken(admin, auth.NewToken{
		Name: "att-admin",
		Scope: auth.Scope{
			Role:  auth.Administrator,
			Zones: []dns.Name{mustName("attacker.example")},
		},
	})
	attVer := x.zone("attacker.example").Version.String()

	// 1. Existing victim key, nonexistent victim key, own acme_only key, and nonexistent own key
	// MUST ALL produce identical 422 invalid_request responses (zero cross-zone oracle).
	rejectPayloads := []struct {
		name     string
		transfer map[string]any
	}{
		{"also_notify/existing_victim", map[string]any{"also_notify": []any{map[string]any{"address": "198.51.100.1", "tsig_key_name": "secret.victim.example."}}}},
		{"also_notify/missing_victim", map[string]any{"also_notify": []any{map[string]any{"address": "198.51.100.1", "tsig_key_name": "ghost.victim.example."}}}},
		{"also_notify/own_acme_only", map[string]any{"also_notify": []any{map[string]any{"address": "198.51.100.1", "tsig_key_name": "acme.attacker.example."}}}},
		{"also_notify/own_missing", map[string]any{"also_notify": []any{map[string]any{"address": "198.51.100.1", "tsig_key_name": "missing.attacker.example."}}}},
		{"allow_transfer/existing_victim", map[string]any{"allow_transfer": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "tsig_key_names": []string{"secret.victim.example."}}}}},
		{"allow_transfer/own_acme_only", map[string]any{"allow_transfer": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "tsig_key_names": []string{"acme.attacker.example."}}}}},
		{"primaries/existing_victim", map[string]any{"primaries": []any{map[string]any{"address": "198.51.100.1", "tsig_key_name": "secret.victim.example."}}}},
		{"allow_notify/existing_victim", map[string]any{"allow_notify": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "tsig_key_names": []string{"secret.victim.example."}}}}},
		{"group_profiles/primaries_victim", map[string]any{"group_profiles": []any{map[string]any{"group": "g1", "primaries": []any{map[string]any{"address": "198.51.100.1", "tsig_key_name": "secret.victim.example."}}}}}},
		{"group_profiles/allow_transfer_acme", map[string]any{"group_profiles": []any{map[string]any{"group": "g1", "allow_transfer": []any{map[string]any{"tsig_key_names": []string{"acme.attacker.example."}}}}}}},
		{"group_profiles/allow_notify_victim", map[string]any{"group_profiles": []any{map[string]any{"group": "g1", "allow_notify": []any{map[string]any{"tsig_key_names": []string{"secret.victim.example."}}}}}}},
	}
	var baselineRaw string
	for _, tc := range rejectPayloads {
		res := x.do(call{
			method:  http.MethodPut,
			path:    "/zones/attacker.example/transfer",
			token:   scopedTok,
			ifMatch: attVer,
			body:    map[string]any{"transfer": tc.transfer},
		}).want(http.StatusUnprocessableEntity, "invalid_request")
		got := string(res.raw)
		if baselineRaw == "" {
			baselineRaw = got
		} else if got != baselineRaw {
			t.Fatalf("%s returned distinct 422 response (potential oracle):\ngot:  %s\nwant: %s", tc.name, got, baselineRaw)
		}
	}

	// 2. Valid non-ACME TSIG key of attacker.example (with or without dot, mixed case) is ACCEPTED.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/attacker.example/transfer",
		token:   scopedTok,
		ifMatch: attVer,
		body: map[string]any{
			"transfer": map[string]any{
				"allow_transfer": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "tsig_key_names": []string{"XFR.ATTACKER.EXAMPLE."}}},
				"also_notify":    []any{map[string]any{"address": "198.51.100.1", "tsig_key_name": "xfr.attacker.example"}},
				"allow_notify":   []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "tsig_key_names": []string{"xfr.attacker.example."}}},
			},
		},
	}).want(http.StatusOK, "")

	// 3. POST /zones rejects any transfer tsig_key_name / tsig_key_names (zone has no TSIG keys yet).
	for _, tr := range []map[string]any{
		{"primaries": []any{map[string]any{"address": "192.0.2.10", "tsig_key_name": "secret.victim.example."}}},
		{"allow_transfer": []any{map[string]any{"tsig_key_names": []string{"k.brandnew.example."}}}},
		{"also_notify": []any{map[string]any{"address": "192.0.2.10", "tsig_key_name": "secret.victim.example."}}},
		{"allow_notify": []any{map[string]any{"tsig_key_names": []string{"secret.victim.example."}}}},
		{"group_profiles": []any{map[string]any{"group": "g1", "primaries": []any{map[string]any{"address": "192.0.2.10", "tsig_key_name": "secret.victim.example."}}}}},
	} {
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones",
			session: admin,
			body: map[string]any{
				"names":    []string{"brandnew.example"},
				"kind":     "secondary_catalog",
				"transfer": tr,
			},
		}).want(http.StatusUnprocessableEntity, "invalid_request")
	}

	// 4. Catalog-managed secondary member inherits non-ACME TSIG keys from its owner_catalog
	//    without creating an oracle for a zone-scoped admin who cannot read owner_catalog.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body:    map[string]any{"names": []string{"cat027.example"}, "kind": "secondary_catalog"},
	}).want(http.StatusCreated, "")
	addKey("cat027.example", "catkey", false)
	addKey("cat027.example", "catother", false)
	addKey("cat027.example", "catacme", true)

	// Catalog consumer itself accepts its own non-ACME key inside group_profiles.
	catVer := x.zone("cat027.example").Version.String()
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/cat027.example/transfer",
		session: admin,
		ifMatch: catVer,
		body: map[string]any{
			"transfer": map[string]any{
				"primaries": []any{map[string]any{"address": "192.0.2.10", "tsig_key_name": "catkey.cat027.example."}},
				"group_profiles": []any{map[string]any{
					"group":     "g1",
					"primaries": []any{map[string]any{"address": "192.0.2.10", "tsig_key_name": "catkey.cat027.example."}},
				}},
			},
		},
	}).want(http.StatusOK, "")

	// Seed a catalog-owned member secondary inheriting catkey.cat027.example.
	memName := mustName("mem027.example")
	if _, err := x.store.Store.Commit(t.Context(), store.Edit{
		Author: "catalog:cat027.example",
		Source: store.SourceServer,
		Items: []store.EditItem{{
			Key: store.ZoneKey(memName),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					OwnerCatalog: "cat027.example",
					CatalogUID:   "uid-027",
					Primaries:    []store.PrimaryEndpoint{{Address: "192.0.2.10", Port: 53, Transport: "tcp", TSIGKeyName: "catkey.cat027.example."}},
				},
			})},
		}},
	}); err != nil {
		t.Fatalf("seed catalog member: %v", err)
	}

	// Zone-scoped admin ONLY on mem027.example (no access to cat027.example):
	_, memTok := x.addToken(admin, auth.NewToken{
		Name: "mem-admin",
		Scope: auth.Scope{
			Role:  auth.Administrator,
			Zones: []dns.Name{memName},
		},
	})
	memVer := x.zone("mem027.example").Version.String()

	// Can preserve the already-inherited catkey.cat027.example. while changing zonemd_validation.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/mem027.example/transfer",
		token:   memTok,
		ifMatch: memVer,
		body: map[string]any{
			"transfer": map[string]any{
				"primaries":         []any{map[string]any{"address": "192.0.2.10", "port": 53, "transport": "tcp", "tsig_key_name": "catkey.cat027.example."}},
				"zonemd_validation": "enforce",
			},
		},
	}).want(http.StatusOK, "")

	// Probing an UNINHERITED key of cat027.example vs a nonexistent key returns identical 422 (zero oracle!).
	memVer2 := x.zone("mem027.example").Version.String()
	probeExisting := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/mem027.example/transfer",
		token:   memTok,
		ifMatch: memVer2,
		body: map[string]any{
			"transfer": map[string]any{
				"primaries": []any{map[string]any{"address": "192.0.2.10", "tsig_key_name": "catother.cat027.example."}},
			},
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")
	probeMissing := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/mem027.example/transfer",
		token:   memTok,
		ifMatch: memVer2,
		body: map[string]any{
			"transfer": map[string]any{
				"primaries": []any{map[string]any{"address": "192.0.2.10", "tsig_key_name": "catghost.cat027.example."}},
			},
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")
	if string(probeExisting.raw) != string(probeMissing.raw) {
		t.Fatalf("owner_catalog key probe differed:\nexisting: %s\nmissing:  %s", probeExisting.raw, probeMissing.raw)
	}

	// Global admin (who has Editor+ on cat027.example) CAN switch to catother.cat027.example.,
	// while catacme.cat027.example. and secret.victim.example. are STILL rejected.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/mem027.example/transfer",
		session: admin,
		ifMatch: memVer2,
		body: map[string]any{
			"transfer": map[string]any{
				"primaries": []any{map[string]any{"address": "192.0.2.10", "tsig_key_name": "catacme.cat027.example."}},
			},
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/mem027.example/transfer",
		session: admin,
		ifMatch: memVer2,
		body: map[string]any{
			"transfer": map[string]any{
				"primaries": []any{map[string]any{"address": "192.0.2.10", "tsig_key_name": "secret.victim.example."}},
			},
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/mem027.example/transfer",
		session: admin,
		ifMatch: memVer2,
		body: map[string]any{
			"transfer": map[string]any{
				"primaries": []any{map[string]any{"address": "192.0.2.10", "tsig_key_name": "catother.cat027.example."}},
			},
		},
	}).want(http.StatusOK, "")
}

func TestAudit053CatalogAndNonPrimaryZoneKindEnforcement(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	// Seed a primary zone (to use as alias_of/template target) plus catalog, secondary, and secondary_catalog zones.
	x.addZone("prim053.example")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body:    map[string]any{"names": []string{"cat053.example"}, "kind": "catalog"},
	}).want(http.StatusCreated, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body: map[string]any{
			"names": []string{"seccat053.example"},
			"kind":  "secondary_catalog",
			"transfer": map[string]any{
				"primaries": []any{map[string]any{"address": "192.0.2.10", "port": 53, "transport": "tcp"}},
			},
		},
	}).want(http.StatusCreated, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body:    map[string]any{"names": []string{"2.0.192.in-addr.arpa"}, "kind": "catalog"},
	}).want(http.StatusCreated, "")

	for _, zname := range []string{"cat053.example", "seccat053.example"} {
		ver := x.zone(zname).Version.String()
		dnssecVer := x.dnssec(zname).DNSSEC.Version.String()

		// Direct RRset, batch, import, restore, DNSSEC, and view mutations MUST return 409 zone_read_only.
		x.do(call{
			method:  http.MethodPut,
			path:    "/zones/" + zname + "/rrsets/www/A",
			session: admin,
			header:  http.Header{"If-None-Match": {"*"}},
			body:    map[string]any{"records": []string{"192.0.2.1"}},
		}).want(http.StatusConflict, "zone_read_only")
		x.do(call{
			method:  http.MethodDelete,
			path:    "/zones/" + zname + "/rrsets/version/TXT",
			session: admin,
			ifMatch: ver,
		}).want(http.StatusConflict, "zone_read_only")
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones/" + zname + "/batches",
			session: admin,
			body: map[string]any{"changes": []any{map[string]any{
				"op": "put", "name": "www", "type": "A", "records": []string{"192.0.2.1"}, "version": nil,
			}}},
		}).want(http.StatusConflict, "zone_read_only")
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones/" + zname + "/import",
			session: admin,
			body:    map[string]any{"format": "bind", "content": "www 300 IN A 192.0.2.1\n"},
		}).want(http.StatusConflict, "zone_read_only")
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones/" + zname + "/import?dry_run=true",
			session: admin,
			body:    map[string]any{"format": "bind", "content": "www 300 IN A 192.0.2.1\n"},
		}).want(http.StatusConflict, "zone_read_only")
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones/" + zname + "/restore",
			session: admin,
			ifMatch: ver,
			body:    map[string]any{"scope": "batch", "batch": ver},
		}).want(http.StatusConflict, "zone_read_only")
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones/" + zname + "/restore?dry_run=true",
			session: admin,
			body:    map[string]any{"scope": "batch", "batch": ver},
		}).want(http.StatusConflict, "zone_read_only")
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones/" + zname + "/views",
			session: admin,
			body:    map[string]any{"name": "eu", "priority": 10, "networks": []string{"192.0.2.0/24"}},
		}).want(http.StatusConflict, "zone_read_only")
		x.do(call{
			method:  http.MethodPut,
			path:    "/zones/" + zname + "/views/eu",
			session: admin,
			ifMatch: ver,
			body:    map[string]any{"priority": 10, "networks": []string{"192.0.2.0/24"}},
		}).want(http.StatusConflict, "zone_read_only")
		x.do(call{
			method:  http.MethodDelete,
			path:    "/zones/" + zname + "/views/eu",
			session: admin,
			ifMatch: ver,
		}).want(http.StatusConflict, "zone_read_only")

		// GET /dnssec MUST return empty allowed_actions; POST /dnssec/{action} MUST return 409 zone_read_only.
		dnssecRep := x.do(call{method: http.MethodGet, path: "/zones/" + zname + "/dnssec", session: admin}).want(http.StatusOK, "")
		if acts, _ := dnssecRep.body["allowed_actions"].([]any); len(acts) != 0 {
			t.Fatalf("%s GET /dnssec allowed_actions = %v, want empty", zname, acts)
		}
		for _, act := range []string{"enable", "roll-key", "set-denial", "disable"} {
			body := map[string]any{}
			if act == "set-denial" {
				body["denial"] = "nsec"
			}
			x.do(call{
				method:  http.MethodPost,
				path:    "/zones/" + zname + "/dnssec/" + act,
				session: admin,
				ifMatch: dnssecVer,
				body:    body,
			}).want(http.StatusConflict, "zone_read_only")
		}

		// Routing options (alias_of, template) MUST be rejected with 422 invalid_request.
		x.do(call{
			method:  http.MethodPut,
			path:    "/zones/" + zname + "/options",
			session: admin,
			ifMatch: ver,
			body:    map[string]any{"alias_of": "prim053.example"},
		}).want(http.StatusUnprocessableEntity, "invalid_request")
		x.do(call{
			method:  http.MethodPut,
			path:    "/zones/" + zname + "/options",
			session: admin,
			ifMatch: ver,
			body:    map[string]any{"template": "prim053.example"},
		}).want(http.StatusUnprocessableEntity, "invalid_request")

		// Preserved DEC-P02 & D-0062 operations MUST continue working!
		// 1. TSIG key creation, listing, attachment to /transfer, and deletion.
		keyCreated := x.do(call{
			method:  http.MethodPost,
			path:    "/zones/" + zname + "/tsig-keys",
			session: admin,
			body:    map[string]any{"name": "xfrkey", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil},
		}).want(http.StatusCreated, "")
		keyObj, _ := keyCreated.body["tsig_key"].(map[string]any)
		keyID, _ := keyObj["id"].(string)
		keyVer, _ := keyObj["version"].(string)
		x.do(call{method: http.MethodGet, path: "/zones/" + zname + "/tsig-keys", session: admin}).want(http.StatusOK, "")

		transferBody := map[string]any{
			"allow_transfer": []any{map[string]any{
				"cidrs":          []string{"192.0.2.0/24"},
				"tsig_key_names": []string{"xfrkey." + zname + "."},
				"transports":     []string{"tcp"},
			}},
		}
		if zname == "seccat053.example" {
			transferBody = map[string]any{
				"primaries": []any{map[string]any{
					"address": "192.0.2.10", "port": 53, "transport": "tcp", "tsig_key_name": "xfrkey." + zname + ".",
				}},
			}
		}
		x.do(call{
			method:  http.MethodPut,
			path:    "/zones/" + zname + "/transfer",
			session: admin,
			ifMatch: x.zone(zname).Version.String(),
			body:    map[string]any{"transfer": transferBody},
		}).want(http.StatusOK, "")

		x.do(call{
			method:  http.MethodDelete,
			path:    "/zones/" + zname + "/tsig-keys/" + keyID,
			session: admin,
			ifMatch: keyVer,
		}).want(http.StatusNoContent, "")

		// 2. Non-routing options (disabled, confine_to_zone, report_channel) + query-log + export.
		x.do(call{
			method:  http.MethodPut,
			path:    "/zones/" + zname + "/options",
			session: admin,
			ifMatch: x.zone(zname).Version.String(),
			body:    map[string]any{"disabled": true, "confine_to_zone": true, "report_channel": "agent.example"},
		}).want(http.StatusOK, "")
		x.do(call{
			method:  http.MethodPut,
			path:    "/zones/" + zname + "/query-log",
			session: admin,
			ifMatch: x.zone(zname).Version.String(),
			body:    map[string]any{"enabled": true, "hours": 1},
		}).want(http.StatusOK, "")
		x.do(call{method: http.MethodGet, path: "/zones/" + zname + "/export", session: admin}).want(http.StatusOK, "")
	}

	// Auto-PTR on reverse catalog zone MUST be rejected with 422 invalid_request.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/2.0.192.in-addr.arpa/options",
		session: admin,
		ifMatch: x.zone("2.0.192.in-addr.arpa").Version.String(),
		body:    map[string]any{"auto_ptr": map[string]any{"enabled": true, "suffix": "isp.example", "prefix": "h-", "separator": "-", "ttl": 300}},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	// Preserved catalog-members, notify, clone, and delete on catalog producer; resync and delete on secondary_catalog.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/cat053.example/catalog-members",
		session: admin,
		ifMatch: x.zone("cat053.example").Version.String(),
		body:    map[string]any{"zone": "m1.example", "group": "eu"},
	}).want(http.StatusOK, "")
	x.do(call{method: http.MethodPost, path: "/zones/cat053.example/notify", session: admin}).want(http.StatusOK, "")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/cat053.example/clone",
		session: admin,
		body:    map[string]any{"target": "cloned-cat053.example"},
	}).want(http.StatusCreated, "")
	// Disabled secondary_catalog refuses resync (422, task 109); re-enabling restores resync (200).
	x.do(call{method: http.MethodPost, path: "/zones/seccat053.example/resync", session: admin}).want(http.StatusUnprocessableEntity, "invalid_request")
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/seccat053.example/options",
		session: admin,
		ifMatch: x.zone("seccat053.example").Version.String(),
		body:    map[string]any{"disabled": false},
	}).want(http.StatusOK, "")
	x.do(call{method: http.MethodPost, path: "/zones/seccat053.example/resync", session: admin}).want(http.StatusOK, "")

	// Legacy signed catalog zone: API rejects roll-key/set-denial (409) but allows disable cleanup (200)!
	x.addZone("legcat053.example")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/legcat053.example/dnssec/enable",
		session: admin,
		ifMatch: x.dnssec("legcat053.example").DNSSEC.Version.String(),
		body:    map[string]any{},
	}).want(http.StatusOK, "")
	legName, _ := dns.ParseName("legcat053.example.")
	if _, err := x.store.SetZoneTransferConfig(t.Context(), store.ZoneTransferChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(legName),
		Base: x.zone("legcat053.example").Version, Kind: store.ZoneKindCatalog,
	}); err != nil {
		t.Fatalf("convert legcat053 to catalog: %v", err)
	}
	legDVer := x.dnssec("legcat053.example").DNSSEC.Version.String()
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/legcat053.example/dnssec/confirm-ds",
		session: admin,
		ifMatch: legDVer,
		body:    map[string]any{},
	}).want(http.StatusConflict, "zone_read_only")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/legcat053.example/dnssec/set-denial",
		session: admin,
		ifMatch: legDVer,
		body:    map[string]any{"denial": "nsec"},
	}).want(http.StatusConflict, "zone_read_only")
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones/legcat053.example/dnssec/disable",
		session: admin,
		ifMatch: legDVer,
		body:    map[string]any{},
	}).want(http.StatusOK, "")

	// Zone deletion still works on catalog and secondary_catalog.
	for _, zname := range []string{"cat053.example", "seccat053.example"} {
		x.do(call{
			method:  http.MethodDelete,
			path:    "/zones/" + zname,
			session: admin,
			ifMatch: x.zone(zname).Version.String(),
		}).want(http.StatusNoContent, "")
	}
}

func TestAudit065CatalogMemberRandomUniqueIDAPI(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	for _, catName := range []string{"cat065a.example", "cat065b.example"} {
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones",
			session: admin,
			body:    map[string]any{"names": []string{catName}, "kind": "catalog"},
		}).want(http.StatusCreated, "")
	}

	extractUID := func(body map[string]any, member string) string {
		t.Helper()
		items, _ := body["items"].([]any)
		for _, it := range items {
			m, _ := it.(map[string]any)
			if m["zone"] == member {
				uid, _ := m["unique_id"].(string)
				return uid
			}
		}
		t.Fatalf("member %q not found in %v", member, body)
		return ""
	}

	// Adding the same member zone without unique_id in two catalogs yields two distinct random IDs,
	// neither matching the legacy deterministic SHA-256 CatalogMemberID.
	resA := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/cat065a.example/catalog-members",
		session: admin,
		ifMatch: x.zone("cat065a.example").Version.String(),
		body:    map[string]any{"zone": "secret-internal.example", "group": "eu"},
	}).want(http.StatusOK, "")
	uidA := extractUID(resA.body, "secret-internal.example")

	resB := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/cat065b.example/catalog-members",
		session: admin,
		ifMatch: x.zone("cat065b.example").Version.String(),
		body:    map[string]any{"zone": "secret-internal.example", "group": "eu"},
	}).want(http.StatusOK, "")
	uidB := extractUID(resB.body, "secret-internal.example")

	legacyDet := store.CatalogMemberID(mustName("secret-internal.example."))
	if len(uidA) != 17 || uidA[0] != 'm' || len(uidB) != 17 || uidB[0] != 'm' {
		t.Fatalf("unexpected random unique_id format: uidA=%q uidB=%q", uidA, uidB)
	}
	if uidA == legacyDet || uidB == legacyDet {
		t.Fatalf("new member unique_id matched deterministic SHA-256 %q (uidA=%q uidB=%q)", legacyDet, uidA, uidB)
	}
	if uidA == uidB {
		t.Fatalf("two independent catalog additions produced identical unique_id %q", uidA)
	}

	// Updating the existing member's group without passing unique_id keeps uidA stable.
	resA2 := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/cat065a.example/catalog-members",
		session: admin,
		ifMatch: x.zone("cat065a.example").Version.String(),
		body:    map[string]any{"zone": "secret-internal.example", "group": "us"},
	}).want(http.StatusOK, "")
	if got := extractUID(resA2.body, "secret-internal.example"); got != uidA {
		t.Fatalf("unique_id changed on group update: got %q, want %q", got, uidA)
	}

	// Passing an explicit unique_id rotates it cleanly.
	resA3 := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/cat065a.example/catalog-members",
		session: admin,
		ifMatch: x.zone("cat065a.example").Version.String(),
		body:    map[string]any{"zone": "secret-internal.example", "group": "us", "unique_id": "custom065"},
	}).want(http.StatusOK, "")
	if got := extractUID(resA3.body, "secret-internal.example"); got != "custom065" {
		t.Fatalf("explicit unique_id rotation got %q, want custom065", got)
	}
}

func TestAudit101TransferRejectsGranularRuleTSIGKeysAndEmptyCatalogMemberZone(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("attacker.example")

	// 1. C-01 API: TSIG keys restricted by granular F11 rules must be rejected identically to
	// acme_only and missing keys in PUT /zones/{zone}/transfer (including owner_catalog inheritance).
	createTSIG := func(zone, label string, acmeOnly bool, rules []object) {
		t.Helper()
		body := object{
			"name":       label,
			"algorithm":  "hmac-sha256",
			"acme_only":  acmeOnly,
			"acme_name":  nil,
			"expires_at": nil,
		}
		if len(rules) > 0 {
			body["rules"] = rules
		}
		x.do(call{
			method:  http.MethodPost,
			path:    "/zones/" + zone + "/tsig-keys",
			session: admin,
			body:    body,
		}).want(http.StatusCreated, "")
	}
	createTSIG("attacker.example", "plain", false, nil)
	createTSIG("attacker.example", "acme", true, nil)
	createTSIG("attacker.example", "scoped", false, []object{
		{"pattern": "home.attacker.example", "types": []string{"A"}},
	})

	attVer := x.zone("attacker.example").Version.String()
	acmeRes := x.do(call{
		method:  http.MethodPut,
		path:    "/zones/attacker.example/transfer",
		session: admin,
		ifMatch: attVer,
		body: map[string]any{
			"transfer": map[string]any{
				"allow_transfer": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "tsig_key_names": []string{"acme.attacker.example."}}},
			},
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	for _, payload := range []map[string]any{
		{"allow_transfer": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "tsig_key_names": []string{"scoped.attacker.example."}}}},
		{"also_notify": []any{map[string]any{"address": "198.51.100.1", "tsig_key_name": "scoped.attacker.example."}}},
		{"allow_notify": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "tsig_key_names": []string{"scoped.attacker.example."}}}},
	} {
		got := x.do(call{
			method:  http.MethodPut,
			path:    "/zones/attacker.example/transfer",
			session: admin,
			ifMatch: attVer,
			body:    map[string]any{"transfer": payload},
		}).want(http.StatusUnprocessableEntity, "invalid_request")
		if string(got.raw) != string(acmeRes.raw) {
			t.Fatalf("rule-scoped TSIG key error differed from acme_only:\ngot:  %s\nwant: %s", got.raw, acmeRes.raw)
		}
	}

	// Also rejected when inherited from owner_catalog on a secondary member.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body:    map[string]any{"names": []string{"cat101.example"}, "kind": "secondary_catalog"},
	}).want(http.StatusCreated, "")
	createTSIG("cat101.example", "catscoped", false, []object{
		{"pattern": "dyn.cat101.example", "types": []string{"A"}},
	})
	memName := mustName("mem101.example")
	if _, err := x.store.Store.Commit(t.Context(), store.Edit{
		Author: "catalog:cat101.example",
		Source: store.SourceServer,
		Items: []store.EditItem{{
			Key: store.ZoneKey(memName),
			Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					OwnerCatalog: "cat101.example",
					CatalogUID:   "uid-101",
				},
			})},
		}},
	}); err != nil {
		t.Fatalf("seed catalog member: %v", err)
	}
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/mem101.example/transfer",
		session: admin,
		ifMatch: x.zone("mem101.example").Version.String(),
		body: map[string]any{
			"transfer": map[string]any{
				"primaries": []any{map[string]any{"address": "192.0.2.10", "tsig_key_name": "catscoped.cat101.example."}},
			},
		},
	}).want(http.StatusUnprocessableEntity, "invalid_request")

	// Unrestricted plain key on attacker.example still succeeds.
	x.do(call{
		method:  http.MethodPut,
		path:    "/zones/attacker.example/transfer",
		session: admin,
		ifMatch: attVer,
		body: map[string]any{
			"transfer": map[string]any{
				"allow_transfer": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "tsig_key_names": []string{"plain.attacker.example."}}},
			},
		},
	}).want(http.StatusOK, "")

	// 2. C-07: POST /zones/{zone}/catalog-members with {"zone": ""} must fail validation on field "zone"
	// before invoking Store.SetCatalogMembers.
	x.do(call{
		method:  http.MethodPost,
		path:    "/zones",
		session: admin,
		body:    map[string]any{"names": []string{"prod101.example"}, "kind": "catalog"},
	}).want(http.StatusCreated, "")
	prodVer := x.zone("prod101.example").Version.String()
	calledStore := false
	x.store.onCommit = func() { calledStore = true }
	defer func() { x.store.onCommit = nil }()

	emptyRes := x.do(call{
		method:  http.MethodPost,
		path:    "/zones/prod101.example/catalog-members",
		session: admin,
		ifMatch: prodVer,
		body:    map[string]any{"zone": ""},
	}).want(http.StatusUnprocessableEntity, "invalid_request")
	if calledStore {
		t.Fatal("Store.SetCatalogMembers was invoked for empty zone name")
	}
	if !strings.Contains(emptyRes.field(), "zone: Must be the complete name of a zone.") {
		t.Fatalf("empty zone finding = %q (raw: %s), want field 'zone'", emptyRes.field(), emptyRes.raw)
	}
}

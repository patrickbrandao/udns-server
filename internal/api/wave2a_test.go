package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestWave2AF11GranularTokenRules(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com", "other.example")
	admin := x.signedIn("admin", true, false)

	// Seed records in example.com.
	x.do(call{
		method: put, path: "/zones/example.com/rrsets/other/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.99"}},
	}).want(200, "")
	x.do(call{
		method: put, path: "/zones/example.com/rrsets/home/TXT", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{`"hello"`}},
	}).want(200, "")

	// Create token with granular rules.
	created := x.do(call{
		method: post, path: "/tokens", session: admin,
		body: object{
			"name":       "ddns-home",
			"role":       "editor",
			"zones":      []string{"example.com"},
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
			"rules": []object{
				{"pattern": "HOME.EXAMPLE.COM.", "types": []string{"A", "AAAA"}},
				{"pattern": "*.dyn.example.com", "types": []string{"A"}},
			},
		},
	}).want(201, "")
	tok := created.text("secret")
	tokView := objectOf(created.body["token"])
	rulesRaw, _ := tokView["rules"].([]any)
	if len(rulesRaw) != 2 || objectOf(rulesRaw[0])["pattern"] != "home.example.com" || objectOf(rulesRaw[1])["pattern"] != "*.dyn.example.com" {
		t.Fatalf("unexpected token rules view: %s", created.raw)
	}

	// Token without rules omits "rules" field (backwards compatibility).
	plain := x.do(call{
		method: post, path: "/tokens", session: admin,
		body: object{
			"name": "plain", "role": "viewer", "zones": []string{"example.com"},
			"acme_only": false, "acme_name": nil, "expires_at": nil, "rules": nil,
		},
	}).want(201, "")
	if _, hasRules := objectOf(plain.body["token"])["rules"]; hasRules {
		t.Fatalf("plain token unexpectedly includes rules: %s", plain.raw)
	}

	// Allowed: PUT/GET/DELETE on home A (including DDNS request-ip) and box.dyn A.
	putHome := x.do(call{
		method: put, path: "/zones/example.com/rrsets/home/A", token: tok,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 60, "records": []string{"request-ip"}},
	}).want(200, "")
	x.do(call{method: get, path: "/zones/example.com/rrsets/home/A", token: tok}).want(200, "")

	x.do(call{
		method: post, path: "/zones/example.com/batches", token: tok,
		body: object{"changes": []object{
			{"op": "put", "name": "box.dyn", "type": "A", "version": nil, "ttl": 60, "records": []string{"192.0.2.50"}},
		}},
	}).want(200, "")

	// GET /rrsets filters out records outside granular rules (other A, home TXT, apex SOA/NS).
	listed := x.do(call{method: get, path: "/zones/example.com/rrsets", token: tok}).want(200, "").items()
	if len(listed) != 2 {
		t.Fatalf("expected only 2 visible rrsets (box.dyn A and home A), got %d: %v", len(listed), listed)
	}

	// Forbidden: wrong type, wrong name, wildcard base, mixed batch, zone-level non-RRset endpoints.
	x.do(call{method: get, path: "/zones/example.com/rrsets/home/TXT", token: tok}).want(403, "forbidden")
	x.do(call{method: get, path: "/zones/example.com/rrsets/other/A", token: tok}).want(403, "forbidden")
	x.do(call{
		method: put, path: "/zones/example.com/rrsets/other/A", token: tok,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 60, "records": []string{"192.0.2.1"}},
	}).want(403, "forbidden")
	x.do(call{
		method: put, path: "/zones/example.com/rrsets/dyn/A", token: tok,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 60, "records": []string{"192.0.2.1"}},
	}).want(403, "forbidden")
	x.do(call{
		method: post, path: "/zones/example.com/batches", token: tok,
		body: object{"changes": []object{
			{"op": "put", "name": "home", "type": "AAAA", "version": nil, "ttl": 60, "records": []string{"2001:db8::1"}},
			{"op": "put", "name": "evil", "type": "A", "version": nil, "ttl": 60, "records": []string{"192.0.2.2"}},
		}},
	}).want(403, "forbidden")

	for _, c := range []call{
		{method: get, path: "/zones/example.com/history", token: tok},
		{method: get, path: "/zones/example.com/export", token: tok},
		{method: get, path: "/zones/example.com/dnssec", token: tok},
		{method: get, path: "/zones/example.com/tsig-keys", token: tok},
		{method: post, path: "/zones/example.com/import", token: tok, body: object{"content": "www 60 IN A 192.0.2.1\n"}},
		{method: post, path: "/zones/example.com/notify", token: tok},
	} {
		x.do(c).want(403, "forbidden")
	}

	// Delete allowed record succeeds.
	x.do(call{
		method: del, path: "/zones/example.com/rrsets/home/A", token: tok,
		ifMatch: putHome.text("batch"),
	}).want(204, "")

	// Validation errors for NewToken rules.
	for _, tc := range []struct {
		name string
		body object
	}{
		{"acme+rules", object{
			"name": "bad1", "role": "editor", "zones": []string{"example.com"},
			"acme_only": true, "acme_name": nil, "expires_at": nil,
			"rules": []object{{"pattern": "home.example.com", "types": []string{"A"}}},
		}},
		{"empty rules", object{
			"name": "bad2", "role": "editor", "zones": []string{"example.com"},
			"acme_only": false, "acme_name": nil, "expires_at": nil,
			"rules": []object{},
		}},
		{"empty types", object{
			"name": "bad3", "role": "editor", "zones": []string{"example.com"},
			"acme_only": false, "acme_name": nil, "expires_at": nil,
			"rules": []object{{"pattern": "home.example.com", "types": []string{}}},
		}},
		{"meta type", object{
			"name": "bad4", "role": "editor", "zones": []string{"example.com"},
			"acme_only": false, "acme_name": nil, "expires_at": nil,
			"rules": []object{{"pattern": "home.example.com", "types": []string{"ANY"}}},
		}},
		{"outside zone", object{
			"name": "bad5", "role": "editor", "zones": []string{"example.com"},
			"acme_only": false, "acme_name": nil, "expires_at": nil,
			"rules": []object{{"pattern": "home.other.example", "types": []string{"A"}}},
		}},
		{"unknown rule field", object{
			"name": "bad6", "role": "editor", "zones": []string{"example.com"},
			"acme_only": false, "acme_name": nil, "expires_at": nil,
			"rules": []object{{"pattern": "home.example.com", "types": []string{"A"}, "extra": 1}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x.do(call{method: post, path: "/tokens", session: admin, body: tc.body}).want(422, "invalid_request")
		})
	}
}

func TestWave2AF11GranularTSIGKeyRules(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com", "other.example")
	admin := x.signedIn("admin", true, false)

	created := x.do(call{
		method: post, path: "/zones/example.com/tsig-keys", session: admin,
		body: object{
			"name":       "ddns-key",
			"algorithm":  "hmac-sha256",
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
			"rules": []object{
				{"pattern": "home.example.com.", "types": []string{"A", "AAAA"}},
				{"pattern": "*.dyn.example.com", "types": []string{"A"}},
			},
		},
	}).want(201, "")
	kv := objectOf(created.body["tsig_key"])
	rulesRaw, _ := kv["rules"].([]any)
	if len(rulesRaw) != 2 || objectOf(rulesRaw[0])["pattern"] != "home.example.com" || objectOf(rulesRaw[1])["pattern"] != "*.dyn.example.com" {
		t.Fatalf("unexpected tsig_key rules: %s", created.raw)
	}

	// List returns persisted rules.
	listed := x.do(call{method: get, path: "/zones/example.com/tsig-keys", session: admin}).want(200, "").items()
	listedRules, _ := listed[0]["rules"].([]any)
	if len(listed) != 1 || len(listedRules) != 2 {
		t.Fatalf("list TSIG keys missing rules: %v", listed)
	}

	// Null rules works and omits rules.
	noRules := x.do(call{
		method: post, path: "/zones/example.com/tsig-keys", session: admin,
		body: object{
			"name": "plain-key", "algorithm": "hmac-sha256",
			"acme_only": false, "acme_name": nil, "expires_at": nil, "rules": nil,
		},
	}).want(201, "")
	if _, has := objectOf(noRules.body["tsig_key"])["rules"]; has {
		t.Fatalf("plain TSIG key unexpectedly has rules: %s", noRules.raw)
	}

	// Validation errors.
	for _, tc := range []struct {
		name string
		body object
	}{
		{"acme+rules", object{
			"name": "k1", "algorithm": "hmac-sha256", "acme_only": true, "acme_name": nil, "expires_at": nil,
			"rules": []object{{"pattern": "home.example.com", "types": []string{"TXT"}}},
		}},
		{"outside zone", object{
			"name": "k2", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
			"rules": []object{{"pattern": "home.other.example", "types": []string{"A"}}},
		}},
		{"empty types", object{
			"name": "k3", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
			"rules": []object{{"pattern": "home.example.com", "types": []string{}}},
		}},
		{"bad pattern", object{
			"name": "k4", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
			"rules": []object{{"pattern": "*bad.example.com", "types": []string{"A"}}},
		}},
		{"meta type", object{
			"name": "k5", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
			"rules": []object{{"pattern": "home.example.com", "types": []string{"OPT"}}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x.do(call{method: post, path: "/zones/example.com/tsig-keys", session: admin, body: tc.body}).want(422, "invalid_request")
		})
	}
}

func TestWave2AItemsPerZoneByKind(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	// Verify exact itemsPerZone values.
	if itemsPerZone(store.ZoneKindSecondary) != 1 || itemsPerZone(store.ZoneKindSecondaryCatalog) != 1 ||
		itemsPerZone(store.ZoneKindPrimary) != 3 || itemsPerZone(store.ZoneKindCatalog) != 4 {
		t.Fatalf("unexpected itemsPerZone values")
	}

	// 1. Secondary batch conflict: 3rd zone (index 2) already exists -> finding MUST have index 2 (not 0).
	secTransfer := object{"primaries": []object{{"address": "192.0.2.10", "port": 53, "transport": "tcp"}}}
	x.do(call{
		method: post, path: "/zones", session: admin,
		body: object{"names": []string{"sec2.example"}, "kind": "secondary", "transfer": secTransfer},
	}).want(201, "")
	secConflict := x.do(call{
		method: post, path: "/zones", session: admin,
		body: object{"names": []string{"sec0.example", "sec1.example", "sec2.example"}, "kind": "secondary", "transfer": secTransfer},
	}).want(409, "zone_exists")
	errs, _ := secConflict.body["errors"].([]any)
	if len(errs) != 1 || objectOf(errs[0])["index"] != float64(2) || !strings.Contains(fmt.Sprint(objectOf(errs[0])["detail"]), "sec2.example") {
		t.Fatalf("secondary conflict finding = %s, want index 2 for sec2.example", secConflict.raw)
	}

	// 2. Catalog batch conflict: 3rd zone (index 2, item index 8) already exists -> finding MUST have index 2.
	x.do(call{
		method: post, path: "/zones", session: admin,
		body: object{"names": []string{"cat2.example"}, "kind": "catalog"},
	}).want(201, "")
	catConflict := x.do(call{
		method: post, path: "/zones", session: admin,
		body: object{"names": []string{"cat0.example", "cat1.example", "cat2.example"}, "kind": "catalog"},
	}).want(409, "zone_exists")
	errs, _ = catConflict.body["errors"].([]any)
	if len(errs) != 1 || objectOf(errs[0])["index"] != float64(2) || !strings.Contains(fmt.Sprint(objectOf(errs[0])["detail"]), "cat2.example") {
		t.Fatalf("catalog conflict finding = %s, want index 2 for cat2.example", catConflict.raw)
	}

	// 3. Catalog batch exceeding MaxBatchItems (251 * 4 = 1004 > 1000) -> 422 invalid_request on names.
	tooManyCats := make([]string, 251)
	for i := range tooManyCats {
		tooManyCats[i] = fmt.Sprintf("bulk-cat-%d.example", i)
	}
	res := x.do(call{
		method: post, path: "/zones", session: admin,
		body: object{"names": tooManyCats, "kind": "catalog"},
	}).want(422, "invalid_request")
	if !strings.Contains(res.field(), "names: At most 250 catalog zones") {
		t.Fatalf("unexpected catalog overflow error: %q", res.field())
	}

	// 4. Fallback Sets when a newly created secondary zone disappears immediately after Commit.
	x.store.afterCommit = func() {
		z, ok := x.store.ZoneInfo(store.ZoneKey(mustName("vanish-sec.example")))
		if ok {
			_, _ = x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{
				Key: store.ZoneKey(z.Zone), Base: z.Version,
			}))
		}
	}
	vanished := x.do(call{
		method: post, path: "/zones", session: admin,
		body: object{"names": []string{"vanish-sec.example"}, "kind": "secondary", "transfer": secTransfer},
	}).want(201, "")
	if items := vanished.items(); len(items) != 1 || items[0]["rrset_count"] != float64(0) || items[0]["kind"] != "secondary" {
		t.Fatalf("vanished secondary fallback = %s, want rrset_count=0 kind=secondary", vanished.raw)
	}
}

func TestWave2ARefusedPasswordSecurityLogRateLimit(t *testing.T) {
	t.Run("per-network and global token buckets with not_logged summary", func(t *testing.T) {
		now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
		lim := newRefusedLogLimiter(func() time.Time { return now })

		// 1. Single IP burst: first refusedLogNetworkBurst allowed, next 24 suppressed.
		ip1 := netip.MustParseAddr("198.51.100.1")
		allowed := 0
		for range refusedLogNetworkBurst + 24 {
			ok, skipped := lim.allow(ip1)
			if ok {
				allowed++
				if skipped != 0 {
					t.Fatalf("unexpected not_logged=%d during initial burst", skipped)
				}
			}
		}
		if allowed != refusedLogNetworkBurst {
			t.Fatalf("single-IP allowed = %d, want %d", allowed, refusedLogNetworkBurst)
		}

		// Advance clock 1s -> per-network refills, next allowed entry reports not_logged=24.
		now = now.Add(time.Second)
		ok, skipped := lim.allow(ip1)
		if !ok || skipped != 24 {
			t.Fatalf("after 1s refill: ok=%v skipped=%d, want true, 24", ok, skipped)
		}
		// Subsequent allowed entry emits 0.
		if ok2, skipped2 := lim.allow(ip1); !ok2 || skipped2 != 0 {
			t.Fatalf("second entry after refill: ok=%v skipped=%d, want true, 0", ok2, skipped2)
		}

		// 2. Distributed flood across refusedLogGlobalBurst+20 distinct networks hits global burst cap.
		now = now.Add(10 * time.Second) // refill full global bucket
		distTotal := refusedLogGlobalBurst + 20
		globalAllowed := 0
		for i := range distTotal {
			ip := netip.MustParseAddr(fmt.Sprintf("203.0.%d.1", i+1))
			if ok, _ := lim.allow(ip); ok {
				globalAllowed++
			}
		}
		if globalAllowed != refusedLogGlobalBurst {
			t.Fatalf("distributed allowed = %d, want %d", globalAllowed, refusedLogGlobalBurst)
		}
		now = now.Add(time.Second)
		ok, skipped = lim.allow(netip.MustParseAddr("203.0.200.1"))
		if !ok || skipped != int64(distTotal-refusedLogGlobalBurst) {
			t.Fatalf("after global refill: ok=%v skipped=%d, want true, %d", ok, skipped, distTotal-refusedLogGlobalBurst)
		}

		// 3. Backwards clock jump does not panic or lock out.
		now = now.Add(-5 * time.Second)
		if ok, _ := lim.allow(ip1); !ok {
			t.Fatal("backwards clock jump unexpectedly denied available token")
		}
	})

	t.Run("end-to-end POST /session caps security logs without blocking legitimate login", func(t *testing.T) {
		x := newTester(t)
		x.addAccount("alice", true)
		fixed := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
		x.now = func() time.Time { return fixed }

		// Send refusedLogGlobalBurst+13 refused sign-ins from distinct IPs to hit the global burst cap.
		const floodExtra = 13
		floodTotal := refusedLogGlobalBurst + floodExtra
		for i := range floodTotal {
			c := call{
				method: post,
				path:   "/session",
				remote: fmt.Sprintf("198.51.100.%d:1234", i+1),
				body:   object{"username": "nobody", "password": "wrong password value"},
			}
			st, _ := x.serveRaw(c.request(t))
			if st != http.StatusUnauthorized {
				t.Fatalf("attempt %d status = %d, want 401", i, st)
			}
		}

		// Legitimate login from another IP is NEVER blocked during the brute-force flood.
		good := call{
			method: post,
			path:   "/session",
			remote: "203.0.113.99:4321",
			body:   object{"username": "alice", "password": testPassword},
		}
		if st, _ := x.serveRaw(good.request(t)); st != http.StatusOK {
			t.Fatalf("legitimate login status = %d, want 200", st)
		}

		// Advance clock 1s and send one more refused login -> emits not_logged: floodExtra.
		fixed = fixed.Add(time.Second)
		after := call{
			method: post,
			path:   "/session",
			remote: "198.51.100.200:1234",
			body:   object{"username": "nobody", "password": "wrong password value"},
		}
		if st, _ := x.serveRaw(after.request(t)); st != http.StatusUnauthorized {
			t.Fatalf("post-refill refused status = %d, want 401", st)
		}

		logOut := x.logged()
		refusedCount := strings.Count(logOut, `"sign in refused"`)
		if refusedCount != refusedLogGlobalBurst+1 {
			t.Fatalf("refused security log count = %d, want %d", refusedCount, refusedLogGlobalBurst+1)
		}
		if !strings.Contains(logOut, fmt.Sprintf(`"not_logged":%d`, floodExtra)) {
			t.Fatalf("expected not_logged:%d in security log, got:\n%s", floodExtra, logOut)
		}
	})
}

func TestWave2AQueryLogExportNormalizationAndECS(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	z := "example.com"
	ecs := "198.51.100.0/24"
	x.QueryLog = staticQueryLogReader{entries: []ulog.QueryEntry{
		{
			Time:       time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC),
			Server:     "ns1",
			Client:     "203.0.113.9",
			Port:       49152,
			Transport:  "udp",
			Zone:       &z,
			Name:       "www.example.com",
			Type:       "AAAA",
			Rcode:      "NOERROR",
			Size:       78,
			DurationUS: 41,
			ECS:        &ecs,
		},
	}}

	// Trailing dot in name AND lowercase type must both be accepted and normalized!
	nd := x.do(call{
		method:  get,
		path:    "/query-log/export?format=ndjson&name=WWW.EXAMPLE.COM.&type=aaaa",
		session: admin,
	}).want(200, "")
	var row map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(nd.raw))), &row); err != nil {
		t.Fatalf("decode NDJSON row: %v (raw=%q)", err, string(nd.raw))
	}
	if row["name"] != "www.example.com" || row["type"] != "AAAA" || row["ecs"] != "198.51.100.0/24" {
		t.Fatalf("unexpected exported row: %v", row)
	}

	// CSV export also includes ecs column and matches trailing-dot name + mixed-case type.
	cs := x.do(call{
		method:  get,
		path:    "/query-log/export?format=csv&name=www.example.com.&type=Aaaa",
		session: admin,
	}).want(200, "")
	lines := strings.Split(strings.TrimSpace(string(cs.raw)), "\n")
	if len(lines) != 2 || !strings.HasSuffix(lines[0], ",view,ecs") || !strings.Contains(lines[1], "198.51.100.0/24") {
		t.Fatalf("unexpected CSV export:\n%s", string(cs.raw))
	}

	// Invalid root name and unknown type still fail with 400 malformed_request.
	x.do(call{method: get, path: "/query-log/export?name=.", session: admin}).want(400, "malformed_request")
	x.do(call{method: get, path: "/query-log/export?type=NOTATYPE", session: admin}).want(400, "malformed_request")
}

func TestAuditFinal2And3_RuleScopedTokenEscapedDotAndAutoHintsIsolation(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)

	// Create app A and svc HTTPS with auto_hints: true targeting app.example.com.
	x.do(call{
		method: put, path: "/zones/example.com/rrsets/app/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.1"}},
	}).want(200, "")
	x.do(call{
		method: put, path: "/zones/example.com/rrsets/svc/HTTPS", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body: object{
			"ttl":        300,
			"records":    []string{`1 app.example.com. alpn="h2" port=8443 ipv4hint=192.0.2.1`},
			"auto_hints": true,
		},
	}).want(200, "")

	// Token scoped strictly to app.example.com A and *.dyn.example.com A (cannot read svc HTTPS or evil\.dyn A).
	tokResp := x.do(call{
		method: post, path: "/tokens", session: admin,
		body: object{
			"name":       "scoped-hints",
			"role":       "editor",
			"zones":      []string{"example.com"},
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
			"rules": []object{
				{"pattern": "app.example.com", "types": []string{"A"}},
				{"pattern": "*.dyn.example.com", "types": []string{"A"}},
			},
		},
	}).want(201, "")
	tok := tokResp.text("secret")

	// Finding 2: escaped-dot sibling evil\.dyn.example.com MUST be refused by *.dyn.example.com rule.
	x.do(call{
		method: put, path: "/zones/example.com/rrsets/evil%5C.dyn/A", token: tok,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.99"}},
	}).want(403, "forbidden")

	// Fetch current app A version as scoped token.
	appGet := x.do(call{method: get, path: "/zones/example.com/rrsets/app/A", token: tok}).want(200, "")
	ver := appGet.text("version")

	// Finding 3: dry-run batch and real PUT updating app A refresh hidden svc HTTPS via auto_hints,
	// but viewResult MUST NOT leak svc HTTPS in out.Changes!
	dry := x.do(call{
		method: post, path: "/zones/example.com/batches?dry_run=true", token: tok,
		body: object{
			"changes": []object{{
				"op": "put", "name": "app", "type": "A", "ttl": 300,
				"records": []string{"192.0.2.2"}, "version": ver,
			}},
		},
	}).want(200, "")
	changes, _ := dry.body["changes"].([]any)
	if len(changes) != 1 {
		t.Fatalf("dry-run changes leaked out-of-scope RRsets: %s", dry.raw)
	}
	c0 := objectOf(changes[0])
	if c0["name"] != "app" || c0["type"] != "A" {
		t.Fatalf("unexpected change entry: %v", c0)
	}

	realEdit := x.do(call{
		method: put, path: "/zones/example.com/rrsets/app/A", token: tok,
		header: http.Header{"If-Match": {`"` + ver + `"`}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.2"}},
	}).want(200, "")
	realChanges, _ := realEdit.body["changes"].([]any)
	if len(realChanges) != 1 {
		t.Fatalf("real edit changes leaked out-of-scope RRsets: %s", realEdit.raw)
	}
	// Confirm admin still sees svc HTTPS automatically refreshed to ipv4hint=192.0.2.2.
	svcGet := x.do(call{method: get, path: "/zones/example.com/rrsets/svc/HTTPS", session: admin}).want(200, "")
	recs, _ := svcGet.body["records"].([]any)
	rec0, _ := recs[0].(string)
	if len(recs) != 1 || !strings.Contains(rec0, "ipv4hint=192.0.2.2") {
		t.Fatalf("expected auto_hints to update svc HTTPS behind the scenes, got %s", svcGet.raw)
	}
}

func TestAudit101HasRulesViewsIsolationAndFindingOfRedaction(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)

	// Create a public named view and a private named view with overrides.
	x.do(call{
		method: post, path: "/zones/example.com/views", session: admin,
		body: object{"name": "public-eu", "priority": 10, "networks": []string{"198.51.100.0/24"}, "private": false},
	}).want(201, "")
	x.do(call{
		method: post, path: "/zones/example.com/views", session: admin,
		body: object{"name": "corp-secret", "priority": 5, "networks": []string{"10.0.0.0/8"}, "private": true},
	}).want(201, "")
	x.do(call{
		method: put, path: "/zones/example.com/rrsets/home/A?view=corp-secret", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 60, "records": []string{"10.1.2.3"}},
	}).want(200, "")

	tokResp := x.do(call{
		method: post, path: "/tokens", session: admin,
		body: object{
			"name":       "rule-views",
			"role":       "editor",
			"zones":      []string{"example.com"},
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
			"rules": []object{
				{"pattern": "home.example.com", "types": []string{"A"}},
			},
		},
	}).want(201, "")
	tok := tokResp.text("secret")

	// 1. C-03: HasRules token MUST receive identical 403 forbidden for existing public view,
	// existing private view, and nonexistent view (no 404 existence oracle) across all RRset/batch routes.
	for _, route := range []struct {
		method string
		path   string
		header http.Header
		body   any
	}{
		{get, "/zones/example.com/rrsets", nil, nil},
		{get, "/zones/example.com/rrsets/home/A", nil, nil},
		{put, "/zones/example.com/rrsets/home/A", http.Header{"If-None-Match": {"*"}}, object{"ttl": 60, "records": []string{"192.0.2.5"}}},
		{del, "/zones/example.com/rrsets/home/A", http.Header{"If-Match": {`"` + store.Version{Time: 1, Server: 1}.String() + `"`}}, nil},
		{post, "/zones/example.com/batches", nil, object{"changes": []object{{"op": "put", "name": "home", "type": "A", "ttl": 60, "records": []string{"192.0.2.5"}, "version": nil}}}},
		{post, "/zones/example.com/batches?dry_run=true", nil, object{"changes": []object{{"op": "put", "name": "home", "type": "A", "ttl": 60, "records": []string{"192.0.2.5"}, "version": nil}}}},
	} {
		var baseline string
		for _, viewName := range []string{"public-eu", "corp-secret", "nonexistent-view"} {
			sep := "?"
			if strings.Contains(route.path, "?") {
				sep = "&"
			}
			rep := x.do(call{
				method: route.method,
				path:   route.path + sep + "view=" + viewName,
				token:  tok,
				header: route.header,
				body:   route.body,
			}).want(403, "forbidden")
			if baseline == "" {
				baseline = string(rep.raw)
			} else if string(rep.raw) != baseline {
				t.Fatalf("%s %s view=%s differed from baseline (view oracle):\ngot:  %s\nwant: %s",
					route.method, route.path, viewName, rep.raw, baseline)
			}
		}
	}
	// /views management routes are also refused with 403 forbidden.
	x.do(call{method: get, path: "/zones/example.com/views", token: tok}).want(403, "forbidden")
	x.do(call{method: get, path: "/zones/example.com/views/corp-secret", token: tok}).want(403, "forbidden")

	// 2. C-02: findingOf/refusal/viewResult redact out-of-scope RRsets and never expose out-of-range
	// Index for store-generated extra edits (index >= userEditCount).
	caller, err := x.Auth.Token(t.Context(), secretOf(tok), store.SourceAPI)
	if err != nil {
		t.Fatal(err)
	}
	ident, err := caller.Identity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	req := &request{
		Context:  t.Context(),
		zone:     mustName("example.com"),
		caller:   caller,
		identity: ident,
	}
	const genericHidden = "The change would make wrong another set of the zone, which this token does not see."

	// 2a. Out-of-scope store-generated extra edit (e.g. auto_hints svc HTTPS at index 1 when userEditCount=1).
	hiddenExtra := &store.ItemError{
		Index: 1,
		Key:   store.RRsetKey(mustName("example.com"), mustName("svc-secret.example.com"), dns.TypeHTTPS),
		Field: "value",
		Err:   store.ErrItemSize,
	}
	f1 := req.findingOf(hiddenExtra, true, 1)
	if f1.Detail != genericHidden || f1.Index != nil || f1.Name != nil || f1.Type != nil || f1.Field != nil ||
		strings.Contains(f1.Detail, "svc-secret") || strings.Contains(f1.Detail, "HTTPS") {
		t.Fatalf("findingOf leaked hidden extra edit: %+v", f1)
	}

	// 2b. Visible store-generated extra edit (in-scope key at index 1 >= userEditCount=1) whose *dns.Problem
	// points to an unseen set: must redact Detail, Field, Index, Name, and Type.
	hiddenProbExtra := &store.ItemError{
		Index: 1,
		Key:   store.RRsetKey(mustName("example.com"), mustName("home.example.com"), dns.TypeA),
		Field: "records",
		Err: &dns.Problem{
			Name: mustName("hidden-mx.example.com"),
			Type: dns.TypeMX,
			Err:  dns.ErrTargetAlias,
		},
	}
	f2 := req.findingOf(hiddenProbExtra, true, 1)
	if f2.Detail != genericHidden || f2.Index != nil || f2.Name != nil || f2.Type != nil || f2.Field != nil {
		t.Fatalf("findingOf leaked hidden problem on extra edit: %+v", f2)
	}

	// 2c. Visible store-generated extra edit (index 1 >= userEditCount=1) with visible error:
	// keeps Name/Type/Detail but MUST NOT expose out-of-bounds Index.
	visibleExtra := &store.ItemError{
		Index: 1,
		Key:   store.RRsetKey(mustName("example.com"), mustName("home.example.com"), dns.TypeA),
		Field: "value",
		Err:   store.ErrItemSize,
	}
	f3 := req.findingOf(visibleExtra, true, 1)
	if f3.Index != nil || f3.Name == nil || *f3.Name != "home" || f3.Type == nil || *f3.Type != "A" {
		t.Fatalf("findingOf on visible extra edit should omit Index and keep Name/Type: %+v", f3)
	}

	// 2d. viewResult and refusal propagate userEditCount cleanly.
	vr, err := x.viewResult(req, store.Result{Problems: []*store.ItemError{hiddenProbExtra}}, nil, 1)
	if err != nil {
		t.Fatalf("viewResult failed: %v", err)
	}
	if len(vr.Problems) != 1 || vr.Problems[0].Index != nil || vr.Problems[0].Name != nil || vr.Problems[0].Detail != genericHidden {
		t.Fatalf("viewResult leaked hidden problem: %+v", vr.Problems)
	}
}

func TestAudit103AutoHintsReadScopeBypass(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com", "disabled.example", "base.example", "tpl.example", "alias.example")
	admin := x.signedIn("admin", true, false)

	// Seed secret-db A/AAAA and app A/AAAA in example.com and base.example.
	for _, z := range []string{"example.com", "disabled.example", "base.example"} {
		x.do(call{
			method: put, path: "/zones/" + z + "/rrsets/secret-db/A", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   object{"ttl": 300, "records": []string{"192.0.2.99"}},
		}).want(200, "")
		x.do(call{
			method: put, path: "/zones/" + z + "/rrsets/secret-db/AAAA", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   object{"ttl": 300, "records": []string{"2001:db8::99"}},
		}).want(200, "")
	}
	x.do(call{
		method: put, path: "/zones/example.com/rrsets/app/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.10"}},
	}).want(200, "")
	x.do(call{
		method: put, path: "/zones/example.com/rrsets/app/AAAA", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"2001:db8::10"}},
	}).want(200, "")

	// Configure disabled.example (disabled: true), tpl.example (template: base.example), alias.example (alias_of: base.example).
	patchZone := func(z string, body object) {
		t.Helper()
		zi := x.do(call{method: get, path: "/zones/" + z, session: admin}).want(200, "")
		x.do(call{
			method: put, path: "/zones/" + z + "/options", session: admin,
			ifMatch: zi.text("version"),
			body:    body,
		}).want(200, "")
	}
	patchZone("disabled.example", object{"disabled": true})
	patchZone("tpl.example", object{"template": "base.example"})
	patchZone("alias.example", object{"alias_of": "base.example"})

	makeRuleToken := func(name string, zones []string, rules []object) string {
		t.Helper()
		created := x.do(call{
			method: post, path: "/tokens", session: admin,
			body: object{
				"name":       name,
				"role":       "editor",
				"zones":      zones,
				"acme_only":  false,
				"acme_name":  nil,
				"expires_at": nil,
				"rules":      rules,
			},
		}).want(201, "")
		return created.text("secret")
	}

	// Token restricted solely to app.<zone> HTTPS across active, disabled, template, and alias_of zones.
	tokHTTPSOnly := makeRuleToken("https-only",
		[]string{"example.com", "disabled.example", "tpl.example", "alias.example"},
		[]object{
			{"pattern": "app.example.com", "types": []string{"HTTPS"}},
			{"pattern": "app.disabled.example", "types": []string{"HTTPS"}},
			{"pattern": "app.tpl.example", "types": []string{"HTTPS"}},
			{"pattern": "app.alias.example", "types": []string{"HTTPS"}},
		},
	)

	// 1. Active, disabled, template, and alias_of zones MUST all return 403 forbidden in both dry_run=true and dry_run=false,
	//    via PUT /rrsets and POST /batches, without leaking secret IPs (and identical for nonexistent targets).
	for _, z := range []string{"example.com", "disabled.example", "tpl.example", "alias.example"} {
		for _, target := range []string{"secret-db." + z + ".", "nonexistent." + z + "."} {
			repPut := x.do(call{
				method: put, path: "/zones/" + z + "/rrsets/app/HTTPS", token: tokHTTPSOnly,
				header: http.Header{"If-None-Match": {"*"}},
				body: object{
					"ttl":        300,
					"records":    []string{`1 ` + target + ` alpn="h2"`},
					"auto_hints": true,
				},
			}).want(403, "forbidden")
			if strings.Contains(string(repPut.raw), "192.0.2.99") || strings.Contains(string(repPut.raw), "2001:db8::99") {
				t.Fatalf("PUT leaked secret IP in %s: %s", z, repPut.raw)
			}

			for _, dry := range []string{"?dry_run=true", ""} {
				repBatch := x.do(call{
					method: post, path: "/zones/" + z + "/batches" + dry, token: tokHTTPSOnly,
					body: object{"changes": []object{{
						"op":         "put",
						"name":       "app",
						"type":       "HTTPS",
						"version":    nil,
						"ttl":        300,
						"records":    []string{`1 ` + target + ` alpn="h2"`},
						"auto_hints": true,
					}}},
				}).want(403, "forbidden")
				if strings.Contains(string(repBatch.raw), "192.0.2.99") || strings.Contains(string(repBatch.raw), "2001:db8::99") {
					t.Fatalf("batch leaked secret IP in %s (%s): %s", z, dry, repBatch.raw)
				}
			}
		}
	}

	// 2. Pre-existing auto_hints: true saved by admin: scoped token editing app HTTPS without
	//    disabling auto_hints MUST still get 403 forbidden (PUT + batch dry_run=true/false), and CAN save
	//    once it explicitly disables auto_hints: false.
	seed := x.do(call{
		method: put, path: "/zones/example.com/rrsets/app/HTTPS", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body: object{
			"ttl":        300,
			"records":    []string{`1 secret-db.example.com. alpn="h2"`},
			"auto_hints": true,
		},
	}).want(200, "")
	ver := seed.text("batch")

	x.do(call{
		method: put, path: "/zones/example.com/rrsets/app/HTTPS", token: tokHTTPSOnly,
		ifMatch: ver,
		body: object{
			"ttl":     300,
			"records": []string{`1 secret-db.example.com. alpn="h2,h3"`},
		},
	}).want(403, "forbidden")
	for _, dry := range []string{"?dry_run=true", ""} {
		x.do(call{
			method: post, path: "/zones/example.com/batches" + dry, token: tokHTTPSOnly,
			body: object{"changes": []object{{
				"op":      "put",
				"name":    "app",
				"type":    "HTTPS",
				"version": ver,
				"ttl":     300,
				"records": []string{`1 secret-db.example.com. alpn="h2,h3"`},
			}}},
		}).want(403, "forbidden")
	}

	offSave := x.do(call{
		method: put, path: "/zones/example.com/rrsets/app/HTTPS", token: tokHTTPSOnly,
		ifMatch: ver,
		body: object{
			"ttl":        300,
			"records":    []string{`1 secret-db.example.com. alpn="h2,h3"`},
			"auto_hints": false,
		},
	}).want(200, "")
	ver = offSave.text("batch")

	// 3. Token allowed for app HTTPS + A only (missing AAAA!) MUST still get 403 forbidden on target ".".
	tokMissingAAAA := makeRuleToken("https-a-only",
		[]string{"example.com"},
		[]object{{"pattern": "app.example.com", "types": []string{"HTTPS", "A"}}},
	)
	x.do(call{
		method: post, path: "/zones/example.com/batches?dry_run=true", token: tokMissingAAAA,
		body: object{"changes": []object{{
			"op":         "put",
			"name":       "app",
			"type":       "HTTPS",
			"version":    ver,
			"ttl":        300,
			"records":    []string{`1 . alpn="h2"`},
			"auto_hints": true,
		}}},
	}).want(403, "forbidden")

	// 4. Token allowed for app HTTPS, A, AND AAAA using target "." with auto_hints: true succeeds!
	tokSelfOK := makeRuleToken("https-self-ok",
		[]string{"example.com"},
		[]object{{"pattern": "app.example.com", "types": []string{"HTTPS", "A", "AAAA"}}},
	)
	selfRes := x.do(call{
		method: put, path: "/zones/example.com/rrsets/app/HTTPS", token: tokSelfOK,
		ifMatch: ver,
		body: object{
			"ttl":        300,
			"records":    []string{`1 . alpn="h2"`},
			"auto_hints": true,
		},
	}).want(200, "")
	if !strings.Contains(string(selfRes.raw), "ipv4hint=192.0.2.10") || !strings.Contains(string(selfRes.raw), "ipv6hint=2001:db8::10") {
		t.Fatalf("expected self-target auto_hints to refresh A/AAAA hints, got: %s", selfRes.raw)
	}
	ver = selfRes.text("batch")

	// 5. Plain editor token without rules continues working normally with auto_hints targeting secret-db.
	plainTok := x.do(call{
		method: post, path: "/tokens", session: admin,
		body: object{
			"name": "plain-editor", "role": "editor", "zones": []string{"example.com"},
			"acme_only": false, "acme_name": nil, "expires_at": nil, "rules": nil,
		},
	}).want(201, "").text("secret")
	plainRes := x.do(call{
		method: put, path: "/zones/example.com/rrsets/app/HTTPS", token: plainTok,
		ifMatch: ver,
		body: object{
			"ttl":        300,
			"records":    []string{`1 secret-db.example.com. alpn="h2"`},
			"auto_hints": true,
		},
	}).want(200, "")
	if !strings.Contains(string(plainRes.raw), "ipv4hint=192.0.2.99") || !strings.Contains(string(plainRes.raw), "ipv6hint=2001:db8::99") {
		t.Fatalf("plain editor auto_hints did not refresh secret-db hints: %s", plainRes.raw)
	}
}

func TestAudit103TSIGStrictDecodeTransferValidation(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)

	// Commit one normal TSIG key and one future-version TSIG key containing an unknown field (D-0034).
	z := mustName("example.com").Lower()
	normalRaw, err := json.Marshal(TSIGKeyData{
		Name:      "normal",
		Algorithm: tsigAlgoSHA256,
		CreatedAt: x.clock.UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	futureRaw := []byte(`{"name":"future","algorithm":"hmac-sha256","acme_only":false,"created_at":"2026-12-27T00:00:00Z","future_restriction":true}`)
	secret := store.Private([]byte("0123456789abcdef0123456789abcdef"))
	if _, err := x.store.Commit(t.Context(), x.Auth.Operator().Edit(
		store.EditItem{
			Key:     store.Key{Kind: store.KindTSIGKey, Zone: z, Account: "admin", ID: "0000000000000001"},
			Value:   store.Value{Data: normalRaw},
			Private: secret,
		},
		store.EditItem{
			Key:     store.Key{Kind: store.KindTSIGKey, Zone: z, Account: "admin", ID: "0000000000000002"},
			Value:   store.Value{Data: futureRaw},
			Private: secret,
		},
	)); err != nil {
		t.Fatal(err)
	}

	// Listing TSIG keys stays tolerant and shows both keys; duplicate name creation still blocked.
	listed := x.do(call{method: get, path: "/zones/example.com/tsig-keys", session: admin}).want(200, "").items()
	if len(listed) != 2 {
		t.Fatalf("expected 2 listed TSIG keys, got %d: %v", len(listed), listed)
	}
	x.do(call{
		method: post, path: "/zones/example.com/tsig-keys", session: admin,
		body: object{
			"name": "future", "algorithm": "hmac-sha256",
			"acme_only": false, "acme_name": nil, "expires_at": nil,
		},
	}).want(409, "name_in_use")

	// Referencing the future-version TSIG key with unknown field in transfer ACL MUST fail closed (422).
	zi := x.do(call{method: get, path: "/zones/example.com", session: admin}).want(200, "")
	x.do(call{
		method: put, path: "/zones/example.com/transfer", session: admin,
		ifMatch: zi.text("version"),
		body: object{
			"transfer": object{
				"allow_transfer": []object{{"tsig_key_names": []string{"future.example.com."}}},
			},
		},
	}).want(422, "invalid_request")

	// Normal TSIG key without unknown fields is accepted.
	x.do(call{
		method: put, path: "/zones/example.com/transfer", session: admin,
		ifMatch: zi.text("version"),
		body: object{
			"transfer": object{
				"allow_transfer": []object{{"tsig_key_names": []string{"normal.example.com."}}},
			},
		},
	}).want(200, "")
}

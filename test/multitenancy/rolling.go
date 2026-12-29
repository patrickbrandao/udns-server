package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

type rollingOptions struct {
	newURL     string
	oldURL     string
	newDNS     string
	oldDNS     string
	newMetrics string
	oldMetrics string
	caPath     string
	bootPass   string
	permPass   string
	statePath  string
}

type rollingState struct {
	AlicePass string `json:"alice_pass"`
	BobPass   string `json:"bob_pass"`
}

type statusPayload struct {
	State          string `json:"state"`
	PeersTotal     int    `json:"peers_total"`
	PeersConnected int    `json:"peers_connected"`
	PendingBatches uint64 `json:"pending_batches"`
	Warnings       []struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	} `json:"warnings"`
}

func hasWarning(st statusPayload, code string) bool {
	for _, w := range st.Warnings {
		if w.Code == code {
			return true
		}
	}
	return false
}

func getStatus(ctx context.Context, rest *restClient, cookie string) (statusPayload, error) {
	rep, err := rest.do(ctx, http.MethodGet, "/api/v1/status", cookie, "", "", "", nil)
	if err != nil || rep.status != http.StatusOK {
		return statusPayload{}, fmt.Errorf("GET /status on %s: status=%d err=%w body=%s", rest.base, rep.status, err, rep.raw)
	}
	var st statusPayload
	if err := json.Unmarshal(rep.raw, &st); err != nil {
		return statusPayload{}, err
	}
	return st, nil
}

func waitSyncCondition(ctx context.Context, timeout time.Duration, desc string, fn func() (bool, error)) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		ok, err := fn()
		if err == nil && ok {
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout waiting for %s (lastErr=%w)", desc, lastErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// runRollingBefore proves Steps 1-3 of the real v0.15.0 <-> v0.16.0 P2P rolling upgrade (D-0034, D-0070):
//  1. Create roll.test. with internal/external views and grant legacy KindPermission editor to alice ->
//     confirm alice accesses roll.test. on BOTH ns-new (v0.16.0) and ns-old (v0.15.0);
//  2. Create tenant t1 (v3) on ns-new FIRST, then restrict alice to views_mode="explicit" (KindScopedPermission +
//     KindPermission revocation) and create bob directly with views_mode="explicit" + KindGroupPermission;
//  3. CRITICAL FAIL-CLOSED PROOF: query ns-old (v0.15.0) as BOTH alice and bob -> BOTH receive 404 not_found
//     (zero unauthorized access, even with v3 t1 written before!), while on ns-new both access ONLY internal
//     (404 external, 403 @default) AND a normal DNS edit (www A) still replicates to ns-old with 0 invalid batches.
func runRollingBefore(ctx context.Context, opts rollingOptions, out io.Writer) error {
	const (
		zone      = "roll.test"
		aliceInit = "InitRollUser1-2026!"
		alicePerm = "PermRollUser1-2026!"
		bobInit   = "InitRollUser2-2026!"
		bobPerm   = "PermRollUser2-2026!"
	)
	hc, err := newHTTPClient(opts.caPath, 20*time.Second)
	if err != nil {
		return err
	}
	nsNew := &restClient{base: opts.newURL, http: hc}
	nsOld := &restClient{base: opts.oldURL, http: hc}

	adminNew, err := nsNew.signInPermanent(ctx, "admin", opts.bootPass, opts.permPass)
	if err != nil {
		return fmt.Errorf("sign in ns-new admin: %w", err)
	}
	// Wait for ns-old (v0.15.0) to complete initial sync and accept the permanent password.
	var adminOld string
	if err := waitSyncCondition(ctx, 30*time.Second, "ns-new and ns-old synchronized on v2", func() (bool, error) {
		stNew, err := getStatus(ctx, nsNew, adminNew)
		if err != nil || stNew.PeersConnected < 1 || stNew.State != "synchronized" || stNew.PendingBatches != 0 {
			return false, err
		}
		cOld, _, err := nsOld.signIn(ctx, "admin", opts.permPass)
		if err != nil {
			return false, err
		}
		adminOld = cOld
		stOld, err := getStatus(ctx, nsOld, adminOld)
		if err != nil {
			return false, err
		}
		return stOld.PeersConnected >= 1 && stOld.State == "synchronized" && stOld.PendingBatches == 0, nil
	}); err != nil {
		return err
	}

	// Step 1: Create roll.test. with internal & external views and grant legacy KindPermission editor to alice.
	rep, err := nsNew.do(ctx, http.MethodPost, "/api/v1/zones", adminNew, "", "", "", map[string]any{
		"names":       []string{zone},
		"nameservers": []string{"ns-new.roll.test.", "ns-old.roll.test."},
		"contact":     "hostmaster.roll.test.",
	})
	if err := expectHTTP("create roll.test", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	rep, err = nsNew.do(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/rrsets/defaultonly/A", adminNew, "", "", "*", map[string]any{
		"ttl": 300, "records": []string{"192.0.2.1"},
	})
	if err := expectHTTP2xx("seed defaultonly in roll.test", rep, err); err != nil {
		return err
	}
	for _, v := range []struct {
		name, cidr, owner, ip string
		prio                  int
	}{
		{"internal", "10.0.0.0/8", "app", "10.0.1.1", 10},
		{"external", "198.51.100.0/24", "pub", "198.51.100.1", 20},
	} {
		rep, err = nsNew.do(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/views", adminNew, "", "", "", map[string]any{
			"name": v.name, "priority": v.prio, "networks": []string{v.cidr},
		})
		if err := expectHTTP("create view "+v.name, rep, err, http.StatusCreated, ""); err != nil {
			return err
		}
		rep, err = nsNew.do(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/rrsets/"+v.owner+"/A?view="+v.name, adminNew, "", "", "*", map[string]any{
			"ttl": 300, "records": []string{v.ip},
		})
		if err := expectHTTP2xx("seed "+v.owner+" in "+v.name, rep, err); err != nil {
			return err
		}
	}

	// Create alice + legacy KindPermission (views_mode: "all", role: "editor").
	rep, err = nsNew.do(ctx, http.MethodPost, "/api/v1/users", adminNew, "", "", "", map[string]any{
		"username": "alice", "email": "alice@roll.test", "administrator": false, "password": aliceInit,
	})
	if err := expectHTTP("create alice", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	permRep, err := nsNew.do(ctx, http.MethodPut, "/api/v1/users/alice/permissions/"+zone, adminNew, "", "", "*", map[string]any{
		"role": "editor",
	})
	if err := expectHTTP2xx("grant legacy editor to alice", permRep, err); err != nil {
		return err
	}
	alicePermVer := permRep.etag()

	aliceNew, err := nsNew.signInPermanent(ctx, "alice", aliceInit, alicePerm)
	if err != nil {
		return fmt.Errorf("sign in alice on ns-new: %w", err)
	}
	var aliceOld string
	if err := waitSyncCondition(ctx, 20*time.Second, "alice legacy permission replicated to ns-old (v0.15.0)", func() (bool, error) {
		c, _, err := nsOld.signIn(ctx, "alice", alicePerm)
		if err != nil {
			return false, err
		}
		aliceOld = c
		rZ, err := nsOld.do(ctx, http.MethodGet, "/api/v1/zones/"+zone, aliceOld, "", "", "", nil)
		if err != nil || rZ.status != http.StatusOK {
			return false, err
		}
		rR, err := nsOld.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/rrsets", aliceOld, "", "", "", nil)
		return err == nil && rR.status == http.StatusOK, err
	}); err != nil {
		return err
	}
	// Confirm alice also sees roll.test on ns-new before restriction.
	rep, err = nsNew.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/rrsets", aliceNew, "", "", "", nil)
	if err := expectHTTP("alice legacy GET rrsets on ns-new", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, "multitenancy [rolling-1/4]: legacy KindPermission verified for alice on BOTH ns-new (v0.16.0) and ns-old (v0.15.0)")

	// Step 2: Create tenant t1 (v3) on ns-new FIRST, THEN restrict alice to views_mode="explicit",
	//         and create bob directly with views_mode="explicit" + group roll-grp (KindGroupPermission).
	rep, err = nsNew.do(ctx, http.MethodPost, "/api/v1/tenants", adminNew, "", "", "", map[string]any{
		"slug": "t1", "name": "Rolling Tenant 1",
	})
	if err := expectHTTP("create v3 tenant t1 on ns-new", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	// Wait briefly until ns-new flags incompatible_version for the held v3 tenant batch so we prove
	// no head-of-line blocking when revoking alice's legacy KindPermission right after!
	if err := waitSyncCondition(ctx, 15*time.Second, "ns-new incompatible_version warning after v3 tenant t1", func() (bool, error) {
		st, err := getStatus(ctx, nsNew, adminNew)
		return err == nil && hasWarning(st, "incompatible_version"), err
	}); err != nil {
		return err
	}

	// Restrict alice: @default=none, internal=editor, external=none (revokes KindPermission + writes KindScopedPermission).
	rep, err = nsNew.do(ctx, http.MethodPut, "/api/v1/users/alice/permissions/"+zone, adminNew, "", alicePermVer, "", map[string]any{
		"role":       "none",
		"views_mode": "explicit",
		"views": []map[string]any{
			{"view": "@default", "role": "none"},
			{"view": "internal", "role": "editor"},
			{"view": "external", "role": "none"},
		},
	})
	if err := expectHTTP2xx("restrict alice to views_mode=explicit", rep, err); err != nil {
		return err
	}

	// Create bob directly with views_mode="explicit" + KindGroupPermission viewer on roll-grp.
	rep, err = nsNew.do(ctx, http.MethodPost, "/api/v1/users", adminNew, "", "", "", map[string]any{
		"username": "bob", "email": "bob@roll.test", "administrator": false, "password": bobInit,
	})
	if err := expectHTTP("create bob", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	rep, err = nsNew.do(ctx, http.MethodPut, "/api/v1/users/bob/permissions/"+zone, adminNew, "", "", "*", map[string]any{
		"role":       "none",
		"views_mode": "explicit",
		"views": []map[string]any{
			{"view": "@default", "role": "none"},
			{"view": "internal", "role": "editor"},
			{"view": "external", "role": "none"},
		},
	})
	if err := expectHTTP2xx("grant bob views_mode=explicit", rep, err); err != nil {
		return err
	}
	rep, err = nsNew.do(ctx, http.MethodPost, "/api/v1/record-groups", adminNew, "", "", "", map[string]any{
		"name": "roll-grp", "description": "Rolling upgrade test group",
	})
	if err := expectHTTP("create roll-grp", rep, err, http.StatusCreated, ""); err != nil {
		return err
	}
	rep, err = nsNew.do(ctx, http.MethodPut, "/api/v1/users/bob/group-permissions/roll-grp", adminNew, "", "", "*", map[string]any{
		"role": "viewer",
	})
	if err := expectHTTP2xx("grant bob viewer on roll-grp", rep, err); err != nil {
		return err
	}
	bobNew, err := nsNew.signInPermanent(ctx, "bob", bobInit, bobPerm)
	if err != nil {
		return fmt.Errorf("sign in bob on ns-new: %w", err)
	}

	// Step 3: CRITICAL FAIL-CLOSED PROOF (D-0070) on ns-old (v0.15.0) for BOTH alice and bob!
	var bobOld string
	if err := waitSyncCondition(ctx, 20*time.Second, "alice revoked & bob fail-closed (404) on ns-old (v0.15.0)", func() (bool, error) {
		rA, err := nsOld.do(ctx, http.MethodGet, "/api/v1/zones/"+zone, aliceOld, "", "", "", nil)
		if err != nil || rA.status != http.StatusNotFound {
			return false, err
		}
		if bobOld == "" {
			cB, _, err := nsOld.signIn(ctx, "bob", bobPerm)
			if err != nil {
				return false, err
			}
			bobOld = cB
		}
		rB, err := nsOld.do(ctx, http.MethodGet, "/api/v1/zones/"+zone, bobOld, "", "", "", nil)
		return err == nil && rB.status == http.StatusNotFound, err
	}); err != nil {
		return err
	}

	// Exhaustively check 404 not_found on ns-old (v0.15.0) for BOTH alice and bob!
	for _, u := range []struct{ name, cookie string }{{"alice", aliceOld}, {"bob", bobOld}} {
		for _, p := range []string{
			"/api/v1/zones/" + zone,
			"/api/v1/zones/" + zone + "/rrsets",
			"/api/v1/zones/" + zone + "/rrsets?view=internal",
			"/api/v1/zones/" + zone + "/rrsets?view=external",
		} {
			rep, err = nsOld.do(ctx, http.MethodGet, p, u.cookie, "", "", "", nil)
			if err := expectHTTP("ns-old (v0.15.0) fail-closed "+u.name+" GET "+p, rep, err, http.StatusNotFound, "not_found"); err != nil {
				return err
			}
		}
		rep, err = nsOld.do(ctx, http.MethodGet, "/api/v1/zones", u.cookie, "", "", "", nil)
		if err := expectHTTP("ns-old (v0.15.0) "+u.name+" GET /zones", rep, err, http.StatusOK, ""); err != nil {
			return err
		}
		if strings.Contains(string(rep.raw), zone) {
			return fmt.Errorf("FAIL-CLOSED VIOLATION: ns-old (v0.15.0) leaked %s to %s in GET /zones: %s", zone, u.name, rep.raw)
		}
	}

	// Meanwhile on ns-new (v0.16.0), BOTH alice and bob access EXCLUSIVELY internal (404 external, 403 @default)!
	for _, u := range []struct{ name, cookie string }{{"alice", aliceNew}, {"bob", bobNew}} {
		if err := verifyScopedRollAccess(ctx, nsNew, "ns-new (v0.16.0) "+u.name, zone, u.cookie); err != nil {
			return err
		}
	}

	// Prove normal v2 DNS edit (www A -> 192.0.2.99) made on ns-new STILL replicates to ns-old (v0.15.0)
	// behind held v3 batches, with ZERO invalid_batches!
	rep, err = nsNew.do(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/rrsets/www/A", adminNew, "", "", "*", map[string]any{
		"ttl": 300, "records": []string{"192.0.2.99"},
	})
	if err := expectHTTP2xx("put www A on ns-new during v3 holdback", rep, err); err != nil {
		return err
	}
	if err := waitDNSExact(ctx, opts.oldDNS, "www."+zone+".", dns.TypeA, []string{"192.0.2.99"}, 20*time.Second); err != nil {
		return fmt.Errorf("DNS replication ns-new -> ns-old (v0.15.0) failed behind v3 holdback: %w", err)
	}
	// Verify zero invalid batches on both nodes!
	for label, mURL := range map[string]string{"ns-new": opts.newMetrics, "ns-old(v0.15.0)": opts.oldMetrics} {
		inv, err := fetchMetricValue(ctx, hc, mURL, "udns_sync_invalid_batches_total")
		if err != nil {
			return fmt.Errorf("fetch metrics %s: %w", label, err)
		}
		if inv != 0 {
			return fmt.Errorf("%s udns_sync_invalid_batches_total=%.0f, want 0", label, inv)
		}
	}

	// Persist credentials for rolling-after.
	rawState, err := json.Marshal(rollingState{AlicePass: alicePerm, BobPass: bobPerm})
	if err != nil {
		return err
	}
	if err := os.WriteFile(opts.statePath, rawState, 0o600); err != nil {
		return err
	}

	_, _ = fmt.Fprintln(out, "multitenancy [rolling-2,3/4]: FAIL-CLOSED PROVEN on real v0.15.0 (alice & bob get 404 even behind v3 tenant t1; www A replicated via DNS; 0 invalid_batches; incompatible_version active)")
	return nil
}

// runRollingAfter proves Step 4 after upgrading ns-old's container image from v0.15.0 to v0.16.0 on the SAME volume:
//   - ns-old reconnects on protocol v3, converges 100% (synchronized, 0 pending), clears incompatible_version on both nodes;
//   - KindTenant (t1), KindGroupPermission (bob/roll-grp), and KindScopedPermission (alice & bob) all work on ns-old;
//   - Bidirectional v3 edit by alice on ns-old replicates back to ns-new!
func runRollingAfter(ctx context.Context, opts rollingOptions, out io.Writer) error {
	const zone = "roll.test"

	rawState, err := os.ReadFile(opts.statePath)
	if err != nil {
		return fmt.Errorf("read state %s: %w", opts.statePath, err)
	}
	var st rollingState
	if err := json.Unmarshal(rawState, &st); err != nil {
		return err
	}
	if st.AlicePass == "" || st.BobPass == "" {
		return errors.New("incomplete rolling state file")
	}

	hc, err := newHTTPClient(opts.caPath, 20*time.Second)
	if err != nil {
		return err
	}
	nsNew := &restClient{base: opts.newURL, http: hc}
	nsOld := &restClient{base: opts.oldURL, http: hc}

	adminNew, _, err := nsNew.signIn(ctx, "admin", opts.permPass)
	if err != nil {
		return fmt.Errorf("sign in admin on ns-new: %w", err)
	}
	adminOld, _, err := nsOld.signIn(ctx, "admin", opts.permPass)
	if err != nil {
		return fmt.Errorf("sign in admin on upgraded ns-old: %w", err)
	}

	// Wait for 100% convergence on v3: synchronized, 0 pending, and ZERO incompatible_version warning on BOTH nodes!
	if err := waitSyncCondition(ctx, 30*time.Second, "v3 convergence and incompatible_version cleared on ns-new & ns-old", func() (bool, error) {
		sNew, err := getStatus(ctx, nsNew, adminNew)
		if err != nil {
			return false, err
		}
		sOld, err := getStatus(ctx, nsOld, adminOld)
		if err != nil {
			return false, err
		}
		return sNew.State == "synchronized" && sNew.PeersConnected >= 1 && sNew.PendingBatches == 0 && !hasWarning(sNew, "incompatible_version") &&
			sOld.State == "synchronized" && sOld.PeersConnected >= 1 && sOld.PendingBatches == 0 && !hasWarning(sOld, "incompatible_version"), nil
	}); err != nil {
		return err
	}

	// 1. Confirm KindTenant (t1) converged on upgraded ns-old!
	rep, err := nsOld.do(ctx, http.MethodGet, "/api/v1/tenants/t1", adminOld, "", "", "", nil)
	if err := expectHTTP("ns-old (v0.16.0) GET /tenants/t1", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	if rep.body["slug"] != "t1" {
		return fmt.Errorf("ns-old /tenants/t1 unexpected body: %s", rep.raw)
	}

	// 2. Confirm alice and bob sign in on upgraded ns-old and KindScopedPermission works identically!
	aliceOld, _, err := nsOld.signIn(ctx, "alice", st.AlicePass)
	if err != nil {
		return fmt.Errorf("sign in alice on upgraded ns-old: %w", err)
	}
	bobOld, _, err := nsOld.signIn(ctx, "bob", st.BobPass)
	if err != nil {
		return fmt.Errorf("sign in bob on upgraded ns-old: %w", err)
	}
	for _, u := range []struct{ name, cookie string }{{"alice", aliceOld}, {"bob", bobOld}} {
		if err := verifyScopedRollAccess(ctx, nsOld, "ns-old (upgraded v0.16.0) "+u.name, zone, u.cookie); err != nil {
			return err
		}
	}

	// 3. Confirm KindGroupPermission (bob viewer on roll-grp) converged on upgraded ns-old!
	rep, err = nsOld.do(ctx, http.MethodGet, "/api/v1/record-groups/roll-grp", bobOld, "", "", "", nil)
	if err := expectHTTP("ns-old (v0.16.0) bob GET roll-grp", rep, err, http.StatusOK, ""); err != nil {
		return err
	}

	// 4. Bidirectional v3 write: alice edits a record in ?view=internal on ns-old -> replicates back to ns-new!
	rep, err = nsOld.do(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/rrsets/after-up/A?view=internal", aliceOld, "", "", "*", map[string]any{
		"ttl": 300, "records": []string{"10.0.1.99"},
	})
	if err := expectHTTP2xx("alice PUT after-up in internal on upgraded ns-old", rep, err); err != nil {
		return err
	}
	aliceNew, _, err := nsNew.signIn(ctx, "alice", st.AlicePass)
	if err != nil {
		return fmt.Errorf("sign in alice on ns-new: %w", err)
	}
	if err := waitSyncCondition(ctx, 15*time.Second, "after-up replicated from upgraded ns-old -> ns-new", func() (bool, error) {
		r, err := nsNew.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/rrsets?view=internal", aliceNew, "", "", "", nil)
		return err == nil && r.status == http.StatusOK && strings.Contains(string(r.raw), `"after-up"`), err
	}); err != nil {
		return err
	}

	// Confirm zero invalid batches on both nodes after full v3 convergence.
	for label, mURL := range map[string]string{"ns-new": opts.newMetrics, "ns-old(v0.16.0)": opts.oldMetrics} {
		inv, err := fetchMetricValue(ctx, hc, mURL, "udns_sync_invalid_batches_total")
		if err != nil {
			return fmt.Errorf("fetch metrics %s: %w", label, err)
		}
		if inv != 0 {
			return fmt.Errorf("%s udns_sync_invalid_batches_total=%.0f after upgrade, want 0", label, inv)
		}
	}

	_, _ = fmt.Fprintln(out, "multitenancy [rolling-4/4]: UPGRADE & CONVERGENCE PROVEN (v0.15.0 -> v0.16.0 on same volume: synchronized, 0 pending, incompatible_version cleared, KindScopedPermission/KindTenant/KindGroupPermission active, bidirectional v3 sync verified)")
	return nil
}

func verifyScopedRollAccess(ctx context.Context, node *restClient, label, zone, cookie string) error {
	rep, err := node.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/views", cookie, "", "", "", nil)
	if err := expectHTTP(label+" GET /views", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	if !strings.Contains(string(rep.raw), `"internal"`) || strings.Contains(string(rep.raw), "external") {
		return fmt.Errorf("%s GET /views leaked external: %s", label, rep.raw)
	}
	rep, err = node.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/rrsets?view=internal&include_inherited=true", cookie, "", "", "", nil)
	if err := expectHTTP(label+" GET internal rrsets", rep, err, http.StatusOK, ""); err != nil {
		return err
	}
	if !strings.Contains(string(rep.raw), `"app"`) || strings.Contains(string(rep.raw), "defaultonly") || strings.Contains(string(rep.raw), `"pub"`) {
		return fmt.Errorf("%s GET internal rrsets leaked @default/external: %s", label, rep.raw)
	}
	rep, err = node.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/rrsets?view=external", cookie, "", "", "", nil)
	if err := expectHTTP(label+" GET external rrsets", rep, err, http.StatusNotFound, "not_found"); err != nil {
		return err
	}
	rep, err = node.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/views/external", cookie, "", "", "", nil)
	if err := expectHTTP(label+" GET /views/external", rep, err, http.StatusNotFound, "not_found"); err != nil {
		return err
	}
	rep, err = node.do(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/rrsets", cookie, "", "", "", nil)
	if err := expectHTTP(label+" GET @default rrsets", rep, err, http.StatusForbidden, "view_access_denied"); err != nil {
		return err
	}
	return nil
}

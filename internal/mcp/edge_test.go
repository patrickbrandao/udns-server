package mcp

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestValidationEdgeCasesAndWarnings(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	tok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "admin-tok",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})

	// Unknown fields rejected across tools.
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"list_zones", map[string]any{"unknown": true}},
		{"list_zones", map[string]any{"search": ""}},
		{"list_zones", map[string]any{"search": 123}},
		{"list_zones", map[string]any{"query_log": "yes"}},
		{"list_zones", map[string]any{"limit": 0}},
		{"list_zones", map[string]any{"limit": 9999}},
		{"get_zone", map[string]any{"zone": 123}},
		{"get_zone", map[string]any{}},
		{"list_records", map[string]any{"zone": "example.com", "name": "www.example.com."}},
		{"list_records", map[string]any{"zone": "example.com", "type": "a"}},
		{"list_records", map[string]any{"zone": "example.com", "search": ""}},
		{"list_records", map[string]any{"zone": "example.com", "active": "true"}},
		{"get_history", map[string]any{"zone": "example.com", "name": "bad.example.com."}},
		{"get_history", map[string]any{"zone": "example.com", "type": "txt"}},
		{"get_history", map[string]any{"zone": "example.com", "extra": 1}},
		{"get_dnssec", map[string]any{"zone": "example.com", "extra": 1}},
		{"get_servers", map[string]any{"extra": 1}},
		{"create_zone", map[string]any{"name": "ok.example", "nameservers": []any{123}, "contact": "hostmaster.example.net."}},
		{"create_zone", map[string]any{"name": "ok.example", "nameservers": []string{"ns1.example.net.", "NS1.EXAMPLE.NET."}, "contact": "hostmaster.example.net."}},
		{"create_zone", map[string]any{"name": "ok.example", "nameservers": []string{}, "contact": "hostmaster.example.net."}},
		{"delete_zone", map[string]any{"zone": "example.com", "confirm_zone": "example.com", "version": "bad version!"}},
		{"apply_changes", map[string]any{"zone": "example.com", "changes": []any{}}},
		{"apply_changes", map[string]any{"zone": "example.com", "changes": []map[string]any{{"op": "invalid", "name": "w", "type": "A", "version": nil}}}},
		{"apply_changes", map[string]any{"zone": "example.com", "changes": []map[string]any{{"op": "put", "name": "w", "type": "RRSIG", "records": []string{"x"}, "version": nil}}}},
		{"apply_changes", map[string]any{"zone": "example.com", "changes": []map[string]any{{"op": "put", "name": "w", "type": "A", "ttl": "bad", "records": []string{"192.0.2.1"}, "version": nil}}}},
		{"apply_changes", map[string]any{"zone": "example.com", "changes": []map[string]any{{"op": "put", "name": "w", "type": "A", "records": []string{"not-an-ip"}, "version": nil}}}},
		{"apply_changes", map[string]any{"zone": "example.com", "changes": []map[string]any{{"op": "put", "name": "w", "type": "A", "records": []string{"192.0.2.1"}, "version": "bad!ver"}}}},
		{"apply_changes", map[string]any{"zone": "example.com", "changes": []map[string]any{{"op": "delete", "name": "w", "type": "A", "version": nil}}}},
		{"apply_changes", map[string]any{"zone": "example.com", "changes": []map[string]any{{"op": "put", "name": "w.example.com.", "type": "a", "records": []string{"192.0.2.1"}, "version": nil}}}},
		{"restore", map[string]any{"zone": "example.com", "scope": "bad", "batch": "019c14182c00000000a1b2c3d4e5f607"}},
		{"restore", map[string]any{"zone": "example.com", "scope": "batch", "batch": "019c14182c00000000a1b2c3d4e5f607", "version": "bad!ver"}},
	} {
		res := x.callTool(tok, tc.tool, tc.args)
		if !res.isError || res.errCode != "invalid_request" {
			t.Errorf("tool=%s args=%v: got isError=%v code=%q text=%s, want invalid_request",
				tc.tool, tc.args, res.isError, res.errCode, res.text)
		}
	}

	// Unquoted multi-word TXT produces the becameStrings warning.
	txtWarn := x.callTool(tok, "apply_changes", map[string]any{
		"zone": "example.com",
		"changes": []map[string]any{
			{"op": "put", "name": "spf", "type": "TXT", "ttl": 300, "records": []string{"v=spf1 mx -all"}, "version": nil},
		},
	})
	if txtWarn.isError || !strings.Contains(txtWarn.text, "Without quotes") {
		t.Fatalf("expected becameStrings warning, got %s", txtWarn.text)
	}

	// DNS conflict: create CNAME at target of MX (in dry_run -> problems, in real -> invalid_zone).
	x.putRecord("example.com", "mail", "A", "192.0.2.10")
	x.putRecord("example.com", "@", "MX", "10 mail.example.com.")

	dryProblem := x.callTool(tok, "apply_changes", map[string]any{
		"zone":    "example.com",
		"dry_run": true,
		"changes": []map[string]any{
			{"op": "put", "name": "mail", "type": "CNAME", "ttl": 300, "records": []string{"other.example.net."}, "version": nil},
		},
	})
	if dryProblem.isError {
		t.Fatalf("dry_run with DNS problem should succeed with problems[], got error %s", dryProblem.text)
	}
	if probs, _ := dryProblem.data["problems"].([]any); len(probs) == 0 {
		t.Fatalf("expected non-empty problems[] in dry_run: %s", dryProblem.text)
	}

	// Same change committed -> invalid_zone with detailOf/problemText/reasonOf.
	realProblem := x.callTool(tok, "apply_changes", map[string]any{
		"zone": "example.com",
		"changes": []map[string]any{
			{"op": "put", "name": "mail", "type": "CNAME", "ttl": 300, "records": []string{"other.example.net."}, "version": nil},
		},
	})
	if !realProblem.isError || realProblem.errCode != "invalid_zone" {
		t.Fatalf("expected invalid_zone, got isError=%v code=%q text=%s", realProblem.isError, realProblem.errCode, realProblem.text)
	}

	// ACME token non-leakage on cross-set DNS problem (MX targeting _acme-challenge.mxtarget, which gets CNAME or conflict).
	x.addAccount("ed", false)
	x.setPermission("ed", "example.com", auth.Editor)
	acmeTok, _, _ := x.createToken("ed", auth.NewToken{
		Name:  "acme-leak-check",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}, ACMEOnly: true},
	})
	x.putRecord("example.com", "_acme-challenge.alias", "CNAME", "elsewhere.example.net.")
	acmeConflict := x.callTool(acmeTok, "apply_changes", map[string]any{
		"zone": "example.com",
		"changes": []map[string]any{
			{"op": "put", "name": "_acme-challenge.alias", "type": "TXT", "ttl": 60, "records": []string{`"val"`}, "version": nil},
		},
	})
	if !acmeConflict.isError || acmeConflict.errCode != "invalid_zone" {
		t.Fatalf("expected invalid_zone for TXT alongside CNAME, got isError=%v code=%q text=%s",
			acmeConflict.isError, acmeConflict.errCode, acmeConflict.text)
	}
	if strings.Contains(acmeConflict.text, "elsewhere.example.net") {
		t.Fatalf("acme error leaked CNAME target: %s", acmeConflict.text)
	}

	// History pagination (limit=1) + invalid cursor + restore with Later warning + scope=instant.
	b1 := x.putRecord("example.com", "hist", "A", "192.0.2.1")
	b2 := x.putRecord("example.com", "hist", "A", "192.0.2.2")
	_ = b2

	hp1 := x.callTool(tok, "get_history", map[string]any{"zone": "example.com", "limit": 1})
	if hp1.isError {
		t.Fatalf("get_history page 1 failed: %s", hp1.text)
	}
	cur, _ := hp1.data["next_cursor"].(string)
	if cur == "" {
		t.Fatalf("expected next_cursor on history page 1: %s", hp1.text)
	}
	hp2 := x.callTool(tok, "get_history", map[string]any{"zone": "example.com", "limit": 1, "cursor": cur})
	if hp2.isError {
		t.Fatalf("get_history page 2 failed: %s", hp2.text)
	}
	badHCur := x.callTool(tok, "get_history", map[string]any{"zone": "example.com", "cursor": "invalid"})
	if !badHCur.isError || badHCur.errCode != "invalid_cursor" {
		t.Fatalf("bad history cursor: got isError=%v code=%q", badHCur.isError, badHCur.errCode)
	}

	// Restore b1 with scope=instant previews reverting the whole zone to b1.
	dryInst := x.callTool(tok, "restore", map[string]any{
		"zone":    "example.com",
		"scope":   "instant",
		"batch":   b1.String(),
		"dry_run": true,
	})
	if dryInst.isError || !strings.Contains(dryInst.text, "192.0.2.1") {
		t.Fatalf("restore instant dry_run failed: %s", dryInst.text)
	}

	// Restore b1 with scope=batch while b2 changed hist later -> restoreWarnings includes Later warning!
	dryBatchLater := x.callTool(tok, "restore", map[string]any{
		"zone":    "example.com",
		"scope":   "batch",
		"batch":   b1.String(),
		"dry_run": true,
	})
	if dryBatchLater.isError || !strings.Contains(dryBatchLater.text, "changed again after the batch") {
		t.Fatalf("expected Later warning in restore batch: %s", dryBatchLater.text)
	}
}

type fakeSigner struct {
	status server.DNSSECStatus
	err    error
}

func (f *fakeSigner) Status(store.Key) (server.DNSSECStatus, error) {
	return f.status, f.err
}

func TestDNSSECViewsAndStorageProblems(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	tok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "admin-tok",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})

	// Enable DNSSEC to obtain a real DNSKEY, then wrap in fakeSigner to cover DS current/new, WaitUntil, CappedTTL, ErrNoMemory.
	realSt := x.enableDNSSEC("example.com")
	pubKey := realSt.Keys[0]
	dsBytes := append(binary.BigEndian.AppendUint16(nil, pubKey.Tag), 13, 2)
	dsBytes = append(dsBytes, make([]byte, 32)...)
	now := x.clock
	x.Signer = &fakeSigner{
		status: server.DNSSECStatus{
			DNSSEC: store.DNSSEC{
				State:   store.DNSSECRolling,
				Denial:  store.DenialNSEC3,
				Version: store.Version{Time: 1000, Server: 1},
			},
			Denial:  store.DenialNSEC3,
			Step:    server.StepWaitDS,
			Until:   now.Add(1500 * time.Millisecond),
			Actions: []store.DNSSECAction{store.ConfirmDS, store.CancelDNSSEC},
			Keys: []server.KeyStatus{
				pubKey,
				{Tag: 1, Role: store.KeySpare, Created: now, DNSKEY: []byte{1, 2}}, // invalid public key skipped
			},
			DS: []server.DSStatus{
				{Tag: pubKey.Tag, Data: dsBytes, New: true},
				{Tag: pubKey.Tag, Data: dsBytes, New: false},
			},
			Err:       server.ErrNoMemory,
			Answers:   server.StateWithheld,
			CappedTTL: 3,
		},
	}

	res := x.callTool(tok, "get_dnssec", map[string]any{"zone": "example.com"})
	if res.isError {
		t.Fatalf("fakeSigner get_dnssec failed: %s", res.text)
	}
	for _, want := range []string{`"use":"new"`, `"use":"current"`, "SERVFAIL", "TTL above 4 days", "not fit in the memory"} {
		if !strings.Contains(res.text, want) {
			t.Errorf("get_dnssec missing %q: %s", want, res.text)
		}
	}

	// Signer == nil returns internal_error safely.
	x.Signer = nil
	nilSigner := x.callTool(tok, "get_dnssec", map[string]any{"zone": "example.com"})
	if !nilSigner.isError || nilSigner.errCode != "internal_error" {
		t.Fatalf("nil Signer: got isError=%v code=%q", nilSigner.isError, nilSigner.errCode)
	}

	// Peers > 0 without SyncProvider falls back to "isolated" for self.
	x.Peers = 2
	x.Sync = nil
	x.addServerRecord(x.store.ServerID().String(), "ns1", []string{"192.0.2.1:2054"}, "0.0.5")
	iso := x.callTool(tok, "get_servers", nil)
	if iso.isError || !strings.Contains(iso.text, `"state":"isolated"`) {
		t.Fatalf("expected isolated fallback state: %s", iso.text)
	}

	// Storage error mappings (problemOf / storageProblem).
	errCases := []struct {
		err   error
		write bool
		want  string
	}{
		{store.ErrCommitUnknown, true, "result_unknown"},
		{server.ErrNoMemory, true, "not_enough_memory"},
		{store.ErrNotSigned, true, "overloaded"},
		{store.ErrPrivateMissing, true, "secret_missing"},
		{store.ErrWritesStopped, true, "writes_stopped"},
		{store.ErrWritesStopped, false, "storage_unavailable"},
		{store.ErrFull, true, "storage_full"},
		{store.ErrFull, false, "storage_unavailable"},
		{store.ErrIO, false, "storage_unavailable"},
		{store.ErrClosed, false, "not_ready"},
		{context.DeadlineExceeded, false, "overloaded"},
		{errors.New("unexpected"), false, "internal_error"},
	}
	for _, tc := range errCases {
		p := problemOf(tc.err, tc.write)
		if p.code != tc.want {
			t.Errorf("problemOf(%v, %v) = %q, want %q", tc.err, tc.write, p.code, tc.want)
		}
		if p.Error() == "" {
			t.Errorf("problem.Error() empty for %q", p.code)
		}
		_ = p.Unwrap()
	}

	// Client IPv6 + trusted proxy X-Forwarded-For chain + invalid hop + addressKey IPv6 /56.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/mcp", nil)
	req.RemoteAddr = "[2001:db8::1]:443"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-For", "garbage, 2001:db8:abcd:1::5, 2001:db8::2")
	c := clientOf(req, []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")})
	if !c.secure || c.address != netip.MustParseAddr("2001:db8:abcd:1::5") {
		t.Fatalf("clientOf IPv6 proxy = %+v", c)
	}
	k1 := addressKey(netip.MustParseAddr("2001:db8:abcd:1::5"))
	k2 := addressKey(netip.MustParseAddr("2001:db8:abcd:1::99"))
	if k1 != k2 {
		t.Fatal("IPv6 addresses in same /56 should share rate limit key")
	}

	// Budget exhaustion and hold cancellation.
	var b budget
	b.limit = 10
	free := b.take(8)
	if free == nil {
		t.Fatal("expected budget take to succeed")
	}
	if b.take(5) != nil {
		t.Fatal("expected budget take over limit to fail")
	}
	free()

	// Fill all maxLarge slots and verify hold respects canceled context.
	zone := mustName("example.com")
	frees := make([]func(), maxLarge)
	for i := range maxLarge {
		_, _, f, err := x.hold(&request{Context: t.Context()}, "example.com", auth.Viewer, zone, auth.Viewer)
		if err != nil {
			t.Fatalf("hold %d failed: %v", i, err)
		}
		frees[i] = f
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, _, err := x.hold(&request{Context: canceled}, "example.com", auth.Viewer, zone, auth.Viewer); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from hold, got %v", err)
	}
	for _, f := range frees {
		f()
	}

	// Also cover toolSuccessResult and toolErrorResult marshaling and nameText root.
	if nameText(dns.Name{}) != "." {
		t.Fatalf("nameText(root) = %q", nameText(dns.Name{}))
	}
	if got := cut(strings.Repeat("x", 2500)); len(got) != 2000 {
		t.Fatalf("cut len = %d, want 2000", len(got))
	}
	badRes := toolSuccessResult(make(chan int))
	if !badRes.IsError {
		t.Fatal("expected unmarshalable payload to yield isError=true")
	}
	// Verify JSON-RPC error on read failure from store.
	x.store.setErrors(store.ErrIO, nil)
	defer x.store.setErrors(nil, nil)
	ioFail := x.callTool(tok, "get_zone", map[string]any{"zone": "example.com"})
	if !ioFail.isError || ioFail.errCode != "storage_unavailable" {
		t.Fatalf("store ErrIO: got isError=%v code=%q", ioFail.isError, ioFail.errCode)
	}
	// Verify allowedTools does not swallow revocation/system errors from Check(ManageServer),
	// even when there are zero zones in the store.
	empty := newTester(t)
	revVal, revID, revVer := empty.createToken("admin", auth.NewToken{
		Name:  "revoked-during-list",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	caller, err := empty.Auth.Token(t.Context(), config.NewSecret(revVal), store.SourceMCP)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := caller.Identity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	empty.deleteToken("admin", revID, revVer)
	if _, err := empty.allowedTools(&request{Context: t.Context(), caller: caller, identity: identity}); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("allowedTools after token revocation: got %v, want auth.ErrUnauthenticated", err)
	}

	// Ensure json.RawMessage check doesn't complain.
	var raw json.RawMessage
	_ = raw
}

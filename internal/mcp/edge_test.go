package mcp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/patrickbrandao/udns-server/internal/api"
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

func (f *fakeSigner) Change(context.Context, store.DNSSECChange) (store.Result, error) {
	return store.Result{}, f.err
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

	// Budget exhaustion (global + per-key) and hold cancellation.
	var b budget
	b.limit = 10
	b.perKey = 8
	bk1, bk2 := credentialKey("k1"), credentialKey("k2")
	if !b.add(bk1, 8) {
		t.Fatal("expected budget add to succeed")
	}
	if b.add(bk1, 1) {
		t.Fatal("expected budget add over perKey to fail")
	}
	if b.add(bk2, 5) {
		t.Fatal("expected budget add over global limit to fail")
	}
	if !b.add(bk2, 2) {
		t.Fatal("expected second key add within remaining global cap to succeed")
	}
	b.release(bk1, 8)
	b.release(bk2, 2)
	if used, keys := b.keyUsage(bk1); used != 0 || keys != 0 || b.total() != 0 {
		t.Fatalf("budget leaked after release: used=%d keys=%d total=%d", used, keys, b.total())
	}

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

type mcpDeadlineSpyWriter struct {
	hdr            http.Header
	status         int
	readDeadlines  []time.Time
	writeDeadlines []time.Time
	events         []string
}

func (w *mcpDeadlineSpyWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = make(http.Header)
	}
	return w.hdr
}

func (w *mcpDeadlineSpyWriter) WriteHeader(code int) { w.status = code }

func (w *mcpDeadlineSpyWriter) Write(p []byte) (int, error) {
	w.events = append(w.events, "write")
	return len(p), nil
}

func (w *mcpDeadlineSpyWriter) Flush() {
	w.events = append(w.events, "flush")
}

func (w *mcpDeadlineSpyWriter) SetReadDeadline(t time.Time) error {
	w.readDeadlines = append(w.readDeadlines, t)
	if t.IsZero() {
		w.events = append(w.events, "clearRead")
	} else {
		w.events = append(w.events, "setRead")
	}
	return nil
}

func (w *mcpDeadlineSpyWriter) SetWriteDeadline(t time.Time) error {
	w.writeDeadlines = append(w.writeDeadlines, t)
	if t.IsZero() {
		w.events = append(w.events, "clearWrite")
	} else {
		w.events = append(w.events, "setWrite")
	}
	return nil
}

func generateMCPH3Cert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "mcp006.example.net"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"mcp006.example.net", "localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

func TestAudit006MCPDeadlines(t *testing.T) {
	x := newTester(t)
	tok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "mcp-deadline",
		Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
	})

	// 1. HTTP/1.1 ping flushes BEFORE clearing SetWriteDeadline.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.ProtoMajor = 1
	req.RemoteAddr = "127.0.0.1:443"
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	spy := &mcpDeadlineSpyWriter{}
	x.ServeHTTP(spy, req)
	if spy.status != http.StatusOK {
		t.Fatalf("MCP ping status = %d, want 200", spy.status)
	}
	wantH1 := []string{"setRead", "clearRead", "setWrite", "write", "flush", "clearWrite"}
	if strings.Join(spy.events, ",") != strings.Join(wantH1, ",") {
		t.Fatalf("MCP HTTP/1.1 events = %v, want %v", spy.events, wantH1)
	}

	// 2. HTTP/1.1 202 Accepted notification (body == nil) sets Content-Length: 0 and flushes before clearWrite.
	reqNotif, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if err != nil {
		t.Fatal(err)
	}
	reqNotif.ProtoMajor = 1
	reqNotif.RemoteAddr = "127.0.0.1:443"
	reqNotif.Header.Set("Authorization", "Bearer "+tok)
	reqNotif.Header.Set("Content-Type", "application/json")
	spyNotif := &mcpDeadlineSpyWriter{}
	x.ServeHTTP(spyNotif, reqNotif)
	if spyNotif.status != http.StatusAccepted {
		t.Fatalf("MCP notification status = %d, want 202", spyNotif.status)
	}
	if got := spyNotif.Header().Get("Content-Length"); got != "0" {
		t.Fatalf("MCP 202 Content-Length = %q, want 0", got)
	}
	wantNotif := []string{"setRead", "clearRead", "setWrite", "flush", "clearWrite"}
	if strings.Join(spyNotif.events, ",") != strings.Join(wantNotif, ",") {
		t.Fatalf("MCP 202 events = %v, want %v", spyNotif.events, wantNotif)
	}

	// 3. HTTP/3 notification keeps write deadline armed through stream FIN (no clearWrite).
	reqH3Notif, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	reqH3Notif.ProtoMajor = 3
	reqH3Notif.RemoteAddr = "127.0.0.1:443"
	reqH3Notif.Header.Set("Authorization", "Bearer "+tok)
	reqH3Notif.Header.Set("Content-Type", "application/json")
	spyH3 := &mcpDeadlineSpyWriter{}
	x.ServeHTTP(spyH3, reqH3Notif)
	wantH3 := []string{"setRead", "setWrite"}
	if strings.Join(spyH3.events, ",") != strings.Join(wantH3, ",") {
		t.Fatalf("MCP HTTP/3 202 events = %v, want %v", spyH3.events, wantH3)
	}

	// 4. Real HTTP/3 slowloris body against /mcp aborts at readTimeout and releases s.bodies and s.rate.
	x.readTimeout = 150 * time.Millisecond
	x.writeTimeout = 2 * time.Second
	cert, pool := generateMCPH3Cert(t)
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	srv := api.Serve(t.Context(), ln, api.ServerOptions{
		Handler:   x.Server,
		TLS:       &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
		HTTP3:     true,
		HTTP3Conn: pc,
		Failed:    func(err error) { t.Errorf("server failed: %v", err) },
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	ua, ok := srv.HTTP3Addr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("HTTP3Addr = %T, want *net.UDPAddr", srv.HTTP3Addr())
	}
	h3Tr := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "mcp006.example.net", MinVersion: tls.VersionTLS13},
	}
	defer func() { _ = h3Tr.Close() }()
	client := &http.Client{Transport: h3Tr}

	pr, pw := io.Pipe()
	go func() { _, _ = pw.Write([]byte("{")) }()
	defer func() { _ = pw.Close() }()
	reqCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	slowReq, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, fmt.Sprintf("https://127.0.0.1:%d/mcp", ua.Port), pr)
	slowReq.Header.Set("Authorization", "Bearer "+tok)
	slowReq.Header.Set("Content-Type", "application/json")
	res, err := client.Do(slowReq)
	if err != nil {
		t.Fatalf("HTTP/3 slow MCP POST failed: %v", err)
	}
	raw, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest || res.ProtoMajor != 3 {
		t.Fatalf("HTTP/3 slow MCP POST status=%d proto=%s body=%s, want 400 HTTP/3", res.StatusCode, res.Proto, raw)
	}
	if !strings.Contains(string(raw), "The body did not arrive whole, or in time.") {
		t.Fatalf("HTTP/3 slow MCP POST body = %s, want body timeout detail", raw)
	}
	if got := x.bodies.total(); got != 0 {
		t.Fatalf("MCP s.bodies leaked %d bytes after HTTP/3 slowloris", got)
	}
	if _, keys := x.bodies.keyUsage(accountKey("admin")); keys != 0 {
		t.Fatalf("MCP s.bodies leaked %d active keys after HTTP/3 slowloris", keys)
	}
	x.rate.mu.Lock()
	if e := x.rate.keys[credentialKey(tok)]; e != nil {
		if r, ok := e.Value.(*rated); ok && r.active != 0 {
			x.rate.mu.Unlock()
			t.Fatalf("MCP rate limiter leaked active=%d slots after HTTP/3 slowloris", r.active)
		}
	}
	x.rate.mu.Unlock()
}

func measureAllocsBytes(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	if after.TotalAlloc < before.TotalAlloc {
		return 0
	}
	return after.TotalAlloc - before.TotalAlloc
}

func TestAudit030BoundedJSONAndPreHoldAuth(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	x.addZone("other.example")

	// Create a secondary zone directly in store to verify zone_read_only happens before hold/expansion.
	secZone := mustName("secondary.example")
	secData := store.EncodeZoneData(store.ZoneData{Kind: store.ZoneKindSecondary})
	if _, err := x.store.Commit(t.Context(), x.operator().Edit(
		store.EditItem{Key: store.ZoneKey(secZone), Value: store.Value{Data: secData}},
	)); err != nil {
		t.Fatal(err)
	}

	x.addAccount("viewer", false)
	x.setPermission("viewer", "example.com", auth.Viewer)
	x.addAccount("editor", false)
	x.setPermission("editor", "example.com", auth.Editor)
	x.setPermission("editor", "secondary.example", auth.Editor)

	viewerTok, _, _ := x.createToken("viewer", auth.NewToken{
		Name:  "viewer-030",
		Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
	})
	editorTok, _, _ := x.createToken("editor", auth.NewToken{
		Name:  "editor-030",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true},
	})
	acmeViewerTok, _, _ := x.createToken("viewer", auth.NewToken{
		Name:  "acme-viewer-030",
		Scope: auth.Scope{Role: auth.Viewer, Zones: []dns.Name{mustName("example.com")}, ACMEOnly: true},
	})
	acmeEditorTok, _, _ := x.createToken("editor", auth.NewToken{
		Name:  "acme-editor-030",
		Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}, ACMEOnly: true},
	})

	// Build ~800 KiB - 900 KiB raw JSON payloads (under maxBody = 1 MiB) that used to amplify to 33-66 MiB.
	const (
		manyObjects = 100_000
		manyStrings = 200_000
		manyWeights = 350_000
	)
	bigChangesArr := "[" + strings.Repeat(`{"a":1},`, manyObjects-1) + `{"a":1}]`
	bigRecordsArr := "[" + strings.Repeat(`"a",`, manyStrings-1) + `"a"]`
	bigWeightsArr := "[" + strings.Repeat(`1,`, manyWeights-1) + `1]`
	bigImportText := strings.Repeat("a 300 IN A 192.0.2.1\\n", 40_000) // ~880 KiB

	buildRPC := func(tool, rawArgs string) []byte {
		payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + rawArgs + `}}`)
		if len(payload) > maxBody {
			t.Fatalf("test payload for %s exceeds maxBody: %d > %d", tool, len(payload), maxBody)
		}
		return payload
	}

	execRaw := func(token string, payload []byte, timeout time.Duration) (parsedToolCall, uint64) {
		t.Helper()
		x.advanceClock(time.Second)
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://ns1.example.net/mcp", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.RemoteAddr = remoteClient
		req.TLS = &tls.ConnectionState{}
		rec := httptest.NewRecorder()

		allocBytes := measureAllocsBytes(func() {
			x.ServeHTTP(rec, req)
		})

		out := parsedToolCall{
			rpc: parsedRPC{status: rec.Code, header: rec.Header(), raw: rec.Body.Bytes()},
		}
		if rec.Code == http.StatusOK && rec.Header().Get("Content-Type") == "application/json" {
			if err := json.Unmarshal(out.rpc.raw, &out.rpc.resp); err != nil {
				t.Fatalf("decode rpc response: %v", err)
			}
			if out.rpc.resp.Error == nil {
				var tr callToolResult
				if err := json.Unmarshal(out.rpc.resp.Result, &tr); err != nil {
					t.Fatalf("decode tool result: %v", err)
				}
				out.isError = tr.IsError
				if len(tr.Content) > 0 {
					out.text = tr.Content[0].Text
					_ = json.Unmarshal([]byte(out.text), &out.data)
					if code, ok := out.data["code"].(string); ok {
						out.errCode = code
					}
				}
			}
		}
		return out, allocBytes
	}

	const maxAllowedAlloc = 12 << 20 // 12 MiB ceiling (vs ~47-100+ MiB pre-fix amplification)

	// 1. Fill all maxLarge slots: unauthorized, out-of-scope, missing-zone, and secondary-zone calls
	//    must be rejected BEFORE s.hold (never blocking/returning overloaded) and without expanding payloads.
	t.Run("pre_hold_rejection_and_bounded_alloc", func(t *testing.T) {
		for range maxLarge {
			x.large <- struct{}{}
		}
		defer func() {
			for range maxLarge {
				<-x.large
			}
		}()

		cases := []struct {
			name        string
			token       string
			payload     []byte
			wantCode    string
			forbidText  string
			requireText string
		}{
			{
				name:     "viewer_apply_changes_in_zone",
				token:    viewerTok,
				payload:  buildRPC("apply_changes", `{"zone":"example.com","changes":`+bigChangesArr+`}`),
				wantCode: "forbidden",
			},
			{
				name:     "viewer_apply_changes_out_of_scope",
				token:    viewerTok,
				payload:  buildRPC("apply_changes", `{"zone":"other.example","changes":`+bigChangesArr+`}`),
				wantCode: "not_found",
			},
			{
				name:     "acme_viewer_apply_changes_in_zone",
				token:    acmeViewerTok,
				payload:  buildRPC("apply_changes", `{"zone":"example.com","changes":`+bigChangesArr+`}`),
				wantCode: "forbidden",
			},
			{
				name:     "acme_editor_apply_changes_out_of_scope",
				token:    acmeEditorTok,
				payload:  buildRPC("apply_changes", `{"zone":"other.example","changes":`+bigChangesArr+`}`),
				wantCode: "not_found",
			},
			{
				name:     "viewer_import_zone_in_zone",
				token:    viewerTok,
				payload:  buildRPC("import_zone", `{"zone":"example.com","content":"`+bigImportText+`"}`),
				wantCode: "forbidden",
			},
			{
				name:     "acme_editor_import_zone",
				token:    acmeEditorTok,
				payload:  buildRPC("import_zone", `{"zone":"example.com","content":"`+bigImportText+`"}`),
				wantCode: "credential_not_accepted",
			},
			{
				name:     "secondary_zone_apply_changes",
				token:    editorTok,
				payload:  buildRPC("apply_changes", `{"zone":"secondary.example","changes":`+bigChangesArr+`}`),
				wantCode: "zone_read_only",
			},
			{
				name:     "secondary_zone_import_zone",
				token:    editorTok,
				payload:  buildRPC("import_zone", `{"zone":"secondary.example","content":"`+bigImportText+`"}`),
				wantCode: "zone_read_only",
			},
			{
				name:        "missing_zone_apply_changes_no_spurious_unknown_field",
				token:       editorTok,
				payload:     buildRPC("apply_changes", `{"changes":`+bigChangesArr+`}`),
				wantCode:    "invalid_request",
				requireText: `"field":"zone"`,
				forbidText:  "does not exist",
			},
			{
				name:        "missing_zone_import_zone_no_spurious_unknown_field",
				token:       editorTok,
				payload:     buildRPC("import_zone", `{"content":"`+bigImportText+`"}`),
				wantCode:    "invalid_request",
				requireText: `"field":"zone"`,
				forbidText:  "does not exist",
			},
			{
				name:        "missing_zone_restore_no_spurious_unknown_field",
				token:       editorTok,
				payload:     buildRPC("restore", `{"scope":"batch","batch":"019c14182c00000000a1b2c3d4e5f607"}`),
				wantCode:    "invalid_request",
				requireText: `"field":"zone"`,
				forbidText:  "does not exist",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				// x.large stays full for the entire call: any path that reaches s.hold
				// cannot proceed and must time out as "overloaded".
				res, allocBytes := execRaw(tc.token, tc.payload, 5*time.Second)
				if res.rpc.status != http.StatusOK || !res.isError || res.errCode != tc.wantCode {
					t.Fatalf("status=%d isError=%v code=%q text=%s, want code=%q",
						res.rpc.status, res.isError, res.errCode, res.text, tc.wantCode)
				}
				if tc.requireText != "" && !strings.Contains(res.text, tc.requireText) {
					t.Errorf("response missing %q: %s", tc.requireText, res.text)
				}
				if tc.forbidText != "" && strings.Contains(res.text, tc.forbidText) {
					t.Errorf("response unexpectedly contained %q: %s", tc.forbidText, res.text)
				}
				if len(x.large) != maxLarge {
					t.Fatalf("s.large len = %d, want %d", len(x.large), maxLarge)
				}
				if allocBytes > maxAllowedAlloc {
					t.Fatalf("allocated %d bytes (%.2f MiB), exceeds %d MiB cap",
						allocBytes, float64(allocBytes)/(1<<20), maxAllowedAlloc>>20)
				}
			})
		}
	})

	// 2. Authorized callers hitting oversized arrays (changes, records, weights) behind s.hold
	//    must abort in streaming without allocating all ~100k-350k elements.
	t.Run("streaming_cutoff_for_authorized_callers", func(t *testing.T) {
		cases := []struct {
			name        string
			token       string
			payload     []byte
			requireText string
		}{
			{
				name:        "editor_100k_changes_objects",
				token:       editorTok,
				payload:     buildRPC("apply_changes", `{"zone":"example.com","changes":`+bigChangesArr+`}`),
				requireText: "Must be a list of 1 to 1000 objects.",
			},
			{
				name:        "acme_editor_100k_changes_objects",
				token:       acmeEditorTok,
				payload:     buildRPC("apply_changes", `{"zone":"example.com","changes":`+bigChangesArr+`}`),
				requireText: "Must be a list of 1 to 1000 objects.",
			},
			{
				name:        "editor_200k_records_texts",
				token:       editorTok,
				payload:     buildRPC("apply_changes", `{"zone":"example.com","changes":[{"op":"put","name":"w","type":"TXT","version":null,"records":`+bigRecordsArr+`}]}`),
				requireText: "Must be a list of 1 to 2500 items.",
			},
			{
				name:        "editor_350k_weights",
				token:       editorTok,
				payload:     buildRPC("apply_changes", `{"zone":"example.com","changes":[{"op":"put","name":"w","type":"A","version":null,"records":["192.0.2.1"],"weights":`+bigWeightsArr+`}]}`),
				requireText: "Must be a list of positive whole numbers.",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, allocBytes := execRaw(tc.token, tc.payload, 5*time.Second)
				if res.rpc.status != http.StatusOK || !res.isError || res.errCode != "invalid_request" {
					t.Fatalf("status=%d isError=%v code=%q text=%s, want invalid_request",
						res.rpc.status, res.isError, res.errCode, res.text)
				}
				if !strings.Contains(res.text, tc.requireText) {
					t.Errorf("response missing %q: %s", tc.requireText, res.text)
				}
				if allocBytes > maxAllowedAlloc {
					t.Fatalf("allocated %d bytes (%.2f MiB), exceeds %d MiB cap",
						allocBytes, float64(allocBytes)/(1<<20), maxAllowedAlloc>>20)
				}
			})
		}
	})

	// 3. Direct form streaming edge cases: null items, duplicate keys, trailing tokens, and findings rewind.
	t.Run("form_streaming_edge_cases", func(t *testing.T) {
		// objects rejects [null], duplicate keys in item, and trailing tokens.
		for _, raw := range []string{`[null]`, `[{"a":1,"a":2}]`, `[{"a":1}] {}`, `[]`, `123`} {
			f := &form{what: "arguments", fields: map[string]jsontext.Value{"changes": jsontext.Value(raw)}, known: map[string]bool{}}
			if got := f.objects("changes", 10); got != nil || len(f.findings) != 1 {
				t.Errorf("objects(%s): got=%v findings=%v, want nil with 1 finding", raw, got, f.findings)
			}
		}

		// texts with >most elements rewinds any per-item findings from earlier non-string items.
		f := &form{
			what:   "arguments",
			fields: map[string]jsontext.Value{"records": jsontext.Value(`[123,"a","b"]`)},
			known:  map[string]bool{},
		}
		if got := f.texts("records", 2); got != nil || len(f.findings) != 1 || f.findings[0].Index != nil {
			t.Fatalf("texts overflow rewind: got=%v findings=%+v, want 1 list-level finding", got, f.findings)
		}

		// texts rejects trailing tokens.
		fTrail := &form{
			what:   "arguments",
			fields: map[string]jsontext.Value{"records": jsontext.Value(`["a"] "b"`)},
			known:  map[string]bool{},
		}
		if got := fTrail.texts("records", 10); got != nil || len(fTrail.findings) != 1 {
			t.Fatalf("texts trailing token: got=%v findings=%+v", got, fTrail.findings)
		}

		// readPositiveUint32s handles empty, invalid items, overflow, and trailing tokens.
		if vals, bad, ok := readPositiveUint32s(jsontext.Value(`[]`), 5); !ok || len(vals) != 0 || len(bad) != 0 {
			t.Fatalf("readPositiveUint32s([]): vals=%v bad=%v ok=%v", vals, bad, ok)
		}
		if vals, bad, ok := readPositiveUint32s(jsontext.Value(`[1,0,-1,"x"]`), 5); !ok || len(vals) != 4 || len(bad) != 3 {
			t.Fatalf("readPositiveUint32s(mixed): vals=%v bad=%v ok=%v", vals, bad, ok)
		}
		if _, _, ok := readPositiveUint32s(jsontext.Value(`[1,2,3]`), 2); ok {
			t.Fatal("readPositiveUint32s overflow should return ok=false")
		}
		if _, _, ok := readPositiveUint32s(jsontext.Value(`[1] 2`), 5); ok {
			t.Fatal("readPositiveUint32s trailing token should return ok=false")
		}

		// readForm rejects a 65-key object with invalid_request (not malformed_request).
		var f65 strings.Builder
		f65.WriteByte('{')
		for i := range maxObjectFields + 1 {
			if i > 0 {
				f65.WriteByte(',')
			}
			f65.WriteByte('"')
			f65.WriteString(strconv.FormatInt(int64(i), 36))
			f65.WriteString(`":1`)
		}
		f65.WriteByte('}')
		if _, err := readForm(jsontext.Value(f65.String())); err == nil {
			t.Fatal("readForm with >maxObjectFields should fail")
		} else if p := problemOf(err, false); p.code != "invalid_request" {
			t.Fatalf("readForm with >maxObjectFields: got code=%q, want invalid_request", p.code)
		}
	})

	// 4. Wide JSON objects with 100,000 short distinct keys (~852 KiB) in envelope, params, or arguments
	//    must be rejected immediately with bounded memory (no ~13+ MiB duplicate-key map explosion).
	t.Run("wide_object_100k_keys", func(t *testing.T) {
		var wb strings.Builder
		wb.Grow(900 << 10)
		wb.WriteByte('{')
		for i := range 100_000 {
			if i > 0 {
				wb.WriteByte(',')
			}
			wb.WriteByte('"')
			wb.WriteString(strconv.FormatInt(int64(i), 36))
			wb.WriteString(`":1`)
		}
		wb.WriteByte('}')
		wideObj := wb.String()

		wideCases := []struct {
			name       string
			token      string
			payload    []byte
			wantStatus int
			wantCode   int
		}{
			{
				name:       "envelope_100k_keys",
				token:      viewerTok,
				payload:    []byte(wideObj),
				wantStatus: http.StatusBadRequest,
				wantCode:   codeInvalidRequest,
			},
			{
				name:       "params_100k_keys",
				token:      viewerTok,
				payload:    []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":` + wideObj + `}`),
				wantStatus: http.StatusOK,
				wantCode:   codeInvalidParams,
			},
			{
				name:       "arguments_100k_keys",
				token:      viewerTok,
				payload:    buildRPC("apply_changes", wideObj),
				wantStatus: http.StatusOK,
				wantCode:   codeInvalidParams,
			},
			{
				name:       "wide_object_broken_json_tail",
				token:      viewerTok,
				payload:    []byte(wideObj[:len(wideObj)-1] + `,broken`),
				wantStatus: http.StatusBadRequest,
				wantCode:   codeParseError,
			},
		}

		for _, tc := range wideCases {
			t.Run(tc.name, func(t *testing.T) {
				x.advanceClock(time.Second)
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/mcp", bytes.NewReader(tc.payload))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+tc.token)
				req.RemoteAddr = remoteClient
				req.TLS = &tls.ConnectionState{}
				rec := httptest.NewRecorder()

				allocBytes := measureAllocsBytes(func() {
					x.ServeHTTP(rec, req)
				})
				if rec.Code != tc.wantStatus {
					t.Fatalf("status=%d body=%s, want %d", rec.Code, rec.Body.String(), tc.wantStatus)
				}
				var decoded rpcResponse
				if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
					t.Fatalf("decode rpc response: %v (raw=%s)", err, rec.Body.String())
				}
				if decoded.Error == nil || decoded.Error.Code != tc.wantCode {
					t.Fatalf("rpc error=%+v, want code %d", decoded.Error, tc.wantCode)
				}
				if allocBytes > maxAllowedAlloc {
					t.Fatalf("allocated %d bytes (%.2f MiB), exceeds %d MiB cap",
						allocBytes, float64(allocBytes)/(1<<20), maxAllowedAlloc>>20)
				}
			})
		}
	})
}

type mcpBlockingBody struct {
	prefix  []byte
	entered chan struct{}
	once    sync.Once
	release <-chan struct{}
	err     error
}

func (b *mcpBlockingBody) Read(p []byte) (int, error) {
	if len(b.prefix) > 0 {
		n := copy(p, b.prefix)
		b.prefix = b.prefix[n:]
		return n, nil
	}
	b.once.Do(func() { close(b.entered) })
	<-b.release
	if b.err != nil {
		return 0, b.err
	}
	return 0, io.EOF
}

func (b *mcpBlockingBody) Close() error { return nil }

func TestAudit042MCPIncrementalBodyBudget(t *testing.T) {
	t.Run("BudgetUnitAndPerKeyIsolation", func(t *testing.T) {
		b := budget{limit: 100, perKey: 40}
		k1, k2 := credentialKey("t1"), credentialKey("t2")
		if !b.add(k1, 0) || !b.add(k1, -1) {
			t.Fatal("non-positive add must succeed as no-op")
		}
		if !b.add(k1, 40) || b.add(k1, 1) || b.add(k1, math.MaxInt64) {
			t.Fatal("perKey / overflow boundary failed")
		}
		if !b.add(k2, 40) {
			t.Fatal("second key should have its own perKey quota")
		}
		b.release(k1, 40)
		b.release(k2, 40)
		if _, keys := b.keyUsage(k1); keys != 0 || b.total() != 0 {
			t.Fatalf("budget leaked: total=%d keys=%d", b.total(), keys)
		}
	})

	// 16 stalled 0-byte requests from a viewer token (with Content-Length: 1 MiB or chunked -1)
	// must reserve 0 bytes and never block MCP calls from another token.
	t.Run("Viewer16SlowZeroByteBodiesDoNotBlockOtherToken", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		x.addAccount("viewer", false)
		x.setPermission("viewer", "example.com", auth.Viewer)
		viewerTok, _, _ := x.createToken("viewer", auth.NewToken{
			Name:  "viewer-slow-042",
			Scope: auth.Scope{Role: auth.Viewer, Zones: []dns.Name{mustName("example.com")}},
		})
		adminTok, _, _ := x.createToken("admin", auth.NewToken{
			Name:  "admin-ok-042",
			Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
		})

		release := make(chan struct{})
		entered := make([]chan struct{}, 16)
		statuses := make([]int, 16)
		var wg sync.WaitGroup
		for i := range 16 {
			entered[i] = make(chan struct{})
			bb := &mcpBlockingBody{entered: entered[i], release: release, err: context.DeadlineExceeded}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/mcp", bb)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+viewerTok)
			req.RemoteAddr = remoteClient
			req.TLS = &tls.ConnectionState{}
			if i%2 == 0 {
				req.ContentLength = maxBody
			} else {
				req.ContentLength = -1
			}
			wg.Add(1)
			go func(idx int, r *http.Request) {
				defer wg.Done()
				rec := httptest.NewRecorder()
				x.ServeHTTP(rec, r)
				statuses[idx] = rec.Code
			}(i, req)
		}
		for i, ch := range entered {
			select {
			case <-ch:
			case <-time.After(3 * time.Second):
				t.Fatalf("MCP slow request %d did not enter Body.Read", i)
			}
		}

		if used, keys := x.bodies.keyUsage(accountKey("viewer")); used != 0 || keys != 0 || x.bodies.total() != 0 {
			t.Fatalf("0-byte slow MCP requests pre-reserved s.bodies: total=%d keyUsed=%d keys=%d",
				x.bodies.total(), used, keys)
		}

		// Another token's ping and write tool succeed cleanly while all 16 viewer requests are stalled.
		pingReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		pingReq.Header.Set("Content-Type", "application/json")
		pingReq.Header.Set("Authorization", "Bearer "+adminTok)
		pingReq.RemoteAddr = remoteClient
		pingReq.TLS = &tls.ConnectionState{}
		pingRec := httptest.NewRecorder()
		x.ServeHTTP(pingRec, pingReq)
		if pingRec.Code != http.StatusOK {
			t.Fatalf("admin MCP ping while viewer stalled: status=%d body=%s, want 200", pingRec.Code, pingRec.Body.String())
		}

		applyRes := x.callTool(adminTok, "apply_changes", map[string]any{
			"zone": "example.com",
			"changes": []map[string]any{
				{"op": "put", "name": "mcpok", "type": "A", "ttl": 300, "records": []string{"192.0.2.42"}, "version": nil},
			},
		})
		if applyRes.isError {
			t.Fatalf("admin MCP apply_changes while viewer stalled failed: %s", applyRes.text)
		}

		close(release)
		wg.Wait()
		for i, st := range statuses {
			if st != http.StatusBadRequest {
				t.Fatalf("MCP slow request %d status=%d, want 400", i, st)
			}
		}
		if _, keys := x.bodies.keyUsage(accountKey("viewer")); keys != 0 || x.bodies.total() != 0 {
			t.Fatalf("MCP s.bodies leaked after cleanup: total=%d keys=%d", x.bodies.total(), keys)
		}
	})

	// Even when a single viewer token actually streams 1 MiB across 16 concurrent MCP requests,
	// perKey = 4 MiB caps that account and keeps the remaining 12 MiB available for other accounts.
	t.Run("SingleTokenRealDataCappedAtPerKey4MiB", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		x.addAccount("viewer", false)
		x.setPermission("viewer", "example.com", auth.Viewer)
		viewerTok, _, _ := x.createToken("viewer", auth.NewToken{
			Name:  "viewer-flood-042",
			Scope: auth.Scope{Role: auth.Viewer, Zones: []dns.Name{mustName("example.com")}},
		})
		adminTok, _, _ := x.createToken("admin", auth.NewToken{
			Name:  "admin-ok2-042",
			Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
		})
		viewerKey := accountKey("viewer")

		// Wave 1: 4 concurrent requests stream 1 MiB each and stall before EOF -> exact 4 MiB perKey cap.
		releaseWave1 := make(chan struct{})
		wave1Entered := make([]chan struct{}, 4)
		var wave1WG sync.WaitGroup
		for i := range 4 {
			wave1Entered[i] = make(chan struct{})
			payload := make([]byte, maxBody)
			for j := range payload {
				payload[j] = ' '
			}
			bb := &mcpBlockingBody{prefix: payload, entered: wave1Entered[i], release: releaseWave1, err: context.DeadlineExceeded}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/mcp", bb)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+viewerTok)
			req.RemoteAddr = remoteClient
			req.TLS = &tls.ConnectionState{}
			req.ContentLength = maxBody
			wave1WG.Add(1)
			go func(r *http.Request) {
				defer wave1WG.Done()
				x.ServeHTTP(httptest.NewRecorder(), r)
			}(req)
		}
		for i, ch := range wave1Entered {
			select {
			case <-ch:
			case <-time.After(3 * time.Second):
				t.Fatalf("MCP wave1 request %d did not reach perKey hold", i)
			}
		}
		if used, keys := x.bodies.keyUsage(viewerKey); used != 4<<20 || keys != 1 || x.bodies.total() != 4<<20 {
			t.Fatalf("after MCP wave1: used=%d keys=%d total=%d, want 4MiB/1/4MiB", used, keys, x.bodies.total())
		}

		// Wave 2: 12 more requests from the same token (total 16) streaming real data are rejected with 503.
		var wave2WG sync.WaitGroup
		wave2Statuses := make([]int, 12)
		for i := range 12 {
			payload := strings.Repeat(" ", 64<<10)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/mcp", strings.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+viewerTok)
			req.RemoteAddr = remoteClient
			req.TLS = &tls.ConnectionState{}
			wave2WG.Add(1)
			go func(idx int, r *http.Request) {
				defer wave2WG.Done()
				rec := httptest.NewRecorder()
				x.ServeHTTP(rec, r)
				wave2Statuses[idx] = rec.Code
			}(i, req)
		}
		wave2WG.Wait()
		for i, st := range wave2Statuses {
			if st != http.StatusServiceUnavailable {
				t.Fatalf("MCP wave2 request %d status=%d, want 503 overloaded", i, st)
			}
		}
		if used, _ := x.bodies.keyUsage(viewerKey); used != 4<<20 || x.bodies.total() != 4<<20 {
			t.Fatalf("after MCP wave2: used=%d total=%d, want 4MiB/4MiB", used, x.bodies.total())
		}

		// Another token succeeds with a ~900 KiB MCP request while viewerTok holds its 4 MiB perKey cap.
		largePing := `{"jsonrpc":"2.0","id":7,"method":"ping"` + strings.Repeat(" ", 900<<10) + `}`
		adminReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/mcp", strings.NewReader(largePing))
		adminReq.Header.Set("Content-Type", "application/json")
		adminReq.Header.Set("Authorization", "Bearer "+adminTok)
		adminReq.RemoteAddr = remoteClient
		adminReq.TLS = &tls.ConnectionState{}
		adminRec := httptest.NewRecorder()
		x.ServeHTTP(adminRec, adminReq)
		if adminRec.Code != http.StatusOK {
			t.Fatalf("admin 900KiB MCP request while viewer at perKey: status=%d body=%s, want 200", adminRec.Code, adminRec.Body.String())
		}

		// Chunked oversized body (maxBody+1 with ContentLength=-1) returns 413 and leaks 0 bytes.
		overReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/mcp",
			strings.NewReader(strings.Repeat(" ", maxBody+1)))
		overReq.Header.Set("Content-Type", "application/json")
		overReq.Header.Set("Authorization", "Bearer "+adminTok)
		overReq.RemoteAddr = remoteClient
		overReq.TLS = &tls.ConnectionState{}
		overReq.ContentLength = -1
		overRec := httptest.NewRecorder()
		x.ServeHTTP(overRec, overReq)
		if overRec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("MCP chunked oversized body: status=%d body=%s, want 413", overRec.Code, overRec.Body.String())
		}

		close(releaseWave1)
		wave1WG.Wait()
		if _, keys := x.bodies.keyUsage(viewerKey); keys != 0 || x.bodies.total() != 0 {
			t.Fatalf("MCP s.bodies leaked after wave1 cleanup: total=%d keys=%d", x.bodies.total(), keys)
		}
	})
}

func TestAudit061MCPPerAccountBodyBudgetAcrossTokens(t *testing.T) {
	t.Run("RateKeyDomainSeparation", func(t *testing.T) {
		for _, v := range []string{"", "viewer", "192.0.2.1"} {
			if accountKey(v) == credentialKey(v) {
				t.Fatalf("accountKey(%q) collided with credentialKey(%q)", v, v)
			}
		}
		v4 := addressKey(netip.MustParseAddr("192.0.2.1"))
		v6 := addressKey(netip.MustParseAddr("2001:db8:0:1::1"))
		for _, k := range []rateKey{accountKey("viewer"), credentialKey("viewer")} {
			if k == v4 || k == v6 {
				t.Fatal("account/credential key collided with address key")
			}
		}
		k1, k2 := accountKey("viewer"), accountKey(strings.ToLower("VIEWER"))
		if k1 != k2 {
			t.Fatal("accountKey must be deterministic")
		}
		if accountKey("viewer") == accountKey("admin") {
			t.Fatal("distinct accounts must produce distinct accountKeys")
		}
	})

	// Four API tokens belonging to one viewer account sending slow 1 MiB bodies to POST /mcp
	// must share one aggregate 4 MiB cap (rejecting excess with 503 overloaded), leaving
	// 12 MiB free so other accounts are unaffected.
	t.Run("FourTokensSingleViewerCappedAt4MiB", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		x.addAccount("viewer", false)
		x.setPermission("viewer", "example.com", auth.Viewer)

		tokens := make([]string, 4)
		for i := range tokens {
			tok, _, _ := x.createToken("viewer", auth.NewToken{
				Name:  fmt.Sprintf("viewer-061-%d", i),
				Scope: auth.Scope{Role: auth.Viewer, Zones: []dns.Name{mustName("example.com")}},
			})
			tokens[i] = tok
		}
		adminTok, _, _ := x.createToken("admin", auth.NewToken{
			Name:  "admin-061",
			Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
		})
		viewerKey := accountKey("viewer")

		// Wave 1: 4 concurrent slow 1 MiB streams (1 per token, each token individually at 1 MiB < 4 MiB)
		// reach the exact 4 MiB aggregate cap for account "viewer".
		releaseWave1 := make(chan struct{})
		wave1Entered := make([]chan struct{}, len(tokens))
		wave1Statuses := make([]int, len(tokens))
		var wave1WG sync.WaitGroup
		for i, tok := range tokens {
			wave1Entered[i] = make(chan struct{})
			payload := make([]byte, maxBody)
			for j := range payload {
				payload[j] = ' '
			}
			bb := &mcpBlockingBody{prefix: payload, entered: wave1Entered[i], release: releaseWave1, err: context.DeadlineExceeded}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/mcp", bb)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+tok)
			req.RemoteAddr = remoteClient
			req.TLS = &tls.ConnectionState{}
			if i%2 == 0 {
				req.ContentLength = -1
			} else {
				req.ContentLength = maxBody
			}
			wave1WG.Add(1)
			go func(idx int, r *http.Request) {
				defer wave1WG.Done()
				rec := httptest.NewRecorder()
				x.ServeHTTP(rec, r)
				wave1Statuses[idx] = rec.Code
			}(i, req)
		}
		for i, ch := range wave1Entered {
			select {
			case <-ch:
			case <-time.After(3 * time.Second):
				t.Fatalf("MCP wave1 stream %d did not reach 1 MiB hold", i)
			}
		}

		if used, keys := x.bodies.keyUsage(viewerKey); used != 4<<20 || keys != 1 || x.bodies.total() != 4<<20 {
			t.Fatalf("after 4-token MCP wave1: used=%d keys=%d total=%d, want 4MiB/1/4MiB", used, keys, x.bodies.total())
		}
		if free := x.bodies.limit - x.bodies.total(); free != 12<<20 {
			t.Fatalf("remaining MCP global body budget = %d, want 12 MiB", free)
		}

		// Wave 2: 12 additional 1 MiB streams across the 4 tokens (total 16 streams = 16 MiB attempted)
		// must all be rejected with 503 overloaded from s.bodies, never pushing the account above 4 MiB.
		type wave2Result struct {
			status int
			body   []byte
		}
		const wave2Count = 12
		wave2Results := make([]wave2Result, wave2Count)
		var wave2WG sync.WaitGroup
		for i := range wave2Count {
			payload := strings.Repeat(" ", maxBody)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/mcp", strings.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+tokens[i%len(tokens)])
			req.RemoteAddr = remoteClient
			req.TLS = &tls.ConnectionState{}
			req.ContentLength = -1
			wave2WG.Add(1)
			go func(idx int, r *http.Request) {
				defer wave2WG.Done()
				rec := httptest.NewRecorder()
				x.ServeHTTP(rec, r)
				wave2Results[idx] = wave2Result{status: rec.Code, body: rec.Body.Bytes()}
			}(i, req)
		}
		wave2WG.Wait()
		for i, res := range wave2Results {
			var prob map[string]any
			_ = json.Unmarshal(res.body, &prob)
			if res.status != http.StatusServiceUnavailable || prob["code"] != "overloaded" ||
				prob["detail"] != "Too many requests are waiting. Try again in a few seconds." {
				t.Fatalf("MCP wave2 stream %d: status=%d body=%s, want 503 overloaded from body budget", i, res.status, res.body)
			}
		}
		if used, keys := x.bodies.keyUsage(viewerKey); used != 4<<20 || keys != 1 || x.bodies.total() != 4<<20 {
			t.Fatalf("after MCP wave2: used=%d keys=%d total=%d, want 4MiB/1/4MiB", used, keys, x.bodies.total())
		}

		// Another account (admin) succeeds with both a ~900 KiB MCP request and an apply_changes write
		// while viewer saturates its 4 MiB per-account cap.
		largePing := `{"jsonrpc":"2.0","id":61,"method":"ping"` + strings.Repeat(" ", 900<<10) + `}`
		adminReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/mcp", strings.NewReader(largePing))
		adminReq.Header.Set("Content-Type", "application/json")
		adminReq.Header.Set("Authorization", "Bearer "+adminTok)
		adminReq.RemoteAddr = remoteClient
		adminReq.TLS = &tls.ConnectionState{}
		adminRec := httptest.NewRecorder()
		x.ServeHTTP(adminRec, adminReq)
		if adminRec.Code != http.StatusOK {
			t.Fatalf("admin 900KiB MCP ping while 4 viewer tokens at 4 MiB: status=%d body=%s, want 200", adminRec.Code, adminRec.Body.String())
		}

		applyRes := x.callTool(adminTok, "apply_changes", map[string]any{
			"zone": "example.com",
			"changes": []map[string]any{
				{"op": "put", "name": "mcp061", "type": "A", "ttl": 300, "records": []string{"192.0.2.61"}, "version": nil},
			},
		})
		if applyRes.isError {
			t.Fatalf("admin MCP apply_changes while viewer at 4 MiB failed: %s", applyRes.text)
		}

		close(releaseWave1)
		wave1WG.Wait()
		for i, st := range wave1Statuses {
			if st != http.StatusBadRequest {
				t.Fatalf("MCP wave1 stream %d status=%d, want 400 after deadline", i, st)
			}
		}
		if _, keys := x.bodies.keyUsage(viewerKey); keys != 0 || x.bodies.total() != 0 {
			t.Fatalf("MCP s.bodies leaked after wave1 cleanup: total=%d keys=%d", x.bodies.total(), keys)
		}

		// Per-token rate limiting (20 req/s, specs/009) remains independent across tokens of the same account.
		x.advanceClock(2 * time.Second)
		ping := func(tok string) *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/mcp",
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+tok)
			req.RemoteAddr = remoteClient
			req.TLS = &tls.ConnectionState{}
			rec := httptest.NewRecorder()
			x.ServeHTTP(rec, req)
			return rec
		}
		for i := range requestsPerSecond {
			if rec := ping(tokens[0]); rec.Code != http.StatusOK {
				t.Fatalf("tokens[0] ping %d: status=%d body=%s, want 200", i, rec.Code, rec.Body.String())
			}
		}
		if rec := ping(tokens[0]); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("tokens[0] 21st ping: status=%d body=%s, want 429 rate_limited", rec.Code, rec.Body.String())
		}
		if rec := ping(tokens[1]); rec.Code != http.StatusOK {
			t.Fatalf("tokens[1] of same account while tokens[0] rate-limited: status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}
	})
}

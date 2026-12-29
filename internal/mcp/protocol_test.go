package mcp

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
)

func TestInitializeAndProtocolMethods(t *testing.T) {
	x := newTester(t)
	tok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "global-admin",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})

	// 2025-03-26 negotiation.
	r := x.rpc(tok, "initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "test-client", "version": "1.0"},
	})
	if r.status != http.StatusOK || r.resp.Error != nil {
		t.Fatalf("initialize 2025-03-26 failed: status=%d err=%v", r.status, r.resp.Error)
	}
	var initRes map[string]any
	if err := json.Unmarshal(r.resp.Result, &initRes); err != nil {
		t.Fatal(err)
	}
	if initRes["protocolVersion"] != ProtocolVersion {
		t.Fatalf("protocolVersion = %v, want %s", initRes["protocolVersion"], ProtocolVersion)
	}
	info, _ := initRes["serverInfo"].(map[string]any)
	if info["name"] != "udns-server" || info["version"] != "0.0.5" {
		t.Fatalf("unexpected serverInfo: %v", info)
	}

	// 2024-11-05 negotiation accepted.
	r = x.rpc(tok, "initialize", map[string]any{"protocolVersion": PreviousProtocolVersion})
	if r.status != http.StatusOK || r.resp.Error != nil {
		t.Fatalf("initialize 2024-11-05 failed: %v", r.resp.Error)
	}
	if err := json.Unmarshal(r.resp.Result, &initRes); err != nil {
		t.Fatal(err)
	}
	if initRes["protocolVersion"] != PreviousProtocolVersion {
		t.Fatalf("protocolVersion = %v, want %s", initRes["protocolVersion"], PreviousProtocolVersion)
	}

	// Unknown future version falls back to server's latest supported version (2025-03-26).
	r = x.rpc(tok, "initialize", map[string]any{"protocolVersion": "2099-01-01"})
	if r.status != http.StatusOK || r.resp.Error != nil {
		t.Fatalf("initialize future failed: %v", r.resp.Error)
	}
	if err := json.Unmarshal(r.resp.Result, &initRes); err != nil {
		t.Fatal(err)
	}
	if initRes["protocolVersion"] != ProtocolVersion {
		t.Fatalf("protocolVersion = %v, want %s", initRes["protocolVersion"], ProtocolVersion)
	}

	// Missing protocolVersion -> -32602.
	r = x.rpc(tok, "initialize", map[string]any{})
	if r.resp.Error == nil || r.resp.Error.Code != codeInvalidParams {
		t.Fatalf("expected -32602 for missing protocolVersion, got %v", r.resp.Error)
	}

	// notifications/initialized (no id) -> 202 Accepted with empty body.
	notif := x.doHTTP(httpOpts{
		token: tok,
		body:  map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"},
	})
	if notif.status != http.StatusAccepted || len(notif.raw) != 0 {
		t.Fatalf("notifications/initialized: status=%d body=%q, want 202 empty", notif.status, string(notif.raw))
	}

	// notifications/initialized WITH id -> -32600.
	r = x.rpc(tok, "notifications/initialized", nil)
	if r.resp.Error == nil || r.resp.Error.Code != codeInvalidRequest {
		t.Fatalf("expected -32600 for notification with id, got %v", r.resp.Error)
	}

	// ping -> {}.
	r = x.rpc(tok, "ping", nil)
	if r.status != http.StatusOK || r.resp.Error != nil || string(r.resp.Result) != "{}" {
		t.Fatalf("ping failed: status=%d err=%v result=%s", r.status, r.resp.Error, string(r.resp.Result))
	}
	// ping with extra params -> -32602.
	r = x.rpc(tok, "ping", map[string]any{"extra": true})
	if r.resp.Error == nil || r.resp.Error.Code != codeInvalidParams {
		t.Fatalf("expected -32602 for ping with params, got %v", r.resp.Error)
	}

	// Unknown method -> -32601.
	r = x.rpc(tok, "resources/list", nil)
	if r.status != http.StatusOK || r.resp.Error == nil || r.resp.Error.Code != codeMethodNotFound {
		t.Fatalf("expected -32601 for unknown method, got status=%d err=%v", r.status, r.resp.Error)
	}

	// Unknown tool (including forbidden account/token/permission/server-removal tools) -> -32602.
	for _, forbidden := range []string{"delete_user", "create_token", "enable_dnssec", "set_permission", "remove_server", "nonexistent"} {
		r = x.rpc(tok, "tools/call", map[string]any{"name": forbidden, "arguments": map[string]any{}})
		if r.status != http.StatusOK || r.resp.Error == nil || r.resp.Error.Code != codeInvalidParams {
			t.Fatalf("tool %q: expected -32602, got status=%d err=%v", forbidden, r.status, r.resp.Error)
		}
	}
}

func TestJSONRPCValidationErrors(t *testing.T) {
	x := newTester(t)
	tok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "admin-tok",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})

	cases := []struct {
		name       string
		body       string
		wantStatus int
		wantCode   int
	}{
		{"invalid_json", "{broken", http.StatusBadRequest, codeParseError},
		{"empty_body", "", http.StatusBadRequest, codeParseError},
		{"batch_array", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, http.StatusBadRequest, codeInvalidRequest},
		{"wrong_jsonrpc", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, http.StatusBadRequest, codeInvalidRequest},
		{"missing_method", `{"jsonrpc":"2.0","id":1}`, http.StatusBadRequest, codeInvalidRequest},
		{"null_id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, http.StatusBadRequest, codeInvalidRequest},
		{"object_id", `{"jsonrpc":"2.0","id":{},"method":"ping"}`, http.StatusBadRequest, codeInvalidRequest},
		{"unknown_top_field", `{"jsonrpc":"2.0","id":1,"method":"ping","extra":1}`, http.StatusBadRequest, codeInvalidRequest},
		{"duplicate_keys", `{"jsonrpc":"2.0","id":1,"method":"ping","method":"ping"}`, http.StatusBadRequest, codeParseError},
		{"non_object_params", `{"jsonrpc":"2.0","id":1,"method":"ping","params":[1,2]}`, http.StatusOK, codeInvalidParams},
		{"tools_list_unknown_param", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"foo":"bar"}}`, http.StatusOK, codeInvalidParams},
		{"tools_list_bad_cursor", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"abc"}}`, http.StatusOK, codeInvalidParams},
		{"tools_call_no_name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`, http.StatusOK, codeInvalidParams},
		{"tools_call_bad_args", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_zones","arguments":[]}}`, http.StatusOK, codeInvalidParams},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := x.doHTTP(httpOpts{token: tok, body: tc.body})
			if res.status != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", res.status, tc.wantStatus, string(res.raw))
			}
			var decoded rpcResponse
			if err := json.Unmarshal(res.raw, &decoded); err != nil {
				t.Fatalf("unmarshal error response: %v (raw=%s)", err, string(res.raw))
			}
			if decoded.Error == nil || decoded.Error.Code != tc.wantCode {
				t.Fatalf("rpc error = %+v, want code %d", decoded.Error, tc.wantCode)
			}
		})
	}
}

func TestTransportSecurityAndAuthRefusals(t *testing.T) {
	x := newTester(t)
	tok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "admin-tok",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})
	sess := x.login("admin")

	pingBody := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}

	// 1. Non-POST methods rejected with 405 and Allow: POST.
	for _, m := range []string{http.MethodGet, http.MethodDelete, http.MethodPut} {
		res := x.doHTTP(httpOpts{method: m, token: tok})
		if res.status != http.StatusMethodNotAllowed || res.header.Get("Allow") != http.MethodPost {
			t.Fatalf("method %s: status=%d allow=%q", m, res.status, res.header.Get("Allow"))
		}
	}

	// 2. Plain HTTP from non-loopback rejected with 403 insecure_connection.
	res := x.doHTTP(httpOpts{token: tok, plain: true, remote: "198.51.100.5:4444", body: pingBody})
	assertHTTPProblem(t, res, http.StatusForbidden, "insecure_connection")

	// 3. Plain HTTP from loopback without forwarding headers is accepted.
	res = x.doHTTP(httpOpts{token: tok, plain: true, remote: "127.0.0.1:4444", body: pingBody})
	if res.status != http.StatusOK {
		t.Fatalf("loopback plain HTTP expected 200, got %d: %s", res.status, string(res.raw))
	}

	// 4. Plain HTTP from loopback WITH forged X-Forwarded-Proto header (untrusted loopback) is rejected.
	res = x.doHTTP(httpOpts{
		token:   tok,
		plain:   true,
		remote:  "127.0.0.1:4444",
		headers: http.Header{"X-Forwarded-Proto": {"https"}},
		body:    pingBody,
	})
	assertHTTPProblem(t, res, http.StatusForbidden, "insecure_connection")

	// 5. Plain HTTP from trusted proxy (10.0.0.0/8) reporting HTTPS is accepted.
	res = x.doHTTP(httpOpts{
		token:  tok,
		plain:  true,
		remote: "10.1.2.3:5000",
		headers: http.Header{
			"X-Forwarded-Proto": {"https"},
			"X-Forwarded-For":   {"198.51.100.9"},
		},
		body: pingBody,
	})
	if res.status != http.StatusOK {
		t.Fatalf("trusted proxy HTTPS expected 200, got %d: %s", res.status, string(res.raw))
	}

	// 6. Plain HTTP from trusted proxy reporting HTTP is rejected.
	res = x.doHTTP(httpOpts{
		token:  tok,
		plain:  true,
		remote: "10.1.2.3:5000",
		headers: http.Header{
			"X-Forwarded-Proto": {"http"},
			"X-Forwarded-For":   {"198.51.100.9"},
		},
		body: pingBody,
	})
	assertHTTPProblem(t, res, http.StatusForbidden, "insecure_connection")

	// 7. SetTrustedProxies updates proxy list dynamically.
	if !x.IsProxy(netip.MustParseAddr("10.1.2.3")) {
		t.Fatal("10.1.2.3 should be trusted initially")
	}
	x.SetTrustedProxies([]netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")})
	if x.IsProxy(netip.MustParseAddr("10.1.2.3")) || !x.IsProxy(netip.MustParseAddr("172.16.0.5")) {
		t.Fatal("SetTrustedProxies did not update trusted list")
	}

	// 8. Web session cookie MUST be refused (403 credential_not_accepted).
	res = x.doHTTP(httpOpts{cookie: sess, body: pingBody})
	assertHTTPProblem(t, res, http.StatusForbidden, "credential_not_accepted")

	// 9. Valid web session cookie + invalid Bearer token MUST be refused (401 invalid_token, never fallback to cookie).
	res = x.doHTTP(httpOpts{cookie: sess, token: "udns_0000000000000000_invalid", body: pingBody})
	assertHTTPProblem(t, res, http.StatusUnauthorized, "invalid_token")

	// 10. Basic auth with valid admin username+password MUST be refused (403 credential_not_accepted).
	basic := base64.StdEncoding.EncodeToString([]byte("admin:" + newPassword))
	res = x.doHTTP(httpOpts{authHeader: "Basic " + basic, body: pingBody})
	assertHTTPProblem(t, res, http.StatusForbidden, "credential_not_accepted")

	// 11. Empty Bearer token -> 401 invalid_token.
	res = x.doHTTP(httpOpts{authHeader: "Bearer   ", body: pingBody})
	assertHTTPProblem(t, res, http.StatusUnauthorized, "invalid_token")

	// 12. Repeated Authorization headers -> 400 malformed_request.
	res = x.doHTTP(httpOpts{
		headers: http.Header{"Authorization": {"Bearer " + tok, "Bearer " + tok}},
		body:    pingBody,
	})
	assertHTTPProblem(t, res, http.StatusBadRequest, "malformed_request")

	// 13. Unsupported media type / Content-Encoding -> 415.
	res = x.doHTTP(httpOpts{token: tok, contentType: "text/plain", body: `{"jsonrpc":"2.0","id":1,"method":"ping"}`})
	assertHTTPProblem(t, res, http.StatusUnsupportedMediaType, "unsupported_media_type")
	res = x.doHTTP(httpOpts{token: tok, encoding: "gzip", body: pingBody})
	assertHTTPProblem(t, res, http.StatusUnsupportedMediaType, "unsupported_media_type")

	// 14. Body > 1 MiB -> 413 body_too_large.
	huge := strings.Repeat("a", maxBody+10)
	res = x.doHTTP(httpOpts{token: tok, body: huge})
	assertHTTPProblem(t, res, http.StatusRequestEntityTooLarge, "body_too_large")

	// 15. Server waiting for first sync copy -> 503 not_ready with Retry-After.
	x.waiting.Store(true)
	res = x.doHTTP(httpOpts{token: tok, body: pingBody})
	assertHTTPProblem(t, res, http.StatusServiceUnavailable, "not_ready")
	if res.header.Get("Retry-After") == "" {
		t.Fatal("503 not_ready missing Retry-After header")
	}
	x.waiting.Store(false)

	// 16. Rate limit: > 20 requests within 1 second -> 429 rate_limited.
	x.advanceClock(2 * time.Second)
	for i := range requestsPerSecond {
		r := x.doHTTP(httpOpts{token: tok, body: pingBody, noClockStep: true})
		if r.status != http.StatusOK {
			t.Fatalf("request %d/%d unexpectedly failed with %d", i+1, requestsPerSecond, r.status)
		}
	}
	limited := x.doHTTP(httpOpts{token: tok, body: pingBody, noClockStep: true})
	assertHTTPProblem(t, limited, http.StatusTooManyRequests, "rate_limited")
	if limited.header.Get("Retry-After") == "" {
		t.Fatal("429 rate_limited missing Retry-After header")
	}
	x.advanceClock(2 * time.Second)

	// 17. Token value must never leak to logs.
	if err := x.Logger.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(x.log.String(), tok) {
		t.Fatal("API token leaked into server logs")
	}
}

func assertHTTPProblem(t *testing.T, res httpResp, wantStatus int, wantCode string) {
	t.Helper()
	if res.status != wantStatus {
		t.Fatalf("status = %d, want %d; body=%s", res.status, wantStatus, string(res.raw))
	}
	if ct := res.header.Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("Content-Type = %q, want application/problem+json", ct)
	}
	var body map[string]any
	if err := json.Unmarshal(res.raw, &body); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if body["code"] != wantCode {
		t.Fatalf("problem code = %v, want %q; body=%s", body["code"], wantCode, string(res.raw))
	}
}

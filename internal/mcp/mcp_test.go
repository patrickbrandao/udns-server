package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// TestMCPAccessAndAuditLogs verifies that every MCP request (authenticated or refused)
// persists an access_log entry with route "/mcp" and that create_zone/delete_zone persist
// audit_log entries with origin "mcp" (specs/012:45).
func TestMCPAccessAndAuditLogs(t *testing.T) {
	x := newTester(t)
	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "admin-tok",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})

	// 1. Unauthenticated request (401), insecure HTTP request (403), and wrong method (405)
	// must all be recorded in access_log.
	unauth := x.doHTTP(httpOpts{
		body: map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"},
	})
	assertHTTPProblem(t, unauth, http.StatusUnauthorized, "authentication_required")

	insecure := x.doHTTP(httpOpts{
		plain: true,
		token: adminTok,
		body:  map[string]any{"jsonrpc": "2.0", "id": 2, "method": "ping"},
	})
	assertHTTPProblem(t, insecure, http.StatusForbidden, "insecure_connection")

	wrongMethod := x.doHTTP(httpOpts{
		method: http.MethodGet,
	})
	assertHTTPProblem(t, wrongMethod, http.StatusMethodNotAllowed, "method_not_allowed")

	// 2. Authenticated create_zone and delete_zone must persist both access_log and audit_log (origin=mcp).
	created := x.callTool(adminTok, "create_zone", map[string]any{
		"name":        "audited.example",
		"nameservers": []string{"ns1.example.net."},
		"contact":     "hostmaster.example.net.",
	})
	if created.isError {
		t.Fatalf("create_zone error: %s", created.text)
	}
	var createdView map[string]any
	if err := json.Unmarshal([]byte(created.text), &createdView); err != nil {
		t.Fatalf("decode created zone: %v", err)
	}
	ver, _ := createdView["version"].(string)

	deleted := x.callTool(adminTok, "delete_zone", map[string]any{
		"zone":         "audited.example",
		"confirm_zone": "audited.example",
		"version":      ver,
	})
	if deleted.isError {
		t.Fatalf("delete_zone error: %s", deleted.text)
	}

	// Verify access_log contains all 5 requests (newest to oldest) with exact route, method, status, IP and account.
	accessPage, err := x.store.ListAccess(t.Context(), store.AccessFilter{Limit: 20})
	if err != nil {
		t.Fatalf("ListAccess: %v", err)
	}
	if len(accessPage.Items) != 5 {
		t.Fatalf("access_log count = %d, want 5: %+v", len(accessPage.Items), accessPage.Items)
	}
	type wantAccess struct {
		method  string
		status  int
		account string
	}
	// ListAccess returns newest to oldest.
	wantAcc := []wantAccess{
		{http.MethodPost, http.StatusOK, "admin"},
		{http.MethodPost, http.StatusOK, "admin"},
		{http.MethodGet, http.StatusMethodNotAllowed, ""},
		{http.MethodPost, http.StatusForbidden, ""},
		{http.MethodPost, http.StatusUnauthorized, ""},
	}
	for i, w := range wantAcc {
		got := accessPage.Items[i]
		if got.Route != "/mcp" || got.Method != w.method || got.Status != w.status ||
			got.Account != w.account || got.IP != "192.0.2.10" || got.Time.IsZero() {
			t.Errorf("access[%d] = %+v, want route=/mcp method=%s status=%d account=%q ip=192.0.2.10",
				i, got, w.method, w.status, w.account)
		}
	}

	// Verify audit_log contains zone.delete and zone.create (newest to oldest) with origin "mcp".
	auditPage, err := x.store.ListAudit(t.Context(), store.AuditFilter{Limit: 20})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(auditPage.Items) != 2 {
		t.Fatalf("audit_log count = %d, want 2: %+v", len(auditPage.Items), auditPage.Items)
	}
	wantAud := []string{"zone.delete", "zone.create"}
	for i, action := range wantAud {
		got := auditPage.Items[i]
		if got.Action != action || got.Origin != string(store.SourceMCP) ||
			got.Target != "audited.example" || got.Account != "admin" ||
			got.IP != "192.0.2.10" || got.Time.IsZero() {
			t.Errorf("audit[%d] = %+v, want action=%s origin=mcp target=audited.example account=admin ip=192.0.2.10",
				i, got, action)
		}
	}

	// 3. Persistence errors in RecordAccess/RecordAudit must never break MCP HTTP responses.
	x.store.setLogErrors(errors.New("access write failed"), errors.New("audit write failed"))
	t.Cleanup(func() { x.store.setLogErrors(nil, nil) })
	resilient := x.callTool(adminTok, "create_zone", map[string]any{
		"name":        "resilient.example",
		"nameservers": []string{"ns1.example.net."},
		"contact":     "hostmaster.example.net.",
	})
	if resilient.isError {
		t.Fatalf("create_zone failed when audit/access persistence errored: %s", resilient.text)
	}
	if err := x.Logger.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	logged := x.log.String()
	if !strings.Contains(logged, "failed to record MCP audit entry") || !strings.Contains(logged, "failed to record MCP access entry") {
		t.Errorf("expected warnings for failed MCP audit/access persistence, got:\n%s", logged)
	}
	if strings.Contains(logged, adminTok) {
		t.Fatal("API token leaked into server logs")
	}
}

func TestAccessMethodSanitization(t *testing.T) {
	if got := accessMethod("post"); got != "POST" {
		t.Errorf("accessMethod(post) = %q, want POST", got)
	}
	if got := accessMethod("123-!@#"); got != "UNKNOWN" {
		t.Errorf("accessMethod(123-!@#) = %q, want UNKNOWN", got)
	}
	if got := accessMethod(strings.Repeat("a", 30)); len(got) != 20 {
		t.Errorf("accessMethod(long) len = %d, want 20", len(got))
	}
}

func TestNotSignedTextErrZoneName(t *testing.T) {
	got := notSignedText(fmt.Errorf("wrap: %w", dnssec.ErrZoneName))
	if !strings.Contains(got, "222 bytes") || !strings.Contains(got, "Use NSEC instead of NSEC3") {
		t.Errorf("notSignedText(ErrZoneName) = %q, want guidance about 222 bytes and NSEC", got)
	}
	if got := notSignedText(store.ErrSigningApart); !strings.Contains(got, "being signed") {
		t.Errorf("notSignedText(ErrSigningApart) = %q", got)
	}
	if got := notSignedText(server.ErrNoMemory); !strings.Contains(got, "memory") {
		t.Errorf("notSignedText(ErrNoMemory) = %q", got)
	}
	if got := notSignedText(errors.New("other")); !strings.Contains(got, "log of the server") {
		t.Errorf("notSignedText(other) = %q", got)
	}
}

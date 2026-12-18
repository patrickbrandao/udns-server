package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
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
	x.FlushAccess(t.Context())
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
	x.FlushAccess(t.Context())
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

// nonBatchAccessStore implements Store without exposing RecordAccessBatch so the single-row
// fallback in persistAccessBatch is exercised directly.
type nonBatchAccessStore struct {
	inner   Store
	mu      sync.Mutex
	entries []store.AccessEntry
}

func (s *nonBatchAccessStore) Item(ctx context.Context, k store.Key) (store.Item, error) {
	return s.inner.Item(ctx, k)
}
func (s *nonBatchAccessStore) Items(ctx context.Context, q store.Query) ([]store.Item, error) {
	return s.inner.Items(ctx, q)
}
func (s *nonBatchAccessStore) ServerID() store.ServerID { return s.inner.ServerID() }
func (s *nonBatchAccessStore) WritesStopped() error     { return s.inner.WritesStopped() }
func (s *nonBatchAccessStore) ZoneInfo(z store.Key) (store.ZoneInfo, bool) {
	return s.inner.ZoneInfo(z)
}
func (s *nonBatchAccessStore) ZoneInfos() []store.ZoneInfo { return s.inner.ZoneInfos() }
func (s *nonBatchAccessStore) SetDetails(ctx context.Context, zone store.Key, sets []store.SetID, size int) ([]store.SetDetails, int, error) {
	return s.inner.SetDetails(ctx, zone, sets, size)
}
func (s *nonBatchAccessStore) Commit(ctx context.Context, e store.Edit) (store.Result, error) {
	return s.inner.Commit(ctx, e)
}
func (s *nonBatchAccessStore) Preview(ctx context.Context, e store.Edit) (store.Result, error) {
	return s.inner.Preview(ctx, e)
}
func (s *nonBatchAccessStore) History(ctx context.Context, q store.HistoryQuery) ([]store.HistoryBatch, error) {
	return s.inner.History(ctx, q)
}
func (s *nonBatchAccessStore) Restore(ctx context.Context, r store.Restore) (store.Restoration, error) {
	return s.inner.Restore(ctx, r)
}
func (s *nonBatchAccessStore) PreviewRestore(ctx context.Context, r store.Restore) (store.Restoration, error) {
	return s.inner.PreviewRestore(ctx, r)
}
func (s *nonBatchAccessStore) RecordAudit(ctx context.Context, entry store.AuditEntry) (store.AuditEntry, error) {
	return s.inner.RecordAudit(ctx, entry)
}
func (s *nonBatchAccessStore) RecordAccess(_ context.Context, entry store.AccessEntry) (store.AccessEntry, error) {
	s.mu.Lock()
	s.entries = append(s.entries, entry)
	s.mu.Unlock()
	return entry, nil
}

func TestMCPAccessLogAsyncBatching(t *testing.T) {
	t.Run("batches multiple requests into fewer RecordAccessBatch calls", func(t *testing.T) {
		x := newTester(t)
		x.accessDelay = 5 * time.Second
		tok, _, _ := x.createToken("admin", auth.NewToken{
			Name:  "batch-tok",
			Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
		})
		const total = 10
		for i := range total {
			rec := x.doHTTP(httpOpts{
				token: tok,
				body:  map[string]any{"jsonrpc": "2.0", "id": i + 1, "method": "ping"},
			})
			if rec.status != http.StatusOK {
				t.Fatalf("ping %d status = %d, want 200", i, rec.status)
			}
		}
		x.FlushAccess(t.Context())
		batches, rows := x.store.accessStats()
		if rows != total {
			t.Fatalf("persisted rows = %d, want %d", rows, total)
		}
		if batches >= total {
			t.Fatalf("expected batched persistence (< %d calls), got %d calls", total, batches)
		}
		page, err := x.store.ListAccess(t.Context(), store.AccessFilter{Limit: 20})
		if err != nil {
			t.Fatalf("ListAccess: %v", err)
		}
		if len(page.Items) != total {
			t.Fatalf("access_log count = %d, want %d", len(page.Items), total)
		}
	})

	t.Run("non-blocking under slow writer, queue full drop, and FlushAccess ctx cancel", func(t *testing.T) {
		x := newTester(t)
		x.accessCap = 4
		x.accessDelay = time.Millisecond

		started := make(chan struct{}, 1)
		release := make(chan struct{})
		var releaseOnce sync.Once
		t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })

		x.store.setOnAccessBatch(func(_ []store.AccessEntry) error {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return nil
		})
		t.Cleanup(func() { x.store.setOnAccessBatch(nil) })

		// First non-POST request starts the worker and blocks inside the slow writer.
		rec := x.doHTTP(httpOpts{method: http.MethodGet})
		assertHTTPProblem(t, rec, http.StatusMethodNotAllowed, "method_not_allowed")
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for RecordAccessBatch worker to start")
		}

		// Additional requests must complete immediately without blocking even when the queue overflows.
		begin := time.Now()
		for range 8 {
			r := x.doHTTP(httpOpts{method: http.MethodGet})
			assertHTTPProblem(t, r, http.StatusMethodNotAllowed, "method_not_allowed")
		}
		if took := time.Since(begin); took > time.Second {
			t.Fatalf("HTTP handler blocked under slow access_log writer (%s)", took)
		}

		// FlushAccess must honor canceled/short contexts while writer is blocked.
		shortCtx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
		defer cancel()
		x.FlushAccess(shortCtx)

		canceledCtx, cancelNow := context.WithCancel(t.Context())
		cancelNow()
		x.FlushAccess(canceledCtx)

		// Unblock writer and drain remaining queued entries cleanly.
		releaseOnce.Do(func() { close(release) })
		x.FlushAccess(t.Context())
		page, err := x.store.ListAccess(t.Context(), store.AccessFilter{Limit: 20})
		if err != nil {
			t.Fatalf("ListAccess: %v", err)
		}
		if len(page.Items) < 5 {
			t.Fatalf("expected at least 5 persisted entries (1 in-flight + 4 queued), got %d", len(page.Items))
		}
	})

	t.Run("fallback to single RecordAccess when Store has no RecordAccessBatch", func(t *testing.T) {
		x := newTester(t)
		fb := &nonBatchAccessStore{inner: x.store}
		x.Store = fb
		x.accessDelay = time.Millisecond

		rec := x.doHTTP(httpOpts{method: http.MethodGet})
		assertHTTPProblem(t, rec, http.StatusMethodNotAllowed, "method_not_allowed")
		x.FlushAccess(t.Context())

		fb.mu.Lock()
		n := len(fb.entries)
		fb.mu.Unlock()
		if n != 1 {
			t.Fatalf("fallback RecordAccess count = %d, want 1", n)
		}
	})

	t.Run("nil server FlushAccess is safe", func(t *testing.T) {
		var nilSrv *Server
		nilSrv.FlushAccess(t.Context())
	})
}

func TestBatchConflictEmptyConflictsSerializesAsArray(t *testing.T) {
	x := newTester(t)
	x.addZone("conflict.example")
	x.addAccount("acmeuser", false)
	x.setPermission("acmeuser", "conflict.example", auth.Editor)
	acmeName := "_acme-challenge.app.conflict.example."
	tok, _, _ := x.createToken("acmeuser", auth.NewToken{
		Name: "acme-only-tok",
		Scope: auth.Scope{
			Role:     auth.Editor,
			Zones:    []dns.Name{mustName("conflict.example")},
			ACMEOnly: true,
			ACMEName: mustName(acmeName),
		},
	})
	caller, err := x.Auth.Token(t.Context(), config.NewSecret(tok), store.SourceMCP)
	if err != nil {
		t.Fatal(err)
	}
	id, err := caller.Identity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r := &request{Context: t.Context(), caller: caller, identity: id}
	// Conflict on www.conflict.example is outside the ACME token's visible scope, so r.sees returns false.
	ce := &store.ConflictError{
		Items: []store.Conflict{
			{Index: 0, Key: store.RRsetKey(mustName("conflict.example"), mustName("www.conflict.example"), dns.TypeA)},
		},
	}
	probErr := x.batchConflict(r, mustName("conflict.example"), ce)
	p, ok := errors.AsType[*problem](probErr)
	if !ok {
		t.Fatalf("batchConflict returned %T, want *problem", probErr)
	}
	raw, err := json.Marshal(p.httpBody())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"conflicts":[]`) {
		t.Fatalf("expected empty JSON array for conflicts, got %s", raw)
	}
}

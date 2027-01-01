package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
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
func (s *nonBatchAccessStore) Private(ctx context.Context, k store.Key) (store.Private, error) {
	return s.inner.Private(ctx, k)
}
func (s *nonBatchAccessStore) AllDNSSEC() []store.ZoneDNSSEC { return s.inner.AllDNSSEC() }
func (s *nonBatchAccessStore) DNSSECKeyPrivate(ctx context.Context, zone store.Key, keyID string) (store.DNSSECKey, store.Private, error) {
	return s.inner.DNSSECKeyPrivate(ctx, zone, keyID)
}
func (s *nonBatchAccessStore) MasterKeyStatus(ctx context.Context) (store.MasterKeyInfo, error) {
	return s.inner.MasterKeyStatus(ctx)
}
func (s *nonBatchAccessStore) RotateMasterKey(ctx context.Context, newKey []byte, reencryptLocal func(open func(purpose string, sealed []byte) ([]byte, error), seal func(purpose string, plain []byte) ([]byte, error)) (commit func() error, abort func(), err error)) (store.MasterKeyInfo, error) {
	return s.inner.RotateMasterKey(ctx, newKey, reencryptLocal)
}
func (s *nonBatchAccessStore) ServerID() store.ServerID { return s.inner.ServerID() }
func (s *nonBatchAccessStore) WritesStopped() error     { return s.inner.WritesStopped() }
func (s *nonBatchAccessStore) ZoneInfo(z store.Key) (store.ZoneInfo, bool) {
	return s.inner.ZoneInfo(z)
}
func (s *nonBatchAccessStore) ZoneInfos() []store.ZoneInfo { return s.inner.ZoneInfos() }
func (s *nonBatchAccessStore) ZoneViewRRsetCount(zoneKey store.Key) int {
	return s.inner.ZoneViewRRsetCount(zoneKey)
}
func (s *nonBatchAccessStore) TenantResourceCounts(tenantSlug string) (zones, rrsets, groups int) {
	return s.inner.TenantResourceCounts(tenantSlug)
}
func (s *nonBatchAccessStore) ListViews(ctx context.Context, zone dns.Name) ([]store.ViewInfo, error) {
	return s.inner.ListViews(ctx, zone)
}
func (s *nonBatchAccessStore) SetDetails(ctx context.Context, zone store.Key, sets []store.SetID, size int) ([]store.SetDetails, int, error) {
	return s.inner.SetDetails(ctx, zone, sets, size)
}
func (s *nonBatchAccessStore) Commit(ctx context.Context, e store.Edit) (store.Result, error) {
	return s.inner.Commit(ctx, e)
}
func (s *nonBatchAccessStore) CommitRRsets(ctx context.Context, author string, source store.Source, dry bool, edits []store.RRsetEdit, allowed func(context.Context) error, checkPTR func(ctx context.Context, revZone, ptrName dns.Name) error, opts ...store.RRsetCommitOptions) (store.Result, error) {
	return s.inner.CommitRRsets(ctx, author, source, dry, edits, allowed, checkPTR, opts...)
}
func (s *nonBatchAccessStore) SecondaryRRsets(ctx context.Context, zone dns.Name) ([]dns.RRset, error) {
	return s.inner.SecondaryRRsets(ctx, zone)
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
func (s *nonBatchAccessStore) RecordGroup(name string) (store.RecordGroupInfo, bool) {
	return s.inner.RecordGroup(name)
}
func (s *nonBatchAccessStore) RecordGroups(search string) []store.RecordGroupInfo {
	return s.inner.RecordGroups(search)
}
func (s *nonBatchAccessStore) GroupZones(group string) []store.GroupZoneRef {
	return s.inner.GroupZones(group)
}
func (s *nonBatchAccessStore) ZoneGroupWarnings(zone store.Key) []dns.CompositionWarning {
	return s.inner.ZoneGroupWarnings(zone)
}
func (s *nonBatchAccessStore) ViewInfo(zone dns.Name, view string) (store.ViewInfo, bool) {
	return s.inner.ViewInfo(zone, view)
}
func (s *nonBatchAccessStore) GroupRRset(ctx context.Context, group, relOwner string, typ dns.Type) (store.GroupRRsetItem, error) {
	return s.inner.GroupRRset(ctx, group, relOwner, typ)
}
func (s *nonBatchAccessStore) GroupRRsets(ctx context.Context, group, search string, typ dns.Type) ([]store.GroupRRsetItem, error) {
	return s.inner.GroupRRsets(ctx, group, search, typ)
}
func (s *nonBatchAccessStore) CreateRecordGroup(ctx context.Context, req store.CreateRecordGroupRequest) (store.Result, error) {
	return s.inner.CreateRecordGroup(ctx, req)
}
func (s *nonBatchAccessStore) UpdateRecordGroup(ctx context.Context, req store.UpdateRecordGroupRequest) (store.Result, error) {
	return s.inner.UpdateRecordGroup(ctx, req)
}
func (s *nonBatchAccessStore) DeleteRecordGroup(ctx context.Context, req store.DeleteRecordGroupRequest) (store.Result, error) {
	return s.inner.DeleteRecordGroup(ctx, req)
}
func (s *nonBatchAccessStore) CommitGroupRRsets(ctx context.Context, req store.GroupBatchRequest) (store.GroupBatchResult, error) {
	return s.inner.CommitGroupRRsets(ctx, req)
}
func (s *nonBatchAccessStore) AttachRecordGroup(ctx context.Context, req store.AttachGroupRequest) (store.Result, error) {
	return s.inner.AttachRecordGroup(ctx, req)
}
func (s *nonBatchAccessStore) DetachRecordGroup(ctx context.Context, req store.DetachGroupRequest) (store.Result, error) {
	return s.inner.DetachRecordGroup(ctx, req)
}
func (s *nonBatchAccessStore) ZoneEffectiveRRsets(ctx context.Context, zoneKey store.Key, includeInherited bool) ([]store.EffectiveRRset, error) {
	return s.inner.ZoneEffectiveRRsets(ctx, zoneKey, includeInherited)
}
func (s *nonBatchAccessStore) ZoneEffectiveRRsetsWithOptions(ctx context.Context, zoneKey store.Key, opts store.EffectiveRRsetOptions) ([]store.EffectiveRRset, error) {
	return s.inner.ZoneEffectiveRRsetsWithOptions(ctx, zoneKey, opts)
}
func (s *nonBatchAccessStore) GroupHistory(ctx context.Context, q store.GroupHistoryQuery) ([]store.HistoryBatch, error) {
	return s.inner.GroupHistory(ctx, q)
}
func (s *nonBatchAccessStore) RestoreGroup(ctx context.Context, r store.GroupRestore) (store.Restoration, error) {
	return s.inner.RestoreGroup(ctx, r)
}
func (s *nonBatchAccessStore) PreviewRestoreGroup(ctx context.Context, r store.GroupRestore) (store.Restoration, error) {
	return s.inner.PreviewRestoreGroup(ctx, r)
}
func (s *nonBatchAccessStore) ServedSnapshot() store.ServedSnapshot {
	return s.inner.ServedSnapshot()
}
func (s *nonBatchAccessStore) ListGenerateRules(ctx context.Context, zone dns.Name, view string) ([]store.GenerateRuleView, error) {
	return s.inner.ListGenerateRules(ctx, zone, view)
}
func (s *nonBatchAccessStore) GetGenerateRule(ctx context.Context, zone dns.Name, view, id string) (store.GenerateRuleView, error) {
	return s.inner.GetGenerateRule(ctx, zone, view, id)
}
func (s *nonBatchAccessStore) CreateGenerateRule(ctx context.Context, zone dns.Name, view string, rule store.GenerateRule, meta store.GenerateWriteMeta) (store.GenerateRuleView, store.Result, error) {
	return s.inner.CreateGenerateRule(ctx, zone, view, rule, meta)
}
func (s *nonBatchAccessStore) UpdateGenerateRule(ctx context.Context, zone dns.Name, view, id string, rule store.GenerateRule, ifMatch store.Version, meta store.GenerateWriteMeta) (store.GenerateRuleView, store.Result, error) {
	return s.inner.UpdateGenerateRule(ctx, zone, view, id, rule, ifMatch, meta)
}
func (s *nonBatchAccessStore) DeleteGenerateRule(ctx context.Context, zone dns.Name, view, id string, meta store.GenerateWriteMeta) (store.Result, error) {
	return s.inner.DeleteGenerateRule(ctx, zone, view, id, meta)
}
func (s *nonBatchAccessStore) CommitZoneImportWithGenerate(ctx context.Context, req store.ZoneImportWithGenerateRequest) (store.Result, error) {
	return s.inner.CommitZoneImportWithGenerate(ctx, req)
}
func (s *nonBatchAccessStore) GenerateWarnings(zone dns.Name, view string, maxXFRExpand int) []store.GenerateWarning {
	return s.inner.GenerateWarnings(zone, view, maxXFRExpand)
}
func (s *nonBatchAccessStore) SearchRecords(ctx context.Context, req store.SearchRecordsRequest) (store.SearchRecordsResult, error) {
	return s.inner.SearchRecords(ctx, req)
}
func (s *nonBatchAccessStore) ZoneTreeBranch(ctx context.Context, req store.ZoneTreeRequest) (store.ZoneTreeResult, error) {
	return s.inner.ZoneTreeBranch(ctx, req)
}
func (s *nonBatchAccessStore) GetManagedKey(ctx context.Context, zone dns.Name, keyID string) (store.ManagedKeyRecord, error) {
	return s.inner.GetManagedKey(ctx, zone, keyID)
}
func (s *nonBatchAccessStore) ListManagedKeys(ctx context.Context, zone *dns.Name) ([]store.ManagedKeyRecord, error) {
	return s.inner.ListManagedKeys(ctx, zone)
}
func (s *nonBatchAccessStore) GetManagedKeyVersion(ctx context.Context, zone dns.Name, keyID string, ver uint64) (store.ManagedKeyVersionRecord, error) {
	return s.inner.GetManagedKeyVersion(ctx, zone, keyID, ver)
}
func (s *nonBatchAccessStore) ListManagedKeyVersions(ctx context.Context, zone dns.Name, keyID string) ([]store.ManagedKeyVersionRecord, error) {
	return s.inner.ListManagedKeyVersions(ctx, zone, keyID)
}
func (s *nonBatchAccessStore) GetZoneCertificate(ctx context.Context, zone dns.Name, certID string) (store.ZoneCertificateRecord, error) {
	return s.inner.GetZoneCertificate(ctx, zone, certID)
}
func (s *nonBatchAccessStore) ListZoneCertificates(ctx context.Context, zone *dns.Name) ([]store.ZoneCertificateRecord, error) {
	return s.inner.ListZoneCertificates(ctx, zone)
}
func (s *nonBatchAccessStore) CountZoneCertificates(ctx context.Context, zone dns.Name, activeOnly bool) (int, error) {
	return s.inner.CountZoneCertificates(ctx, zone, activeOnly)
}
func (s *nonBatchAccessStore) CountTenantZoneCertificates(ctx context.Context, tenantSlug string, activeOnly bool) (int, error) {
	return s.inner.CountTenantZoneCertificates(ctx, tenantSlug, activeOnly)
}
func (s *nonBatchAccessStore) GetZoneCertificateVersion(ctx context.Context, zone dns.Name, certID string, ver uint64) (store.ZoneCertificateVersionRecord, error) {
	return s.inner.GetZoneCertificateVersion(ctx, zone, certID, ver)
}
func (s *nonBatchAccessStore) ListZoneCertificateVersions(ctx context.Context, zone dns.Name, certID string) ([]store.ZoneCertificateVersionRecord, error) {
	return s.inner.ListZoneCertificateVersions(ctx, zone, certID)
}
func (s *nonBatchAccessStore) GetZoneCertAccount(ctx context.Context, profile string) (store.ZoneCertAccountRecord, error) {
	return s.inner.GetZoneCertAccount(ctx, profile)
}
func (s *nonBatchAccessStore) ListZoneCertAccounts(ctx context.Context) ([]store.ZoneCertAccountRecord, error) {
	return s.inner.ListZoneCertAccounts(ctx)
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
	probErr := x.batchConflict(r, mustName("conflict.example"), "", ce)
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

func TestMCPExactPathEnforcement(t *testing.T) {
	x := newTester(t)
	adminTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "path-admin",
		Scope: auth.Scope{Role: auth.Administrator, AllZones: true},
	})

	createPayload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "create_zone",
			"arguments": map[string]any{
				"name":        "should-not-exist.example",
				"nameservers": []string{"ns1.example.net."},
				"contact":     "hostmaster.example.net.",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	sendAt := func(method, target, rawRequestURI string) *httptest.ResponseRecorder {
		x.advanceClock(100 * time.Millisecond)
		var body *bytes.Reader
		if method == http.MethodPost {
			body = bytes.NewReader(createPayload)
		} else {
			body = bytes.NewReader(nil)
		}
		req := httptest.NewRequestWithContext(t.Context(), method, target, body)
		if rawRequestURI != "" {
			req.RequestURI = rawRequestURI
		}
		req.RemoteAddr = remoteClient
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+adminTok)
		rec := httptest.NewRecorder()
		x.ServeHTTP(rec, req)
		return rec
	}

	// Exact /mcp path works for valid POST requests.
	okRec := sendAt(http.MethodPost, "https://ns1.example.net/mcp", "/mcp")
	if okRec.Code != http.StatusOK {
		t.Fatalf("POST /mcp status = %d, want 200: %s", okRec.Code, okRec.Body.String())
	}
	if _, ok := x.store.ZoneInfo(store.ZoneKey(mustName("should-not-exist.example"))); !ok {
		t.Fatal("POST /mcp did not execute create_zone")
	}

	// Delete the created zone so we can confirm none of the invalid paths executes create_zone.
	x.deleteZoneDirect("should-not-exist.example")

	badCases := []struct {
		name          string
		target        string
		rawRequestURI string
	}{
		{"extra segment", "https://ns1.example.net/mcp/extra", "/mcp/extra"},
		{"trailing slash", "https://ns1.example.net/mcp/", "/mcp/"},
		{"double slash", "https://ns1.example.net//mcp", "//mcp"},
		{"dot-dot traversal", "https://ns1.example.net/a/../mcp", "/a/../mcp"},
		{"dot segment", "https://ns1.example.net/./mcp", "/./mcp"},
		{"percent-encoded letter", "https://ns1.example.net/%6dcp", "/%6dcp"},
		{"normalized URL with raw RequestURI mismatch", "https://ns1.example.net/mcp", "/a/../mcp?foo=1"},
		{"other path", "https://ns1.example.net/other", "/other"},
	}
	for _, tc := range badCases {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			rec := sendAt(method, tc.target, tc.rawRequestURI)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s (%s): status = %d, want 404: %s", tc.name, method, rec.Code, rec.Body.String())
				continue
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("%s (%s): Content-Type = %q, want application/problem+json", tc.name, method, ct)
			}
			bodyStr := rec.Body.String()
			if strings.Contains(strings.ToLower(bodyStr), "<html") || strings.Contains(strings.ToLower(bodyStr), "<!doctype") {
				t.Errorf("%s (%s): leaked HTML body: %s", tc.name, method, bodyStr)
			}
			var prob map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &prob); err != nil {
				t.Errorf("%s (%s): invalid JSON body %q: %v", tc.name, method, bodyStr, err)
			} else if prob["code"] != "not_found" {
				t.Errorf("%s (%s): code = %v, want not_found", tc.name, method, prob["code"])
			}
		}
	}
	if _, ok := x.store.ZoneInfo(store.ZoneKey(mustName("should-not-exist.example"))); ok {
		t.Fatal("an invalid MCP path unexpectedly executed create_zone")
	}
	if isExactMCPPath(nil) {
		t.Error("isExactMCPPath(nil) = true, want false")
	}

	// Bursting an invalid MCP path still triggers 429 rate_limited.
	hit429 := false
	for range 25 {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/./mcp", bytes.NewReader(createPayload))
		req.RequestURI = "/./mcp"
		req.RemoteAddr = "198.51.100.77:50000"
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		x.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			hit429 = true
			break
		}
	}
	if !hit429 {
		t.Error("bursting invalid MCP path /./mcp did not trigger 429 rate_limited")
	}
}

func TestMCPToolErrorLogsCode(t *testing.T) {
	x := newTester(t)
	viewerTok, _, _ := x.createToken("admin", auth.NewToken{
		Name:  "viewer-tok",
		Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
	})

	// 1. Successful tool call: log record must not carry a "code" field.
	okRes := x.callTool(viewerTok, "list_zones", map[string]any{})
	if okRes.isError {
		t.Fatalf("list_zones unexpectedly failed: %s", okRes.text)
	}

	// 2. Failing tool call returning isError: true ("not_found"): log record must include code="not_found".
	notFoundRes := x.callTool(viewerTok, "get_zone", map[string]any{"zone": "missing.example"})
	if !notFoundRes.isError || notFoundRes.errCode != "not_found" {
		t.Fatalf("get_zone missing = (isError=%v, code=%q, text=%s), want (true, not_found)",
			notFoundRes.isError, notFoundRes.errCode, notFoundRes.text)
	}

	// 3. Failing tool call returning isError: true ("forbidden"): log record must include code="forbidden".
	forbidRes := x.callTool(viewerTok, "create_zone", map[string]any{
		"name":        "denied.example",
		"nameservers": []string{"ns1.example.net."},
		"contact":     "hostmaster.example.net.",
	})
	if !forbidRes.isError || forbidRes.errCode != "forbidden" {
		t.Fatalf("create_zone by viewer = (isError=%v, code=%q, text=%s), want (true, forbidden)",
			forbidRes.isError, forbidRes.errCode, forbidRes.text)
	}

	if err := x.Logger.Shutdown(t.Context()); err != nil {
		t.Fatalf("Logger.Shutdown: %v", err)
	}

	var records []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(x.log.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		if rec["msg"] == "MCP request" {
			records = append(records, rec)
		}
	}
	if len(records) != 3 {
		t.Fatalf("MCP request log count = %d, want 3:\n%s", len(records), x.log.String())
	}

	if _, hasCode := records[0]["code"]; hasCode || records[0]["mcp_tool"] != "list_zones" || records[0]["level"] != "info" {
		t.Errorf("list_zones log record = %v, want level=info mcp_tool=list_zones without code", records[0])
	}
	if _, hasErr := records[1]["error"]; hasErr || records[1]["level"] != "info" || records[1]["mcp_tool"] != "get_zone" || records[1]["code"] != "not_found" || records[1]["status"] != float64(http.StatusOK) {
		t.Errorf("get_zone error log record = %v, want level=info mcp_tool=get_zone status=200 code=not_found without error", records[1])
	}
	if _, hasErr := records[2]["error"]; hasErr || records[2]["level"] != "info" || records[2]["mcp_tool"] != "create_zone" || records[2]["code"] != "forbidden" || records[2]["status"] != float64(http.StatusOK) {
		t.Errorf("create_zone error log record = %v, want level=info mcp_tool=create_zone status=200 code=forbidden without error", records[2])
	}
}

type authFailStore struct {
	*store.Store
	failItems atomic.Bool
	itemsErr  error
	onZones   func()
}

func (s *authFailStore) Items(ctx context.Context, q store.Query) ([]store.Item, error) {
	if s.failItems.Load() {
		return nil, s.itemsErr
	}
	return s.Store.Items(ctx, q)
}

func (s *authFailStore) ZoneInfos() []store.ZoneInfo {
	if s.onZones != nil {
		s.onZones()
	}
	return s.Store.ZoneInfos()
}

func TestMCPInternalErrorLogsCauseAndLevelError(t *testing.T) {
	t.Run("tools/call internal and storage errors log LevelError with code and cause", func(t *testing.T) {
		x := newTester(t)
		x.addZone("internal.example")
		viewerTok, _, _ := x.createToken("admin", auth.NewToken{
			Name:  "viewer-internal-tok",
			Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
		})

		// 1. Storage I/O failure in tools/call -> storage_unavailable (503) -> LevelError + code + error cause.
		ioErr := fmt.Errorf("disk read failure: %w", store.ErrIO)
		x.store.setErrors(ioErr, nil)
		ioRes := x.callTool(viewerTok, "get_zone", map[string]any{"zone": "internal.example"})
		if !ioRes.isError || ioRes.errCode != "storage_unavailable" {
			t.Fatalf("get_zone with ErrIO = (isError=%v, code=%q, text=%s), want (true, storage_unavailable)",
				ioRes.isError, ioRes.errCode, ioRes.text)
		}

		// 2. Unknown internal failure in tools/call -> internal_error (500) -> LevelError + code + error cause.
		x.store.setErrors(errors.New("unexpected backend boom"), nil)
		boomRes := x.callTool(viewerTok, "get_zone", map[string]any{"zone": "internal.example"})
		if !boomRes.isError || boomRes.errCode != "internal_error" {
			t.Fatalf("get_zone with unknown error = (isError=%v, code=%q, text=%s), want (true, internal_error)",
				boomRes.isError, boomRes.errCode, boomRes.text)
		}

		// 3. Context cancellation in tools/call -> not_ready (503) stays LevelInfo without error field.
		x.store.setErrors(context.Canceled, nil)
		cancelRes := x.callTool(viewerTok, "get_zone", map[string]any{"zone": "internal.example"})
		if !cancelRes.isError || cancelRes.errCode != "not_ready" {
			t.Fatalf("get_zone with context.Canceled = (isError=%v, code=%q, text=%s), want (true, not_ready)",
				cancelRes.isError, cancelRes.errCode, cancelRes.text)
		}
		x.store.setErrors(nil, nil)

		// 4. Response encoding error via encodeToolSuccessResult -> LevelError + internal_error + error cause.
		res, encErr := encodeToolSuccessResult(make(chan int), false)
		if !res.IsError || encErr == nil {
			t.Fatalf("encodeToolSuccessResult(chan) = (isError=%v, err=%v), want (true, non-nil)", res.IsError, encErr)
		}
		fakeReq := &request{
			client:        client{address: netip.MustParseAddr("192.0.2.10")},
			method:        "tools/call",
			tool:          "list_zones",
			toolErrCode:   "internal_error",
			toolErrStatus: http.StatusInternalServerError,
			toolErrCause:  encErr,
		}
		x.logRequest(fakeReq, http.StatusOK, nil, time.Millisecond)

		if err := x.Logger.Shutdown(t.Context()); err != nil {
			t.Fatalf("Logger.Shutdown: %v", err)
		}

		var records []map[string]any
		for line := range strings.SplitSeq(strings.TrimSpace(x.log.String()), "\n") {
			if line == "" {
				continue
			}
			var rec map[string]any
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("unmarshal log line %q: %v", line, err)
			}
			if rec["msg"] == "MCP request" {
				records = append(records, rec)
			}
		}
		if len(records) != 4 {
			t.Fatalf("MCP request log count = %d, want 4:\n%s", len(records), x.log.String())
		}

		if gotErr, _ := records[0]["error"].(string); records[0]["level"] != "error" ||
			records[0]["code"] != "storage_unavailable" || !strings.Contains(gotErr, "disk read failure") {
			t.Errorf("ErrIO log record = %v, want level=error code=storage_unavailable error containing 'disk read failure'", records[0])
		}
		if gotErr, _ := records[1]["error"].(string); records[1]["level"] != "error" ||
			records[1]["code"] != "internal_error" || !strings.Contains(gotErr, "unexpected backend boom") {
			t.Errorf("unknown error log record = %v, want level=error code=internal_error error containing 'unexpected backend boom'", records[1])
		}
		if _, hasErr := records[2]["error"]; hasErr || records[2]["level"] != "info" || records[2]["code"] != "not_ready" {
			t.Errorf("context.Canceled log record = %v, want level=info code=not_ready without error", records[2])
		}
		if gotErr, _ := records[3]["error"].(string); records[3]["level"] != "error" ||
			records[3]["code"] != "internal_error" || gotErr == "" {
			t.Errorf("encode error log record = %v, want level=error code=internal_error with non-empty error", records[3])
		}
	})

	t.Run("tools/list internal error in allowedTools logs LevelError with code and cause", func(t *testing.T) {
		db, err := store.Open(t.Context(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })

		af := &authFailStore{
			Store:    db,
			itemsErr: fmt.Errorf("auth backend io failure: %w", store.ErrIO),
		}
		buf := &syncBuffer{}
		logger, err := ulog.New(ulog.Options{
			Server:  "ns1",
			Level:   ulog.LevelDebug,
			Service: []ulog.Destination{ulog.DestStdout},
			Stdout:  buf,
		})
		if err != nil {
			t.Fatal(err)
		}
		manager := auth.New(af, auth.Options{Hash: func(password, salt []byte) []byte {
			sum := sha256.Sum256(append(slices.Clone(salt), password...))
			return sum[:]
		}})
		t.Cleanup(func() { manager.Close() })

		if _, err := manager.CreateFirstAdministrator(t.Context(), "admin", config.NewSecret(testPassword)); err != nil {
			t.Fatal(err)
		}
		sess, err := manager.Login(t.Context(), "admin", config.NewSecret(testPassword), netip.MustParseAddr("192.0.2.200"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := manager.ChangePassword(t.Context(), sess.Value, netip.MustParseAddr("192.0.2.200"),
			config.NewSecret(testPassword), config.NewSecret(newPassword)); err != nil {
			t.Fatal(err)
		}
		adminSess, err := manager.Login(t.Context(), "admin", config.NewSecret(newPassword), netip.MustParseAddr("192.0.2.200"))
		if err != nil {
			t.Fatal(err)
		}
		sessCaller, err := manager.Session(t.Context(), adminSess.Value)
		if err != nil {
			t.Fatal(err)
		}
		_, viewerTokVal, err := manager.CreateToken(t.Context(), sessCaller, auth.NewToken{
			Name:  "list-viewer",
			Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Create a zone so allowedTools iterates over ZoneInfos and calls r.caller.Role.
		createZone := func(name string) {
			soa, err := dns.ParseRRset(mustName(name), dns.TypeSOA, 3600,
				[]string{"ns1.example.net. hostmaster.example.net. 1 7200 900 1209600 300"}, mustName(name))
			if err != nil {
				t.Fatal(err)
			}
			ns, err := dns.ParseRRset(mustName(name), dns.TypeNS, 3600,
				[]string{"ns1.example.net."}, mustName(name))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Commit(t.Context(), manager.Operator().Edit(
				store.EditItem{Key: store.ZoneKey(mustName(name)), Value: store.Value{Data: []byte(`{}`)}},
				store.EditItem{Key: store.RRsetKey(mustName(name), mustName(name), dns.TypeSOA), Value: store.Value{RRset: &soa}},
				store.EditItem{Key: store.RRsetKey(mustName(name), mustName(name), dns.TypeNS), Value: store.Value{RRset: &ns}},
			)); err != nil {
				t.Fatal(err)
			}
		}
		createZone("alpha.example")

		// After authenticate succeeds and allowedTools enters ZoneInfos, commit a zone event
		// (invalidating auth's cached directory) and enable the store error so r.caller.Role fails.
		var once sync.Once
		af.onZones = func() {
			once.Do(func() {
				createZone("beta.example")
				af.failItems.Store(true)
			})
		}

		srv := New(Options{
			Store:   af,
			Auth:    manager,
			Logger:  logger,
			Server:  "ns1",
			Version: "0.3.10",
		})
		t.Cleanup(func() { srv.FlushAccess(context.Background()) })

		payload := `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/mcp", strings.NewReader(payload))
		req.RemoteAddr = remoteClient
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+viewerTokVal.Reveal())
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("tools/list HTTP status = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		var rpcResp rpcResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil {
			t.Fatalf("decode tools/list response: %v", err)
		}
		if rpcResp.Error == nil || rpcResp.Error.Code != codeInternalError {
			t.Fatalf("tools/list RPC error = %+v, want code %d", rpcResp.Error, codeInternalError)
		}

		srv.FlushAccess(t.Context())
		if err := logger.Shutdown(t.Context()); err != nil {
			t.Fatalf("logger.Shutdown: %v", err)
		}

		var found map[string]any
		for line := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
			if line == "" {
				continue
			}
			var entry map[string]any
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				t.Fatalf("unmarshal log line %q: %v", line, err)
			}
			if entry["msg"] == "MCP request" && entry["mcp_method"] == "tools/list" {
				found = entry
			}
		}
		if found == nil {
			t.Fatalf("missing MCP request log for tools/list:\n%s", buf.String())
		}
		gotErr, _ := found["error"].(string)
		if found["level"] != "error" || found["code"] != "storage_unavailable" || !strings.Contains(gotErr, "auth backend io failure") {
			t.Errorf("tools/list internal error log = %v, want level=error code=storage_unavailable error containing 'auth backend io failure'", found)
		}
	})
}

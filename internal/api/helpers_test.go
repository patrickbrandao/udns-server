package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api/contract"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

var theContract = sync.OnceValues(func() (*contract.Contract, error) { return contract.Load(Contract()) })

// wantHeaders are the ones of every answer. Like every value that a spec or docs/api.md gives, they are written in the tests
// too: one that changes only in the code has to fail here.
var wantHeaders = map[string]string{
	"Cache-Control":                "no-store",
	"Content-Security-Policy":      "default-src 'none'; frame-ancestors 'none'",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Referrer-Policy":              "no-referrer",
	"X-Content-Type-Options":       "nosniff",
	"X-Frame-Options":              "DENY",
}

const (
	testPassword = "correct horse battery"
	newPassword  = "staple battery horse"
	someone      = "192.0.2.1:1234"
)

// failingStore is a store whose methods may fail.
type failingStore struct {
	*store.Store

	mu                  sync.Mutex
	read, commit        error
	failAccess, failAud error
	writesStopped       error
	missingPrivate      int
	// onCommit, when not nil, is called once, when somebody else begins to wait for the turn to write, or to rehearse: what
	// it writes comes before.
	onCommit func()
	// afterCommit is called after the next one, once.
	afterCommit func()
	// onPreview is the same for PreviewRestore. Only one request uses it.
	onPreview func()
	// onDetails is the same for SetDetails, right before the sets are read. Only one request uses it.
	onDetails func()
	// onAccessBatch, when not nil, is called on every RecordAccessBatch invocation before writing.
	onAccessBatch func([]store.AccessEntry)
	// onGetSwitch, when not nil, is called on every GetSwitch invocation.
	onGetSwitch func(store.SwitchName)
	// histories and batches count the calls of History, and the batches that came.
	histories, batches int
	// reads counts the calls that a request on a zone makes; commits counts writes to the database;
	// getSwitches counts GetSwitch calls; accessBatches counts RecordAccessBatch calls.
	reads, commits, getSwitches, accessBatches atomic.Int64
}

func (s *failingStore) calls() int { return int(s.reads.Load()) }

func (s *failingStore) UnwrapStore() *store.Store { return s.Store }

func (s *failingStore) Item(ctx context.Context, k store.Key) (store.Item, error) {
	s.reads.Add(1)
	if err, _ := s.fails(); err != nil {
		return store.Item{}, err
	}
	return s.Store.Item(ctx, k)
}

func (s *failingStore) Items(ctx context.Context, q store.Query) ([]store.Item, error) {
	switch q.Kind {
	case store.KindAccount, store.KindPermission, store.KindScopedPermission,
		store.KindGroupPermission, store.KindTenant, store.KindTenantMember, store.KindToken:
	default:
		s.reads.Add(1)
	}
	if err, _ := s.fails(); err != nil {
		return nil, err
	}
	return s.Store.Items(ctx, q)
}

func (s *failingStore) ListViews(ctx context.Context, zone dns.Name) ([]store.ViewInfo, error) {
	s.reads.Add(1)
	if err, _ := s.fails(); err != nil {
		return nil, err
	}
	return s.Store.ListViews(ctx, zone)
}

func (s *failingStore) ZoneInfo(k store.Key) (store.ZoneInfo, bool) {
	s.reads.Add(1)
	return s.Store.ZoneInfo(k)
}

func (s *failingStore) set(read, commit error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.read, s.commit = read, commit
}

func (s *failingStore) fails() (read, commit error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read, s.commit
}

// wait is the wait for the turn to write.
func (s *failingStore) wait() {
	s.mu.Lock()
	f := s.onCommit
	s.onCommit = nil
	s.mu.Unlock()
	if f != nil {
		f()
	}
}

func (s *failingStore) Preview(ctx context.Context, e store.Edit) (store.Result, error) {
	s.wait()
	return s.Store.Preview(ctx, e)
}

func (s *failingStore) Commit(ctx context.Context, e store.Edit) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	result, err := s.Store.Commit(ctx, e)
	if f := s.afterCommit; f != nil {
		s.afterCommit = nil
		f()
	}
	return result, err
}

// ChangeDNSSEC is what the Signer calls. It has the hooks of Commit.
func (s *failingStore) ChangeDNSSEC(ctx context.Context, c store.DNSSECChange) (store.Result, error) {
	s.commits.Add(1)
	if c.Source != store.SourceServer {
		s.wait()
	}
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	result, err := s.Store.ChangeDNSSEC(ctx, c)
	if f := s.afterCommit; f != nil {
		s.afterCommit = nil
		f()
	}
	return result, err
}

func (s *failingStore) Restore(ctx context.Context, r store.Restore) (store.Restoration, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Restoration{}, err
	}
	return s.Store.Restore(ctx, r)
}

func (s *failingStore) PreviewRestore(ctx context.Context, r store.Restore) (store.Restoration, error) {
	s.wait()
	if f := s.onPreview; f != nil {
		s.onPreview = nil
		f()
	}
	return s.Store.PreviewRestore(ctx, r)
}

func (s *failingStore) SetDetails(ctx context.Context, zone store.Key, sets []store.SetID, size int) ([]store.SetDetails, int, error) {
	if f := s.onDetails; f != nil {
		s.onDetails = nil
		f()
	}
	return s.Store.SetDetails(ctx, zone, sets, size)
}

func (s *failingStore) History(ctx context.Context, q store.HistoryQuery) ([]store.HistoryBatch, error) {
	out, err := s.Store.History(ctx, q)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.histories, s.batches = s.histories+1, s.batches+len(out)
	return out, err
}

func (s *failingStore) Received(ctx context.Context) (map[store.ServerID]uint64, error) {
	if err, _ := s.fails(); err != nil {
		return nil, err
	}
	return s.Store.Received(ctx)
}

func (s *failingStore) CountMissingPrivate(ctx context.Context) (items, reserved int, err error) {
	if err, _ := s.fails(); err != nil {
		return 0, 0, err
	}
	if s.missingPrivate > 0 {
		return s.missingPrivate, 0, nil
	}
	return s.Store.CountMissingPrivate(ctx)
}

func (s *failingStore) WritesStopped() error { return s.writesStopped }

func (s *failingStore) GetSwitch(ctx context.Context, name store.SwitchName) (store.SwitchState, error) {
	s.getSwitches.Add(1)
	s.mu.Lock()
	hook := s.onGetSwitch
	s.mu.Unlock()
	if hook != nil {
		hook(name)
	}
	if err, _ := s.fails(); err != nil {
		return store.SwitchState{}, err
	}
	return s.Store.GetSwitch(ctx, name)
}

func (s *failingStore) SetSwitch(ctx context.Context, name store.SwitchName, expectedVersion uint64, enabled bool, until *time.Time) (store.SwitchState, error) {
	s.commits.Add(1)
	if _, err := s.fails(); err != nil {
		return store.SwitchState{}, err
	}
	return s.Store.SetSwitch(ctx, name, expectedVersion, enabled, until)
}

func (s *failingStore) SetZoneQueryLog(ctx context.Context, c store.ZoneQueryLogChange) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	result, err := s.Store.SetZoneQueryLog(ctx, c)
	if f := s.afterCommit; f != nil {
		s.afterCommit = nil
		f()
	}
	return result, err
}

func (s *failingStore) SetZoneECS(ctx context.Context, c store.ZoneECSChange) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	result, err := s.Store.SetZoneECS(ctx, c)
	if f := s.afterCommit; f != nil {
		s.afterCommit = nil
		f()
	}
	return result, err
}

func (s *failingStore) SetZoneOptions(ctx context.Context, c store.ZoneOptionsChange) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	result, err := s.Store.SetZoneOptions(ctx, c)
	if f := s.afterCommit; f != nil {
		s.afterCommit = nil
		f()
	}
	return result, err
}

func (s *failingStore) CommitRRsets(ctx context.Context, author string, source store.Source, dry bool, edits []store.RRsetEdit, allowed func(context.Context) error, checkPTR func(ctx context.Context, revZone, ptrName dns.Name) error, opts ...store.RRsetCommitOptions) (store.Result, error) {
	if dry {
		s.wait()
		return s.Store.CommitRRsets(ctx, author, source, true, edits, allowed, checkPTR, opts...)
	}
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	result, err := s.Store.CommitRRsets(ctx, author, source, false, edits, allowed, checkPTR, opts...)
	if f := s.afterCommit; f != nil {
		s.afterCommit = nil
		f()
	}
	return result, err
}

func (s *failingStore) SetZoneTransferConfig(ctx context.Context, c store.ZoneTransferChange) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	result, err := s.Store.SetZoneTransferConfig(ctx, c)
	if f := s.afterCommit; f != nil {
		s.afterCommit = nil
		f()
	}
	return result, err
}

func (s *failingStore) SetCatalogMembers(ctx context.Context, c store.CatalogMembersChange) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	result, err := s.Store.SetCatalogMembers(ctx, c)
	if f := s.afterCommit; f != nil {
		s.afterCommit = nil
		f()
	}
	return result, err
}

func (s *failingStore) SetViewOptions(ctx context.Context, c store.ViewOptionsChange) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	result, err := s.Store.SetViewOptions(ctx, c)
	if f := s.afterCommit; f != nil {
		s.afterCommit = nil
		f()
	}
	return result, err
}

func (s *failingStore) GroupRRsets(ctx context.Context, group, search string, typ dns.Type) ([]store.GroupRRsetItem, error) {
	s.reads.Add(1)
	if err, _ := s.fails(); err != nil {
		return nil, err
	}
	return s.Store.GroupRRsets(ctx, group, search, typ)
}

func (s *failingStore) GroupRRset(ctx context.Context, group, relOwner string, typ dns.Type) (store.GroupRRsetItem, error) {
	s.reads.Add(1)
	if err, _ := s.fails(); err != nil {
		return store.GroupRRsetItem{}, err
	}
	return s.Store.GroupRRset(ctx, group, relOwner, typ)
}

func (s *failingStore) ZoneEffectiveRRsets(ctx context.Context, zoneKey store.Key, includeInherited bool) ([]store.EffectiveRRset, error) {
	s.reads.Add(1)
	if err, _ := s.fails(); err != nil {
		return nil, err
	}
	return s.Store.ZoneEffectiveRRsets(ctx, zoneKey, includeInherited)
}

func (s *failingStore) CreateRecordGroup(ctx context.Context, req store.CreateRecordGroupRequest) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	return s.Store.CreateRecordGroup(ctx, req)
}

func (s *failingStore) UpdateRecordGroup(ctx context.Context, req store.UpdateRecordGroupRequest) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	return s.Store.UpdateRecordGroup(ctx, req)
}

func (s *failingStore) DeleteRecordGroup(ctx context.Context, req store.DeleteRecordGroupRequest) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	return s.Store.DeleteRecordGroup(ctx, req)
}

func (s *failingStore) CommitGroupRRsets(ctx context.Context, req store.GroupBatchRequest) (store.GroupBatchResult, error) {
	if req.DryRun {
		s.wait()
		return s.Store.CommitGroupRRsets(ctx, req)
	}
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.GroupBatchResult{}, err
	}
	return s.Store.CommitGroupRRsets(ctx, req)
}

func (s *failingStore) AttachRecordGroup(ctx context.Context, req store.AttachGroupRequest) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	return s.Store.AttachRecordGroup(ctx, req)
}

func (s *failingStore) DetachRecordGroup(ctx context.Context, req store.DetachGroupRequest) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	return s.Store.DetachRecordGroup(ctx, req)
}

func (s *failingStore) GroupHistory(ctx context.Context, q store.GroupHistoryQuery) ([]store.HistoryBatch, error) {
	if err, _ := s.fails(); err != nil {
		return nil, err
	}
	return s.Store.GroupHistory(ctx, q)
}

func (s *failingStore) PreviewRestoreGroup(ctx context.Context, r store.GroupRestore) (store.Restoration, error) {
	s.wait()
	if err, _ := s.fails(); err != nil {
		return store.Restoration{}, err
	}
	return s.Store.PreviewRestoreGroup(ctx, r)
}

func (s *failingStore) RestoreGroup(ctx context.Context, r store.GroupRestore) (store.Restoration, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Restoration{}, err
	}
	return s.Store.RestoreGroup(ctx, r)
}

func (s *failingStore) CreateGenerateRule(ctx context.Context, zone dns.Name, view string, rule store.GenerateRule, meta store.GenerateWriteMeta) (store.GenerateRuleView, store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.GenerateRuleView{}, store.Result{}, err
	}
	return s.Store.CreateGenerateRule(ctx, zone, view, rule, meta)
}

func (s *failingStore) UpdateGenerateRule(ctx context.Context, zone dns.Name, view, id string, rule store.GenerateRule, ifMatch store.Version, meta store.GenerateWriteMeta) (store.GenerateRuleView, store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.GenerateRuleView{}, store.Result{}, err
	}
	return s.Store.UpdateGenerateRule(ctx, zone, view, id, rule, ifMatch, meta)
}

func (s *failingStore) DeleteGenerateRule(ctx context.Context, zone dns.Name, view, id string, meta store.GenerateWriteMeta) (store.Result, error) {
	s.commits.Add(1)
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	return s.Store.DeleteGenerateRule(ctx, zone, view, id, meta)
}

func (s *failingStore) CommitZoneImportWithGenerate(ctx context.Context, req store.ZoneImportWithGenerateRequest) (store.Result, error) {
	if !req.DryRun {
		s.commits.Add(1)
	}
	s.wait()
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	return s.Store.CommitZoneImportWithGenerate(ctx, req)
}

type fakeTransferController struct{}

func (fakeTransferController) TriggerResync(dns.Name)                            {}
func (fakeTransferController) ResyncNow(context.Context, dns.Name) error         { return nil }
func (fakeTransferController) NotifyZone(context.Context, dns.Name) (int, error) { return 0, nil }
func (fakeTransferController) NotifyFailed(dns.Name) int                         { return 0 }

type testTLSManager struct {
	*cert.Manager
	acmeStub bool
}

func (m *testTLSManager) RenewACME(ctx context.Context) error {
	if m.acmeStub {
		return nil
	}
	return m.Manager.RenewACME(ctx)
}

func (m *testTLSManager) RollACMEAccountKey(ctx context.Context) (string, error) {
	if m.acmeStub {
		return "abcdef0123456789abcdef0123456789", nil
	}
	return m.Manager.RollACMEAccountKey(ctx)
}

type testSystemKeys struct {
	backupKey    SystemBackupKeyInfo
	groupSecret  SystemGroupSecretInfo
	recentBackup SystemBackupRecency
}

func (s *testSystemKeys) BackupKeyInfo() SystemBackupKeyInfo               { return s.backupKey }
func (s *testSystemKeys) GroupSecretInfo() SystemGroupSecretInfo           { return s.groupSecret }
func (s *testSystemKeys) RecentBackup(context.Context) SystemBackupRecency { return s.recentBackup }

var cachedTestTLSPair = sync.OnceValues(func() (string, string) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ns1.example.net"},
		DNSNames:              []string{"ns1.example.net"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		panic(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		panic(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
})

func generateTestECDSAPEM(t testing.TB) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func (s *failingStore) ListAudit(ctx context.Context, filter store.AuditFilter) (store.AuditPage, error) {
	if err, _ := s.fails(); err != nil {
		return store.AuditPage{}, err
	}
	return s.Store.ListAudit(ctx, filter)
}

func (s *failingStore) ListAccess(ctx context.Context, filter store.AccessFilter) (store.AccessPage, error) {
	if err, _ := s.fails(); err != nil {
		return store.AccessPage{}, err
	}
	return s.Store.ListAccess(ctx, filter)
}

func (s *failingStore) RecordAccess(ctx context.Context, entry store.AccessEntry) (store.AccessEntry, error) {
	s.mu.Lock()
	err := s.failAccess
	s.mu.Unlock()
	if err != nil {
		return store.AccessEntry{}, err
	}
	return s.Store.RecordAccess(ctx, entry)
}

func (s *failingStore) RecordAccessBatch(ctx context.Context, entries []store.AccessEntry) error {
	s.accessBatches.Add(1)
	s.mu.Lock()
	err := s.failAccess
	hook := s.onAccessBatch
	s.mu.Unlock()
	if hook != nil {
		hook(entries)
	}
	if err != nil {
		return err
	}
	return s.Store.RecordAccessBatch(ctx, entries)
}

func (s *failingStore) RecordAudit(ctx context.Context, entry store.AuditEntry) (store.AuditEntry, error) {
	s.mu.Lock()
	err := s.failAud
	s.mu.Unlock()
	if err != nil {
		return store.AuditEntry{}, err
	}
	return s.Store.RecordAudit(ctx, entry)
}

type queryLogDirReader string

func (d queryLogDirReader) ReadQueriesContext(ctx context.Context, filter ulog.QueryFilter) (ulog.QueryPage, error) {
	return ulog.ReadQueryLogContext(ctx, string(d), filter)
}

// tester is an API with a database of its own.
type tester struct {
	*API

	t          testing.TB
	store      *failingStore
	tlsManager *testTLSManager
	sysKeys    *testSystemKeys
	log        *syncBuffer
	// clock is the one of the limit of requests. Each call of do moves it, so that only the tests of the limit
	// find it.
	clock time.Time
	// signer is the one of the API.
	signer *server.Signer
	// waiting is what the API gets from Options.Waiting.
	waiting atomic.Bool
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func newTester(t testing.TB) *tester {
	t.Helper()
	db, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, out := &failingStore{Store: db}, &syncBuffer{}
	logger, err := ulog.New(ulog.Options{Server: "ns1", Level: ulog.LevelDebug, Service: []ulog.Destination{ulog.DestStdout}, Stdout: out})
	if err != nil {
		t.Fatal(err)
	}
	manager := auth.New(s, auth.Options{Hash: func(password, salt []byte) []byte {
		sum := sha256.Sum256(append(slices.Clone(salt), password...))
		return sum[:]
	}})
	x := &tester{t: t, store: s, log: out, clock: time.Now()}
	tlsMgr, err := cert.NewManager(cert.ManagerConfig{DataDir: t.TempDir(), Sealer: db, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	x.tlsManager = &testTLSManager{Manager: tlsMgr}
	lastBk := time.Now().UTC().Add(-time.Hour)
	x.sysKeys = &testSystemKeys{
		backupKey:    SystemBackupKeyInfo{Configured: true, Source: "env", Fingerprint: "0123456789abcdef"},
		groupSecret:  SystemGroupSecretInfo{Configured: true, Source: "config", PeersCurrent: 1},
		recentBackup: SystemBackupRecency{Recent: true, LastBackupAt: &lastBk},
	}
	x.sign(logger, 0)
	x.API = New(Options{Store: s, Signer: x.signer, Auth: manager, Logger: logger, QueryLog: queryLogDirReader(t.TempDir()),
		Transfers: fakeTransferController{}, TLSManager: x.tlsManager, SystemKeys: x.sysKeys,
		Server: "ns1", Started: time.Now(), SessionMax: 24 * time.Hour,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Waiting: x.waiting.Load})
	x.now = func() time.Time { return x.clock }
	x.onSwitchTurn = s.wait
	t.Cleanup(func() {
		x.FlushAccess(context.Background())
		manager.Close()
		if err := x.signer.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
		_ = logger.Shutdown(context.Background())
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return x
}

// sign starts a Signer, as the server does, with so much memory, or any for zero.
func (x *tester) sign(logger *ulog.Logger, memory int64) {
	x.t.Helper()
	x.signer = server.NewSigner(server.SignerOptions{Store: x.store, Logger: logger, Memory: memory})
	if err := x.signer.Start(x.t.Context()); err != nil {
		x.t.Fatal(err)
	}
}

// resign is a server that starts again with so much memory: the zones stay signed.
func (x *tester) resign(memory int64) {
	x.t.Helper()
	if err := x.signer.Shutdown(x.t.Context()); err != nil {
		x.t.Fatal(err)
	}
	x.sign(x.Logger, memory)
	x.Signer = x.signer
}

// logged returns the log once everything until now is in it.
func (x *tester) logged() string {
	x.t.Helper()
	if err := x.Logger.Shutdown(x.t.Context()); err != nil {
		x.t.Fatal(err)
	}
	return x.log.String()
}

func must[T any](t testing.TB) func(v T, err error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func mustName(s string) dns.Name {
	n, err := dns.ParseName(s)
	if err != nil {
		panic(err)
	}
	return n
}

// call is a request, with what is usual in it left out.
type call struct {
	method, path string
	body         any // a string goes as it is
	session      string
	token        string
	ifMatch      string // without the quotes
	header       http.Header
	remote       string
	plain        bool // without TLS
	noOrigin     bool // without X-UDNS-Request
}

// answer is an answer that follows the contract.
type answer struct {
	t      testing.TB
	status int
	header http.Header
	raw    []byte
	body   map[string]any
}

func (c *call) request(t testing.TB) *http.Request {
	t.Helper()
	var body []byte
	switch v := c.body.(type) {
	case nil:
	case string:
		body = []byte(v)
	default:
		body = must[[]byte](t)(json.Marshal(v))
	}
	h := httptest.NewRequestWithContext(t.Context(), c.method, "http://ns1.example.net"+basePath+c.path, bytes.NewReader(body))
	if c.body == nil {
		h.Body, h.ContentLength = http.NoBody, 0
	} else {
		h.Header.Set("Content-Type", "application/json")
	}
	h.RemoteAddr = someone
	if c.remote != "" {
		h.RemoteAddr = c.remote
	}
	if !c.plain {
		h.TLS = &tls.ConnectionState{}
	}
	if !c.noOrigin {
		h.Header.Set("X-UDNS-Request", "web")
	}
	if c.session != "" {
		h.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.session, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	if c.token != "" {
		h.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.ifMatch != "" {
		h.Header.Set("If-Match", `"`+c.ifMatch+`"`)
	}
	for name, values := range c.header {
		h.Header[name] = values
	}
	return h
}

// do makes a request, and fails the test when the answer does not follow the contract.
func (x *tester) do(c call) *answer {
	x.t.Helper()
	x.clock = x.clock.Add(time.Second)
	return x.exchange(c)
}

// serveRaw serves a request without comparing the answer with the contract, for the tests that make several at once.
func (x *tester) serveRaw(h *http.Request) (status int, body map[string]any) {
	w := httptest.NewRecorder()
	x.ServeHTTP(w, h)
	if w.Body.Len() > 0 && json.Unmarshal(w.Body.Bytes(), &body) != nil {
		x.t.Errorf("%s %s: %s", h.Method, h.URL, w.Body)
	}
	return w.Code, body
}

func (x *tester) exchange(c call) *answer {
	x.t.Helper()
	h := c.request(x.t)
	var sent []byte
	if h.Body != nil {
		sent = must[[]byte](x.t)(io.ReadAll(h.Body))
		h.Body = io.NopCloser(bytes.NewReader(sent))
	}
	w := httptest.NewRecorder()
	x.ServeHTTP(w, h)
	answered := w.Result()
	defer func() { _ = answered.Body.Close() }()
	out := &answer{t: x.t, status: answered.StatusCode, header: answered.Header, raw: must[[]byte](x.t)(io.ReadAll(answered.Body))}
	ct := out.header.Get("Content-Type")
	if len(out.raw) > 0 && (strings.HasPrefix(ct, "application/json") || strings.HasPrefix(ct, "application/problem+json")) {
		if err := json.Unmarshal(out.raw, &out.body); err != nil {
			x.t.Fatalf("%s %s: %v: %s", c.method, c.path, err, out.raw)
		}
	}
	for name, value := range wantHeaders {
		if out.header.Get(name) != value {
			x.t.Errorf("%s %s: %s is %q", c.method, c.path, name, out.header.Get(name))
		}
	}
	var secrets []string
	for _, secret := range []string{c.session, c.token} {
		if secret != "" {
			secrets = append(secrets, secret)
		}
	}
	e := contract.Exchange{Query: h.URL.Query(), RequestBody: sent, Secrets: secrets, Status: out.status, Header: out.header, Body: out.raw}
	all := must[*contract.Contract](x.t)(theContract())
	o := all.Find(c.method, h.URL.EscapedPath())
	if o == nil || pending[o.ID] != "" {
		if err := all.CheckUnrouted(e); err != nil {
			x.t.Errorf("%s %s: %v", c.method, c.path, err)
		}
	} else if err := all.Check(o, e); err != nil {
		x.t.Errorf("%v\n%s", err, out.raw)
	}
	return out
}

// code returns the code of an error, or "".
func (a *answer) code() string { return a.text("code") }

func (a *answer) text(name string) string {
	text, _ := a.body[name].(string)
	return text
}

func (a *answer) want(status int, code string) *answer {
	a.t.Helper()
	if a.status != status || a.code() != code {
		a.t.Fatalf("got %d %s, want %d %s: %s", a.status, a.code(), status, code, a.raw)
	}
	return a
}

// field returns the first finding of an error, as "field: detail", with the index when there is one.
func (a *answer) field() string {
	list, _ := a.body["errors"].([]any)
	if len(list) == 0 {
		return ""
	}
	first, _ := list[0].(map[string]any)
	if first["index"] != nil {
		return fmt.Sprintf("%v[%v]: %v", first["field"], first["index"], first["detail"])
	}
	return fmt.Sprintf("%v: %v", first["field"], first["detail"])
}

func (a *answer) items() []map[string]any {
	a.t.Helper()
	list, _ := a.body["items"].([]any)
	var out []map[string]any
	for _, v := range list {
		item, _ := v.(map[string]any)
		out = append(out, item)
	}
	return out
}

// after returns the parameter for the page after this one. The page itself came from the one that previous says.
func (a *answer) after(previous string) string {
	a.t.Helper()
	next := "&cursor=" + a.text("next_cursor")
	if next == previous {
		a.t.Fatalf("the same page comes again: %s", a.raw)
	}
	return next
}

// arrayOf and objectOf return what a field of an answer has, or nothing when it is of another kind.
func arrayOf(v any) []any {
	list, _ := v.([]any)
	return list
}

func objectOf(v any) map[string]any {
	o, _ := v.(map[string]any)
	return o
}

func secretOf(s string) config.Secret { return config.NewSecret(s) }

// addAccount creates an account, whose password is temporary.
func (x *tester) addAccount(name string, administrator bool) auth.Account {
	x.t.Helper()
	return must[auth.Account](x.t)(x.Auth.CreateAccount(x.t.Context(), x.Auth.Operator(),
		auth.NewAccount{Name: name, Administrator: administrator, Password: secretOf(testPassword)}))
}

// signedIn returns a session of a new account. The password of an account that is not temporary is newPassword.
func (x *tester) signedIn(name string, administrator, temporary bool) string {
	x.t.Helper()
	x.addAccount(name, administrator)
	ctx, from := x.t.Context(), netip.MustParseAddr("192.0.2.200")
	s := must[auth.Session](x.t)(x.Auth.Login(ctx, name, secretOf(testPassword), from))
	if !temporary {
		must[auth.Account](x.t)(x.Auth.ChangePassword(ctx, s.Value, from, secretOf(testPassword), secretOf(newPassword)))
	}
	return s.Value.Reveal()
}

func (x *tester) reauth(session, password string) {
	x.t.Helper()
	ctx, from := x.t.Context(), netip.MustParseAddr("192.0.2.200")
	caller := must[*auth.Caller](x.t)(x.Auth.Session(ctx, secretOf(session)))
	must[time.Time](x.t)(x.Auth.Reauthenticate(ctx, caller, secretOf(password), from))
}

func (x *tester) version(name string) string {
	x.t.Helper()
	return must[auth.Account](x.t)(x.Auth.Account(x.t.Context(), x.Auth.Operator(), name)).Version.String()
}

// addToken creates a token of the account of a session.
func (x *tester) addToken(session string, n auth.NewToken) (auth.Token, string) {
	x.t.Helper()
	ctx := x.t.Context()
	t, value, err := x.Auth.CreateToken(ctx, must[*auth.Caller](x.t)(x.Auth.Session(ctx, secretOf(session))), n)
	if err != nil {
		x.t.Fatal(err)
	}
	return t, value.Reveal()
}

func (x *tester) addZone(names ...string) {
	x.t.Helper()
	for _, name := range names {
		zone := mustName(name)
		record := func(typ dns.Type, text string) store.EditItem {
			set := must[dns.RRset](x.t)(dns.NewRRset(zone, typ, 300, [][]byte{must[[]byte](x.t)(dns.ParseData(typ, text, zone))}))
			return store.EditItem{Key: store.RRsetKey(zone, zone, typ), Value: store.Value{RRset: &set}}
		}
		must[store.Result](x.t)(x.store.Store.Commit(x.t.Context(), x.Auth.Operator().Edit(
			store.EditItem{Key: store.ZoneKey(zone), Value: store.Value{Data: json.RawMessage(`{}`)}},
			record(dns.TypeSOA, "ns.example.net. admin.example.net. 1 3600 600 86400 300"),
			record(dns.TypeNS, "ns.example.net."))))
	}
}

// addView creates a named view in zone and returns its version.
func (x *tester) addView(zone, name string, priority int, networks, countries []string) store.Version {
	x.t.Helper()
	encoded := must[json.RawMessage](x.t)(store.EncodeViewData(store.ViewData{
		Priority:  priority,
		Networks:  networks,
		Countries: countries,
	}))
	return must[store.Result](x.t)(x.store.Store.Commit(x.t.Context(), x.Auth.Operator().Edit(
		store.EditItem{Key: store.ZoneViewKey(mustName(zone), name), Value: store.Value{Data: encoded}},
	))).Version
}

// put writes a set of records, over the one that is there, and returns its version.
func (x *tester) put(zone, name, typ string, records ...string) store.Version {
	x.t.Helper()
	origin, t := mustName(zone), must[dns.Type](x.t)(dns.ParseType(typ))
	item := store.EditItem{Key: store.RRsetKey(origin, must[dns.Name](x.t)(dns.ParseRelativeName(name, origin)), t)}
	if found, err := x.store.Item(x.t.Context(), item.Key); err == nil {
		item.Base = found.Version
	}
	if len(records) > 0 {
		set := must[dns.RRset](x.t)(dns.ParseRRset(item.Key.Name, t, 300, records, origin))
		item.Value.RRset = &set
	}
	return must[store.Result](x.t)(x.store.Store.Commit(x.t.Context(), x.Auth.Operator().Edit(item))).Version
}

func (x *tester) zone(name string) store.ZoneInfo {
	x.t.Helper()
	z, ok := x.store.ZoneInfo(store.ZoneKey(mustName(name)))
	if !ok {
		x.t.Fatalf("there is no zone %s", name)
	}
	return z
}

func (x *tester) permit(name, zone string, role auth.Role) auth.Permission {
	x.t.Helper()
	return must[auth.Permission](x.t)(x.Auth.SetPermission(x.t.Context(), x.Auth.Operator(), name, mustName(zone), role, store.Version{}))
}

func (x *tester) permitScoped(name, zone string, in auth.PermissionInput) auth.Permission {
	x.t.Helper()
	return must[auth.Permission](x.t)(x.Auth.SetZonePermission(x.t.Context(), x.Auth.Operator(), name, mustName(zone), in, store.Version{}))
}

func (x *tester) permitGroup(name, group string, role auth.GroupRole) auth.GroupPermission {
	x.t.Helper()
	return must[auth.GroupPermission](x.t)(x.Auth.SetGroupPermission(x.t.Context(), x.Auth.Operator(), name, group, role, store.Version{}))
}

func (x *tester) addTenant(in auth.TenantInput) auth.Tenant {
	x.t.Helper()
	return must[auth.Tenant](x.t)(x.Auth.CreateTenant(x.t.Context(), x.Auth.Operator(), in))
}

func (x *tester) addTenantMember(slug, name string, role auth.TenantRole) auth.TenantMember {
	x.t.Helper()
	return must[auth.TenantMember](x.t)(x.Auth.SetTenantMember(x.t.Context(), x.Auth.Operator(), slug, name, role, store.Version{}))
}

func (x *tester) addGroup(name string, opts ...func(*store.CreateRecordGroupRequest)) store.RecordGroupInfo {
	x.t.Helper()
	req := store.CreateRecordGroupRequest{
		Author: "test",
		Source: store.SourceCLI,
		Name:   name,
	}
	for _, opt := range opts {
		opt(&req)
	}
	must[store.Result](x.t)(x.store.Store.CreateRecordGroup(x.t.Context(), req))
	return x.groupInfo(name)
}

func (x *tester) groupInfo(name string) store.RecordGroupInfo {
	x.t.Helper()
	g, ok := x.store.RecordGroup(name)
	if !ok {
		x.t.Fatalf("there is no record group %s", name)
	}
	return g
}

func (x *tester) putGroupRRset(group, owner, typ string, records ...string) store.Version {
	x.t.Helper()
	t := must[dns.Type](x.t)(dns.ParseType(typ))
	var base store.Version
	if it, err := x.store.Store.GroupRRset(x.t.Context(), group, owner, t); err == nil {
		base = it.Version
	}
	br := must[store.GroupBatchResult](x.t)(x.store.Store.CommitGroupRRsets(x.t.Context(), store.GroupBatchRequest{
		Author: "test",
		Source: store.SourceCLI,
		Group:  group,
		Edits: []store.GroupRRsetEdit{{
			Owner:   owner,
			Type:    t,
			Base:    base,
			TTL:     300,
			Records: records,
		}},
	}))
	return br.Version
}

func (x *tester) attachGroup(group, zone string, view string) store.Version {
	x.t.Helper()
	return must[store.Result](x.t)(x.store.Store.AttachRecordGroup(x.t.Context(), store.AttachGroupRequest{
		Author:  "test",
		Source:  store.SourceCLI,
		Group:   group,
		Targets: []store.GroupTarget{{Zone: mustName(zone), View: view}},
	})).Version
}

var errBroken = errors.New("broken by the test")

func wantParts(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Errorf("%q is missing in:\n%s", part, text)
		}
	}
}

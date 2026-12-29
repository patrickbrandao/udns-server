// Package api is the HTTP API (specs/009), whose contract is openapi.yaml, at the root of the
// repository.
//
// routes has a line for each operation that this version has, with who may use it. The base does, for all of
// them and in this order, everything that comes before the operation itself: see API.serve. A handler gets a
// request that is allowed, and returns a reply or an error, which problemOf turns into an answer.
package api

import (
	"context"
	_ "embed"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/geoip"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// openapi.json is openapi.yaml in JSON: `make contract-write` writes it, and `make check` fails when it
// is not the same.
//
//go:embed openapi.json
var contractJSON []byte

// Contract returns the answer of GET /api/v1/openapi.json. It must not be changed.
func Contract() []byte { return contractJSON }

// Store is what this package uses of store.Store, besides what package auth does with it.
type Store interface {
	Item(ctx context.Context, k store.Key) (store.Item, error)
	Items(ctx context.Context, q store.Query) ([]store.Item, error)
	Received(ctx context.Context) (map[store.ServerID]uint64, error)
	CountMissingPrivate(ctx context.Context) (items, reserved int, err error)
	ServerID() store.ServerID
	WritesStopped() error

	ZoneInfo(zone store.Key) (store.ZoneInfo, bool)
	ZoneInfos() []store.ZoneInfo
	ZoneViewRRsetCount(zoneKey store.Key) int
	TenantResourceCounts(tenantSlug string) (zones, rrsets, groups int)
	ViewInfo(zone dns.Name, view string) (store.ViewInfo, bool)
	ListViews(ctx context.Context, zone dns.Name) ([]store.ViewInfo, error)
	HasCountryViews() bool
	SetDetails(ctx context.Context, zone store.Key, sets []store.SetID, size int) (details []store.SetDetails, read int, err error)
	Commit(ctx context.Context, e store.Edit) (store.Result, error)
	Preview(ctx context.Context, e store.Edit) (store.Result, error)
	CommitRRsets(ctx context.Context, author string, source store.Source, dry bool, edits []store.RRsetEdit, allowed func(context.Context) error, checkPTR func(ctx context.Context, revZone, ptrName dns.Name) error, opts ...store.RRsetCommitOptions) (store.Result, error)
	History(ctx context.Context, q store.HistoryQuery) ([]store.HistoryBatch, error)
	Restore(ctx context.Context, r store.Restore) (store.Restoration, error)
	PreviewRestore(ctx context.Context, r store.Restore) (store.Restoration, error)

	RecordAudit(ctx context.Context, entry store.AuditEntry) (store.AuditEntry, error)
	ListAudit(ctx context.Context, filter store.AuditFilter) (store.AuditPage, error)
	RecordAccess(ctx context.Context, entry store.AccessEntry) (store.AccessEntry, error)
	RecordAccessBatch(ctx context.Context, entries []store.AccessEntry) error
	ListAccess(ctx context.Context, filter store.AccessFilter) (store.AccessPage, error)
	GetSwitch(ctx context.Context, name store.SwitchName) (store.SwitchState, error)
	SetSwitch(ctx context.Context, name store.SwitchName, expectedVersion uint64, enabled bool, until *time.Time) (store.SwitchState, error)
	SetZoneQueryLog(ctx context.Context, c store.ZoneQueryLogChange) (store.Result, error)
	SetZoneECS(ctx context.Context, c store.ZoneECSChange) (store.Result, error)
	SetZoneOptions(ctx context.Context, c store.ZoneOptionsChange) (store.Result, error)
	SetZoneTransferConfig(ctx context.Context, c store.ZoneTransferChange) (store.Result, error)
	SetCatalogMembers(ctx context.Context, c store.CatalogMembersChange) (store.Result, error)
	SecondaryState(ctx context.Context, zone dns.Name) (store.SecondaryState, bool, error)
	SecondaryRRsets(ctx context.Context, zone dns.Name) ([]dns.RRset, error)
	IXFRHistorySummary(ctx context.Context, zone dns.Name) (count int, oldest, newest uint32, err error)

	RecordGroup(name string) (store.RecordGroupInfo, bool)
	RecordGroups(search string) []store.RecordGroupInfo
	GroupZones(group string) []store.GroupZoneRef
	ZoneGroupWarnings(zone store.Key) []dns.CompositionWarning
	GroupRRset(ctx context.Context, group, relOwner string, typ dns.Type) (store.GroupRRsetItem, error)
	GroupRRsets(ctx context.Context, group, search string, typ dns.Type) ([]store.GroupRRsetItem, error)
	CreateRecordGroup(ctx context.Context, req store.CreateRecordGroupRequest) (store.Result, error)
	UpdateRecordGroup(ctx context.Context, req store.UpdateRecordGroupRequest) (store.Result, error)
	DeleteRecordGroup(ctx context.Context, req store.DeleteRecordGroupRequest) (store.Result, error)
	CommitGroupRRsets(ctx context.Context, req store.GroupBatchRequest) (store.GroupBatchResult, error)
	AttachRecordGroup(ctx context.Context, req store.AttachGroupRequest) (store.Result, error)
	DetachRecordGroup(ctx context.Context, req store.DetachGroupRequest) (store.Result, error)
	SetViewOptions(ctx context.Context, c store.ViewOptionsChange) (store.Result, error)
	ZoneEffectiveRRsets(ctx context.Context, zoneKey store.Key, includeInherited bool) ([]store.EffectiveRRset, error)
	ZoneEffectiveRRsetsWithOptions(ctx context.Context, zoneKey store.Key, opts store.EffectiveRRsetOptions) ([]store.EffectiveRRset, error)
	GroupHistory(ctx context.Context, q store.GroupHistoryQuery) ([]store.HistoryBatch, error)
	RestoreGroup(ctx context.Context, r store.GroupRestore) (store.Restoration, error)
	PreviewRestoreGroup(ctx context.Context, r store.GroupRestore) (store.Restoration, error)
}

// QueryLogReader reads logged DNS queries from newest to oldest for GET /query-log/entries.
// *ulog.Logger implements this interface directly.
type QueryLogReader interface {
	ReadQueriesContext(ctx context.Context, filter ulog.QueryFilter) (ulog.QueryPage, error)
}

// GeoIPProvider reports the status of the local GeoIP MMDB database for GET /status.
// *geoip.Watcher implements this interface directly.
type GeoIPProvider interface {
	Status() geoip.Status
}

// DoHResponder answers wire-format DNS queries received over HTTPS (RFC 8484, specs/018).
// *server.Responder implements this interface directly.
type DoHResponder interface {
	RespondDoH(ctx context.Context, source netip.Addr, port uint16, query []byte) (reply []byte, limited bool, ok bool)
}

// DoHHTTP3Responder is an optional extension of DoHResponder for HTTP/3 requests (RFC 9114, D-0061)
// so query logs and metrics record transport "doh-h3". *server.Responder implements this interface.
type DoHHTTP3Responder interface {
	RespondDoHHTTP3(ctx context.Context, source netip.Addr, port uint16, query []byte) (reply []byte, limited bool, ok bool)
}

// BackupStatus describes the current state of automatic backups for GET /status warnings.
type BackupStatus struct {
	Enabled   bool
	Failing   bool
	LastError string
}

// CertStatus describes the current HTTPS certificate renewal state for GET /status warnings.
type CertStatus struct {
	RenewalFailing bool
	LastError      string
}

// Options of an API.
type Options struct {
	Store  Store
	Signer Signer
	Auth   *auth.Manager
	// Sync supplies live synchronization state for GET /status and GET /servers. When nil, the API reports a
	// standalone or isolated server from its configuration and store alone.
	Sync SyncProvider
	// Logger gets a record of each request, without its body (specs/014).
	Logger *ulog.Logger
	// QueryLog reads logged DNS queries for GET /query-log/entries. When nil, Logger is used if non-nil.
	QueryLog QueryLogReader
	// BackupStatus reports automatic backup state for GET /status warnings (backup_disabled, backup_failed).
	// When nil, GET /status reports backup_disabled.
	BackupStatus func() BackupStatus
	// CertStatus reports HTTPS certificate renewal state for GET /status warnings (certificate_not_renewed).
	CertStatus func() CertStatus
	// GeoIP reports the status of the local GeoIP MMDB database for GET /status.
	// When nil, GET /status reports configured=false, loaded=false, updated_at=null.
	GeoIP GeoIPProvider
	// DoH answers RFC 8484 DNS-over-HTTPS queries at /dns-query when non-nil.
	DoH DoHResponder
	// Transfers handles manual resync/notify and notify failure reporting (specs/019, D-0062).
	Transfers TransferController
	// OnSwitchChange is called after a local switch (query_log or debug) is updated via PUT /query-log or PUT /debug.
	OnSwitchChange func(store.SwitchName, store.SwitchState)
	// BeforeListAccess is called before GET /access-log reads from Store so sibling handlers (such as MCP)
	// can flush their own asynchronous access_log queues.
	BeforeListAccess func(context.Context)
	// Server is server.name.
	Server string
	// Started is when the server began.
	Started time.Time
	// Peers is how many other servers the configuration has (sync.peers).
	Peers int
	// SessionMax is auth.session_max: how long the cookie of a session lasts.
	SessionMax time.Duration
	// TrustedProxies is http.trusted_proxies.
	TrustedProxies []netip.Prefix
	// Waiting reports whether the server still waits for the first whole copy of the data of its group. It has no
	// accounts until then, and the answer is not_ready (specs/009).
	Waiting func() bool
}

// API is the handler of the HTTP API. Its methods may be called concurrently.
type API struct {
	Options

	routes     []route
	proxies    atomic.Pointer[[]netip.Prefix]
	rate       *rateLimiter
	refusedLog *refusedLogLimiter
	// Bodies of who has signed in, and of who has not, are apart: the second cannot stop the first.
	bodies, anonymous budget
	// large has a place for each request that may hold a large part of a zone in memory: see API.hold.
	large chan struct{}
	// dohGate bounds concurrent in-flight DoH requests globally and per client network so wire
	// query/reply buffers stay <= 8 MiB and no single source can starve other DoH clients.
	dohGate *dohGate
	// switchMu serializes writes to local operational switches (query_log, debug) so permissions are
	// re-checked in the write turn before persisting (specs/010).
	switchMu sync.Mutex
	// access buffers access_log records for asynchronous batched writes via Store.RecordAccessBatch.
	access accessLogState
	// debugMu serializes cache refreshes/updates for the local debug switch; hot-path reads use debugCache lock-free.
	debugMu    sync.Mutex
	debugCache atomic.Pointer[debugCacheEntry]

	counts counts

	now          func() time.Time // replaced by the tests for rate limits and stale challenges
	switchNow    func() time.Time // wall clock aligned with store.Store for switch expirations
	onSwitchTurn func()           // test hook invoked inside switchMu right before the write-turn permission check
	accessCap    int              // optional access queue capacity override for tests
	accessDelay  time.Duration    // optional access batch flush delay override for tests
	readTimeout  time.Duration    // optional body read deadline override for tests (defaults to readTime)
	writeTimeout time.Duration    // optional response write deadline override for tests (defaults to writeTime)
}

// New returns an API.
func New(o Options) *API {
	a := &API{
		Options:   o,
		now:       time.Now,
		switchNow: time.Now,
		bodies:    budget{limit: 16 << 20, perKey: 4 << 20},
		anonymous: budget{limit: 4 << 20, perKey: 64 << 10},
		large:     make(chan struct{}, maxLarge),
		dohGate:   newDoHGate(),
	}
	a.rate = newRateLimiter(func() time.Time { return a.now() })
	a.refusedLog = newRefusedLogLimiter(func() time.Time { return a.now() })
	a.routes = a.allRoutes()
	a.SetTrustedProxies(o.TrustedProxies)
	return a
}

// SetTrustedProxies replaces http.trusted_proxies.
func (a *API) SetTrustedProxies(proxies []netip.Prefix) {
	cloned := slices.Clone(proxies)
	a.proxies.Store(&cloned)
}

// IsProxy reports whether an address is of a proxy of the list.
func (a *API) IsProxy(address netip.Addr) bool { return contains(*a.proxies.Load(), address) }

// DoHEnabled reports whether the RFC 8484 /dns-query endpoint is active.
func (a *API) DoHEnabled() bool { return a != nil && a.DoH != nil }

// waiting reports whether the server still waits for the first whole copy of the data of its group.
func (a *API) waiting() bool { return a.Waiting != nil && a.Waiting() }

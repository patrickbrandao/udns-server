// Package mcp implements the Model Context Protocol (MCP) server over HTTP (specs/012).
//
// The handler serves Streamable HTTP JSON-RPC 2.0 at /mcp using the same permissions,
// optimistic concurrency rules, and storage guarantees as internal/api, while accepting
// only API tokens via Authorization: Bearer and recording every write with store.SourceMCP.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// ProtocolVersion is the default MCP protocol version supported by this server (D-0053).
	ProtocolVersion = "2025-03-26"
	// PreviousProtocolVersion is accepted during initialize version negotiation (D-0053).
	PreviousProtocolVersion = "2024-11-05"

	maxBody       = 1 << 20 // 1 MiB, matching specs/009
	bodyReadChunk = 16 << 10
	readTime      = 30 * time.Second
	writeTime     = 60 * time.Second
	requestTime   = 50 * time.Second
	logRecordWait = 2 * time.Second

	mcpPath       = "/mcp"
	sessionCookie = "__Host-udns-session"
)

// Type aliases keep SyncProvider directly compatible with internal/api and cmd/udns-server.
type (
	SyncState    = api.SyncState
	SyncWarning  = api.SyncWarning
	SyncStatus   = api.SyncStatus
	SyncPeer     = api.SyncPeer
	SyncProvider = api.SyncProvider
	ServerData   = api.ServerData
)

const (
	SyncWaiting      = api.SyncWaiting
	SyncSynchronized = api.SyncSynchronized
	SyncDelayed      = api.SyncDelayed
	SyncPartial      = api.SyncPartial
	SyncIsolated     = api.SyncIsolated
)

// Store is the subset of store.Store used by the MCP server.
type Store interface {
	Item(ctx context.Context, k store.Key) (store.Item, error)
	Items(ctx context.Context, q store.Query) ([]store.Item, error)
	Private(ctx context.Context, k store.Key) (store.Private, error)
	AllDNSSEC() []store.ZoneDNSSEC
	DNSSECKeyPrivate(ctx context.Context, zone store.Key, keyID string) (store.DNSSECKey, store.Private, error)
	MasterKeyStatus(ctx context.Context) (store.MasterKeyInfo, error)
	RotateMasterKey(
		ctx context.Context,
		newKey []byte,
		reencryptLocal func(
			open func(purpose string, sealed []byte) ([]byte, error),
			seal func(purpose string, plain []byte) ([]byte, error),
		) (commit func() error, abort func(), err error),
	) (store.MasterKeyInfo, error)
	ServerID() store.ServerID
	WritesStopped() error

	ZoneInfo(zone store.Key) (store.ZoneInfo, bool)
	ZoneInfos() []store.ZoneInfo
	ZoneViewRRsetCount(zoneKey store.Key) int
	TenantResourceCounts(tenantSlug string) (zones, rrsets, groups int)
	ListViews(ctx context.Context, zone dns.Name) ([]store.ViewInfo, error)
	SetDetails(ctx context.Context, zone store.Key, sets []store.SetID, size int) (details []store.SetDetails, read int, err error)
	Commit(ctx context.Context, e store.Edit) (store.Result, error)
	Preview(ctx context.Context, e store.Edit) (store.Result, error)
	CommitRRsets(ctx context.Context, author string, source store.Source, dry bool, edits []store.RRsetEdit, allowed func(context.Context) error, checkPTR func(ctx context.Context, revZone, ptrName dns.Name) error, opts ...store.RRsetCommitOptions) (store.Result, error)
	SecondaryRRsets(ctx context.Context, zone dns.Name) ([]dns.RRset, error)
	History(ctx context.Context, q store.HistoryQuery) ([]store.HistoryBatch, error)
	Restore(ctx context.Context, r store.Restore) (store.Restoration, error)
	PreviewRestore(ctx context.Context, r store.Restore) (store.Restoration, error)
	RecordAudit(ctx context.Context, entry store.AuditEntry) (store.AuditEntry, error)
	RecordAccess(ctx context.Context, entry store.AccessEntry) (store.AccessEntry, error)

	RecordGroup(name string) (store.RecordGroupInfo, bool)
	RecordGroups(search string) []store.RecordGroupInfo
	GroupZones(group string) []store.GroupZoneRef
	ZoneGroupWarnings(zone store.Key) []dns.CompositionWarning
	ViewInfo(zone dns.Name, view string) (store.ViewInfo, bool)
	GroupRRset(ctx context.Context, group, relOwner string, typ dns.Type) (store.GroupRRsetItem, error)
	GroupRRsets(ctx context.Context, group, search string, typ dns.Type) ([]store.GroupRRsetItem, error)
	CreateRecordGroup(ctx context.Context, req store.CreateRecordGroupRequest) (store.Result, error)
	UpdateRecordGroup(ctx context.Context, req store.UpdateRecordGroupRequest) (store.Result, error)
	DeleteRecordGroup(ctx context.Context, req store.DeleteRecordGroupRequest) (store.Result, error)
	CommitGroupRRsets(ctx context.Context, req store.GroupBatchRequest) (store.GroupBatchResult, error)
	AttachRecordGroup(ctx context.Context, req store.AttachGroupRequest) (store.Result, error)
	DetachRecordGroup(ctx context.Context, req store.DetachGroupRequest) (store.Result, error)
	ZoneEffectiveRRsets(ctx context.Context, zoneKey store.Key, includeInherited bool) ([]store.EffectiveRRset, error)
	ZoneEffectiveRRsetsWithOptions(ctx context.Context, zoneKey store.Key, opts store.EffectiveRRsetOptions) ([]store.EffectiveRRset, error)
	GroupHistory(ctx context.Context, q store.GroupHistoryQuery) ([]store.HistoryBatch, error)
	RestoreGroup(ctx context.Context, r store.GroupRestore) (store.Restoration, error)
	PreviewRestoreGroup(ctx context.Context, r store.GroupRestore) (store.Restoration, error)

	ServedSnapshot() store.ServedSnapshot
	ListGenerateRules(ctx context.Context, zone dns.Name, view string) ([]store.GenerateRuleView, error)
	GetGenerateRule(ctx context.Context, zone dns.Name, view, id string) (store.GenerateRuleView, error)
	CreateGenerateRule(ctx context.Context, zone dns.Name, view string, rule store.GenerateRule, meta store.GenerateWriteMeta) (store.GenerateRuleView, store.Result, error)
	UpdateGenerateRule(ctx context.Context, zone dns.Name, view, id string, rule store.GenerateRule, ifMatch store.Version, meta store.GenerateWriteMeta) (store.GenerateRuleView, store.Result, error)
	DeleteGenerateRule(ctx context.Context, zone dns.Name, view, id string, meta store.GenerateWriteMeta) (store.Result, error)
	CommitZoneImportWithGenerate(ctx context.Context, req store.ZoneImportWithGenerateRequest) (store.Result, error)
	GenerateWarnings(zone dns.Name, view string, maxXFRExpand int) []store.GenerateWarning

	SearchRecords(ctx context.Context, req store.SearchRecordsRequest) (store.SearchRecordsResult, error)
	ZoneTreeBranch(ctx context.Context, req store.ZoneTreeRequest) (store.ZoneTreeResult, error)

	// F23 Zone certificates and managed asymmetric/PQC keys.
	GetManagedKey(ctx context.Context, zone dns.Name, keyID string) (store.ManagedKeyRecord, error)
	ListManagedKeys(ctx context.Context, zone *dns.Name) ([]store.ManagedKeyRecord, error)
	GetManagedKeyVersion(ctx context.Context, zone dns.Name, keyID string, ver uint64) (store.ManagedKeyVersionRecord, error)
	ListManagedKeyVersions(ctx context.Context, zone dns.Name, keyID string) ([]store.ManagedKeyVersionRecord, error)
	GetZoneCertificate(ctx context.Context, zone dns.Name, certID string) (store.ZoneCertificateRecord, error)
	ListZoneCertificates(ctx context.Context, zone *dns.Name) ([]store.ZoneCertificateRecord, error)
	CountZoneCertificates(ctx context.Context, zone dns.Name, activeOnly bool) (int, error)
	CountTenantZoneCertificates(ctx context.Context, tenantSlug string, activeOnly bool) (int, error)
	GetZoneCertificateVersion(ctx context.Context, zone dns.Name, certID string, ver uint64) (store.ZoneCertificateVersionRecord, error)
	ListZoneCertificateVersions(ctx context.Context, zone dns.Name, certID string) ([]store.ZoneCertificateVersionRecord, error)
	GetZoneCertAccount(ctx context.Context, profile string) (store.ZoneCertAccountRecord, error)
	ListZoneCertAccounts(ctx context.Context) ([]store.ZoneCertAccountRecord, error)
}

// Signer reads and changes DNSSEC state for a zone (specs/012, specs/020).
type Signer interface {
	Status(zone store.Key) (server.DNSSECStatus, error)
	Change(ctx context.Context, c store.DNSSECChange) (store.Result, error)
}

// Options configures an MCP Server.
type Options struct {
	Store           Store
	Signer          Signer
	Auth            *auth.Manager
	Sync            SyncProvider
	TLSManager      api.TLSKeyManager
	SystemKeys      api.SystemKeysProvider
	ZoneCerts       *cert.ZoneCertCoordinator
	ZoneCertService *cert.ZoneCertService
	ZoneCertMetrics *metrics.ZoneCertMetrics
	ZoneCertConfig  func() config.ZoneCertificatesConfig
	KeysConfig      func() config.KeysConfig
	OnTSIGChange    func(context.Context)
	KeyManagement   string
	Logger          *ulog.Logger
	Server          string
	Version         string
	Started         time.Time
	Peers           int
	TrustedProxies  []netip.Prefix
	Waiting         func() bool
	MaxXFRExpand    int
	MaxXFRExpandSet bool
	MaxAllItems     int
}

func (s *Server) maxAllItems() int {
	if s.MaxAllItems > 0 {
		return s.MaxAllItems
	}
	return config.DefaultAPIMaxAllItems
}

func (s *Server) effectiveMaxXFRExpand() int {
	if s.MaxXFRExpandSet {
		return max(s.MaxXFRExpand, 0)
	}
	if s.MaxXFRExpand > 0 {
		return s.MaxXFRExpand
	}
	return dns.DefaultGenerateMaxExpand
}

// Server handles MCP Streamable HTTP requests at /mcp. Its methods are safe for concurrent use.
type Server struct {
	Options

	proxies      atomic.Pointer[[]netip.Prefix]
	rate         *rateLimiter
	bodies       budget
	large        chan struct{}
	access       accessLogState
	now          func() time.Time
	zoneCertOnce sync.Once
	zoneCertSvc  *cert.ZoneCertService
	accessCap    int           // optional access queue capacity override for tests
	accessDelay  time.Duration // optional access batch flush delay override for tests
	readTimeout  time.Duration // optional body read deadline override for tests (defaults to readTime)
	writeTimeout time.Duration // optional response write deadline override for tests (defaults to writeTime)
}

// New constructs an MCP Server.
func New(o Options) *Server {
	s := &Server{
		Options: o,
		bodies:  budget{limit: 16 << 20, perKey: 4 << 20},
		large:   make(chan struct{}, maxLarge),
		now:     time.Now,
	}
	s.rate = newRateLimiter(func() time.Time { return s.now() })
	s.SetTrustedProxies(o.TrustedProxies)
	return s
}

// SetTrustedProxies updates http.trusted_proxies atomically (e.g., on SIGHUP reload).
func (s *Server) SetTrustedProxies(proxies []netip.Prefix) {
	cp := append([]netip.Prefix(nil), proxies...)
	s.proxies.Store(&cp)
}

// IsProxy reports whether address belongs to http.trusted_proxies.
func (s *Server) IsProxy(address netip.Addr) bool {
	return contains(*s.proxies.Load(), address)
}

func (s *Server) waiting() bool {
	return s.Waiting != nil && s.Waiting()
}

// keyManagementPolicy returns the effective mcp.key_management mode (default "lifecycle").
func (s *Server) keyManagementPolicy() string {
	switch strings.ToLower(strings.TrimSpace(s.KeyManagement)) {
	case config.MCPKeyManagementDisabled, config.MCPKeyManagementLifecycle, config.MCPKeyManagementFull:
		return strings.ToLower(strings.TrimSpace(s.KeyManagement))
	default:
		return config.MCPKeyManagementLifecycle
	}
}

// request carries validated per-request state through the MCP handler.
type request struct {
	context.Context
	http          *http.Request
	w             http.ResponseWriter
	client        client
	key           rateKey
	body          []byte
	caller        *auth.Caller
	identity      auth.Identity
	tokenID       string // non-secret 16-char token ID for security audit logs
	method        string // JSON-RPC method for logging
	tool          string // MCP tool name for logging
	toolErrCode   string // problem code of a failed MCP tool call or tools/list error for logging
	toolErrStatus int    // HTTP status equivalent of the failed MCP call for log severity
	toolErrCause  error  // underlying cause of an internal MCP error for logging
	rateDone      func() // releases the active-request slot once response + logging finish

	// keyAudited and optional safe key audit metadata ensure every private-key lifecycle or export
	// MCP tool call emits exactly one keySecurityAudit event (including refusals and failures)
	// without ever reading or logging secret material or passphrases (specs/020 §6.4).
	keyAudited bool
	keyAction  string
	keyTarget  string
	keyID      string
	keyFormat  string
	keyMode    string
	noCache    bool // set dynamically by tools returning private key material (e.g. get_zone_certificate_version with include_private: true)
}

type httpReply struct {
	status  int
	body    any
	prob    *problem
	noCache bool // adds Pragma: no-cache alongside Cache-Control: no-store for secret responses
}

var securityHeaders = map[string]string{
	"Cache-Control":                "no-store",
	"Content-Security-Policy":      "default-src 'none'; frame-ancestors 'none'",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Referrer-Policy":              "no-referrer",
	"X-Content-Type-Options":       "nosniff",
	"X-Frame-Options":              "DENY",
}

// ServeHTTP handles a single MCP HTTP request.
func (s *Server) ServeHTTP(w http.ResponseWriter, h *http.Request) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(h.Context(), requestTime)
	defer cancel()
	r := &request{Context: ctx, http: h, w: w, client: clientOf(h, *s.proxies.Load())}
	defer func() {
		if r.rateDone != nil {
			r.rateDone()
		}
	}()
	rep, quiet := s.protect(r) //nolint:contextcheck // request embeds context.Context
	status := s.writeHTTP(w, r, rep)
	if !quiet {
		s.logRequest(r, status, rep.prob, time.Since(start))
		s.recordAccess(r, status) //nolint:contextcheck // access_log batches persist asynchronously after the request completes
	}
}

func (s *Server) protect(r *request) (rep httpReply, quiet bool) {
	defer func() {
		if v := recover(); v != nil {
			cause := fmt.Errorf("panic of type %T", v)
			if e, ok := v.(runtime.Error); ok {
				cause = fmt.Errorf("panic: %w", e)
			}
			if s.Logger != nil {
				s.Logger.Error("defect in an MCP request", ulog.String("method", r.method), ulog.String("tool", r.tool),
					ulog.Err(cause), ulog.String("stack", string(debug.Stack())))
			}
			rep = httpReply{prob: &problem{code: "internal_error", detail: "The server failed. Its log has the cause.", cause: cause}}
			quiet = false
		}
	}()
	return s.serve(r)
}

// isExactMCPPath reports whether h targets /mcp verbatim, matching internal/api's strict
// raw-path routing so proxies and this server never disagree about path normalization (specs/012).
func isExactMCPPath(h *http.Request) bool {
	if h == nil || h.URL == nil {
		return false
	}
	if h.URL.Path != mcpPath || h.URL.EscapedPath() != mcpPath {
		return false
	}
	if raw := h.RequestURI; strings.HasPrefix(raw, "/") {
		rawPath, _, _ := strings.Cut(raw, "?")
		if rawPath != mcpPath {
			return false
		}
	}
	return true
}

func (s *Server) serve(r *request) (httpReply, bool) {
	if !isExactMCPPath(r.http) {
		v := s.rate.begin(addressKey(r.client.address))
		switch {
		case v.done == nil && v.wait == 0:
			return httpReply{prob: newProblem("overloaded", "Too many requests of this client are in progress.")}, !v.first
		case v.done == nil:
			p := newProblem("rate_limited", "More than 20 requests in a second.")
			p.wait = v.wait
			return httpReply{prob: p}, !v.first
		}
		r.rateDone = v.done
		return httpReply{prob: newProblem("not_found", "The MCP endpoint is /mcp.")}, false
	}
	if r.http.Method != http.MethodPost {
		v := s.rate.begin(addressKey(r.client.address))
		r.rateDone = v.done
		p := newProblem("method_not_allowed", "The MCP endpoint only accepts POST requests.")
		p.allow = http.MethodPost
		return httpReply{prob: p}, v.done == nil && !v.first
	}

	tokenVal, authErr := s.authenticate(r)

	key := addressKey(r.client.address)
	if r.caller != nil {
		key = credentialKey(tokenVal)
	}
	r.key = key
	v := s.rate.begin(key)
	switch {
	case v.done == nil && v.wait == 0:
		return httpReply{prob: newProblem("overloaded", "Too many requests of this client are in progress.")}, !v.first
	case v.done == nil:
		p := newProblem("rate_limited", "More than 20 requests in a second.")
		p.wait = v.wait
		return httpReply{prob: p}, !v.first
	}
	r.rateDone = v.done

	if authErr != nil {
		return httpReply{prob: problemOf(authErr, false)}, false
	}

	free, err := s.readBody(r)
	if err != nil {
		return httpReply{prob: problemOf(err, false)}, false
	}
	defer free()
	defer clear(r.body)

	return s.dispatch(r), false
}

// extractTokenID returns the public 16-character token identifier from a Bearer token
// ("udns_<16-hex-id>_<64-hex-secret>"), never returning any bytes of the secret portion.
func extractTokenID(raw string) string {
	const prefix = "udns_"
	const idLen = 16
	const totalLen = len(prefix) + idLen + 1 + 64
	if len(raw) != totalLen || !strings.HasPrefix(raw, prefix) || raw[len(prefix)+idLen] != '_' {
		return ""
	}
	return raw[len(prefix) : len(prefix)+idLen]
}

// authenticate validates transport security and Authorization: Bearer <token>.
// Web session cookies and Basic/password credentials are strictly refused (specs/012:21).
func (s *Server) authenticate(r *request) (string, error) {
	if len(r.http.Header["Authorization"]) > 1 {
		return "", malformed("The header Authorization is repeated.")
	}
	if !r.client.secure {
		return "", newProblem("insecure_connection", "MCP tokens are only accepted over HTTPS, loopback, or a trusted HTTPS proxy. "+
			"If this token went through a network, revoke it.")
	}

	authHeader := r.http.Header.Get("Authorization")
	if authHeader == "" {
		if len(r.http.CookiesNamed(sessionCookie)) > 0 {
			return "", newProblem("credential_not_accepted", "MCP does not accept web session cookies. Use an API token with Authorization: Bearer.")
		}
		return "", newProblem("authentication_required", "Send an API token in Authorization: Bearer.")
	}

	scheme, value, hasSpace := strings.Cut(authHeader, " ")
	if !hasSpace || !strings.EqualFold(scheme, "Bearer") {
		return "", newProblem("credential_not_accepted", "MCP only accepts API tokens via Authorization: Bearer.")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", newProblem("invalid_token", "The token is not valid.")
	}

	if s.waiting() {
		return "", noData()
	}

	caller, err := s.Auth.Token(r, config.NewSecret(value), store.SourceMCP)
	if err != nil {
		return "", err
	}
	identity, err := caller.Identity(r)
	if err != nil {
		return "", err
	}
	r.caller, r.identity, r.tokenID = caller, identity, extractTokenID(value)
	return value, nil
}

func (s *Server) bodyReadTimeout() time.Duration {
	if s.readTimeout > 0 {
		return s.readTimeout
	}
	return readTime
}

func (s *Server) bodyWriteTimeout() time.Duration {
	if s.writeTimeout > 0 {
		return s.writeTimeout
	}
	return writeTime
}

func (s *Server) readBody(r *request) (func(), error) {
	if r.w != nil {
		rc := http.NewResponseController(r.w)
		_ = rc.SetReadDeadline(time.Now().Add(s.bodyReadTimeout()))
		if r.http.ProtoMajor == 1 {
			defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
		}
	}
	kind, params, err := mime.ParseMediaType(r.http.Header.Get("Content-Type"))
	charset, encodings := params["charset"], r.http.Header["Content-Encoding"]
	if err != nil || len(r.http.Header["Content-Type"]) > 1 || kind != "application/json" ||
		charset != "" && !strings.EqualFold(charset, "utf-8") || len(encodings) > 0 {
		return nil, newProblem("unsupported_media_type", "Send the body as application/json, in UTF-8 and without compression.")
	}
	tooLarge := newProblem("body_too_large", fmt.Sprintf("The body has more than %d KB.", maxBody>>10))
	length := r.http.ContentLength
	if length > maxBody {
		return nil, tooLarge
	}
	bodyKey := r.key
	if r.caller != nil && r.identity.Account.Name != "" {
		bodyKey = accountKey(r.identity.Account.Name)
	}
	var data bytes.Buffer
	var reserved int64
	release := func() {
		if reserved > 0 {
			s.bodies.release(bodyKey, reserved)
			reserved = 0
		}
	}
	if r.http.Body != nil {
		var buf [bodyReadChunk]byte
		for {
			want := min(int64(len(buf)), maxBody+1-int64(data.Len()))
			n, rerr := r.http.Body.Read(buf[:want])
			if n > 0 {
				if int64(data.Len())+int64(n) > maxBody {
					release()
					return nil, tooLarge
				}
				if !s.bodies.add(bodyKey, int64(n)) {
					release()
					return nil, newProblem("overloaded", "Too many requests are waiting. Try again in a few seconds.")
				}
				reserved += int64(n)
				_, _ = data.Write(buf[:n])
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				release()
				return nil, malformed("The body did not arrive whole, or in time.")
			}
		}
	}
	r.body = data.Bytes()
	return release, nil
}

func (s *Server) writeHTTP(w http.ResponseWriter, r *request, rep httpReply) int {
	header := w.Header()
	status, body, kind := rep.status, rep.body, "application/json"
	if status == 0 {
		status = http.StatusOK
	}
	if rep.prob != nil {
		p := rep.prob
		status = statuses[p.code]
		if status == 0 {
			status = http.StatusInternalServerError
		}
		body, kind = p.httpBody(), "application/problem+json"
		if p.allow != "" {
			header.Set("Allow", p.allow)
		}
		switch status {
		case http.StatusUnauthorized:
			header.Set("WWW-Authenticate", "Bearer")
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			seconds := int(math.Ceil(p.wait.Seconds()))
			header.Set("Retry-After", strconv.Itoa(min(max(seconds, 1), 3600)))
		}
	}

	var data []byte
	if body != nil {
		var err error
		if data, err = json.Marshal(body); err != nil {
			if s.Logger != nil {
				s.Logger.Error("an MCP answer could not be written", ulog.Err(err))
			}
			status, kind = http.StatusInternalServerError, "application/problem+json"
			data = []byte(`{"type":"about:blank","title":"Internal Server Error","status":500,"code":"internal_error","detail":"The server failed."}`)
		}
	}

	for name, val := range securityHeaders {
		header.Set(name, val)
	}
	if rep.noCache {
		header.Set("Pragma", "no-cache")
		defer clear(data)
	}
	if r.http.ProtoMajor == 1 && r.http.ContentLength != 0 && r.body == nil {
		header.Set("Connection", "close")
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(s.bodyWriteTimeout()))
	if r.http.ProtoMajor == 1 {
		defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	}
	if body != nil {
		header.Set("Content-Type", kind)
		header.Set("Content-Length", strconv.Itoa(len(data)))
	} else if status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified {
		header.Set("Content-Length", "0")
	}
	w.WriteHeader(status)
	if len(data) > 0 {
		_, _ = w.Write(data)
	}
	if r.http.ProtoMajor == 1 {
		_ = rc.Flush()
	}
	return status
}

func (s *Server) logRequest(r *request, status int, p *problem, took time.Duration) {
	if s.Logger == nil {
		return
	}
	fields := []ulog.Field{
		ulog.IP("client", r.client.address),
		ulog.Int("status", status),
		ulog.Duration("duration_ms", took),
	}
	if r.identity.Account.Name != "" {
		fields = append(fields, ulog.String("account", r.identity.Account.Name))
	}
	if r.method != "" {
		fields = append(fields, ulog.String("mcp_method", r.method))
	}
	if r.tool != "" {
		fields = append(fields, ulog.String("mcp_tool", r.tool))
	}
	level := ulog.LevelInfo
	if p != nil {
		fields = append(fields, ulog.String("code", p.code))
		if status >= http.StatusInternalServerError && p.cause != nil && !errors.Is(p.cause, context.Canceled) {
			level = ulog.LevelError
			fields = append(fields, ulog.Err(p.cause))
		}
	} else if r.toolErrCode != "" {
		fields = append(fields, ulog.String("code", r.toolErrCode))
		if r.toolErrStatus >= http.StatusInternalServerError && !errors.Is(r.toolErrCause, context.Canceled) {
			level = ulog.LevelError
			if r.toolErrCause != nil {
				fields = append(fields, ulog.Err(r.toolErrCause))
			}
		}
	}
	s.Logger.Log(ulog.TypeService, level, "MCP request", fields...)
}

func (s *Server) security(r *request, level ulog.Level, message string, fields ...ulog.Field) {
	if s.Logger == nil {
		return
	}
	all := make([]ulog.Field, 0, len(fields)+3)
	all = append(all, ulog.IP("client", r.client.address), ulog.String("source", string(store.SourceMCP)))
	if r.identity.Account.Name != "" {
		all = append(all, ulog.String("account", r.identity.Account.Name))
	}
	all = append(all, fields...)
	s.Logger.Security(level, message, all...)
}

// audit persists an administrative MCP action in audit_log with origin "mcp" (specs/012).
// Persistence failures are logged and never fail an already committed operation.
func (s *Server) audit(r *request, action, target, detail string) {
	if s.Store == nil {
		return
	}
	ip := ""
	if r.client.address.IsValid() {
		ip = r.client.address.WithZone("").String()
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context), logRecordWait)
	defer cancel()
	if _, err := s.Store.RecordAudit(ctx, store.AuditEntry{
		Time:    s.now().UTC(),
		Account: r.identity.Account.Name,
		IP:      ip,
		Origin:  string(store.SourceMCP),
		Action:  action,
		Target:  target,
		Detail:  detail,
	}); err != nil && s.Logger != nil {
		s.Logger.Warn("failed to record MCP audit entry", ulog.String("action", action), ulog.Err(err))
	}
}

// keySecurityAudit records both a security log entry and a persistent audit_log entry for any
// MCP private-key lifecycle or export event without ever logging secret material or passphrases (specs/020 §6).
func (s *Server) keySecurityAudit(r *request, msg, category, action, target, result string, fields []ulog.Field, detailParts []string) {
	if r != nil {
		r.keyAudited = true
	}
	secFields := make([]ulog.Field, 0, len(fields)+4)
	secFields = append(secFields,
		ulog.String("credential", "mcp"),
		ulog.String("category", category),
		ulog.String("result", result),
	)
	if r.tokenID != "" {
		secFields = append(secFields, ulog.String("token_id", r.tokenID))
	}
	secFields = append(secFields, fields...)
	level := ulog.LevelInfo
	if result != "ok" {
		level = ulog.LevelWarn
	}
	s.security(r, level, msg, secFields...)

	parts := make([]string, 0, len(detailParts)+4)
	parts = append(parts, "credential=mcp")
	if r.tokenID != "" {
		parts = append(parts, "token_id="+r.tokenID)
	}
	parts = append(parts, "category="+category)
	parts = append(parts, detailParts...)
	parts = append(parts, "result="+result)
	s.audit(r, action, target, strings.Join(parts, " "))
}

func keyFailureResult(code string) string {
	switch code {
	case "forbidden", "reauth_required", "credential_not_accepted", "forged_request", "password_change_required", "view_access_denied":
		return "denied"
	default:
		return "error"
	}
}

func mcpArgsAuditFields(args jsontext.Value) (zone, certID, keyID, profile string, includePrivate bool) {
	if len(args) == 0 {
		return "", "", "", "", false
	}
	var raw struct {
		Zone           string `json:"zone"`
		CertID         string `json:"cert_id"`
		KeyID          string `json:"key_id"`
		Profile        string `json:"profile"`
		IncludePrivate bool   `json:"include_private"`
	}
	if err := json.Unmarshal(args, &raw); err != nil {
		return "", "", "", "", false
	}
	if raw.Zone != "" {
		if z, err := dns.ParseName(strings.TrimSpace(raw.Zone)); err == nil && !z.IsRoot() {
			zone = nameText(z.Lower())
		}
	}
	if cid := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw.CertID), ".")); store.ValidZoneCertID(cid) {
		certID = cid
	}
	if kid := strings.ToLower(strings.TrimSpace(raw.KeyID)); store.ValidManagedKeyID(kid) {
		keyID = kid
	}
	if prof := strings.ToLower(strings.TrimSpace(raw.Profile)); store.ValidZoneCertProfileName(prof) {
		profile = prof
	}
	return zone, certID, keyID, profile, raw.IncludePrivate
}

func toolKeyAuditMeta(toolName string, includePrivate bool) (category, action, target, opLabel string, ok bool) {
	switch toolName {
	case "manage_dnssec":
		return "dnssec", "dnssec.manage", "", "DNSSEC operation", true
	case "import_dnssec_key":
		return "dnssec", "dnssec.import", "", "DNSSEC private key import", true
	case "export_dnssec_key":
		return "dnssec", "dnssec.export", "", "DNSSEC private key export", true
	case "create_tsig_key":
		return "tsig", "tsig_key.create", "", "TSIG key creation", true
	case "import_tsig_key":
		return "tsig", "tsig_key.import", "", "TSIG key import", true
	case "update_tsig_key":
		return "tsig", "tsig_key.update", "", "TSIG key update", true
	case "rotate_tsig_key":
		return "tsig", "tsig_key.rotate", "", "TSIG key rotation", true
	case "delete_tsig_key":
		return "tsig", "tsig_key.delete", "", "TSIG key deletion", true
	case "export_tsig_key":
		return "tsig", "tsig_key.export", "", "TSIG key export", true
	case "install_tls_certificate":
		return "tls", "tls.install", "server-tls", "TLS certificate installation", true
	case "generate_tls_csr":
		return "tls", "tls.generate_csr", "server-tls", "TLS CSR generation", true
	case "export_tls_key":
		return "tls", "tls.export", "server-tls", "TLS private key export", true
	case "renew_acme_certificate":
		return "tls", "tls.acme_renew", "acme", "ACME certificate renewal", true
	case "roll_acme_account_key":
		return "tls", "tls.acme_roll_account_key", "acme", "ACME account key roll", true
	case "generate_secret":
		return "system", "system.generate_secret", "operational-secret", "Operational secret generation", true
	case "rotate_master_key":
		return "system", "system.rotate_master_key", "master.key", "Master key rotation", true
	case "download_zone_certificate_bundle":
		return "zone_cert", "zone_cert.download_bundle", "", "Zone certificate bundle download", true
	case "get_zone_certificate_version":
		if includePrivate {
			return "zone_cert", "zone_cert.download_history_private", "", "Historical zone certificate private key download", true
		}
		return "", "", "", "", false
	case "revoke_zone_certificate":
		return "zone_cert", "zone_cert.revoke", "", "Zone certificate revocation", true
	case "delete_zone_certificate":
		return "zone_cert", "zone_cert.delete", "", "Zone certificate deletion", true
	case "upload_zone_certificate":
		return "zone_cert", "zone_cert.upload", "", "Zone certificate upload", true
	case "roll_zone_acme_account_key":
		return "zone_cert", "zone_cert.roll_account_key", "zone-acme", "Zone ACME account key roll", true
	case "create_managed_key":
		return "managed_key", "managed_key.create", "", "Managed key creation", true
	case "import_managed_key":
		return "managed_key", "managed_key.import", "", "Managed key import", true
	case "rotate_managed_key":
		return "managed_key", "managed_key.rotate", "", "Managed key rotation", true
	case "get_managed_key_private":
		return "managed_key", "managed_key.download_private", "", "Managed private key download", true
	case "delete_managed_key":
		return "managed_key", "managed_key.delete", "", "Managed key deletion", true
	default:
		return "", "", "", "", false
	}
}

// auditKeyFailure records a TypeSecurity warning and persistent audit_log entry whenever an
// authenticated MCP private-key lifecycle or export tool call is refused or fails (specs/020 §6.4, specs/025).
// It inspects only validated tool/problem metadata and never logs secret material or passphrases.
func (s *Server) auditKeyFailure(r *request, spec toolSpec, args jsontext.Value, p *problem) {
	if r == nil || r.caller == nil || r.keyAudited || p == nil {
		return
	}
	argZone, argCertID, argKeyID, argProfile, argIncludePrivate := mcpArgsAuditFields(args)
	category, action, target, opLabel, ok := toolKeyAuditMeta(spec.def.Name, argIncludePrivate)
	if !ok {
		return
	}
	if r.keyAction != "" {
		action = r.keyAction
	}
	if r.keyTarget != "" {
		target = r.keyTarget
	} else {
		switch category {
		case "zone_cert":
			if spec.def.Name == "roll_zone_acme_account_key" {
				if argProfile != "" {
					target = argProfile
				}
			} else if argZone != "" {
				cid := argCertID
				if cid == "" {
					cid = store.DefaultZoneCertID
				}
				target = argZone + "/" + cid
			}
		case "managed_key":
			switch {
			case argZone != "" && argKeyID != "":
				target = argZone + "/" + argKeyID
			case argZone != "":
				target = argZone
			case argKeyID != "":
				target = "global/" + argKeyID
			default:
				target = "global"
			}
		}
	}
	result := keyFailureResult(p.code)
	msg := opLabel + " failed"
	if result == "denied" {
		msg = opLabel + " refused"
	}

	fields := make([]ulog.Field, 0, 5)
	details := make([]string, 0, 5)
	switch category {
	case "dnssec", "tsig":
		if target != "" {
			fields = append(fields, ulog.String("zone", target))
		}
	case "zone_cert", "managed_key":
		if argZone != "" {
			fields = append(fields, ulog.String("zone", argZone))
		}
	}
	keyID := r.keyID
	if keyID == "" {
		switch category {
		case "zone_cert":
			switch {
			case spec.def.Name == "roll_zone_acme_account_key":
				keyID = argProfile
			case argCertID != "":
				keyID = argCertID
			case argZone != "":
				keyID = store.DefaultZoneCertID
			}
		case "managed_key":
			keyID = argKeyID
		}
	}
	if keyID != "" {
		fields = append(fields, ulog.String("id", keyID))
		details = append(details, "id="+keyID)
	}
	if r.keyMode != "" {
		fields = append(fields, ulog.String("mode", r.keyMode))
		details = append(details, "mode="+r.keyMode)
	}
	if r.keyFormat != "" {
		fields = append(fields, ulog.String("format", r.keyFormat))
		details = append(details, "format="+r.keyFormat)
	}
	fields = append(fields, ulog.String("code", p.code))
	details = append(details, "code="+p.code)

	s.keySecurityAudit(r, msg, category, action, target, result, fields, details)
}

func accessMethod(method string) string {
	var b strings.Builder
	b.Grow(min(len(method), 20))
	for i := range len(method) {
		c := method[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if c >= 'A' && c <= 'Z' {
			b.WriteByte(c)
			if b.Len() == 20 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "UNKNOWN"
	}
	return b.String()
}

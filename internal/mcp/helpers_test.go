package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	testPassword = "correct horse battery"
	newPassword  = "staple battery horse"
	remoteClient = "192.0.2.10:12345"
)

var wantSecurityHeaders = map[string]string{
	"Cache-Control":                "no-store",
	"Content-Security-Policy":      "default-src 'none'; frame-ancestors 'none'",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Referrer-Policy":              "no-referrer",
	"X-Content-Type-Options":       "nosniff",
	"X-Frame-Options":              "DENY",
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

type failingStore struct {
	*store.Store

	mu            sync.Mutex
	read, commit  error
	failAccess    error
	failAudit     error
	accessBatches int
	accessRows    int
	onAccessBatch func(entries []store.AccessEntry) error
	writesStopped error
	onCommit      func()
	onPreview     func()
}

func (s *failingStore) UnwrapStore() *store.Store { return s.Store }

func (s *failingStore) setErrors(read, commit error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.read, s.commit = read, commit
}

func (s *failingStore) setWritesStopped(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writesStopped = err
}

func (s *failingStore) setOnCommit(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onCommit = fn
}

func (s *failingStore) setOnPreview(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onPreview = fn
}

func (s *failingStore) fails() (read, commit error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read, s.commit
}

func (s *failingStore) runHook(commit bool) {
	s.mu.Lock()
	var fn func()
	if commit {
		fn, s.onCommit = s.onCommit, nil
	} else {
		fn, s.onPreview = s.onPreview, nil
	}
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *failingStore) Item(ctx context.Context, k store.Key) (store.Item, error) {
	if err, _ := s.fails(); err != nil {
		return store.Item{}, err
	}
	return s.Store.Item(ctx, k)
}

func (s *failingStore) Items(ctx context.Context, q store.Query) ([]store.Item, error) {
	switch q.Kind {
	case store.KindAccount, store.KindPermission, store.KindScopedPermission, store.KindGroupPermission,
		store.KindTenant, store.KindTenantMember, store.KindToken:
	default:
		if err, _ := s.fails(); err != nil {
			return nil, err
		}
	}
	return s.Store.Items(ctx, q)
}

func (s *failingStore) Commit(ctx context.Context, e store.Edit) (store.Result, error) {
	s.runHook(true)
	if _, err := s.fails(); err != nil {
		return store.Result{}, err
	}
	return s.Store.Commit(ctx, e)
}

func (s *failingStore) Preview(ctx context.Context, e store.Edit) (store.Result, error) {
	s.runHook(false)
	return s.Store.Preview(ctx, e)
}

func (s *failingStore) CommitRRsets(ctx context.Context, author string, source store.Source, dry bool, edits []store.RRsetEdit, allowed func(context.Context) error, checkPTR func(ctx context.Context, revZone, ptrName dns.Name) error, opts ...store.RRsetCommitOptions) (store.Result, error) {
	s.runHook(!dry)
	if !dry {
		if _, err := s.fails(); err != nil {
			return store.Result{}, err
		}
	}
	return s.Store.CommitRRsets(ctx, author, source, dry, edits, allowed, checkPTR, opts...)
}

func (s *failingStore) Restore(ctx context.Context, r store.Restore) (store.Restoration, error) {
	s.runHook(true)
	if _, err := s.fails(); err != nil {
		return store.Restoration{}, err
	}
	return s.Store.Restore(ctx, r)
}

func (s *failingStore) PreviewRestore(ctx context.Context, r store.Restore) (store.Restoration, error) {
	s.runHook(false)
	return s.Store.PreviewRestore(ctx, r)
}

func (s *failingStore) setLogErrors(accessErr, auditErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failAccess, s.failAudit = accessErr, auditErr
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
	s.mu.Lock()
	err := s.failAccess
	hook := s.onAccessBatch
	s.accessBatches++
	s.accessRows += len(entries)
	s.mu.Unlock()
	if hook != nil {
		if herr := hook(entries); herr != nil {
			return herr
		}
	}
	if err != nil {
		return err
	}
	return s.Store.RecordAccessBatch(ctx, entries)
}

func (s *failingStore) setOnAccessBatch(fn func(entries []store.AccessEntry) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onAccessBatch = fn
}

func (s *failingStore) accessStats() (batches, rows int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accessBatches, s.accessRows
}

func (s *failingStore) RecordAudit(ctx context.Context, entry store.AuditEntry) (store.AuditEntry, error) {
	s.mu.Lock()
	err := s.failAudit
	s.mu.Unlock()
	if err != nil {
		return store.AuditEntry{}, err
	}
	return s.Store.RecordAudit(ctx, entry)
}

func (s *failingStore) WritesStopped() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writesStopped != nil {
		return s.writesStopped
	}
	return s.Store.WritesStopped()
}

type fakeSync struct {
	mu     sync.Mutex
	status SyncStatus
	peers  []SyncPeer
}

func (f *fakeSync) SyncStatus() SyncStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *fakeSync) SyncPeers() []SyncPeer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.peers)
}

type tester struct {
	*Server

	t       testing.TB
	store   *failingStore
	signer  *server.Signer
	log     *syncBuffer
	clockMu sync.Mutex
	clock   time.Time
	waiting atomic.Bool
}

func newTester(t testing.TB) *tester {
	t.Helper()
	startClock := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	x := &tester{
		t:     t,
		clock: startClock,
	}
	nowFn := func() time.Time {
		x.clockMu.Lock()
		defer x.clockMu.Unlock()
		return x.clock
	}
	runningFn := func() time.Duration {
		return nowFn().Sub(startClock)
	}

	db, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	db.SetClocks(nowFn, runningFn)
	fs := &failingStore{Store: db}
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
	manager := auth.New(fs, auth.Options{Hash: func(password, salt []byte) []byte {
		sum := sha256.Sum256(append(slices.Clone(salt), password...))
		return sum[:]
	}})
	signer := server.NewSigner(server.SignerOptions{Store: fs, Logger: logger})
	if err := signer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}

	x.store = fs
	x.signer = signer
	x.log = buf
	x.Server = New(Options{
		Store:          fs,
		Signer:         signer,
		Auth:           manager,
		Logger:         logger,
		Server:         "ns1",
		Version:        "0.0.5",
		Started:        startClock,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		Waiting:        x.waiting.Load,
	})
	x.now = nowFn

	t.Cleanup(func() {
		x.FlushAccess(context.Background())
		manager.Close()
		if err := signer.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
		_ = logger.Shutdown(context.Background())
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})

	if _, err := manager.CreateFirstAdministrator(t.Context(), "admin", config.NewSecret(testPassword)); err != nil {
		t.Fatal(err)
	}
	x.changeInitialPassword("admin")
	return x
}

func (x *tester) changeInitialPassword(username string) {
	x.t.Helper()
	addr := netip.MustParseAddr("192.0.2.200")
	sess, err := x.Auth.Login(x.t.Context(), username, config.NewSecret(testPassword), addr)
	if err != nil {
		x.t.Fatal(err)
	}
	if _, err := x.Auth.ChangePassword(x.t.Context(), sess.Value, addr, config.NewSecret(testPassword), config.NewSecret(newPassword)); err != nil {
		x.t.Fatal(err)
	}
}

func (x *tester) advanceClock(d time.Duration) {
	x.clockMu.Lock()
	x.clock = x.clock.Add(d)
	x.clockMu.Unlock()
}

func (x *tester) operator() *auth.Caller { return x.Auth.Operator() }

func (x *tester) addAccount(name string, admin bool) auth.Account {
	x.t.Helper()
	acc, err := x.Auth.CreateAccount(x.t.Context(), x.operator(), auth.NewAccount{
		Name:          name,
		Email:         name + "@example.net",
		Administrator: admin,
		Password:      config.NewSecret(testPassword),
	})
	if err != nil {
		x.t.Fatal(err)
	}
	x.changeInitialPassword(name)
	return acc
}

func (x *tester) setPermission(account, zone string, role auth.Role) {
	x.t.Helper()
	if _, err := x.Auth.SetPermission(x.t.Context(), x.operator(), account, mustName(zone), role, store.Version{}); err != nil {
		x.t.Fatal(err)
	}
}

func (x *tester) setZonePermission(account, zone string, in auth.PermissionInput) auth.Permission {
	x.t.Helper()
	p, err := x.Auth.SetZonePermission(x.t.Context(), x.operator(), account, mustName(zone), in, store.Version{})
	if err != nil {
		x.t.Fatal(err)
	}
	return p
}

func (x *tester) setGroupPermission(account, group string, role auth.GroupRole) auth.GroupPermission {
	x.t.Helper()
	gp, err := x.Auth.SetGroupPermission(x.t.Context(), x.operator(), account, group, role, store.Version{})
	if err != nil {
		x.t.Fatal(err)
	}
	return gp
}

func (x *tester) addTenant(in auth.TenantInput) auth.Tenant {
	x.t.Helper()
	tn, err := x.Auth.CreateTenant(x.t.Context(), x.operator(), in)
	if err != nil {
		x.t.Fatal(err)
	}
	return tn
}

func (x *tester) setTenantMember(slug, account string, role auth.TenantRole) auth.TenantMember {
	x.t.Helper()
	tm, err := x.Auth.SetTenantMember(x.t.Context(), x.operator(), slug, account, role, store.Version{})
	if err != nil {
		x.t.Fatal(err)
	}
	return tm
}

func (x *tester) addView(zoneName, viewName string, priority int, networks []string) {
	x.t.Helper()
	zone := mustName(zoneName)
	data, err := json.Marshal(store.ViewData{Priority: priority, Networks: networks})
	if err != nil {
		x.t.Fatal(err)
	}
	if _, err := x.store.Commit(x.t.Context(), x.operator().Edit(
		store.EditItem{Key: store.ZoneViewKey(zone, viewName), Value: store.Value{Data: data}},
	)); err != nil {
		x.t.Fatal(err)
	}
}

func (x *tester) putViewRecord(zoneName, viewName, relName, typStr string, records ...string) store.Version {
	x.t.Helper()
	zone := mustName(zoneName)
	owner, err := dns.ParseRelativeName(relName, zone)
	if err != nil {
		x.t.Fatal(err)
	}
	typ, err := dns.ParseType(typStr)
	if err != nil {
		x.t.Fatal(err)
	}
	rr, err := dns.ParseRRset(owner, typ, 300, records, zone)
	if err != nil {
		x.t.Fatal(err)
	}
	var base store.Version
	if det, _, err := x.store.SetDetails(x.t.Context(), store.ZoneViewKey(zone, viewName), []store.SetID{{Name: owner.Lower(), Type: typ}}, 1); err == nil && len(det) == 1 {
		base = det[0].Version
	}
	res, err := x.store.Commit(x.t.Context(), x.operator().Edit(
		store.EditItem{Key: store.RRsetViewKey(zone, viewName, owner.Lower(), typ), Base: base, Value: store.Value{RRset: &rr}},
	))
	if err != nil {
		x.t.Fatal(err)
	}
	return res.Version
}

func (x *tester) deletePermission(account, zone string) {
	x.t.Helper()
	perms, err := x.Auth.Permissions(x.t.Context(), x.operator(), account)
	if err != nil {
		x.t.Fatal(err)
	}
	for _, p := range perms {
		if p.Zone.Equal(mustName(zone)) {
			if err := x.Auth.DeletePermission(x.t.Context(), x.operator(), account, p.Zone, p.Version); err != nil {
				x.t.Fatal(err)
			}
			return
		}
	}
	x.t.Fatalf("permission for %s on %s not found", account, zone)
}

func (x *tester) deactivateAccount(name string) {
	x.t.Helper()
	acc, err := x.Auth.Account(x.t.Context(), x.operator(), name)
	if err != nil {
		x.t.Fatal(err)
	}
	inactive := false
	if _, err := x.Auth.UpdateAccount(x.t.Context(), x.operator(), name, acc.Version, auth.AccountChange{Active: &inactive}); err != nil {
		x.t.Fatal(err)
	}
}

func (x *tester) setAdministrator(name string, admin bool) {
	x.t.Helper()
	acc, err := x.Auth.Account(x.t.Context(), x.operator(), name)
	if err != nil {
		x.t.Fatal(err)
	}
	if _, err := x.Auth.UpdateAccount(x.t.Context(), x.operator(), name, acc.Version, auth.AccountChange{Administrator: &admin}); err != nil {
		x.t.Fatal(err)
	}
}

func (x *tester) updatePermission(account, zone string, role auth.Role) {
	x.t.Helper()
	perms, err := x.Auth.Permissions(x.t.Context(), x.operator(), account)
	if err != nil {
		x.t.Fatal(err)
	}
	for _, p := range perms {
		if p.Zone.Equal(mustName(zone)) {
			if _, err := x.Auth.SetPermission(x.t.Context(), x.operator(), account, p.Zone, role, p.Version); err != nil {
				x.t.Fatal(err)
			}
			return
		}
	}
	x.t.Fatalf("permission for %s on %s not found", account, zone)
}

func (x *tester) login(username string) string {
	x.t.Helper()
	sess, err := x.Auth.Login(x.t.Context(), username, config.NewSecret(newPassword), netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		x.t.Fatal(err)
	}
	return sess.Value.Reveal()
}

func (x *tester) sessionCaller(username string) *auth.Caller {
	x.t.Helper()
	sess := x.login(username)
	caller, err := x.Auth.Session(x.t.Context(), config.NewSecret(sess))
	if err != nil {
		x.t.Fatal(err)
	}
	return caller
}

func (x *tester) createToken(account string, n auth.NewToken) (tokenValue, tokenID string, ver store.Version) {
	x.t.Helper()
	caller := x.sessionCaller(account)
	tok, val, err := x.Auth.CreateToken(x.t.Context(), caller, n)
	if err != nil {
		x.t.Fatal(err)
	}
	return val.Reveal(), tok.ID, tok.Version
}

func (x *tester) deleteToken(account, id string, ver store.Version) {
	x.t.Helper()
	caller := x.sessionCaller(account)
	if err := x.Auth.DeleteToken(x.t.Context(), caller, id, ver); err != nil {
		x.t.Fatal(err)
	}
}

func (x *tester) addZone(name string) store.ZoneInfo {
	x.t.Helper()
	zone := mustName(name)
	soa, err := dns.ParseRRset(zone, dns.TypeSOA, 3600, []string{"ns1.example.net. hostmaster.example.net. 0 7200 3600 1209600 300"}, zone)
	if err != nil {
		x.t.Fatal(err)
	}
	ns, err := dns.ParseRRset(zone, dns.TypeNS, 3600, []string{"ns1.example.net."}, zone)
	if err != nil {
		x.t.Fatal(err)
	}
	_, err = x.store.Commit(x.t.Context(), x.operator().Edit(
		store.EditItem{Key: store.ZoneKey(zone), Value: store.Value{Data: []byte(`{}`)}},
		store.EditItem{Key: store.RRsetKey(zone, zone, dns.TypeSOA), Value: store.Value{RRset: &soa}},
		store.EditItem{Key: store.RRsetKey(zone, zone, dns.TypeNS), Value: store.Value{RRset: &ns}},
	))
	if err != nil {
		x.t.Fatal(err)
	}
	z, ok := x.store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		x.t.Fatalf("zone %s missing after create", name)
	}
	return z
}

func (x *tester) deleteZoneDirect(name string) {
	x.t.Helper()
	zone := mustName(name)
	z, ok := x.store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		x.t.Fatalf("zone %s not found", name)
	}
	if _, err := x.store.Commit(x.t.Context(), x.operator().Edit(store.EditItem{Key: store.ZoneKey(zone), Base: z.Version})); err != nil {
		x.t.Fatal(err)
	}
}

func (x *tester) putRecord(zoneName, relName, typStr string, records ...string) store.Version {
	x.t.Helper()
	zone := mustName(zoneName)
	owner, err := dns.ParseRelativeName(relName, zone)
	if err != nil {
		x.t.Fatal(err)
	}
	typ, err := dns.ParseType(typStr)
	if err != nil {
		x.t.Fatal(err)
	}
	rr, err := dns.ParseRRset(owner, typ, 300, records, zone)
	if err != nil {
		x.t.Fatal(err)
	}
	var base store.Version
	if det, _, err := x.store.SetDetails(x.t.Context(), store.ZoneKey(zone), []store.SetID{{Name: owner.Lower(), Type: typ}}, 1); err == nil && len(det) == 1 {
		base = det[0].Version
	}
	res, err := x.store.Commit(x.t.Context(), x.operator().Edit(
		store.EditItem{Key: store.RRsetKey(zone, owner.Lower(), typ), Base: base, Value: store.Value{RRset: &rr}},
	))
	if err != nil {
		x.t.Fatal(err)
	}
	return res.Version
}

func (x *tester) addServerRecord(id, name string, addrs []string, software string) store.Version {
	x.t.Helper()
	data, err := json.Marshal(ServerData{Name: name, Addresses: addrs, Software: software})
	if err != nil {
		x.t.Fatal(err)
	}
	res, err := x.store.Commit(x.t.Context(), x.operator().Edit(
		store.EditItem{Key: store.Key{Kind: store.KindServer, ID: id}, Value: store.Value{Data: data}},
	))
	if err != nil {
		x.t.Fatal(err)
	}
	return res.Version
}

func (x *tester) enableDNSSEC(zoneName string) server.DNSSECStatus {
	x.t.Helper()
	zone := store.ZoneKey(mustName(zoneName))
	st, err := x.signer.Status(zone)
	if err != nil {
		x.t.Fatal(err)
	}
	by := x.operator().Edit()
	if _, err := x.signer.Change(x.t.Context(), store.DNSSECChange{
		Author: by.Author,
		Source: by.Source,
		Zone:   zone,
		Base:   st.DNSSEC.Version,
		Action: store.EnableDNSSEC,
	}); err != nil {
		x.t.Fatal(err)
	}
	st, err = x.signer.Status(zone)
	if err != nil {
		x.t.Fatal(err)
	}
	return st
}

func mustName(s string) dns.Name {
	n, err := dns.ParseName(s)
	if err != nil {
		panic(err)
	}
	return n
}

type httpOpts struct {
	method      string
	token       string
	authHeader  string // raw Authorization header override
	cookie      string
	contentType string
	encoding    string
	remote      string
	plain       bool
	headers     http.Header
	body        any // string or []byte sent raw; otherwise JSON-marshaled
	noClockStep bool
}

type httpResp struct {
	status int
	header http.Header
	raw    []byte
}

func (x *tester) doHTTP(opts httpOpts) httpResp {
	x.t.Helper()
	if !opts.noClockStep {
		x.advanceClock(100 * time.Millisecond)
	}
	method := opts.method
	if method == "" {
		method = http.MethodPost
	}
	var payload []byte
	switch b := opts.body.(type) {
	case nil:
	case string:
		payload = []byte(b)
	case []byte:
		payload = b
	default:
		var err error
		payload, err = json.Marshal(b)
		if err != nil {
			x.t.Fatal(err)
		}
	}
	req := httptest.NewRequestWithContext(x.t.Context(), method, "http://ns1.example.net/mcp", bytes.NewReader(payload))
	if opts.contentType == "" {
		req.Header.Set("Content-Type", "application/json")
	} else if opts.contentType != "-" {
		req.Header.Set("Content-Type", opts.contentType)
	}
	if opts.encoding != "" {
		req.Header.Set("Content-Encoding", opts.encoding)
	}
	if opts.remote != "" {
		req.RemoteAddr = opts.remote
	} else {
		req.RemoteAddr = remoteClient
	}
	if !opts.plain {
		req.TLS = &tls.ConnectionState{}
	}
	if opts.authHeader != "" {
		req.Header.Set("Authorization", opts.authHeader)
	} else if opts.token != "" {
		req.Header.Set("Authorization", "Bearer "+opts.token)
	}
	if opts.cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: opts.cookie, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	for k, vals := range opts.headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	x.ServeHTTP(rec, req)
	for k, want := range wantSecurityHeaders {
		if got := rec.Header().Get(k); got != want {
			x.t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
	return httpResp{status: rec.Code, header: rec.Header(), raw: rec.Body.Bytes()}
}

type parsedRPC struct {
	status int
	header http.Header
	raw    []byte
	resp   struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   *rpcError       `json:"error"`
	}
}

func (x *tester) rpc(token, method string, params any) parsedRPC {
	x.t.Helper()
	body := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
	}
	if params != nil {
		body["params"] = params
	}
	res := x.doHTTP(httpOpts{token: token, body: body})
	out := parsedRPC{status: res.status, header: res.header, raw: res.raw}
	if len(res.raw) > 0 && res.header.Get("Content-Type") == "application/json" {
		if err := json.Unmarshal(res.raw, &out.resp); err != nil {
			x.t.Fatalf("decode rpc response %q: %v", string(res.raw), err)
		}
	}
	return out
}

type parsedToolCall struct {
	rpc     parsedRPC
	isError bool
	text    string
	data    map[string]any
	errCode string
}

func (x *tester) callTool(token, name string, args map[string]any) parsedToolCall {
	x.t.Helper()
	params := map[string]any{"name": name}
	if args != nil {
		params["arguments"] = args
	}
	r := x.rpc(token, "tools/call", params)
	out := parsedToolCall{rpc: r}
	if r.status != http.StatusOK || r.resp.Error != nil {
		return out
	}
	var tr callToolResult
	if err := json.Unmarshal(r.resp.Result, &tr); err != nil {
		x.t.Fatalf("decode tool result %q: %v", string(r.resp.Result), err)
	}
	out.isError = tr.IsError
	if len(tr.Content) > 0 {
		out.text = tr.Content[0].Text
		_ = json.Unmarshal([]byte(out.text), &out.data)
		if code, ok := out.data["code"].(string); ok {
			out.errCode = code
		}
	}
	return out
}

func (x *tester) listTools(token string) []Tool {
	x.t.Helper()
	r := x.rpc(token, "tools/list", nil)
	if r.status != http.StatusOK || r.resp.Error != nil {
		x.t.Fatalf("tools/list failed: status=%d error=%v raw=%s", r.status, r.resp.Error, string(r.raw))
	}
	var payload struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(r.resp.Result, &payload); err != nil {
		x.t.Fatalf("decode tools/list: %v", err)
	}
	return payload.Tools
}

func toolNames(tools []Tool) []string {
	out := make([]string, len(tools))
	for i, t := range tools {
		out[i] = t.Name
	}
	return out
}

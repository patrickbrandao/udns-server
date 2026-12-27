package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/auth"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestZoneQueryLog(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("ed", false, false)
	viewer := x.signedIn("vw", false, false)
	outsider := x.signedIn("out", false, false)
	x.addZone("example.com", "other.example")
	x.permit("ed", "example.com", auth.Editor)
	x.permit("vw", "example.com", auth.Viewer)
	_, adminTok := x.addToken(admin, auth.NewToken{Name: "adm", Scope: auth.Scope{Role: auth.Administrator, AllZones: true}})
	_, acmeTok := x.addToken(admin, auth.NewToken{Name: "acme", Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true}})

	// Initial state: query_log disabled on both zones.
	z0 := x.do(call{method: get, path: "/zones/example.com", session: admin}).want(200, "")
	ql0 := objectOf(z0.body["query_log"])
	if ql0["enabled"] != false || ql0["until"] != nil {
		t.Fatalf("initial query_log: %s", z0.raw)
	}
	v0 := z0.text("version")

	// Access control checks.
	x.do(call{method: put, path: "/zones/example.com/query-log", session: editor, ifMatch: v0, body: object{"enabled": true, "hours": 6}}).want(403, "forbidden")
	x.do(call{method: put, path: "/zones/example.com/query-log", session: viewer, ifMatch: v0, body: object{"enabled": true, "hours": 6}}).want(403, "forbidden")
	x.do(call{method: put, path: "/zones/example.com/query-log", session: outsider, ifMatch: v0, body: object{"enabled": true, "hours": 6}}).want(404, "not_found")
	x.do(call{method: put, path: "/zones/example.com/query-log", token: acmeTok, ifMatch: v0, body: object{"enabled": true, "hours": 6}}).want(403, "credential_not_accepted")

	// Missing If-Match -> 428; stale If-Match -> 412 with current zone.
	x.do(call{method: put, path: "/zones/example.com/query-log", session: admin, body: object{"enabled": true, "hours": 6}}).want(428, "version_required")
	conf := x.do(call{method: put, path: "/zones/example.com/query-log", session: admin, ifMatch: "stale", body: object{"enabled": true, "hours": 6}}).want(412, "version_conflict")
	if objectOf(conf.body["current"])["version"] != v0 {
		t.Fatalf("conflict current: %s", conf.raw)
	}

	// Body validation errors.
	for _, body := range []string{
		`{"enabled":false,"hours":1}`,
		`{"enabled":true,"hours":0}`,
		`{"enabled":true,"hours":73}`,
		`{"enabled":true,"hours":1.5}`,
		`{"enabled":true,"hours":"6"}`,
		`{"enabled":true}`,
		`{"hours":null}`,
		`{"enabled":"yes","hours":null}`,
		`{"enabled":true,"hours":null,"unknown":1}`,
	} {
		x.do(call{method: put, path: "/zones/example.com/query-log", session: admin, ifMatch: v0, body: body}).want(422, "invalid_request")
	}

	// Enable with deadline (6 hours) using session.
	z1 := x.do(call{method: put, path: "/zones/example.com/query-log", session: admin, ifMatch: v0, body: object{"enabled": true, "hours": 6}}).want(200, "")
	v1 := z1.text("version")
	if v1 == v0 || z1.header.Get("ETag") != `"`+v1+`"` {
		t.Fatalf("updated zone version/etag: %s (etag=%q)", z1.raw, z1.header.Get("ETag"))
	}
	ql1 := objectOf(z1.body["query_log"])
	if ql1["enabled"] != true || ql1["until"] == nil {
		t.Fatalf("enabled timed query_log: %s", z1.raw)
	}

	// GET /zones?query_log=true and ?query_log=false reflect live query_log state.
	if got := x.do(call{method: get, path: "/zones?query_log=true", session: admin}).want(200, "").names("name"); got != "example.com" {
		t.Errorf("query_log=true: got %q, want example.com", got)
	}
	if got := x.do(call{method: get, path: "/zones?query_log=false", session: admin}).want(200, "").names("name"); got != "other.example" {
		t.Errorf("query_log=false: got %q, want other.example", got)
	}

	// Enable indefinitely (hours: null) using admin token.
	z2 := x.do(call{method: put, path: "/zones/example.com/query-log", token: adminTok, ifMatch: v1, body: object{"enabled": true, "hours": nil}}).want(200, "")
	v2 := z2.text("version")
	ql2 := objectOf(z2.body["query_log"])
	if ql2["enabled"] != true || ql2["until"] != nil {
		t.Fatalf("indefinite query_log: %s", z2.raw)
	}

	// Disable (enabled: false, hours: null).
	z3 := x.do(call{method: put, path: "/zones/example.com/query-log", session: admin, ifMatch: v2, body: object{"enabled": false, "hours": nil}}).want(200, "")
	v3 := z3.text("version")
	ql3 := objectOf(z3.body["query_log"])
	if ql3["enabled"] != false || ql3["until"] != nil {
		t.Fatalf("disabled query_log: %s", z3.raw)
	}
	if got := x.do(call{method: get, path: "/zones?query_log=true", session: admin}).want(200, "").names("name"); got != "" {
		t.Errorf("query_log=true after disable: got %q, want empty", got)
	}

	// Store failure -> 503.
	x.store.set(nil, store.ErrIO)
	x.do(call{method: put, path: "/zones/example.com/query-log", session: admin, ifMatch: v3, body: object{"enabled": true, "hours": 1}}).want(503, "storage_unavailable")
	x.store.set(nil, nil)

	// Concurrent deletion before commit -> 404.
	x.store.onCommit = func() {
		must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{
			Key: store.ZoneKey(mustName("example.com")), Base: x.zone("example.com").Version,
		})))
	}
	x.do(call{method: put, path: "/zones/example.com/query-log", session: admin, ifMatch: v3, body: object{"enabled": true, "hours": 1}}).want(404, "not_found")
}

// Deleting a zone concurrently right after SetZoneQueryLog commits triggers the !ok fallback in setZoneQueryLog.
// It must return a valid Zone view via viewZone without calling zoneOf on a zero-copy ZoneInfo (which would panic).
func TestZoneQueryLogDeletedAfterCommit(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	x.addZone("example.com")
	v0 := x.zone("example.com").Version.String()

	x.store.afterCommit = func() {
		z := x.zone("example.com")
		must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{
			Key: store.ZoneKey(z.Zone), Base: z.Version,
		})))
	}

	got := x.do(call{method: put, path: "/zones/example.com/query-log", session: admin, ifMatch: v0, body: object{"enabled": true, "hours": 3}}).want(200, "")
	if got.text("name") != "example.com" || got.text("role") != "administrator" || got.text("dnssec") != "unsigned" {
		t.Fatalf("unexpected fallback zone view: %s", got.raw)
	}
	if v := got.text("version"); v == "" || v == v0 || got.header.Get("ETag") != `"`+v+`"` {
		t.Fatalf("unexpected fallback version/etag: %s (etag=%q)", got.raw, got.header.Get("ETag"))
	}
	ql := objectOf(got.body["query_log"])
	if ql["enabled"] != true || ql["until"] == nil {
		t.Fatalf("unexpected fallback query_log: %s", got.raw)
	}
	if stale := arrayOf(got.body["stale_challenges"]); len(stale) != 0 {
		t.Fatalf("expected empty stale_challenges, got %v", stale)
	}
	if _, ok := x.store.ZoneInfo(store.ZoneKey(mustName("example.com"))); ok {
		t.Fatal("expected zone to be deleted by afterCommit hook")
	}
}

func TestServerSwitchesQueryLogAndDebug(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("ed", false, false)
	x.addZone("example.com")
	x.permit("ed", "example.com", auth.Editor)
	_, adminTok := x.addToken(admin, auth.NewToken{Name: "adm", Scope: auth.Scope{Role: auth.Administrator, AllZones: true}})
	_, acmeTok := x.addToken(admin, auth.NewToken{Name: "acme", Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true}})

	var changes []store.SwitchName
	x.OnSwitchChange = func(name store.SwitchName, _ store.SwitchState) {
		changes = append(changes, name)
	}

	for _, tc := range []struct {
		path       string
		statusKey  string
		switchName store.SwitchName
	}{
		{"/query-log", "query_log", store.SwitchQueryLog},
		{"/debug", "debug", store.SwitchDebug},
	} {
		// Non-admin and ACME token refused.
		x.do(call{method: get, path: tc.path, session: editor}).want(403, "forbidden")
		x.do(call{method: get, path: tc.path, token: acmeTok}).want(403, "credential_not_accepted")
		x.do(call{method: put, path: tc.path, session: editor, ifMatch: "0", body: object{"enabled": true, "hours": 1}}).want(403, "forbidden")
		x.do(call{method: put, path: tc.path, token: acmeTok, ifMatch: "0", body: object{"enabled": true, "hours": 1}}).want(403, "credential_not_accepted")

		// Initial GET -> disabled, version "0", ETag "0".
		g0 := x.do(call{method: get, path: tc.path, session: admin}).want(200, "")
		if g0.body["enabled"] != false || g0.body["until"] != nil || g0.text("version") != "0" || g0.header.Get("ETag") != `"0"` {
			t.Fatalf("initial %s: %s (etag=%q)", tc.path, g0.raw, g0.header.Get("ETag"))
		}

		// Missing If-Match -> 428; wrong/non-numeric If-Match -> 412 with current switch.
		x.do(call{method: put, path: tc.path, session: admin, body: object{"enabled": true, "hours": 2}}).want(428, "version_required")
		for _, badMatch := range []string{"1", "stale", "01"} {
			c := x.do(call{method: put, path: tc.path, session: admin, ifMatch: badMatch, body: object{"enabled": true, "hours": 2}}).want(412, "version_conflict")
			if objectOf(c.body["current"])["version"] != "0" {
				t.Fatalf("conflict %s (%s): %s", tc.path, badMatch, c.raw)
			}
		}

		// Invalid bodies -> 422.
		for _, body := range []string{
			`{"enabled":true,"hours":null}`,
			`{"enabled":false,"hours":1}`,
			`{"enabled":true,"hours":0}`,
			`{"enabled":true,"hours":73}`,
			`{"enabled":true,"hours":-1}`,
			`{"enabled":true,"hours":2.5}`,
			`{"enabled":true}`,
			`{"hours":6}`,
			`{"enabled":true,"hours":1,"extra":true}`,
		} {
			x.do(call{method: put, path: tc.path, session: admin, ifMatch: "0", body: body}).want(422, "invalid_request")
		}

		// Enable for 72 hours -> version "1".
		p1 := x.do(call{method: put, path: tc.path, session: admin, ifMatch: "0", body: object{"enabled": true, "hours": 72}}).want(200, "")
		if p1.body["enabled"] != true || p1.body["until"] == nil || p1.text("version") != "1" || p1.header.Get("ETag") != `"1"` {
			t.Fatalf("enable %s: %s (etag=%q)", tc.path, p1.raw, p1.header.Get("ETag"))
		}

		// GET /status reflects the enabled switch.
		st := x.do(call{method: get, path: "/status", session: admin}).want(200, "")
		sw := objectOf(st.body[tc.statusKey])
		if sw["enabled"] != true || sw["until"] != p1.body["until"] {
			t.Fatalf("status %s: %s", tc.statusKey, st.raw)
		}

		// Stale If-Match "0" -> 412 with current version "1".
		c1 := x.do(call{method: put, path: tc.path, token: adminTok, ifMatch: "0", body: object{"enabled": false, "hours": nil}}).want(412, "version_conflict")
		if objectOf(c1.body["current"])["version"] != "1" || objectOf(c1.body["current"])["enabled"] != true {
			t.Fatalf("stale conflict %s: %s", tc.path, c1.raw)
		}

		// Disable using admin token -> version "2".
		p2 := x.do(call{method: put, path: tc.path, token: adminTok, ifMatch: "1", body: object{"enabled": false, "hours": nil}}).want(200, "")
		if p2.body["enabled"] != false || p2.body["until"] != nil || p2.text("version") != "2" || p2.header.Get("ETag") != `"2"` {
			t.Fatalf("disable %s: %s", tc.path, p2.raw)
		}

		// Store failures -> 503.
		x.store.set(store.ErrIO, nil)
		x.do(call{method: get, path: tc.path, session: admin}).want(503, "storage_unavailable")
		x.do(call{method: put, path: tc.path, session: admin, ifMatch: "stale", body: object{"enabled": true, "hours": 1}}).want(503, "storage_unavailable")
		x.store.set(nil, store.ErrIO)
		x.do(call{method: put, path: tc.path, session: admin, ifMatch: "2", body: object{"enabled": true, "hours": 1}}).want(503, "storage_unavailable")
		x.store.set(nil, nil)
	}
	if !slices.Equal(changes, []store.SwitchName{store.SwitchQueryLog, store.SwitchQueryLog, store.SwitchDebug, store.SwitchDebug}) {
		t.Errorf("OnSwitchChange calls: %v", changes)
	}
}

func TestListQueries(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("ed", false, false)

	// Write real query.log entries through ulog.Logger with DestFile, then point API.Logger at it (QueryLog == nil).
	logDir := filepath.Join(t.TempDir(), "logs")
	qlog, err := ulog.New(ulog.Options{
		Server:  "ns1",
		Service: []ulog.Destination{ulog.DestStdout},
		Query:   []ulog.Destination{ulog.DestFile},
		File:    ulog.FileOptions{Dir: logDir},
		Stdout:  &syncBuffer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	records := []ulog.QueryRecord{
		{Client: netip.MustParseAddr("192.0.2.10"), Port: 50001, Transport: "udp", Zone: "example.com", Name: "a.example.com", Type: "A", Rcode: "NOERROR", Size: 64, DurationUS: 25},
		{Client: netip.MustParseAddr("192.0.2.11"), Port: 50002, Transport: "tcp", Zone: "other.example", Name: "b.other.example", Type: "AAAA", Rcode: "NOERROR", Size: 80, DurationUS: 30, View: "internal"},
		{Client: netip.MustParseAddr("2001:db8::5"), Port: 50003, Transport: "udp", Zone: "example.com", Name: "www.example.com", Type: "TXT", Rcode: "NXDOMAIN", Size: 92, DurationUS: 44},
		{Client: netip.MustParseAddr("192.0.2.12"), Port: 50004, Transport: "udp", Zone: "", Name: "unknown.invalid", Type: "A", Rcode: "REFUSED", Size: 40, DurationUS: 10},
	}
	for _, rec := range records {
		qlog.LogQuery(rec)
	}
	if err := qlog.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}

	// Re-open logger on the same logDir so API.Logger.ReadQueries works as default when API.QueryLog == nil.
	liveLog, err := ulog.New(ulog.Options{
		Server:  "ns1",
		Service: []ulog.Destination{ulog.DestStdout},
		Query:   []ulog.Destination{ulog.DestFile},
		File:    ulog.FileOptions{Dir: logDir},
		Stdout:  &syncBuffer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = liveLog.Shutdown(context.Background()) })
	origLogger := x.Logger
	x.Logger = liveLog
	x.QueryLog = nil
	t.Cleanup(func() { x.Logger = origLogger })

	// Non-admin is forbidden.
	x.do(call{method: get, path: "/query-log/entries", session: editor}).want(403, "forbidden")

	// Read all entries (newest to oldest) across pages of limit=2.
	p1 := x.do(call{method: get, path: "/query-log/entries?limit=2", session: admin}).want(200, "")
	if got := p1.names("name"); got != "unknown.invalid www.example.com" || p1.text("next_cursor") == "" {
		t.Fatalf("page 1: %s", p1.raw)
	}
	if p1.items()[0]["zone"] != nil || p1.items()[0]["view"] != nil {
		t.Errorf("null zone/view entry: %v", p1.items()[0])
	}
	p2 := x.do(call{method: get, path: "/query-log/entries?limit=2" + p1.after(""), session: admin}).want(200, "")
	if got := p2.names("name"); got != "b.other.example a.example.com" || p2.body["next_cursor"] != nil {
		t.Fatalf("page 2: %s", p2.raw)
	}
	if p2.items()[0]["view"] != "internal" {
		t.Errorf("view field: %v", p2.items()[0])
	}

	// Filter by zone (case-insensitive, trailing dot ignored).
	zf := x.do(call{method: get, path: "/query-log/entries?zone=EXAMPLE.COM.&limit=1", session: admin}).want(200, "")
	if got := zf.names("name"); got != "www.example.com" || zf.text("next_cursor") == "" {
		t.Fatalf("zone filter page 1: %s", zf.raw)
	}
	zf2 := x.do(call{method: get, path: "/query-log/entries?zone=EXAMPLE.COM.&limit=1" + zf.after(""), session: admin}).want(200, "")
	if got := zf2.names("name"); got != "a.example.com" || zf2.body["next_cursor"] != nil {
		t.Fatalf("zone filter page 2: %s", zf2.raw)
	}

	// Reusing cursor with different filter -> 400 invalid_cursor.
	x.do(call{method: get, path: "/query-log/entries?zone=other.example&cursor=" + zf.text("next_cursor"), session: admin}).want(400, "invalid_cursor")
	x.do(call{method: get, path: "/query-log/entries?cursor=" + zf.text("next_cursor"), session: admin}).want(400, "invalid_cursor")

	// When query logs do not go to files -> 409 log_unavailable.
	x.Logger = origLogger // DestStdout only, no DestFile for Query
	x.do(call{method: get, path: "/query-log/entries", session: admin}).want(409, "log_unavailable")

	// When both QueryLog and Logger are nil -> 409 log_unavailable.
	x.Logger = nil
	x.do(call{method: get, path: "/query-log/entries", session: admin}).want(409, "log_unavailable")
}

type blockingQueryLogReader struct {
	entered chan struct{}
	errCh   chan error
}

func (b *blockingQueryLogReader) ReadQueriesContext(ctx context.Context, _ ulog.QueryFilter) (ulog.QueryPage, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	err := ctx.Err()
	select {
	case b.errCh <- err:
	default:
	}
	return ulog.QueryPage{}, err
}

func TestListQueriesContextCancellation(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	// 1. Full HTTP request path: canceling the request context while ReadQueriesContext is running
	// propagates cancellation into QueryLogReader and returns 503 not_ready.
	reader := &blockingQueryLogReader{
		entered: make(chan struct{}, 1),
		errCh:   make(chan error, 1),
	}
	x.QueryLog = reader

	reqCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := call{method: get, path: "/query-log/entries", session: admin}
	req := c.request(t).WithContext(reqCtx)
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		defer close(done)
		x.ServeHTTP(rec, req)
	}()

	select {
	case <-reader.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ReadQueriesContext to be called")
	}
	cancel()

	select {
	case err := <-reader.errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ReadQueriesContext ctx.Err() = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadQueriesContext did not observe request context cancellation")
	}
	<-done

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /query-log/entries after cancel: status=%d body=%s, want 503", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode cancel response: %v (%s)", err, rec.Body.String())
	}
	if body["code"] != "not_ready" {
		t.Fatalf("cancel response code = %v, want not_ready", body["code"])
	}

	// 2. Direct call with a real file-backed *ulog.Logger (QueryLog == nil) confirms
	// (*ulog.Logger).ReadQueriesContext stops immediately on canceled and expired contexts.
	logDir := filepath.Join(t.TempDir(), "logs")
	fileLog, err := ulog.New(ulog.Options{
		Server:  "ns1",
		Service: []ulog.Destination{ulog.DestStdout},
		Query:   []ulog.Destination{ulog.DestFile},
		File:    ulog.FileOptions{Dir: logDir},
		Stdout:  &syncBuffer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	fileLog.LogQuery(ulog.QueryRecord{
		Client: netip.MustParseAddr("192.0.2.10"), Port: 50001, Transport: "udp",
		Zone: "example.com", Name: "a.example.com", Type: "A", Rcode: "NOERROR", Size: 64, DurationUS: 10,
	})
	if err := fileLog.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	liveLog, err := ulog.New(ulog.Options{
		Server:  "ns1",
		Service: []ulog.Destination{ulog.DestStdout},
		Query:   []ulog.Destination{ulog.DestFile},
		File:    ulog.FileOptions{Dir: logDir},
		Stdout:  &syncBuffer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	origLogger := x.Logger
	x.Logger = liveLog
	x.QueryLog = nil
	t.Cleanup(func() {
		_ = liveLog.Shutdown(context.Background())
		x.Logger = origLogger
	})

	canceledCtx, cancelNow := context.WithCancel(t.Context())
	cancelNow()
	if _, err := x.listQueries(&request{Context: canceledCtx, query: url.Values{}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("listQueries with canceled ctx err = %v, want context.Canceled", err)
	}

	expiredCtx, expireCancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer expireCancel()
	if _, err := x.listQueries(&request{Context: expiredCtx, query: url.Values{}}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("listQueries with expired ctx err = %v, want context.DeadlineExceeded", err)
	}
}

func TestStatusF4Warnings(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	codes := func(a *answer) []string {
		var out []string
		for _, w := range arrayOf(a.body["warnings"]) {
			out = append(out, fmt.Sprint(objectOf(w)["code"]))
		}
		return out
	}

	// Healthy backup and cert -> no warnings.
	x.BackupStatus = func() BackupStatus { return BackupStatus{Enabled: true, Failing: false} }
	x.CertStatus = func() CertStatus { return CertStatus{RenewalFailing: false} }
	got := x.do(call{method: get, path: "/status", session: admin}).want(200, "")
	if len(codes(got)) != 0 {
		t.Fatalf("healthy warnings: %v", codes(got))
	}

	// Disabled backup -> backup_disabled.
	x.BackupStatus = func() BackupStatus { return BackupStatus{Enabled: false} }
	got = x.do(call{method: get, path: "/status", session: admin}).want(200, "")
	if !slices.Equal(codes(got), []string{"backup_disabled"}) {
		t.Fatalf("disabled backup warnings: %v", codes(got))
	}

	// Failing backup + failing cert renewal must never leak raw host paths, S3 URLs/keys, or raw HTTP bodies.
	const (
		rawBackupErr = "s3 PUT https://s3.internal.example/prod-backups/ns1/2026.enc failed: 403 <Error><Code>SignatureDoesNotMatch</Code></Error>"
		rawCertErr   = "open /etc/udns/private/server.key: permission denied"
	)
	x.BackupStatus = func() BackupStatus { return BackupStatus{Enabled: true, Failing: true, LastError: rawBackupErr} }
	x.CertStatus = func() CertStatus { return CertStatus{RenewalFailing: true, LastError: rawCertErr} }
	x.store.missingPrivate = 2
	got = x.do(call{method: get, path: "/status", session: admin}).want(200, "")
	if !slices.Equal(codes(got), []string{"certificate_not_renewed", "backup_failed"}) {
		t.Fatalf("failing warnings: %v", codes(got))
	}
	if got.body["missing_secrets"] != 2.0 {
		t.Errorf("admin missing_secrets = %v, want 2", got.body["missing_secrets"])
	}
	warns := arrayOf(got.body["warnings"])
	certDetail := fmt.Sprint(objectOf(warns[0])["detail"])
	backupDetail := fmt.Sprint(objectOf(warns[1])["detail"])
	if !strings.Contains(certDetail, "The server log has the cause.") {
		t.Errorf("certificate_not_renewed detail = %q, want safe guidance pointing to server log", certDetail)
	}
	if !strings.Contains(backupDetail, "The server log has the cause.") {
		t.Errorf("backup_failed detail = %q, want safe guidance pointing to server log", backupDetail)
	}
	for _, secret := range []string{"/etc/udns", "server.key", "s3.internal.example", "prod-backups", "SignatureDoesNotMatch"} {
		if strings.Contains(string(got.raw), secret) {
			t.Errorf("admin /status leaked internal error detail %q in %s", secret, string(got.raw))
		}
	}

	// Non-administrators (viewer and editor) receive warnings: [] and missing_secrets: 0.
	x.addZone("example.com")
	viewer := x.signedIn("vw", false, false)
	editor := x.signedIn("ed", false, false)
	x.permit("vw", "example.com", auth.Viewer)
	x.permit("ed", "example.com", auth.Editor)
	for _, nonAdmin := range []struct {
		name, sess string
	}{{"viewer", viewer}, {"editor", editor}} {
		nonGot := x.do(call{method: get, path: "/status", session: nonAdmin.sess}).want(200, "")
		if len(codes(nonGot)) != 0 || nonGot.body["missing_secrets"] != 0.0 {
			t.Errorf("%s /status must hide warnings and missing_secrets, got %s", nonAdmin.name, string(nonGot.raw))
		}
	}
}

func TestAuditAndAccessLogs(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	peerVer := x.addServer("peer000000000009", "ns9", []string{"192.0.2.9:2054"}, "0.0.5")

	// Track all sensitive values used during this test: NONE may appear in audit_log or access_log.
	const (
		userPhrase   = "audit-created-user-value-99"
		resetPhrase  = "audit-reset-user-value-88"
		ownNewPhrase = "audit-own-new-value-77"
	)
	secrets := []string{admin, testPassword, newPassword, userPhrase, resetPhrase, ownNewPhrase}

	// Execute every audited operation through the API.
	madeUser := x.do(call{method: post, path: "/users", session: admin, body: object{
		"username": "bob", "email": "bob@example.com", "administrator": false, "password": userPhrase,
	}}).want(201, "")
	updUser := x.do(call{method: patch, path: "/users/bob", session: admin, ifMatch: madeUser.text("version"), body: object{
		"email": "bob2@example.com", "active": true, "password": resetPhrase,
	}}).want(200, "")

	madeZones := x.do(call{method: post, path: "/zones", session: admin, body: object{
		"names": []string{"audit.example"}, "nameservers": []string{"ns1.example.net."}, "contact": "hostmaster.example.net.",
	}}).want(201, "")
	zoneVer := fmt.Sprint(madeZones.items()[0]["version"])

	perm := x.do(call{method: put, path: "/users/bob/permissions/audit.example", session: admin,
		header: http.Header{"If-None-Match": {"*"}}, body: object{"role": "editor"}}).want(200, "")
	x.do(call{method: del, path: "/users/bob/permissions/audit.example", session: admin, ifMatch: perm.text("version")}).want(204, "")

	tok := x.do(call{method: post, path: "/tokens", session: admin, body: object{
		"name": "audit-tok", "role": "administrator", "zones": nil, "acme_only": false, "acme_name": nil, "expires_at": nil,
	}}).want(201, "")
	tokSecret := tok.text("secret")
	secrets = append(secrets, tokSecret)
	tokID := fmt.Sprint(objectOf(tok.body["token"])["id"])
	tokVer := fmt.Sprint(objectOf(tok.body["token"])["version"])

	tsig := x.do(call{method: post, path: "/zones/audit.example/tsig-keys", session: admin, body: object{
		"name": "audit-k", "algorithm": tsigAlgoSHA256, "acme_only": false, "acme_name": nil, "expires_at": nil,
	}}).want(201, "")
	tsigSecret := tsig.text("secret")
	secrets = append(secrets, tsigSecret)
	tsigID := fmt.Sprint(objectOf(tsig.body["tsig_key"])["id"])
	tsigVer := fmt.Sprint(objectOf(tsig.body["tsig_key"])["version"])
	x.do(call{method: del, path: "/zones/audit.example/tsig-keys/" + tsigID, session: admin, ifMatch: tsigVer}).want(204, "")

	zql := x.do(call{method: put, path: "/zones/audit.example/query-log", token: tokSecret, ifMatch: zoneVer, body: object{
		"enabled": true, "hours": 4,
	}}).want(200, "")
	zoneVer = zql.text("version")

	d0 := x.do(call{method: get, path: "/zones/audit.example/dnssec", session: admin}).want(200, "")
	d1 := x.do(call{method: post, path: "/zones/audit.example/dnssec/enable", session: admin, ifMatch: d0.text("version"), body: object{}}).want(200, "")
	x.do(call{method: post, path: "/zones/audit.example/dnssec/set-denial", session: admin, ifMatch: d1.text("version"), body: object{"denial": "nsec"}}).want(200, "")

	x.do(call{method: del, path: "/zones/audit.example", session: admin, ifMatch: zoneVer}).want(204, "")
	x.do(call{method: del, path: "/servers/peer000000000009", session: admin, ifMatch: peerVer}).want(204, "")
	x.do(call{method: del, path: "/tokens/" + tokID, session: admin, ifMatch: tokVer}).want(204, "")
	x.do(call{method: del, path: "/users/bob", session: admin, ifMatch: updUser.text("version")}).want(204, "")

	x.do(call{method: put, path: "/query-log", session: admin, ifMatch: "0", body: object{"enabled": true, "hours": 2}}).want(200, "")
	x.do(call{method: put, path: "/debug", session: admin, ifMatch: "0", body: object{"enabled": true, "hours": 2}}).want(200, "")
	x.do(call{method: put, path: "/me/password", session: admin, body: object{"current_password": newPassword, "new_password": ownNewPhrase}}).want(200, "")

	// Also make an unauthenticated 401 request, a 404 request with an arbitrary path segment, and a 405 request.
	const pathMarker = "leaked-path-segment-xyz"
	secrets = append(secrets, pathMarker)
	x.do(call{method: get, path: "/me"}).want(401, "authentication_required")
	x.do(call{method: get, path: "/nonexistent/" + pathMarker}).want(404, "route_not_found")
	x.do(call{method: post, path: "/me"}).want(405, "method_not_allowed")

	// Web UI assets served via Site() must NOT be recorded in access_log.
	site := Site(x.API, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assetReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/assets/app.js", nil)
	assetReq.RemoteAddr = someone
	site.ServeHTTP(httptest.NewRecorder(), assetReq)

	// Fetch all audit records via pagination.
	var auditActions []string
	var allAuditRaw strings.Builder
	for cursor := ""; ; {
		page := x.do(call{method: get, path: "/audit?limit=5" + cursor, session: admin}).want(200, "")
		allAuditRaw.Write(page.raw)
		for _, item := range page.items() {
			auditActions = append(auditActions, fmt.Sprint(item["action"]))
		}
		if page.body["next_cursor"] == nil {
			break
		}
		cursor = page.after(cursor)
	}
	for _, wantAction := range []string{
		"user.create", "user.update", "user.delete", "password.change",
		"permission.set", "permission.delete",
		"token.create", "token.delete",
		"tsig_key.create", "tsig_key.delete",
		"zone.create", "zone.delete", "zone.query_log",
		"dnssec.enable", "dnssec.set_denial",
		"server.remove", "query_log.set", "debug.set",
	} {
		if !slices.Contains(auditActions, wantAction) {
			t.Errorf("missing audit action %q in %v", wantAction, auditActions)
		}
	}

	// Account filter on /audit (case-insensitive) and filter-bound cursor check.
	audFiltered := x.do(call{method: get, path: "/audit?account=ADMIN&limit=2", session: admin}).want(200, "")
	if len(audFiltered.items()) != 2 || audFiltered.text("next_cursor") == "" {
		t.Fatalf("filtered audit: %s", audFiltered.raw)
	}
	x.do(call{method: get, path: "/audit?cursor=" + audFiltered.text("next_cursor"), session: admin}).want(400, "invalid_cursor")

	// Fetch all access_log records via pagination.
	var allAccessRaw strings.Builder
	var sawUnauth, sawUnmatched, sawMethodNotAllowed, sawAsset bool
	for cursor := ""; ; {
		page := x.do(call{method: get, path: "/access-log?limit=10" + cursor, session: admin}).want(200, "")
		allAccessRaw.Write(page.raw)
		for _, item := range page.items() {
			route := fmt.Sprint(item["route"])
			status, _ := item["status"].(float64)
			if item["account"] == nil && status == 401 && route == "/me" {
				sawUnauth = true
			}
			if route == "(unmatched)" && status == 404 {
				sawUnmatched = true
			}
			if route == "/me" && status == 405 {
				sawMethodNotAllowed = true
			}
			if strings.Contains(route, "app.js") || strings.Contains(route, "assets") {
				sawAsset = true
			}
		}
		if page.body["next_cursor"] == nil {
			break
		}
		cursor = page.after(cursor)
	}
	if !sawUnauth || !sawUnmatched || !sawMethodNotAllowed {
		t.Errorf("access_log coverage: unauth=%t unmatched=%t 405=%t", sawUnauth, sawUnmatched, sawMethodNotAllowed)
	}
	if sawAsset {
		t.Error("web UI asset unexpectedly recorded in access_log")
	}

	// Account filter on /access-log and filter-bound cursor check.
	accFiltered := x.do(call{method: get, path: "/access-log?account=ADMIN&limit=2", session: admin}).want(200, "")
	if len(accFiltered.items()) != 2 || accFiltered.text("next_cursor") == "" {
		t.Fatalf("filtered access-log: %s", accFiltered.raw)
	}
	for _, item := range accFiltered.items() {
		if item["account"] != "admin" {
			t.Errorf("account filter mismatch: %v", item)
		}
	}
	x.do(call{method: get, path: "/access-log?cursor=" + accFiltered.text("next_cursor"), session: admin}).want(400, "invalid_cursor")

	// Zero secret leakage in audit_log and access_log.
	for _, s := range secrets {
		if strings.Contains(allAuditRaw.String(), s) {
			t.Errorf("secret leaked in /audit")
		}
		if strings.Contains(allAccessRaw.String(), s) {
			t.Errorf("secret leaked in /access-log")
		}
	}

	// Failure in RecordAccessBatch or RecordAudit MUST NOT break HTTP responses.
	x.store.mu.Lock()
	x.store.failAccess = store.ErrIO
	x.store.failAud = store.ErrIO
	x.store.mu.Unlock()
	x.do(call{method: get, path: "/me", session: admin}).want(200, "")
	x.do(call{method: put, path: "/debug", session: admin, ifMatch: "1", body: object{"enabled": false, "hours": nil}}).want(200, "")
	x.FlushAccess(t.Context())
	x.store.mu.Lock()
	x.store.failAccess = nil
	x.store.failAud = nil
	x.store.mu.Unlock()

	// Store read errors on /audit and /access-log -> 503.
	x.store.set(store.ErrIO, nil)
	x.do(call{method: get, path: "/audit", session: admin}).want(503, "storage_unavailable")
	x.do(call{method: get, path: "/access-log", session: admin}).want(503, "storage_unavailable")
	x.store.set(nil, nil)
}

func TestAPIDebugModeAndSecretRedaction(t *testing.T) {
	x := newTester(t)
	debugBuf := &syncBuffer{}
	dbgLogger, err := ulog.New(ulog.Options{
		Server:  "ns1",
		Level:   ulog.LevelDebug,
		Service: []ulog.Destination{ulog.DestStdout},
		Debug:   []ulog.Destination{ulog.DestStdout},
		Stdout:  debugBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	origLogger := x.Logger
	x.Logger = dbgLogger
	t.Cleanup(func() {
		_ = dbgLogger.Shutdown(context.Background())
		x.Logger = origLogger
	})

	x.addZone("example.com")
	const (
		loginPhrase     = "debug-login-test-value-111"
		changedPhrase   = "debug-changed-test-value-222"
		createdPhrase   = "debug-created-user-value-333"
		malformedPhrase = "debug-malformed-session-value-444"
	)
	must[auth.Account](t)(x.Auth.CreateAccount(t.Context(), x.Auth.Operator(), auth.NewAccount{
		Name: "dbgadmin", Administrator: true, Password: secretOf(loginPhrase),
	}))

	// 1. While debug mode is OFF, requests must NOT emit api debug logs.
	x.do(call{method: get, path: "/openapi.json"}).want(200, "")

	// Sign in and change temporary password (still debug OFF), then enable debug mode.
	signRes := x.do(call{method: post, path: "/session", body: object{"username": "dbgadmin", "password": loginPhrase}}).want(200, "")
	var sess string
	for _, c := range signRes.header.Values("Set-Cookie") {
		if after, ok := strings.CutPrefix(c, sessionCookie+"="); ok {
			sess, _, _ = strings.Cut(after, ";")
		}
	}
	if sess == "" {
		t.Fatal("missing session cookie")
	}
	x.do(call{method: put, path: "/me/password", session: sess, body: object{
		"current_password": loginPhrase, "new_password": changedPhrase,
	}}).want(200, "")

	// Enable debug mode via API.
	x.do(call{method: put, path: "/debug", session: sess, ifMatch: "0", body: object{"enabled": true, "hours": 1}}).want(200, "")

	// 2. While debug mode is ON, exercise both sensitive and non-sensitive endpoints.
	// Sensitive: POST /session (wrong password + malformed JSON carrying a secret), POST /users, POST /tokens, POST /zones/example.com/tsig-keys.
	x.do(call{method: post, path: "/session", body: object{"username": "dbgadmin", "password": loginPhrase}}).want(401, "invalid_credentials")
	x.do(call{method: post, path: "/session", body: `{"username":"dbgadmin","password":"` + malformedPhrase}).want(400, "malformed_request")
	x.do(call{method: post, path: "/users", session: sess, body: object{
		"username": "newu", "email": nil, "administrator": false, "password": createdPhrase,
	}}).want(201, "")
	tokRes := x.do(call{method: post, path: "/tokens", session: sess, body: object{
		"name": "dbg-tok", "role": "administrator", "zones": nil, "acme_only": false, "acme_name": nil, "expires_at": nil,
	}}).want(201, "")
	tokSecret := tokRes.text("secret")

	tsigRes := x.do(call{method: post, path: "/zones/example.com/tsig-keys", session: sess, body: object{
		"name": "dbg-key", "algorithm": tsigAlgoSHA256, "acme_only": false, "acme_name": nil, "expires_at": nil,
	}}).want(201, "")
	tsigSecret := tsigRes.text("secret")

	// Non-sensitive: PUT RRset using Bearer token.
	x.do(call{
		method: put,
		path:   "/zones/example.com/rrsets/dbg/A",
		token:  tokSecret,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.55"}},
	}).want(200, "")

	// 3. Turn debug mode OFF and issue a distinctive non-sensitive write that MUST NOT appear in debug logs.
	x.do(call{method: put, path: "/debug", session: sess, ifMatch: "1", body: object{"enabled": false, "hours": nil}}).want(200, "")
	x.do(call{
		method: put,
		path:   "/zones/example.com/rrsets/afteroff/A",
		token:  tokSecret,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.99"}},
	}).want(200, "")

	if err := dbgLogger.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	raw := debugBuf.String()

	// Verify api request/response debug records were emitted when debug was ON,
	// and sensitive routes explicitly logged "body":"[redacted]".
	sensitiveRoutes := map[string]bool{
		"/session":                true,
		"/users":                  true,
		"/tokens":                 true,
		"/zones/{zone}/tsig-keys": true,
	}
	sawSensitive := map[string]int{}
	var debugReqCount, debugResCount int
	var sawRRsetBody, sawAfterOffDebug bool
	for line := range strings.Lines(raw) {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if rec["type"] != "debug" || rec["protocol"] != "api" {
			continue
		}
		dir, _ := rec["direction"].(string)
		routePath, _ := rec["route"].(string)
		switch dir {
		case "request":
			debugReqCount++
		case "response":
			debugResCount++
		}
		if sensitiveRoutes[routePath] {
			if rec["body"] != "[redacted]" || !strings.Contains(line, `"body":"[redacted]"`) {
				t.Errorf("sensitive route %s (%s) did not log redacted body: %s", routePath, dir, line)
			}
			sawSensitive[routePath+" "+dir]++
		}
		if strings.Contains(line, "192.0.2.55") {
			sawRRsetBody = true
		}
		if strings.Contains(line, "192.0.2.99") {
			sawAfterOffDebug = true
		}
	}
	if debugReqCount == 0 || debugResCount == 0 {
		t.Fatalf("expected api debug request/response records, got req=%d res=%d\n%s", debugReqCount, debugResCount, raw)
	}
	for routePath := range sensitiveRoutes {
		for _, dir := range []string{"request", "response"} {
			if sawSensitive[routePath+" "+dir] == 0 {
				t.Errorf("missing debug %s record for sensitive route %s", dir, routePath)
			}
		}
	}
	if !sawRRsetBody {
		t.Errorf("expected non-sensitive RRset payload in debug log:\n%s", raw)
	}
	if sawAfterOffDebug {
		t.Errorf("debug log still emitted after debug mode was disabled:\n%s", raw)
	}

	// Verify NO secret leaked anywhere in the debug log (including malformed JSON on POST /session).
	for _, secret := range []string{loginPhrase, changedPhrase, createdPhrase, malformedPhrase, sess, tokSecret, tsigSecret} {
		if strings.Contains(raw, secret) {
			t.Errorf("secret leaked in API debug log")
		}
	}
}

func TestAPIDebugRedactsMeTLSAPEMAndOver16KiBJSON(t *testing.T) {
	x := newTester(t)
	debugBuf := &syncBuffer{}
	dbgLogger, err := ulog.New(ulog.Options{
		Server:  "ns1",
		Level:   ulog.LevelDebug,
		Service: []ulog.Destination{ulog.DestStdout},
		Debug:   []ulog.Destination{ulog.DestStdout},
		Stdout:  debugBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	origLogger := x.Logger
	x.Logger = dbgLogger
	t.Cleanup(func() {
		_ = dbgLogger.Shutdown(context.Background())
		x.Logger = origLogger
	})

	const (
		loginPhrase       = "debug-me-login-value-111"
		changedPhrase     = "debug-me-changed-value-222"
		accountEmail      = "alice-pii-canary@example.com"
		tlsaPEMCanary     = "CANARY-TLSA-PEM-MATERIAL-333"
		bigJSONEarly      = "CANARY-BIG-JSON-EARLY-444"
		bigJSONLate       = "CANARY-BIG-JSON-LATE-555"
		malformedPhrase   = "CANARY-MALFORMED-VALUE-666"
		malformedTok      = "CANARY-MALFORMED-TOK-777"
		truncatedPEMBody  = "CANARY-TRUNCATED-PEM-BODY-888"
		pemPrivBeginLabel = "-----BEGIN " + "EC PRIVATE KEY-----"
	)

	must[auth.Account](t)(x.Auth.CreateAccount(t.Context(), x.Auth.Operator(), auth.NewAccount{
		Name: "meadmin", Email: accountEmail, Administrator: true, Password: secretOf(loginPhrase),
	}))
	signRes := x.do(call{method: post, path: "/session", body: object{"username": "meadmin", "password": loginPhrase}}).want(200, "")
	var sess string
	for _, c := range signRes.header.Values("Set-Cookie") {
		if after, ok := strings.CutPrefix(c, sessionCookie+"="); ok {
			sess, _, _ = strings.Cut(after, ";")
		}
	}
	if sess == "" {
		t.Fatal("missing session cookie")
	}
	x.do(call{method: put, path: "/me/password", session: sess, body: object{
		"current_password": loginPhrase, "new_password": changedPhrase,
	}}).want(200, "")
	x.do(call{method: put, path: "/debug", session: sess, ifMatch: "0", body: object{"enabled": true, "hours": 1}}).want(200, "")

	// 1. GET /me returns the account email to the client, but debug.log must redact the body.
	meRes := x.do(call{method: get, path: "/me", session: sess}).want(200, "")
	if meRes.text("email") != accountEmail {
		t.Fatalf("GET /me email = %q, want %q", meRes.text("email"), accountEmail)
	}

	// 2. POST /tools/tlsa-from-pem (both valid cert and > 16 KiB PEM payload) must log "[redacted]".
	certPEM := testSelfSignedPEM()
	x.do(call{
		method: post, path: "/tools/tlsa-from-pem", session: sess,
		body: object{"pem": certPEM, "usage": 3, "selector": 1, "matching": 1},
	}).want(200, "")
	x.do(call{
		method: post, path: "/tools/tlsa-from-pem", session: sess,
		body: object{"pem": strings.Repeat("A", 20<<10) + tlsaPEMCanary, "usage": 3, "selector": 1, "matching": 1},
	}).want(422, "invalid_request")

	// 3. Non-sensitive route with > 16 KiB valid JSON carrying secret keys before and after 16 KiB
	// must sanitize JSON BEFORE truncating to 16 KiB.
	x.do(call{
		method: post, path: "/zones", session: sess,
		body: object{
			"a_password": bigJSONEarly,
			"b_padding":  strings.Repeat("é", 11000), // 22000 UTF-8 bytes > 16 KiB
			"z_secret":   bigJSONLate,
		},
	}).want(422, "invalid_request")

	// 4. Non-sensitive route with malformed JSON carrying secret keys and a truncated private key PEM
	// must redact all secrets in sanitizePlainText.
	malformedBody := `{"names":["bad.example"],"password":"` + malformedPhrase + `","token":"` + malformedTok +
		`","note":"` + pemPrivBeginLabel + `\n` + truncatedPEMBody
	x.do(call{method: post, path: "/zones", session: sess, body: malformedBody}).want(400, "malformed_request")

	if err := dbgLogger.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	raw := debugBuf.String()

	sensitiveRoutes := map[string]bool{
		"/me":                  true,
		"/tools/tlsa-from-pem": true,
	}
	sawSensitive := map[string]int{}
	var sawBigZonesReq, sawMalformedZonesReq bool
	for line := range strings.Lines(raw) {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil || rec["type"] != "debug" || rec["protocol"] != "api" {
			continue
		}
		dir, _ := rec["direction"].(string)
		routePath, _ := rec["route"].(string)
		body, _ := rec["body"].(string)
		if sensitiveRoutes[routePath] {
			if body != "[redacted]" {
				t.Errorf("sensitive route %s (%s) body = %q, want [redacted]", routePath, dir, body)
			}
			sawSensitive[routePath+" "+dir]++
		}
		if routePath == "/zones" && dir == "request" {
			if len(body) > ulog.MaxDebugBody {
				t.Errorf("/zones debug request body len = %d, exceeds MaxDebugBody=%d", len(body), ulog.MaxDebugBody)
			}
			if !utf8.ValidString(body) {
				t.Errorf("/zones debug request body is not valid UTF-8")
			}
			if strings.Contains(body, `"a_password":"[redacted]"`) && strings.HasSuffix(body, "...[truncated]") {
				sawBigZonesReq = true
			}
			if strings.Contains(body, `"password":"[redacted]"`) && strings.Contains(body, `"token":"[redacted]"`) {
				sawMalformedZonesReq = true
			}
		}
	}
	for routePath := range sensitiveRoutes {
		for _, dir := range []string{"request", "response"} {
			if sawSensitive[routePath+" "+dir] == 0 {
				t.Errorf("missing debug %s record for sensitive route %s", dir, routePath)
			}
		}
	}
	if !sawBigZonesReq {
		t.Errorf("expected sanitized and truncated >16KiB /zones request in debug log:\n%s", raw)
	}
	if !sawMalformedZonesReq {
		t.Errorf("expected sanitized malformed /zones request in debug log:\n%s", raw)
	}

	for _, leaked := range []string{
		accountEmail,
		"BEGIN CERTIFICATE",
		tlsaPEMCanary,
		bigJSONEarly,
		bigJSONLate,
		malformedPhrase,
		malformedTok,
		truncatedPEMBody,
	} {
		if strings.Contains(raw, leaked) {
			t.Errorf("sensitive value %q leaked in API debug log", leaked)
		}
	}
}

func TestQuietBurstSkipsDebugSwitchLookup(t *testing.T) {
	x := newTester(t)
	debugBuf := &syncBuffer{}
	dbgLogger, err := ulog.New(ulog.Options{
		Server:  "ns1",
		Level:   ulog.LevelDebug,
		Service: []ulog.Destination{ulog.DestStdout},
		Debug:   []ulog.Destination{ulog.DestStdout},
		Stdout:  debugBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	origLogger := x.Logger
	x.Logger = dbgLogger
	t.Cleanup(func() {
		_ = dbgLogger.Shutdown(context.Background())
		x.Logger = origLogger
	})

	fixedNow := time.Now().UTC().Truncate(time.Second)
	x.switchNow = func() time.Time { return fixedNow }

	// 1. With debug OFF, the cache ensures a 404 flood + 429 flood within 1s performs at most 1 GetSwitch total.
	x.store.getSwitches.Store(0)
	for range requestsPerSecond + 5 {
		x.exchange(call{method: get, path: "/does-not-exist", remote: "192.0.2.77:1234"}).want(404, "route_not_found")
	}
	if got := x.store.getSwitches.Load(); got != 1 {
		t.Errorf("404 burst GetSwitch calls: got %d, want 1", got)
	}
	for i := range requestsPerSecond + 5 {
		ans := x.exchange(call{method: get, path: "/openapi.json", remote: "192.0.2.78:1234"})
		if i < requestsPerSecond {
			ans.want(200, "")
		} else {
			ans.want(429, "rate_limited")
		}
	}
	if got := x.store.getSwitches.Load(); got != 1 {
		t.Errorf("429 burst GetSwitch calls: got %d, want 1", got)
	}

	// 2. With debug ON via NotifySwitch, quiet requests in 404 and 429 floods still skip recordDebug
	// (20 allowed + 1 first refused = 21 logged per burst; 4 quiet requests emit 0 debug entries) and 0 GetSwitch calls.
	until := fixedNow.Add(time.Hour)
	x.NotifySwitch(store.SwitchDebug, store.SwitchState{Name: store.SwitchDebug, Enabled: true, Until: &until, Version: 1})
	x.store.getSwitches.Store(0)
	for range requestsPerSecond + 5 {
		x.exchange(call{method: get, path: "/does-not-exist", remote: "192.0.2.79:1234"}).want(404, "route_not_found")
	}
	for i := range requestsPerSecond + 5 {
		ans := x.exchange(call{method: get, path: "/openapi.json", remote: "192.0.2.80:1234"})
		if i < requestsPerSecond {
			ans.want(200, "")
		} else {
			ans.want(429, "rate_limited")
		}
	}
	if got := x.store.getSwitches.Load(); got != 0 {
		t.Errorf("cached debug ON GetSwitch calls: got %d, want 0", got)
	}
	if err := dbgLogger.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	var reqCount, resCount int
	for line := range strings.Lines(debugBuf.String()) {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil || rec["type"] != "debug" || rec["protocol"] != "api" {
			continue
		}
		switch rec["direction"] {
		case "request":
			reqCount++
		case "response":
			resCount++
		}
	}
	want := 2 * (requestsPerSecond + 1)
	if reqCount != want || resCount != want {
		t.Errorf("quiet burst debug counts: req=%d res=%d, want %d each", reqCount, resCount, want)
	}
}

func TestAccessLogAsyncBatchAndFlush(t *testing.T) {
	t.Run("batches writes and flushes on GET /access-log", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)
		x.FlushAccess(t.Context())
		// Drain any leftover wake signal from setup flush before measuring batching.
		x.access.mu.Lock()
		wake := x.access.wake
		x.access.mu.Unlock()
		if wake != nil {
			select {
			case <-wake:
			default:
			}
		}
		x.store.accessBatches.Store(0)

		var batchMu sync.Mutex
		var maxBatch int
		x.store.mu.Lock()
		x.store.onAccessBatch = func(entries []store.AccessEntry) {
			batchMu.Lock()
			if len(entries) > maxBatch {
				maxBatch = len(entries)
			}
			batchMu.Unlock()
		}
		x.store.mu.Unlock()

		// Long delay ensures requests accumulate in a batch until GET /access-log calls FlushAccess.
		x.accessDelay = 30 * time.Second
		const n = 15
		for range n {
			x.do(call{method: get, path: "/me", session: admin}).want(200, "")
		}
		// GET /access-log must flush all 15 queued entries synchronously before querying SQLite.
		page := x.do(call{method: get, path: "/access-log?limit=50", session: admin}).want(200, "")
		batches := x.store.accessBatches.Load()
		batchMu.Lock()
		gotMaxBatch := maxBatch
		batchMu.Unlock()
		if batches < 1 || batches >= n || gotMaxBatch < 2 {
			t.Errorf("RecordAccessBatch calls=%d maxBatch=%d (n=%d), want batched flush before GET /access-log", batches, gotMaxBatch, n)
		}
		var meCount int
		for _, item := range page.items() {
			if item["route"] == "/me" && item["account"] == "admin" && item["status"] == float64(200) {
				meCount++
			}
		}
		if meCount != n {
			t.Fatalf("GET /access-log returned %d /me entries, want %d", meCount, n)
		}
	})

	t.Run("full batch wakes worker before flush delay", func(t *testing.T) {
		x := newTester(t)
		x.FlushAccess(t.Context())
		x.store.accessBatches.Store(0)
		x.accessDelay = 30 * time.Second

		flushed := make(chan int, 4)
		x.store.mu.Lock()
		x.store.onAccessBatch = func(entries []store.AccessEntry) {
			flushed <- len(entries)
		}
		x.store.mu.Unlock()

		for i := range accessBatchMax {
			x.enqueueAccess(store.AccessEntry{
				Time:   time.Now().UTC(),
				IP:     "192.0.2.10",
				Method: "GET",
				Route:  fmt.Sprintf("/batch-%d", i),
				Status: 200,
			})
		}
		select {
		case got := <-flushed:
			if got != accessBatchMax {
				t.Fatalf("batch size = %d, want %d", got, accessBatchMax)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("worker did not wake immediately on full batch")
		}
		x.FlushAccess(t.Context())
	})

	t.Run("full queue drops without blocking HTTP and FlushAccess honors ctx", func(t *testing.T) {
		x := newTester(t)
		x.accessCap = 4
		x.accessDelay = time.Millisecond

		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		var once sync.Once
		x.store.mu.Lock()
		x.store.onAccessBatch = func(_ []store.AccessEntry) {
			once.Do(func() {
				entered <- struct{}{}
				<-release
			})
		}
		x.store.mu.Unlock()

		// First request starts the worker and blocks inside RecordAccessBatch.
		x.do(call{method: get, path: "/openapi.json", remote: "192.0.2.1:1234"}).want(200, "")
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("access worker did not enter RecordAccessBatch")
		}

		// Queue capacity is 4; sending 10 more requests must never block or fail HTTP.
		for i := range 10 {
			x.do(call{method: get, path: "/openapi.json", remote: fmt.Sprintf("192.0.2.%d:1234", i+20)}).want(200, "")
		}

		// FlushAccess must return promptly when ctx is canceled while a batch is in flight.
		shortCtx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
		defer cancel()
		x.FlushAccess(shortCtx)

		// Also verify already-canceled context returns immediately.
		canceledCtx, cancelNow := context.WithCancel(t.Context())
		cancelNow()
		x.FlushAccess(canceledCtx)

		x.access.mu.Lock()
		dropped := x.access.dropped
		x.access.mu.Unlock()
		if dropped == 0 {
			t.Fatal("expected dropped access entries when queue was full")
		}

		close(release)
		x.FlushAccess(t.Context())

		x.access.mu.Lock()
		waitersLeft := len(x.access.waiters)
		x.access.mu.Unlock()
		if waitersLeft != 0 {
			t.Errorf("leaked flush waiters after ctx cancel: %d", waitersLeft)
		}
		if !strings.Contains(x.logged(), "access log queue full, dropping entry") {
			t.Errorf("expected queue-full warning in log")
		}
	})

	t.Run("RecordAccessBatch error never fails HTTP or hangs FlushAccess", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)
		x.FlushAccess(t.Context())

		x.store.mu.Lock()
		x.store.failAccess = store.ErrIO
		x.store.mu.Unlock()
		for range 3 {
			x.do(call{method: get, path: "/me", session: admin}).want(200, "")
		}
		x.FlushAccess(t.Context())

		x.store.mu.Lock()
		x.store.failAccess = nil
		x.store.mu.Unlock()
		x.do(call{method: get, path: "/status", session: admin}).want(200, "")
		page := x.do(call{method: get, path: "/access-log?limit=10", session: admin}).want(200, "")
		var sawStatus bool
		for _, item := range page.items() {
			if item["route"] == "/status" {
				sawStatus = true
			}
		}
		if !sawStatus {
			t.Fatalf("expected /status entry persisted after recovery, got %s", page.raw)
		}
	})

	t.Run("bare API struct self-terminates worker without Close or FlushAccess", func(t *testing.T) {
		db, err := store.Open(t.Context(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })

		bare := &API{Options: Options{Store: db}, accessDelay: 5 * time.Millisecond}
		bare.enqueueAccess(store.AccessEntry{Time: time.Now().UTC(), IP: "192.0.2.5", Method: "GET", Route: "/bare", Status: 200})

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			bare.access.mu.Lock()
			running := bare.access.running
			flushed := bare.access.flushed
			buf := bare.access.ring.buf
			bare.access.mu.Unlock()
			if !running && flushed == 1 && buf == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		bare.access.mu.Lock()
		running := bare.access.running
		flushed := bare.access.flushed
		bare.access.mu.Unlock()
		if running || flushed != 1 {
			t.Fatalf("bare API worker did not self-terminate: running=%t flushed=%d", running, flushed)
		}
		page, err := db.ListAccess(t.Context(), store.AccessFilter{Limit: 10})
		if err != nil || len(page.Items) != 1 || page.Items[0].Route != "/bare" {
			t.Fatalf("ListAccess on bare API = (%+v, %v)", page.Items, err)
		}
	})

	t.Run("concurrent requests and FlushAccess under race detector", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)
		x.FlushAccess(t.Context())
		x.accessDelay = 2 * time.Millisecond

		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				ip := fmt.Sprintf("192.0.2.%d:1234", 100+i)
				for range 5 {
					req := (&call{method: get, path: "/openapi.json", remote: ip}).request(t)
					status, _ := x.serveRaw(req)
					if status != http.StatusOK {
						t.Errorf("status = %d, want 200", status)
					}
					x.FlushAccess(t.Context())
				}
			})
		}
		wg.Wait()
		page := x.do(call{method: get, path: "/access-log?limit=100", session: admin}).want(200, "")
		var openAPICount int
		for _, item := range page.items() {
			if item["route"] == "/openapi.json" {
				openAPICount++
			}
		}
		if openAPICount != 40 {
			t.Fatalf("concurrent /openapi.json access entries = %d, want 40", openAPICount)
		}
	})
}

func TestDebugSwitchCacheAndInvalidation(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	debugBuf := &syncBuffer{}
	dbgLogger, err := ulog.New(ulog.Options{
		Server:  "ns1",
		Level:   ulog.LevelDebug,
		Service: []ulog.Destination{ulog.DestStdout},
		Debug:   []ulog.Destination{ulog.DestStdout},
		Stdout:  debugBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	origLogger := x.Logger
	x.Logger = dbgLogger
	t.Cleanup(func() {
		_ = dbgLogger.Shutdown(context.Background())
		x.Logger = origLogger
	})

	var clockMu sync.Mutex
	curNow := time.Now().UTC().Truncate(time.Second)
	x.switchNow = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curNow = curNow.Add(d)
		clockMu.Unlock()
	}

	// 1. Multiple requests within 1s TTL trigger only 1 GetSwitch call.
	x.store.getSwitches.Store(0)
	for range 5 {
		x.do(call{method: get, path: "/me", session: admin}).want(200, "")
		advance(100 * time.Millisecond)
	}
	if got := x.store.getSwitches.Load(); got != 1 {
		t.Fatalf("GetSwitch within TTL = %d, want 1", got)
	}

	// 2. Advancing past 1s TTL refreshes from SQLite once.
	advance(time.Second)
	for range 3 {
		x.do(call{method: get, path: "/me", session: admin}).want(200, "")
	}
	if got := x.store.getSwitches.Load(); got != 2 {
		t.Fatalf("GetSwitch after TTL expiry = %d, want 2", got)
	}

	// 3. PUT /debug updates cache immediately with zero extra GetSwitch calls.
	x.store.getSwitches.Store(0)
	x.do(call{method: put, path: "/debug", session: admin, ifMatch: "0", body: object{"enabled": true, "hours": 1}}).want(200, "")
	x.do(call{method: get, path: "/tokens", session: admin}).want(200, "")
	if got := x.store.getSwitches.Load(); got != 0 {
		t.Errorf("GetSwitch after PUT /debug on = %d, want 0", got)
	}

	// Turn OFF via PUT /debug: takes effect immediately without extra GetSwitch.
	x.do(call{method: put, path: "/debug", session: admin, ifMatch: "1", body: object{"enabled": false, "hours": nil}}).want(200, "")
	x.do(call{method: get, path: "/zones", session: admin}).want(200, "")
	if got := x.store.getSwitches.Load(); got != 0 {
		t.Errorf("GetSwitch after PUT /debug off = %d, want 0", got)
	}

	// 4. NotifySwitch (CLI path) takes effect immediately, ignores non-debug switches and stale versions,
	// and honors real-time Until expiration even before the 1s cache TTL expires.
	clockMu.Lock()
	shortUntil := curNow.Add(300 * time.Millisecond)
	clockMu.Unlock()
	x.NotifySwitch(store.SwitchQueryLog, store.SwitchState{Name: store.SwitchQueryLog, Enabled: true, Until: &shortUntil, Version: 99})
	x.NotifySwitch(store.SwitchDebug, store.SwitchState{Name: store.SwitchDebug, Enabled: true, Until: &shortUntil, Version: 10})
	// Stale version (9 < 10) must be ignored.
	x.NotifySwitch(store.SwitchDebug, store.SwitchState{Name: store.SwitchDebug, Enabled: false, Version: 9})
	x.do(call{method: get, path: "/servers", session: admin}).want(200, "")

	// Advance 400ms (past shortUntil=300ms, still inside 1s TTL): debug must immediately turn off without GetSwitch.
	advance(400 * time.Millisecond)
	x.do(call{method: get, path: "/audit", session: admin}).want(200, "")
	if got := x.store.getSwitches.Load(); got != 0 {
		t.Errorf("GetSwitch during NotifySwitch + real-time expiry = %d, want 0", got)
	}

	if err := dbgLogger.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	var loggedRoutes []string
	for line := range strings.Lines(debugBuf.String()) {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil || rec["type"] != "debug" || rec["protocol"] != "api" || rec["direction"] != "request" {
			continue
		}
		if route, ok := rec["route"].(string); ok {
			loggedRoutes = append(loggedRoutes, route)
		}
	}
	if !slices.Contains(loggedRoutes, "/tokens") {
		t.Errorf("expected /tokens debug-logged immediately after PUT /debug on, got %v", loggedRoutes)
	}
	if slices.Contains(loggedRoutes, "/zones") {
		t.Errorf("unexpected /zones debug-logged after PUT /debug off, got %v", loggedRoutes)
	}
	if !slices.Contains(loggedRoutes, "/servers") {
		t.Errorf("expected /servers debug-logged immediately after NotifySwitch on, got %v", loggedRoutes)
	}
	if slices.Contains(loggedRoutes, "/audit") {
		t.Errorf("unexpected /audit debug-logged after real-time Until expiry, got %v", loggedRoutes)
	}
}

func TestAPIDebugLargeJSONAndResourceRetention(t *testing.T) {
	x := newTester(t)
	debugBuf := &syncBuffer{}
	dbgLogger, err := ulog.New(ulog.Options{
		Server:  "ns1",
		Level:   ulog.LevelDebug,
		Service: []ulog.Destination{ulog.DestStdout},
		Debug:   []ulog.Destination{ulog.DestStdout},
		Stdout:  debugBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	origLogger := x.Logger
	x.Logger = dbgLogger
	t.Cleanup(func() {
		_ = dbgLogger.Shutdown(context.Background())
		x.Logger = origLogger
	})

	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	_, acmeTok := x.addToken(admin, auth.NewToken{
		Name:  "acme-debug-big",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true},
	})

	// Control switchNow so we can force a debug-cache refresh inside a.recordDebug and
	// inspect live a.bodies, a.anonymous and a.rate state while a.recordDebug is running.
	var clockMu sync.Mutex
	curNow := time.Now().UTC().Truncate(time.Second)
	x.switchNow = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	expireDebugCache := func() {
		clockMu.Lock()
		curNow = curNow.Add(2 * debugSwitchCacheTTL)
		clockMu.Unlock()
	}

	x.do(call{method: put, path: "/debug", session: admin, ifMatch: "0", body: object{"enabled": true, "hours": 1}}).want(200, "")

	rateActive := func(k rateKey) int {
		x.rate.mu.Lock()
		defer x.rate.mu.Unlock()
		e := x.rate.keys[k]
		if e == nil {
			return 0
		}
		r, _ := e.Value.(*rated)
		return r.active
	}

	// 1. ~1 MiB JSON payload of small objects `{"":0}` sent with an acme_only token to
	// POST /zones/example.com/batches returns 422, truncates debug output to <= MaxDebugBody,
	// and keeps both a.bodies and a.rate retained throughout a.recordDebug.
	var payloadBuf bytes.Buffer
	payloadBuf.Grow(maxBody)
	payloadBuf.WriteString(`{"x":[`)
	const elem = `{"":0}`
	for i := 0; payloadBuf.Len()+len(elem)+3 <= maxBody; i++ {
		if i > 0 {
			payloadBuf.WriteByte(',')
		}
		payloadBuf.WriteString(elem)
	}
	payloadBuf.WriteString(`]}`)
	payload := payloadBuf.String()
	if len(payload) < maxBody-32 || len(payload) > maxBody {
		t.Fatalf("unexpected 1MiB payload len: %d", len(payload))
	}

	acmeKey := credentialKey(acmeTok)
	acmeBodyKey := accountKey("admin")
	var observedBodyUsed, observedBodyTotal int64
	var observedRateActive int
	var hookCalled bool
	expireDebugCache()
	x.store.mu.Lock()
	x.store.onGetSwitch = func(name store.SwitchName) {
		if name != store.SwitchDebug {
			return
		}
		hookCalled = true
		observedBodyUsed, _ = x.bodies.keyUsage(acmeBodyKey)
		observedBodyTotal = x.bodies.total()
		observedRateActive = rateActive(acmeKey)
	}
	x.store.mu.Unlock()

	x.do(call{
		method: post,
		path:   "/zones/example.com/batches",
		token:  acmeTok,
		body:   payload,
	}).want(422, "invalid_request")

	x.store.mu.Lock()
	x.store.onGetSwitch = nil
	x.store.mu.Unlock()

	if !hookCalled {
		t.Fatal("expected recordDebug to invoke GetSwitch on cold debug cache")
	}
	if observedBodyUsed != int64(len(payload)) || observedBodyTotal != int64(len(payload)) {
		t.Fatalf("during recordDebug: bodies used=%d total=%d, want %d/%d",
			observedBodyUsed, observedBodyTotal, len(payload), len(payload))
	}
	if observedRateActive != 1 {
		t.Fatalf("during recordDebug: rate active=%d, want 1", observedRateActive)
	}
	if used, keys := x.bodies.keyUsage(acmeBodyKey); used != 0 || keys != 0 || x.bodies.total() != 0 {
		t.Fatalf("after ServeHTTP: bodies leaked used=%d keys=%d total=%d", used, keys, x.bodies.total())
	}
	if got := rateActive(acmeKey); got != 0 {
		t.Fatalf("after ServeHTTP: rate active=%d, want 0", got)
	}

	// 2. Anonymous route with body (POST /session) retains a.anonymous and a.rate during
	// a.recordDebug and releases both after ServeHTTP returns.
	anonRemote := "198.51.100.42:443"
	anonKey := addressKey(netip.MustParseAddr("198.51.100.42"))
	anonBody := `{"username":"nobody","password":"wrong-password-value"}`
	hookCalled = false
	var observedAnonUsed int64
	observedRateActive = 0
	expireDebugCache()
	x.store.mu.Lock()
	x.store.onGetSwitch = func(name store.SwitchName) {
		if name != store.SwitchDebug {
			return
		}
		hookCalled = true
		observedAnonUsed, _ = x.anonymous.keyUsage(anonKey)
		observedRateActive = rateActive(anonKey)
	}
	x.store.mu.Unlock()

	x.do(call{method: post, path: "/session", remote: anonRemote, body: anonBody}).want(401, "invalid_credentials")

	x.store.mu.Lock()
	x.store.onGetSwitch = nil
	x.store.mu.Unlock()

	if !hookCalled || observedAnonUsed != int64(len(anonBody)) || observedRateActive != 1 {
		t.Fatalf("during anonymous recordDebug: hook=%t anonUsed=%d (want %d) rateActive=%d (want 1)",
			hookCalled, observedAnonUsed, len(anonBody), observedRateActive)
	}
	if used, keys := x.anonymous.keyUsage(anonKey); used != 0 || keys != 0 || x.anonymous.total() != 0 {
		t.Fatalf("after anonymous ServeHTTP: anonymous budget leaked used=%d keys=%d total=%d", used, keys, x.anonymous.total())
	}
	if got := rateActive(anonKey); got != 0 {
		t.Fatalf("after anonymous ServeHTTP: rate active=%d, want 0", got)
	}

	// 3. A panicking handler still retains a.bodies and a.rate through a.recordDebug and
	// releases both cleanly when ServeHTTP returns.
	x.routes = append(x.routes, route{
		method:      post,
		path:        "/test-panic-debug",
		segments:    []string{"test-panic-debug"},
		credentials: anyCredential,
		body:        maxBody,
		handle: func(_ *request) (reply, error) {
			panic("synthetic handler panic")
		},
	})
	panicBody := `{"probe":"panic-retention"}`
	hookCalled = false
	observedBodyUsed, observedRateActive = 0, 0
	expireDebugCache()
	x.store.mu.Lock()
	x.store.onGetSwitch = func(name store.SwitchName) {
		if name != store.SwitchDebug {
			return
		}
		hookCalled = true
		observedBodyUsed, _ = x.bodies.keyUsage(acmeBodyKey)
		observedRateActive = rateActive(acmeKey)
	}
	x.store.mu.Unlock()

	panicReq := (&call{method: post, path: "/test-panic-debug", token: acmeTok, body: panicBody}).request(t)
	panicStatus, _ := x.serveRaw(panicReq)
	if panicStatus != http.StatusInternalServerError {
		t.Fatalf("panicking route status = %d, want 500", panicStatus)
	}

	x.store.mu.Lock()
	x.store.onGetSwitch = nil
	x.store.mu.Unlock()

	if !hookCalled || observedBodyUsed != int64(len(panicBody)) || observedRateActive != 1 {
		t.Fatalf("during panic recordDebug: hook=%t bodyUsed=%d (want %d) rateActive=%d (want 1)",
			hookCalled, observedBodyUsed, len(panicBody), observedRateActive)
	}
	if used, keys := x.bodies.keyUsage(acmeBodyKey); used != 0 || keys != 0 || x.bodies.total() != 0 {
		t.Fatalf("after panic ServeHTTP: bodies leaked used=%d keys=%d total=%d", used, keys, x.bodies.total())
	}
	if got := rateActive(acmeKey); got != 0 {
		t.Fatalf("after panic ServeHTTP: rate active=%d, want 0", got)
	}

	// Verify the debug log captured the truncated 1 MiB /batches request cleanly.
	if err := dbgLogger.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	var sawBatchReq bool
	for line := range strings.Lines(debugBuf.String()) {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil || rec["type"] != "debug" || rec["protocol"] != "api" {
			continue
		}
		if rec["route"] == "/zones/{zone}/batches" && rec["direction"] == "request" {
			body, _ := rec["body"].(string)
			if len(body) > ulog.MaxDebugBody {
				t.Fatalf("debug batch request body len = %d, want <= %d", len(body), ulog.MaxDebugBody)
			}
			if !utf8.ValidString(body) {
				t.Fatal("debug batch request body is invalid UTF-8")
			}
			if !strings.HasSuffix(body, "...[truncated]") || !strings.HasPrefix(body, `{"x":[{"":0},`) {
				t.Fatalf("unexpected debug batch request body prefix/suffix: %q ... %q",
					body[:min(len(body), 32)], body[max(0, len(body)-24):])
			}
			sawBatchReq = true
		}
	}
	if !sawBatchReq {
		t.Fatal("missing debug request log entry for 1 MiB /zones/{zone}/batches")
	}
}

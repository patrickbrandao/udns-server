package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func packDNSQuery(t *testing.T, name string, qtype dns.Type, do bool) []byte {
	t.Helper()
	var b dns.Builder
	b.Reset(make([]byte, 512), dns.Header{ID: 0x1234, RecursionDesired: true})
	if err := b.AddQuestion(dns.Question{Name: mustName(name), Type: qtype, Class: dns.ClassIN}); err != nil {
		t.Fatal(err)
	}
	if do {
		if err := b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true}); err != nil {
			t.Fatal(err)
		}
	}
	return must[[]byte](t)(b.Finish())
}

type recordingDoH struct {
	mu      sync.Mutex
	calls   int
	lastIP  netip.Addr
	lastPt  uint16
	lastMsg []byte
	fn      func(ctx context.Context, source netip.Addr, port uint16, query []byte) ([]byte, bool, bool)
}

func (r *recordingDoH) RespondDoH(ctx context.Context, source netip.Addr, port uint16, query []byte) ([]byte, bool, bool) {
	r.mu.Lock()
	r.calls++
	r.lastIP = source
	r.lastPt = port
	r.lastMsg = bytes.Clone(query)
	fn := r.fn
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, source, port, query)
	}
	return nil, false, false
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestDoHGetPostDNSSECAndRefused(t *testing.T) {
	t.Parallel()
	x := newTester(t)
	x.addZone("example.com")
	x.put("example.com", "www", "A", "192.0.2.55")
	// Enable DNSSEC on example.com so DO=1 queries return RRSIGs over DoH.
	x.act("example.com", store.EnableDNSSEC)

	resp := server.NewResponderWithOptions(server.ResponderOptions{
		Source: x.store.Store,
	})
	x.DoH = resp

	// 1. GET /dns-query?dns=<base64url> over HTTPS.
	q := packDNSQuery(t, "www.example.com.", dns.TypeA, false)
	enc := base64.RawURLEncoding.EncodeToString(q)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, http.NoBody)
	req.RemoteAddr = "198.51.100.20:54321"
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Accept", "application/dns-message")
	w := httptest.NewRecorder()
	x.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("GET /dns-query: status=%d body=%q", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/dns-message" {
		t.Errorf("Content-Type = %q, want application/dns-message", ct)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "max-age=300" {
		t.Errorf("Cache-Control = %q, want max-age=300", cc)
	}
	if nosniff := w.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", nosniff)
	}
	var msg dns.Message
	if err := msg.Unpack(w.Body.Bytes()); err != nil {
		t.Fatalf("unpack GET DoH reply: %v", err)
	}
	if msg.Header.RCode != dns.RCodeNoError || msg.Len(dns.SectionAnswer) != 1 {
		t.Fatalf("unexpected GET reply: rcode=%v answers=%d", msg.Header.RCode, msg.Len(dns.SectionAnswer))
	}

	// 2. POST /dns-query with DNSSEC DO=1 over HTTPS.
	qSec := packDNSQuery(t, "www.example.com.", dns.TypeA, true)
	reqPost := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(qSec))
	reqPost.RemoteAddr = "198.51.100.21:54322"
	reqPost.TLS = &tls.ConnectionState{}
	reqPost.Header.Set("Content-Type", "application/dns-message; charset=binary")
	wPost := httptest.NewRecorder()
	x.ServeHTTP(wPost, reqPost)

	if wPost.Code != http.StatusOK {
		t.Fatalf("POST /dns-query DNSSEC: status=%d body=%q", wPost.Code, wPost.Body.String())
	}
	var secMsg dns.Message
	if err := secMsg.Unpack(wPost.Body.Bytes()); err != nil {
		t.Fatalf("unpack POST DoH DNSSEC reply: %v", err)
	}
	hasRRSIG := false
	for rec := range secMsg.Records(dns.SectionAnswer) {
		if rec.Type == dns.TypeRRSIG {
			hasRRSIG = true
		}
	}
	if !hasRRSIG {
		t.Error("expected RRSIG in DNSSEC DoH response")
	}

	// 3. Unhosted zone -> 200 OK with DNS REFUSED and Cache-Control: no-cache.
	qRef := packDNSQuery(t, "www.unhosted.invalid.", dns.TypeA, false)
	reqRef := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(qRef))
	reqRef.RemoteAddr = "198.51.100.22:54323"
	reqRef.TLS = &tls.ConnectionState{}
	reqRef.Header.Set("Content-Type", "application/dns-message")
	wRef := httptest.NewRecorder()
	x.ServeHTTP(wRef, reqRef)

	if wRef.Code != http.StatusOK {
		t.Fatalf("REFUSED DoH: status=%d", wRef.Code)
	}
	if cc := wRef.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("REFUSED Cache-Control = %q, want no-cache", cc)
	}
	var refMsg dns.Message
	if err := refMsg.Unpack(wRef.Body.Bytes()); err != nil {
		t.Fatalf("unpack REFUSED reply: %v", err)
	}
	if refMsg.Header.RCode != dns.RCodeRefused {
		t.Errorf("RCode = %v, want REFUSED", refMsg.Header.RCode)
	}

	// 4. NXDOMAIN gets Cache-Control from SOA TTL.
	qNX := packDNSQuery(t, "missing.example.com.", dns.TypeA, false)
	reqNX := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(qNX))
	reqNX.RemoteAddr = "198.51.100.23:54324"
	reqNX.TLS = &tls.ConnectionState{}
	reqNX.Header.Set("Content-Type", "application/dns-message")
	wNX := httptest.NewRecorder()
	x.ServeHTTP(wNX, reqNX)
	if wNX.Code != http.StatusOK {
		t.Fatalf("NXDOMAIN DoH: status=%d", wNX.Code)
	}
	if cc := wNX.Header().Get("Cache-Control"); cc != "max-age=300" {
		t.Errorf("NXDOMAIN Cache-Control = %q, want max-age=300", cc)
	}

	// 5. DoH must NOT record API access_log entries nor increment API HTTP answer counters.
	x.FlushAccess(t.Context())
	if len(x.Answers()) != 0 {
		t.Errorf("DoH incremented API Answers counters: %v", x.Answers())
	}
	page := must[store.AccessPage](t)(x.store.ListAccess(t.Context(), store.AccessFilter{Limit: 10}))
	if len(page.Items) != 0 {
		t.Errorf("DoH wrote %d entries to access_log, want 0", len(page.Items))
	}
}

func TestDoHTransportSecurityAndViewIPPropagation(t *testing.T) {
	t.Parallel()
	x := newTester(t) // TrustedProxies: 10.0.0.0/8
	x.addZone("example.com")
	x.put("example.com", "app", "A", "203.0.113.1")
	x.addView("example.com", "corp", 10, []string{"192.0.2.0/24"}, nil)
	must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{
		Key: store.RRsetViewKey(mustName("example.com"), "corp", mustName("app.example.com."), dns.TypeA),
		Value: store.Value{RRset: func() *dns.RRset {
			s := must[dns.RRset](t)(dns.ParseRRset(mustName("app.example.com."), dns.TypeA, 60, []string{"192.0.2.77"}, mustName("example.com")))
			return &s
		}()},
	})))

	// View-aware DoHResponder using store.ZoneViews + ViewRule.Match to prove real client IP reaches views.
	rec := &recordingDoH{
		fn: func(_ context.Context, source netip.Addr, _ uint16, query []byte) ([]byte, bool, bool) {
			var m dns.Message
			if err := m.Unpack(query); err != nil || !m.HasQuestion {
				return nil, false, false
			}
			def, views := x.store.ZoneViews(mustName("example.com"))
			chosen := def
			for i := range views {
				if views[i].Match(source, "") {
					chosen = views[i].Zone
					break
				}
			}
			var b dns.Builder
			b.Reset(make([]byte, 512), dns.Header{ID: m.Header.ID, Response: true, Authoritative: true, RecursionDesired: m.Header.RecursionDesired})
			_ = b.AddQuestion(m.Question)
			res := chosen.Lookup(m.Question.Name, m.Question.Type)
			for rr := range res.Set.Records() {
				_ = b.AddRecord(dns.SectionAnswer, rr)
			}
			out, err := b.Finish()
			if err != nil {
				return nil, false, false
			}
			return out, false, true
		},
	}
	x.DoH = rec
	q := packDNSQuery(t, "app.example.com.", dns.TypeA, false)

	// 1. Plain HTTP from remote non-loopback IP -> 403 Forbidden with Connection: close.
	reqPlain := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/dns-query", bytes.NewReader(q))
	reqPlain.RemoteAddr = "198.51.100.5:40000"
	reqPlain.Header.Set("Content-Type", "application/dns-message")
	wPlain := httptest.NewRecorder()
	x.ServeHTTP(wPlain, reqPlain)
	if wPlain.Code != http.StatusForbidden || wPlain.Header().Get("Connection") != "close" {
		t.Fatalf("plain remote HTTP: got %d Connection=%q, want 403 close", wPlain.Code, wPlain.Header().Get("Connection"))
	}

	// 2. Plain HTTP from remote IP with forged X-Forwarded-Proto/For -> 403 Forbidden.
	reqForged := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/dns-query", bytes.NewReader(q))
	reqForged.RemoteAddr = "198.51.100.5:40001"
	reqForged.Header.Set("Content-Type", "application/dns-message")
	reqForged.Header.Set("X-Forwarded-Proto", "https")
	reqForged.Header.Set("X-Forwarded-For", "127.0.0.1")
	wForged := httptest.NewRecorder()
	x.ServeHTTP(wForged, reqForged)
	if wForged.Code != http.StatusForbidden {
		t.Fatalf("forged plain HTTP: got %d, want 403", wForged.Code)
	}

	// 3. Plain HTTP from loopback without forwarding headers -> 200 OK.
	reqLoop := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1/dns-query", bytes.NewReader(q))
	reqLoop.RemoteAddr = "127.0.0.1:41234"
	reqLoop.Header.Set("Content-Type", "application/dns-message")
	wLoop := httptest.NewRecorder()
	x.ServeHTTP(wLoop, reqLoop)
	if wLoop.Code != http.StatusOK {
		t.Fatalf("loopback HTTP: got %d, want 200", wLoop.Code)
	}
	if rec.lastIP != netip.MustParseAddr("127.0.0.1") || rec.lastPt != 41234 {
		t.Errorf("loopback source = %v:%d, want 127.0.0.1:41234", rec.lastIP, rec.lastPt)
	}

	// 4. Plain HTTP from loopback WITH untrusted forwarding header -> 403 Forbidden.
	reqLoopFwd := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1/dns-query", bytes.NewReader(q))
	reqLoopFwd.RemoteAddr = "127.0.0.1:41235"
	reqLoopFwd.Header.Set("Content-Type", "application/dns-message")
	reqLoopFwd.Header.Set("X-Forwarded-For", "192.0.2.50")
	wLoopFwd := httptest.NewRecorder()
	x.ServeHTTP(wLoopFwd, reqLoopFwd)
	if wLoopFwd.Code != http.StatusForbidden {
		t.Fatalf("loopback HTTP with untrusted X-Forwarded-For: got %d, want 403", wLoopFwd.Code)
	}

	// 5. Direct HTTPS with forged X-Forwarded-For from untrusted peer: ignores forged IP, uses RemoteAddr (default view).
	reqDirectTLS := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqDirectTLS.RemoteAddr = "198.51.100.99:45000"
	reqDirectTLS.TLS = &tls.ConnectionState{}
	reqDirectTLS.Header.Set("Content-Type", "application/dns-message")
	reqDirectTLS.Header.Set("X-Forwarded-For", "192.0.2.50") // tries to spoof corp view!
	wDirectTLS := httptest.NewRecorder()
	x.ServeHTTP(wDirectTLS, reqDirectTLS)
	if wDirectTLS.Code != http.StatusOK {
		t.Fatalf("direct HTTPS: got %d, want 200", wDirectTLS.Code)
	}
	if rec.lastIP != netip.MustParseAddr("198.51.100.99") || rec.lastPt != 45000 {
		t.Errorf("direct HTTPS source = %v:%d, want 198.51.100.99:45000", rec.lastIP, rec.lastPt)
	}
	var directMsg dns.Message
	if err := directMsg.Unpack(wDirectTLS.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
	for rr := range directMsg.Records(dns.SectionAnswer) {
		if got := string(dns.AppendData(nil, rr.Type, rr.Data)); got != "203.0.113.1" {
			t.Errorf("forged X-Forwarded-For got %q, want default 203.0.113.1", got)
		}
	}

	// 6. Behind trusted proxy (10.0.0.1) with X-Forwarded-Proto: http -> 403 Forbidden.
	reqProxyHTTP := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/dns-query", bytes.NewReader(q))
	reqProxyHTTP.RemoteAddr = "10.0.0.1:50000"
	reqProxyHTTP.Header.Set("Content-Type", "application/dns-message")
	reqProxyHTTP.Header.Set("X-Forwarded-Proto", "http")
	reqProxyHTTP.Header.Set("X-Forwarded-For", "192.0.2.50")
	wProxyHTTP := httptest.NewRecorder()
	x.ServeHTTP(wProxyHTTP, reqProxyHTTP)
	if wProxyHTTP.Code != http.StatusForbidden {
		t.Fatalf("trusted proxy HTTP: got %d, want 403", wProxyHTTP.Code)
	}

	// 7. Behind trusted proxy (10.0.0.1) with X-Forwarded-Proto: https and client IP in corp view -> 200 OK with corp view answer!
	reqProxyHTTPS := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://ns1.example.net/dns-query", bytes.NewReader(q))
	reqProxyHTTPS.RemoteAddr = "10.0.0.1:50001"
	reqProxyHTTPS.Header.Set("Content-Type", "application/dns-message")
	reqProxyHTTPS.Header.Set("X-Forwarded-Proto", "https")
	reqProxyHTTPS.Header.Set("X-Forwarded-For", "198.51.100.1, 192.0.2.50")
	wProxyHTTPS := httptest.NewRecorder()
	x.ServeHTTP(wProxyHTTPS, reqProxyHTTPS)
	if wProxyHTTPS.Code != http.StatusOK {
		t.Fatalf("trusted proxy HTTPS: got %d, want 200", wProxyHTTPS.Code)
	}
	if rec.lastIP != netip.MustParseAddr("192.0.2.50") || rec.lastPt != 0 {
		t.Errorf("trusted proxy source = %v:%d, want 192.0.2.50:0", rec.lastIP, rec.lastPt)
	}
	if cc := wProxyHTTPS.Header().Get("Cache-Control"); cc != "max-age=60" {
		t.Errorf("corp view Cache-Control = %q, want max-age=60", cc)
	}
	var corpMsg dns.Message
	if err := corpMsg.Unpack(wProxyHTTPS.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
	for rr := range corpMsg.Records(dns.SectionAnswer) {
		if got := string(dns.AppendData(nil, rr.Type, rr.Data)); got != "192.0.2.77" {
			t.Errorf("corp view answer = %q, want 192.0.2.77", got)
		}
	}
}

func TestDoHValidationAndErrorStatuses(t *testing.T) {
	t.Parallel()
	x := newTester(t)

	// When DoH is nil, ServeDoH returns 404 and ServeHTTP routes normally to 404 route_not_found.
	wOff := httptest.NewRecorder()
	rOff := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query", http.NoBody)
	rOff.TLS = &tls.ConnectionState{}
	x.ServeDoH(wOff, rOff)
	if wOff.Code != http.StatusNotFound {
		t.Fatalf("ServeDoH with nil DoH: got %d, want 404", wOff.Code)
	}

	mode := "ok"
	var customReply []byte
	x.DoH = &recordingDoH{
		fn: func(ctx context.Context, _ netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
			switch mode {
			case "limited":
				return nil, true, false
			case "malformed":
				return nil, false, false
			case "custom":
				return customReply, false, true
			default:
				if ctx.Err() != nil {
					return nil, false, false
				}
				return packDNSQuery(t, "ok.example.com.", dns.TypeA, false), false, true
			}
		},
	}

	send := func(req *http.Request) *httptest.ResponseRecorder {
		req.RemoteAddr = "198.51.100.10:12345"
		req.TLS = &tls.ConnectionState{}
		w := httptest.NewRecorder()
		x.ServeHTTP(w, req)
		return w
	}

	// Unsupported methods -> 405 with Allow: GET, POST and Connection: close.
	for _, method := range []string{http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead, http.MethodOptions} {
		req := httptest.NewRequestWithContext(t.Context(), method, "https://ns1.example.net/dns-query", http.NoBody)
		w := send(req)
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, POST" || w.Header().Get("Connection") != "close" {
			t.Errorf("%s /dns-query: status=%d Allow=%q Connection=%q, want 405 GET, POST close", method, w.Code, w.Header().Get("Allow"), w.Header().Get("Connection"))
		}
	}

	// Accept header negotiation -> 406 (with Connection: close) when incompatible or invalid q, 200 when compatible.
	q := packDNSQuery(t, "www.example.com.", dns.TypeA, false)
	enc := base64.RawURLEncoding.EncodeToString(q)
	for _, badAccept := range []string{
		"application/json",
		"text/html",
		"application/dns-message;q=0",
		"application/dns-message;q=0.0, */*;q=0",
		"application/dns-message; q=NaN",
		"application/dns-message; q=Inf",
		"application/dns-message; q=-Inf",
		"application/dns-message; q=2",
		"application/dns-message; q=-0.5",
		"invalid/type/extra",
		"",
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, http.NoBody)
		req.Header.Set("Accept", badAccept)
		if w := send(req); w.Code != http.StatusNotAcceptable || w.Header().Get("Connection") != "close" {
			t.Errorf("Accept %q: got %d Connection=%q, want 406 close", badAccept, w.Code, w.Header().Get("Connection"))
		}
	}
	for _, goodAccept := range []string{"*/*", "application/*", "text/html, application/dns-message;q=0.8", "application/dns-message;q=1", "application/dns-message"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, http.NoBody)
		req.Header.Set("Accept", goodAccept)
		if w := send(req); w.Code != http.StatusOK {
			t.Errorf("Accept %q: got %d, want 200", goodAccept, w.Code)
		}
	}

	// GET parameter validation -> 400 / 413.
	padded := base64.URLEncoding.EncodeToString([]byte("1234567890123")) // has "=" padding
	for _, rawQuery := range []string{
		"",
		"dns=",
		"other=1",
		"dns=" + enc + "&dns=" + enc,
		"dns=%zz",
		"dns=" + padded,
		"dns=not+valid/base64",
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?"+rawQuery, http.NoBody)
		if w := send(req); w.Code != http.StatusBadRequest {
			t.Errorf("GET ?%s: got %d, want 400", rawQuery, w.Code)
		}
	}
	// GET with body (known Content-Length or chunked ContentLength=-1) -> 400 with Connection: close.
	reqGetBody := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, bytes.NewReader([]byte("x")))
	if w := send(reqGetBody); w.Code != http.StatusBadRequest || w.Header().Get("Connection") != "close" {
		t.Errorf("GET with body: got %d Connection=%q, want 400 close", w.Code, w.Header().Get("Connection"))
	}
	reqGetChunkedBody := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, io.NopCloser(bytes.NewReader([]byte("x"))))
	reqGetChunkedBody.ContentLength = -1
	if w := send(reqGetChunkedBody); w.Code != http.StatusBadRequest || w.Header().Get("Connection") != "close" {
		t.Errorf("GET with chunked body: got %d Connection=%q, want 400 close", w.Code, w.Header().Get("Connection"))
	}
	reqGetChunkedErr := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, io.NopCloser(errReader{}))
	reqGetChunkedErr.ContentLength = -1
	if w := send(reqGetChunkedErr); w.Code != http.StatusBadRequest || w.Header().Get("Connection") != "close" {
		t.Errorf("GET with chunked read error: got %d Connection=%q, want 400 close", w.Code, w.Header().Get("Connection"))
	}
	reqGetChunkedEmpty := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, io.NopCloser(bytes.NewReader(nil)))
	reqGetChunkedEmpty.ContentLength = -1
	if w := send(reqGetChunkedEmpty); w.Code != http.StatusOK {
		t.Errorf("GET with empty chunked body: got %d, want 200", w.Code)
	}
	// GET with invalid query parameter (no body) preserves keep-alive (no Connection: close).
	reqGetBadParam := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns=not+valid/base64", http.NoBody)
	if w := send(reqGetBadParam); w.Code != http.StatusBadRequest || w.Header().Get("Connection") == "close" {
		t.Errorf("GET invalid param: got %d Connection=%q, want 400 without close", w.Code, w.Header().Get("Connection"))
	}
	// GET exceeding MaxMessageLen -> 413 with Connection: close.
	tooBig := base64.RawURLEncoding.EncodeToString(make([]byte, dns.MaxMessageLen+1))
	reqGetBig := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+tooBig, http.NoBody)
	if w := send(reqGetBig); w.Code != http.StatusRequestEntityTooLarge || w.Header().Get("Connection") != "close" {
		t.Errorf("GET oversized: got %d Connection=%q, want 413 close", w.Code, w.Header().Get("Connection"))
	}

	// POST Content-Type / Content-Encoding validation -> 415 with Connection: close.
	for _, ct := range []string{"", "application/json", "text/plain", "application/dns-message; broken"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		if w := send(req); w.Code != http.StatusUnsupportedMediaType || w.Header().Get("Connection") != "close" {
			t.Errorf("POST Content-Type %q: got %d Connection=%q, want 415 close", ct, w.Code, w.Header().Get("Connection"))
		}
	}
	reqEnc := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqEnc.Header.Set("Content-Type", "application/dns-message")
	reqEnc.Header.Set("Content-Encoding", "gzip")
	if w := send(reqEnc); w.Code != http.StatusUnsupportedMediaType || w.Header().Get("Connection") != "close" {
		t.Errorf("POST Content-Encoding gzip: got %d Connection=%q, want 415 close", w.Code, w.Header().Get("Connection"))
	}

	// POST empty body -> 400; read error -> 400.
	reqEmpty := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", http.NoBody)
	reqEmpty.Header.Set("Content-Type", "application/dns-message")
	if w := send(reqEmpty); w.Code != http.StatusBadRequest {
		t.Errorf("POST empty: got %d, want 400", w.Code)
	}
	reqReadErr := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", io.NopCloser(errReader{}))
	reqReadErr.Header.Set("Content-Type", "application/dns-message")
	reqReadErr.ContentLength = -1
	if w := send(reqReadErr); w.Code != http.StatusBadRequest {
		t.Errorf("POST read error: got %d, want 400", w.Code)
	}

	// POST oversized body (known Content-Length and chunked ContentLength=-1) -> 413 with Connection: close.
	bigBody := make([]byte, dns.MaxMessageLen+1)
	reqBig := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(bigBody))
	reqBig.Header.Set("Content-Type", "application/dns-message")
	if w := send(reqBig); w.Code != http.StatusRequestEntityTooLarge || w.Header().Get("Connection") != "close" {
		t.Errorf("POST big known len: got %d Connection=%q, want 413 close", w.Code, w.Header().Get("Connection"))
	}
	reqBigChunked := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(bigBody))
	reqBigChunked.Header.Set("Content-Type", "application/dns-message")
	reqBigChunked.ContentLength = -1
	if w := send(reqBigChunked); w.Code != http.StatusRequestEntityTooLarge || w.Header().Get("Connection") != "close" {
		t.Errorf("POST big chunked: got %d Connection=%q, want 413 close", w.Code, w.Header().Get("Connection"))
	}

	// Rate limited -> 429 with Retry-After.
	mode = "limited"
	reqLim := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqLim.Header.Set("Content-Type", "application/dns-message")
	if w := send(reqLim); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" {
		t.Errorf("rate limited: status=%d Retry-After=%q, want 429 1", w.Code, w.Header().Get("Retry-After"))
	}

	// Malformed DNS query (!ok) -> 400.
	mode = "malformed"
	reqMal := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader([]byte{1, 2, 3}))
	reqMal.Header.Set("Content-Type", "application/dns-message")
	if w := send(reqMal); w.Code != http.StatusBadRequest {
		t.Errorf("malformed DNS: got %d, want 400", w.Code)
	}

	// Canceled context -> 503 with Retry-After: 1 and Connection: close.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	reqCancel := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqCancel.Header.Set("Content-Type", "application/dns-message")
	if w := send(reqCancel); w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" || w.Header().Get("Connection") != "close" {
		t.Errorf("canceled ctx: got %d Retry-After=%q Connection=%q, want 503 1 close", w.Code, w.Header().Get("Retry-After"), w.Header().Get("Connection"))
	}

	// Cache-Control edge cases: unparseable wire reply -> no-cache; TTL 0 -> no-cache; invalid RemoteAddr -> port 0.
	mode = "custom"
	customReply = []byte{0xff}
	reqUnpack := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqUnpack.Header.Set("Content-Type", "application/dns-message")
	reqUnpack.RemoteAddr = "not-an-addr"
	reqUnpack.TLS = &tls.ConnectionState{}
	wUnpack := httptest.NewRecorder()
	x.ServeHTTP(wUnpack, reqUnpack)
	if wUnpack.Code != http.StatusOK || wUnpack.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("unparseable reply: status=%d cc=%q, want 200 no-cache", wUnpack.Code, wUnpack.Header().Get("Cache-Control"))
	}

	// Zero TTL reply -> Cache-Control: no-cache.
	var bZero dns.Builder
	bZero.Reset(make([]byte, 256), dns.Header{ID: 1, Response: true, Authoritative: true})
	_ = bZero.AddQuestion(dns.Question{Name: mustName("zero.example.com."), Type: dns.TypeA, Class: dns.ClassIN})
	_ = bZero.AddRecord(dns.SectionAnswer, dns.Record{Name: mustName("zero.example.com."), Type: dns.TypeA, Class: dns.ClassIN, TTL: 0, Data: []byte{192, 0, 2, 1}})
	customReply = must[[]byte](t)(bZero.Finish())
	reqZero := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqZero.Header.Set("Content-Type", "application/dns-message")
	if w := send(reqZero); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("zero TTL reply: status=%d cc=%q, want 200 no-cache", w.Code, w.Header().Get("Cache-Control"))
	}

	// Exclusivity: non-exact /dns-query paths are not served as DoH.
	for _, p := range []string{"/dns-query/", "//dns-query", "/dns-query/extra", "/%64ns-query"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net"+p+"?dns="+enc, http.NoBody)
		if w := send(req); w.Code != http.StatusNotFound {
			t.Errorf("GET %s: got %d, want 404", p, w.Code)
		}
		if ct := send(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net"+p, http.NoBody)).Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
			t.Errorf("GET %s Content-Type = %q, want problem+json", p, ct)
		}
	}
}

func TestDoHDocCurlExampleIsValidDNSQuery(t *testing.T) {
	t.Parallel()
	const wantExample = "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"

	// When docs/dot-doh.md is present in the checkout, verify the documented curl example matches verbatim.
	dnsParam := wantExample
	if doc, err := os.ReadFile("../../docs/dot-doh.md"); err == nil {
		const marker = "https://ns1.example.net/dns-query?dns="
		idx := strings.Index(string(doc), marker)
		if idx < 0 {
			t.Fatalf("docs/dot-doh.md missing %q example", marker)
		}
		rest := string(doc)[idx+len(marker):]
		end := strings.IndexAny(rest, "'\" \t\r\n")
		if end <= 0 {
			t.Fatalf("docs/dot-doh.md malformed dns query parameter after %q", marker)
		}
		dnsParam = rest[:end]
		if dnsParam != wantExample {
			t.Fatalf("docs/dot-doh.md dns example = %q, want %q", dnsParam, wantExample)
		}
	}

	x := newTester(t)
	x.addZone("example.com")
	x.put("example.com", "www", "A", "192.0.2.55")
	x.DoH = server.NewResponderWithOptions(server.ResponderOptions{
		Source: x.store.Store,
	})

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+dnsParam, http.NoBody)
	req.RemoteAddr = "198.51.100.30:55555"
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Accept", "application/dns-message")
	w := httptest.NewRecorder()
	x.ServeDoH(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("GET /dns-query with docs/dot-doh.md example: status=%d body=%q", w.Code, w.Body.String())
	}
	var msg dns.Message
	if err := msg.Unpack(w.Body.Bytes()); err != nil {
		t.Fatalf("unpack reply: %v", err)
	}
	if msg.Header.RCode != dns.RCodeNoError {
		t.Fatalf("RCode = %v, want NOERROR (never FORMERR)", msg.Header.RCode)
	}
	if !msg.HasQuestion || msg.Question.Name != mustName("www.example.com.") || msg.Question.Type != dns.TypeA {
		t.Fatalf("question = %+v, want www.example.com. A", msg.Question)
	}
	if msg.Len(dns.SectionAnswer) != 1 {
		t.Fatalf("answers = %d, want 1", msg.Len(dns.SectionAnswer))
	}
	for rr := range msg.Records(dns.SectionAnswer) {
		if got := string(dns.AppendData(nil, rr.Type, rr.Data)); got != "192.0.2.55" {
			t.Fatalf("answer = %q, want 192.0.2.55", got)
		}
	}
}

type trackingDoHBody struct {
	data       []byte
	readCalled atomic.Bool
}

func (b *trackingDoHBody) Read(p []byte) (int, error) {
	b.readCalled.Store(true)
	n := copy(p, b.data)
	b.data = b.data[n:]
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

func (b *trackingDoHBody) Close() error { return nil }

func TestDoHPerSourceConcurrencyLimit(t *testing.T) {
	t.Parallel()
	x := newTester(t)

	q := packDNSQuery(t, "www.example.com.", dns.TypeA, false)
	entered := make(chan struct{}, 16)
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })

	blockAddrs := map[netip.Addr]bool{
		netip.MustParseAddr("198.51.100.10"):    true,
		netip.MustParseAddr("2001:db8:1:2::1"):  true,
		netip.MustParseAddr("2001:db8:1:2::2"):  true,
		netip.MustParseAddr("2001:db8:1:2::ff"): true,
	}
	x.DoH = &recordingDoH{
		fn: func(_ context.Context, source netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
			if blockAddrs[source] {
				entered <- struct{}{}
				<-release
			}
			return q, false, true
		},
	}

	// 1. Single IPv4 saturates its 8 per-source slots; 9th from the same IPv4 (and IPv4-mapped IPv6)
	// returns 503 + Retry-After: 1 + Connection: close, while a distinct IPv4 succeeds with 200 OK.
	var wg sync.WaitGroup
	ipv4Statuses := make([]int, 8)
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
			req.RemoteAddr = "198.51.100.10:40000"
			req.TLS = &tls.ConnectionState{}
			req.Header.Set("Content-Type", dohMediaType)
			w := httptest.NewRecorder()
			x.ServeHTTP(w, req)
			ipv4Statuses[idx] = w.Code
		}(i)
	}
	for range 8 {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for 8 concurrent IPv4 DoH requests")
		}
	}

	body9 := &trackingDoHBody{data: bytes.Clone(q)}
	req9 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", body9)
	req9.RemoteAddr = "198.51.100.10:40009"
	req9.TLS = &tls.ConnectionState{}
	req9.Header.Set("Content-Type", dohMediaType)
	w9 := httptest.NewRecorder()
	x.ServeHTTP(w9, req9)
	if w9.Code != http.StatusServiceUnavailable || w9.Header().Get("Retry-After") != "1" || w9.Header().Get("Connection") != "close" {
		t.Fatalf("9th IPv4 DoH: status=%d Retry-After=%q Connection=%q, want 503 1 close",
			w9.Code, w9.Header().Get("Retry-After"), w9.Header().Get("Connection"))
	}
	if body9.readCalled.Load() {
		t.Fatal("9th IPv4 DoH read request body despite per-source saturation")
	}

	// IPv4-mapped IPv6 for the same IPv4 shares the /32 bucket and also gets 503.
	reqMapped := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqMapped.RemoteAddr = "[::ffff:198.51.100.10]:40010"
	reqMapped.TLS = &tls.ConnectionState{}
	reqMapped.Header.Set("Content-Type", dohMediaType)
	wMapped := httptest.NewRecorder()
	x.ServeHTTP(wMapped, reqMapped)
	if wMapped.Code != http.StatusServiceUnavailable || wMapped.Header().Get("Retry-After") != "1" || wMapped.Header().Get("Connection") != "close" {
		t.Fatalf("IPv4-mapped IPv6 DoH: status=%d Retry-After=%q Connection=%q, want 503 1 close",
			wMapped.Code, wMapped.Header().Get("Retry-After"), wMapped.Header().Get("Connection"))
	}

	// Distinct IPv4 must still be served with 200 OK (no global starvation).
	reqOther := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqOther.RemoteAddr = "198.51.100.11:40011"
	reqOther.TLS = &tls.ConnectionState{}
	reqOther.Header.Set("Content-Type", dohMediaType)
	wOther := httptest.NewRecorder()
	x.ServeHTTP(wOther, reqOther)
	if wOther.Code != http.StatusOK {
		t.Fatalf("distinct IPv4 DoH while another IP saturated: status=%d body=%q, want 200", wOther.Code, wOther.Body.String())
	}

	// 2. Two IPv6 addresses in the same /56 share the 8-slot limit (4 + 4 = 8);
	// a 9th from a third address in the same /56 gets 503, while another /56 succeeds with 200 OK.
	ipv6Statuses := make([]int, 8)
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
			if idx < 4 {
				req.RemoteAddr = "[2001:db8:1:2::1]:41000"
			} else {
				req.RemoteAddr = "[2001:db8:1:2::2]:41001"
			}
			req.TLS = &tls.ConnectionState{}
			req.Header.Set("Content-Type", dohMediaType)
			w := httptest.NewRecorder()
			x.ServeHTTP(w, req)
			ipv6Statuses[idx] = w.Code
		}(i)
	}
	for range 8 {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for 8 concurrent IPv6 /56 DoH requests")
		}
	}

	reqV6Over := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqV6Over.RemoteAddr = "[2001:db8:1:2::ff]:41002"
	reqV6Over.TLS = &tls.ConnectionState{}
	reqV6Over.Header.Set("Content-Type", dohMediaType)
	wV6Over := httptest.NewRecorder()
	x.ServeHTTP(wV6Over, reqV6Over)
	if wV6Over.Code != http.StatusServiceUnavailable || wV6Over.Header().Get("Retry-After") != "1" || wV6Over.Header().Get("Connection") != "close" {
		t.Fatalf("9th IPv6 /56 DoH: status=%d Retry-After=%q Connection=%q, want 503 1 close",
			wV6Over.Code, wV6Over.Header().Get("Retry-After"), wV6Over.Header().Get("Connection"))
	}

	reqV6Other := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqV6Other.RemoteAddr = "[2001:db8:1:102::1]:41003"
	reqV6Other.TLS = &tls.ConnectionState{}
	reqV6Other.Header.Set("Content-Type", dohMediaType)
	wV6Other := httptest.NewRecorder()
	x.ServeHTTP(wV6Other, reqV6Other)
	if wV6Other.Code != http.StatusOK {
		t.Fatalf("distinct IPv6 /56 DoH: status=%d body=%q, want 200", wV6Other.Code, wV6Other.Body.String())
	}

	releaseOnce.Do(func() { close(release) })
	wg.Wait()
	for i, code := range ipv4Statuses {
		if code != http.StatusOK {
			t.Errorf("in-flight IPv4 DoH[%d] = %d, want 200", i, code)
		}
	}
	for i, code := range ipv6Statuses {
		if code != http.StatusOK {
			t.Errorf("in-flight IPv6 DoH[%d] = %d, want 200", i, code)
		}
	}

	// Verify dohGate map has no leaked entries once all requests finish.
	x.dohGate.mu.Lock()
	total, entries := x.dohGate.total, len(x.dohGate.perSource)
	x.dohGate.mu.Unlock()
	if total != 0 || entries != 0 {
		t.Fatalf("dohGate after release: total=%d perSource=%d, want 0 0", total, entries)
	}
}

func TestDoHConcurrencyLimit(t *testing.T) {
	t.Parallel()
	x := newTester(t)

	q := packDNSQuery(t, "www.example.com.", dns.TypeA, false)
	entered := make(chan struct{}, 64)
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })

	rec := &recordingDoH{
		fn: func(_ context.Context, _ netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
			entered <- struct{}{}
			<-release
			return q, false, true
		},
	}
	x.DoH = rec

	// Saturate all 64 global concurrent DoH slots across 8 distinct IPv4 sources (8 each = 64).
	var wg sync.WaitGroup
	statuses := make([]int, 64)
	for i := range 64 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
			req.RemoteAddr = fmt.Sprintf("198.51.100.%d:%d", 10+idx/8, 40000+idx)
			req.TLS = &tls.ConnectionState{}
			req.Header.Set("Content-Type", dohMediaType)
			w := httptest.NewRecorder()
			x.ServeHTTP(w, req)
			statuses[idx] = w.Code
		}(i)
	}
	for range 64 {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for 64 concurrent DoH requests to enter RespondDoH")
		}
	}

	// 65th POST request from a brand-new IP must immediately return 503 with Retry-After: 1 and Connection: close without reading the body.
	body65 := &trackingDoHBody{data: bytes.Clone(q)}
	req65 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", body65)
	req65.RemoteAddr = "198.51.100.200:40001"
	req65.TLS = &tls.ConnectionState{}
	req65.Header.Set("Content-Type", dohMediaType)
	w65 := httptest.NewRecorder()
	start := time.Now()
	x.ServeHTTP(w65, req65)
	if took := time.Since(start); took > time.Second {
		t.Fatalf("65th DoH request blocked under saturation (%s)", took)
	}
	if w65.Code != http.StatusServiceUnavailable || w65.Header().Get("Retry-After") != "1" || w65.Header().Get("Connection") != "close" {
		t.Fatalf("65th POST DoH: status=%d Retry-After=%q Connection=%q, want 503 1 close",
			w65.Code, w65.Header().Get("Retry-After"), w65.Header().Get("Connection"))
	}
	if body65.readCalled.Load() {
		t.Fatal("65th POST DoH read request body despite concurrency saturation")
	}

	// 65th GET request from a brand-new IP must also immediately return 503 with Retry-After: 1 and Connection: close.
	enc := base64.RawURLEncoding.EncodeToString(q)
	reqGet65 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, http.NoBody)
	reqGet65.RemoteAddr = "198.51.100.201:40002"
	reqGet65.TLS = &tls.ConnectionState{}
	wGet65 := httptest.NewRecorder()
	x.ServeHTTP(wGet65, reqGet65)
	if wGet65.Code != http.StatusServiceUnavailable || wGet65.Header().Get("Retry-After") != "1" || wGet65.Header().Get("Connection") != "close" {
		t.Fatalf("65th GET DoH: status=%d Retry-After=%q Connection=%q, want 503 1 close",
			wGet65.Code, wGet65.Header().Get("Retry-After"), wGet65.Header().Get("Connection"))
	}

	rec.mu.Lock()
	callsWhileSaturated := rec.calls
	rec.mu.Unlock()
	if callsWhileSaturated != 64 {
		t.Fatalf("RespondDoH calls while saturated = %d, want 64", callsWhileSaturated)
	}

	// Release the 64 in-flight requests and verify all complete with 200.
	releaseOnce.Do(func() { close(release) })
	wg.Wait()
	for i, code := range statuses {
		if code != http.StatusOK {
			t.Errorf("in-flight DoH[%d] status = %d, want 200", i, code)
		}
	}

	// Verify dohGate released cleanly with zero leaked keys.
	x.dohGate.mu.Lock()
	total, entries := x.dohGate.total, len(x.dohGate.perSource)
	x.dohGate.mu.Unlock()
	if total != 0 || entries != 0 {
		t.Fatalf("dohGate after release: total=%d perSource=%d, want 0 0", total, entries)
	}

	// After slots are freed, subsequent requests succeed with 200.
	rec.fn = func(_ context.Context, _ netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
		return q, false, true
	}
	reqAfter := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqAfter.RemoteAddr = "198.51.100.202:40003"
	reqAfter.TLS = &tls.ConnectionState{}
	reqAfter.Header.Set("Content-Type", dohMediaType)
	wAfter := httptest.NewRecorder()
	x.ServeHTTP(wAfter, reqAfter)
	if wAfter.Code != http.StatusOK {
		t.Fatalf("DoH after release: status=%d body=%q, want 200", wAfter.Code, wAfter.Body.String())
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (d *deadlineRecorder) SetReadDeadline(t time.Time) error {
	d.deadlines = append(d.deadlines, t)
	return nil
}

func TestDoHBodyReadDeadlineAndKeepAliveReset(t *testing.T) {
	t.Parallel()
	x := newTester(t)
	q := packDNSQuery(t, "www.example.com.", dns.TypeA, false)
	x.DoH = &recordingDoH{
		fn: func(_ context.Context, _ netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
			return q, false, true
		},
	}

	// 1. Successful POST sets a short read deadline before reading body, then clears it to zero for keep-alive.
	wOK := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	before := time.Now()
	reqOK := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqOK.RemoteAddr = "198.51.100.40:50000"
	reqOK.TLS = &tls.ConnectionState{}
	reqOK.Header.Set("Content-Type", dohMediaType)
	x.ServeHTTP(wOK, reqOK)
	after := time.Now()
	if wOK.Code != http.StatusOK {
		t.Fatalf("POST DoH: status=%d, want 200", wOK.Code)
	}
	if len(wOK.deadlines) != 2 {
		t.Fatalf("POST DoH read deadlines = %v, want 2 calls (set + reset)", wOK.deadlines)
	}
	if wOK.deadlines[0].Before(before) || wOK.deadlines[0].After(after.Add(dohRequestTime+time.Second)) {
		t.Errorf("initial read deadline = %v, want within [%v, %v]", wOK.deadlines[0], before, after.Add(dohRequestTime))
	}
	if !wOK.deadlines[1].IsZero() {
		t.Errorf("post-read deadline = %v, want zero time to preserve HTTP/1.1 keep-alive", wOK.deadlines[1])
	}

	// 2. Non-closing 400 (empty POST body) resets read deadline to zero for keep-alive.
	wEmpty := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	reqEmpty := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", http.NoBody)
	reqEmpty.RemoteAddr = "198.51.100.40:50001"
	reqEmpty.TLS = &tls.ConnectionState{}
	reqEmpty.Header.Set("Content-Type", dohMediaType)
	x.ServeHTTP(wEmpty, reqEmpty)
	if wEmpty.Code != http.StatusBadRequest || wEmpty.Header().Get("Connection") == "close" {
		t.Fatalf("POST empty: status=%d Connection=%q, want 400 without close", wEmpty.Code, wEmpty.Header().Get("Connection"))
	}
	if len(wEmpty.deadlines) != 2 || !wEmpty.deadlines[1].IsZero() {
		t.Fatalf("POST empty deadlines = %v, want [future, zero]", wEmpty.deadlines)
	}

	// 3. GET with unexpected body closes connection and expires read deadline immediately on HTTP/1.1.
	enc := base64.RawURLEncoding.EncodeToString(q)
	wBody := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	reqBody := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, bytes.NewReader([]byte("x")))
	reqBody.RemoteAddr = "198.51.100.40:50002"
	reqBody.TLS = &tls.ConnectionState{}
	x.ServeHTTP(wBody, reqBody)
	if wBody.Code != http.StatusBadRequest || wBody.Header().Get("Connection") != "close" {
		t.Fatalf("GET with body: status=%d Connection=%q, want 400 close", wBody.Code, wBody.Header().Get("Connection"))
	}
	if len(wBody.deadlines) < 2 || wBody.deadlines[len(wBody.deadlines)-1].After(time.Now().Add(time.Second)) || wBody.deadlines[len(wBody.deadlines)-1].IsZero() {
		t.Fatalf("GET with body deadlines = %v, want final immediate expiry", wBody.deadlines)
	}

	// 4. On HTTP/2 (ProtoMajor == 2), error responses with closeConn must NOT set Connection: close
	// (RFC 9113 forbids connection-specific headers) while still expiring the read deadline.
	wH2 := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	reqH2 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, bytes.NewReader([]byte("x")))
	reqH2.Proto = "HTTP/2.0"
	reqH2.ProtoMajor = 2
	reqH2.ProtoMinor = 0
	reqH2.RemoteAddr = "198.51.100.40:50003"
	reqH2.TLS = &tls.ConnectionState{}
	x.ServeHTTP(wH2, reqH2)
	if wH2.Code != http.StatusBadRequest || wH2.Header().Get("Connection") != "" {
		t.Fatalf("HTTP/2 GET with body: status=%d Connection=%q, want 400 with empty Connection header", wH2.Code, wH2.Header().Get("Connection"))
	}
	if len(wH2.deadlines) < 2 || wH2.deadlines[len(wH2.deadlines)-1].After(time.Now().Add(time.Second)) || wH2.deadlines[len(wH2.deadlines)-1].IsZero() {
		t.Fatalf("HTTP/2 GET with body deadlines = %v, want final immediate expiry", wH2.deadlines)
	}
}

func TestSetTrustedProxiesClonesInput(t *testing.T) {
	t.Parallel()
	x := newTester(t)
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	x.SetTrustedProxies(proxies)
	// Mutate caller slice after SetTrustedProxies; API must keep its cloned copy intact.
	proxies[0] = netip.MustParsePrefix("192.0.2.0/24")
	if !x.IsProxy(netip.MustParseAddr("10.1.2.3")) {
		t.Fatal("SetTrustedProxies did not clone input slice: 10.1.2.3 lost trusted status")
	}
	if x.IsProxy(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("SetTrustedProxies did not clone input slice: mutated caller entry 192.0.2.1 became trusted")
	}
}

type writeHookRecorder struct {
	*httptest.ResponseRecorder
	onWrite        func()
	writeDeadlines []time.Time
	events         []string
}

func (w *writeHookRecorder) SetWriteDeadline(t time.Time) error {
	w.writeDeadlines = append(w.writeDeadlines, t)
	if t.IsZero() {
		w.events = append(w.events, "clear-deadline")
	} else {
		w.events = append(w.events, "set-deadline")
	}
	return nil
}

func (w *writeHookRecorder) Write(p []byte) (int, error) {
	w.events = append(w.events, "write")
	if w.onWrite != nil {
		w.onWrite()
	}
	return w.ResponseRecorder.Write(p)
}

func (w *writeHookRecorder) WriteString(s string) (int, error) {
	return w.Write([]byte(s))
}

func TestDoHGateHeldDuringResponseWriteWithWriteDeadline(t *testing.T) {
	t.Parallel()

	// Explicit literal checks against mutations of DoH concurrency and write deadline constants.
	if dohWriteTimeout != 5*time.Second {
		t.Fatalf("dohWriteTimeout = %v, want 5s", dohWriteTimeout)
	}
	if dohMaxPerSource != 8 {
		t.Fatalf("dohMaxPerSource = %d, want 8", dohMaxPerSource)
	}
	if dohMaxConcurrent != 64 {
		t.Fatalf("dohMaxConcurrent = %d, want 64", dohMaxConcurrent)
	}

	x := newTester(t)
	q := packDNSQuery(t, "www.example.com.", dns.TypeA, false)

	var inRespondTotal, inRespondSources int
	limited := false
	x.DoH = &recordingDoH{
		fn: func(_ context.Context, _ netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
			x.dohGate.mu.Lock()
			inRespondTotal = x.dohGate.total
			inRespondSources = len(x.dohGate.perSource)
			x.dohGate.mu.Unlock()
			if limited {
				return nil, true, false
			}
			return q, false, true
		},
	}

	// 1. Successful 200 OK DoH response: dohGate remains held during ResponseWriter.Write,
	// SetWriteDeadline(~now+5s) is set before Write, cleared to zero after Write, and dohGate
	// returns to (0, 0) once ServeHTTP returns.
	var inWriteCalled bool
	var inWriteTotal, inWriteSources int
	w := &writeHookRecorder{
		ResponseRecorder: httptest.NewRecorder(),
		onWrite: func() {
			inWriteCalled = true
			x.dohGate.mu.Lock()
			inWriteTotal = x.dohGate.total
			inWriteSources = len(x.dohGate.perSource)
			x.dohGate.mu.Unlock()
		},
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	req.RemoteAddr = "198.51.100.88:51000"
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Content-Type", dohMediaType)
	before := time.Now()
	x.ServeHTTP(w, req)
	after := time.Now()

	if w.Code != http.StatusOK {
		t.Fatalf("POST DoH: status=%d body=%q, want 200", w.Code, w.Body.String())
	}
	if inRespondTotal != 1 || inRespondSources != 1 {
		t.Fatalf("dohGate during RespondDoH = (total=%d, sources=%d), want (1, 1)", inRespondTotal, inRespondSources)
	}
	if !inWriteCalled {
		t.Fatal("ResponseWriter.Write was not called")
	}
	if inWriteTotal != 1 || inWriteSources != 1 {
		t.Fatalf("dohGate during ResponseWriter.Write = (total=%d, sources=%d), want (1, 1)", inWriteTotal, inWriteSources)
	}

	x.dohGate.mu.Lock()
	afterTotal, afterSources := x.dohGate.total, len(x.dohGate.perSource)
	x.dohGate.mu.Unlock()
	if afterTotal != 0 || afterSources != 0 {
		t.Fatalf("dohGate after ServeHTTP = (total=%d, sources=%d), want (0, 0)", afterTotal, afterSources)
	}

	wantEvents := "set-deadline,write,clear-deadline"
	if got := strings.Join(w.events, ","); got != wantEvents {
		t.Fatalf("write deadline/write order = %q, want %q", got, wantEvents)
	}
	if len(w.writeDeadlines) != 2 {
		t.Fatalf("SetWriteDeadline calls = %v, want 2 (set + clear)", w.writeDeadlines)
	}
	minWant := before.Add(5*time.Second - 250*time.Millisecond)
	maxWant := after.Add(5*time.Second + 250*time.Millisecond)
	if w.writeDeadlines[0].Before(minWant) || w.writeDeadlines[0].After(maxWant) {
		t.Fatalf("SetWriteDeadline before Write = %v, want within [%v, %v] (~5s)", w.writeDeadlines[0], minWant, maxWant)
	}
	if !w.writeDeadlines[1].IsZero() {
		t.Fatalf("SetWriteDeadline after Write = %v, want zero time to preserve keep-alive", w.writeDeadlines[1])
	}

	// 2. DoH error response (429 rate-limited) also holds dohGate through Write and applies/clears 5s write deadline.
	limited = true
	inWriteCalled = false
	inWriteTotal, inWriteSources = 0, 0
	wErr := &writeHookRecorder{
		ResponseRecorder: httptest.NewRecorder(),
		onWrite: func() {
			inWriteCalled = true
			x.dohGate.mu.Lock()
			inWriteTotal = x.dohGate.total
			inWriteSources = len(x.dohGate.perSource)
			x.dohGate.mu.Unlock()
		},
	}
	reqErr := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
	reqErr.RemoteAddr = "198.51.100.88:51001"
	reqErr.TLS = &tls.ConnectionState{}
	reqErr.Header.Set("Content-Type", dohMediaType)
	beforeErr := time.Now()
	x.ServeHTTP(wErr, reqErr)
	afterErr := time.Now()

	if wErr.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited POST DoH: status=%d, want 429", wErr.Code)
	}
	if !inWriteCalled || inWriteTotal != 1 || inWriteSources != 1 {
		t.Fatalf("rate-limited dohGate during Write: called=%v (total=%d, sources=%d), want true (1, 1)", inWriteCalled, inWriteTotal, inWriteSources)
	}
	if got := strings.Join(wErr.events, ","); got != wantEvents {
		t.Fatalf("rate-limited write deadline/write order = %q, want %q", got, wantEvents)
	}
	minErr := beforeErr.Add(5*time.Second - 250*time.Millisecond)
	maxErr := afterErr.Add(5*time.Second + 250*time.Millisecond)
	if len(wErr.writeDeadlines) != 2 || wErr.writeDeadlines[0].Before(minErr) || wErr.writeDeadlines[0].After(maxErr) || !wErr.writeDeadlines[1].IsZero() {
		t.Fatalf("rate-limited SetWriteDeadline calls = %v, want [~5s, zero]", wErr.writeDeadlines)
	}
	x.dohGate.mu.Lock()
	afterErrTotal, afterErrSources := x.dohGate.total, len(x.dohGate.perSource)
	x.dohGate.mu.Unlock()
	if afterErrTotal != 0 || afterErrSources != 0 {
		t.Fatalf("dohGate after rate-limited ServeHTTP = (total=%d, sources=%d), want (0, 0)", afterErrTotal, afterErrSources)
	}
}

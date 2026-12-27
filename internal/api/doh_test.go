package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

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

	// Saturate all 64 global concurrent DoH slots across 64 distinct IPv4 sources (1 each = 64)
	// so no source holds > 1 slot (no preemption victim) and the strict global 64 ceiling applies.
	var wg sync.WaitGroup
	statuses := make([]int, 64)
	for i := range 64 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
			req.RemoteAddr = fmt.Sprintf("198.51.100.%d:%d", 1+idx, 40000+idx)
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

	// 3. GET with unexpected known-length body rejects before dohGate, closes connection, and expires read deadline immediately on HTTP/1.1.
	enc := base64.RawURLEncoding.EncodeToString(q)
	wBody := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	reqBody := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, bytes.NewReader([]byte("x")))
	reqBody.RemoteAddr = "198.51.100.40:50002"
	reqBody.TLS = &tls.ConnectionState{}
	x.ServeHTTP(wBody, reqBody)
	if wBody.Code != http.StatusBadRequest || wBody.Header().Get("Connection") != "close" {
		t.Fatalf("GET with body: status=%d Connection=%q, want 400 close", wBody.Code, wBody.Header().Get("Connection"))
	}
	if len(wBody.deadlines) != 1 || wBody.deadlines[0].After(time.Now()) || wBody.deadlines[0].IsZero() {
		t.Fatalf("GET with known Content-Length body deadlines = %v, want single immediate expiry", wBody.deadlines)
	}

	// 3b. GET with chunked/indeterminate non-empty body sets read deadline in dohGate, then expires immediately on 400 close.
	wChunkBody := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	reqChunkBody := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, io.NopCloser(bytes.NewReader([]byte("x"))))
	reqChunkBody.ContentLength = -1
	reqChunkBody.RemoteAddr = "198.51.100.40:50004"
	reqChunkBody.TLS = &tls.ConnectionState{}
	x.ServeHTTP(wChunkBody, reqChunkBody)
	if wChunkBody.Code != http.StatusBadRequest || wChunkBody.Header().Get("Connection") != "close" {
		t.Fatalf("GET with chunked body: status=%d Connection=%q, want 400 close", wChunkBody.Code, wChunkBody.Header().Get("Connection"))
	}
	if len(wChunkBody.deadlines) < 2 || wChunkBody.deadlines[len(wChunkBody.deadlines)-1].After(time.Now()) || wChunkBody.deadlines[len(wChunkBody.deadlines)-1].IsZero() {
		t.Fatalf("GET with chunked body deadlines = %v, want read timeout followed by immediate expiry", wChunkBody.deadlines)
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
	if len(wH2.deadlines) != 1 || wH2.deadlines[0].After(time.Now()) || wH2.deadlines[0].IsZero() {
		t.Fatalf("HTTP/2 GET with known Content-Length body deadlines = %v, want single immediate expiry", wH2.deadlines)
	}

	wH2Chunk := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	reqH2Chunk := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, io.NopCloser(bytes.NewReader([]byte("x"))))
	reqH2Chunk.ContentLength = -1
	reqH2Chunk.Proto = "HTTP/2.0"
	reqH2Chunk.ProtoMajor = 2
	reqH2Chunk.ProtoMinor = 0
	reqH2Chunk.RemoteAddr = "198.51.100.40:50005"
	reqH2Chunk.TLS = &tls.ConnectionState{}
	x.ServeHTTP(wH2Chunk, reqH2Chunk)
	if wH2Chunk.Code != http.StatusBadRequest || wH2Chunk.Header().Get("Connection") != "" {
		t.Fatalf("HTTP/2 GET with chunked body: status=%d Connection=%q, want 400 with empty Connection header", wH2Chunk.Code, wH2Chunk.Header().Get("Connection"))
	}
	if len(wH2Chunk.deadlines) < 2 || wH2Chunk.deadlines[len(wH2Chunk.deadlines)-1].After(time.Now()) || wH2Chunk.deadlines[len(wH2Chunk.deadlines)-1].IsZero() {
		t.Fatalf("HTTP/2 GET with chunked body deadlines = %v, want read timeout followed by immediate expiry", wH2Chunk.deadlines)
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

func TestAudit041DoHPreValidationAdaptiveReadTimeoutAndFairPreemption(t *testing.T) {
	t.Parallel()

	// Literal checks on DoH timeout and gate constants.
	if dohReadTimeout != 3*time.Second {
		t.Fatalf("dohReadTimeout = %v, want 3s", dohReadTimeout)
	}
	if dohOverloadReadTimeout != 500*time.Millisecond {
		t.Fatalf("dohOverloadReadTimeout = %v, want 500ms", dohOverloadReadTimeout)
	}
	if dohWriteTimeout != 5*time.Second {
		t.Fatalf("dohWriteTimeout = %v, want 5s", dohWriteTimeout)
	}

	q := packDNSQuery(t, "www.example.com.", dns.TypeA, false)
	enc := base64.RawURLEncoding.EncodeToString(q)

	t.Run("invalid POST headers and invalid GET dns parameter are rejected before acquiring dohGate", func(t *testing.T) {
		t.Parallel()
		x := newTester(t)
		x.DoH = &recordingDoH{
			fn: func(_ context.Context, _ netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
				return q, false, true
			},
		}

		// Saturate all 64 slots with 64 distinct sources (1 each, no preemption victim).
		rels := make([]func(), 0, dohMaxConcurrent)
		for i := range dohMaxConcurrent {
			rel, _ := x.dohGate.acquire(netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i+1)), nil)
			if rel == nil {
				t.Fatalf("fill slot %d failed", i+1)
			}
			rels = append(rels, rel)
		}
		t.Cleanup(func() {
			for _, rel := range rels {
				rel()
			}
		})

		sendFrom := func(req *http.Request) *httptest.ResponseRecorder {
			req.RemoteAddr = "203.0.113.55:44000"
			req.TLS = &tls.ConnectionState{}
			w := httptest.NewRecorder()
			x.ServeHTTP(w, req)
			return w
		}

		// Invalid POST headers must return 415/413 rather than 503.
		reqBadCT := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
		reqBadCT.Header.Set("Content-Type", "application/json")
		if w := sendFrom(reqBadCT); w.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("saturated bad Content-Type: status=%d, want 415 before dohGate", w.Code)
		}

		reqBadEnc := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
		reqBadEnc.Header.Set("Content-Type", dohMediaType)
		reqBadEnc.Header.Set("Content-Encoding", "gzip")
		if w := sendFrom(reqBadEnc); w.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("saturated Content-Encoding: status=%d, want 415 before dohGate", w.Code)
		}

		reqTooBig := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(make([]byte, dns.MaxMessageLen+1)))
		reqTooBig.Header.Set("Content-Type", dohMediaType)
		if w := sendFrom(reqTooBig); w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("saturated oversized Content-Length: status=%d, want 413 before dohGate", w.Code)
		}

		// Invalid GET ?dns= must return 400/413 rather than 503.
		reqBadGet := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns=not+valid/base64", http.NoBody)
		if w := sendFrom(reqBadGet); w.Code != http.StatusBadRequest {
			t.Fatalf("saturated invalid GET ?dns=: status=%d, want 400 before dohGate", w.Code)
		}
		tooBigGet := base64.RawURLEncoding.EncodeToString(make([]byte, dns.MaxMessageLen+1))
		reqBigGet := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+tooBigGet, http.NoBody)
		if w := sendFrom(reqBigGet); w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("saturated oversized GET ?dns=: status=%d, want 413 before dohGate", w.Code)
		}
	})

	t.Run("adaptive POST body read deadline drops from 3s to 500ms above 50 percent dohGate load", func(t *testing.T) {
		t.Parallel()
		x := newTester(t)
		x.DoH = &recordingDoH{
			fn: func(_ context.Context, _ netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
				return q, false, true
			},
		}

		// Normal load (0 active slots): ~3s read deadline.
		wNorm := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		beforeNorm := time.Now()
		reqNorm := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
		reqNorm.RemoteAddr = "203.0.113.10:50000"
		reqNorm.TLS = &tls.ConnectionState{}
		reqNorm.Header.Set("Content-Type", dohMediaType)
		x.ServeHTTP(wNorm, reqNorm)
		afterNorm := time.Now()
		if wNorm.Code != http.StatusOK || len(wNorm.deadlines) != 2 || !wNorm.deadlines[1].IsZero() {
			t.Fatalf("normal POST: status=%d deadlines=%v", wNorm.Code, wNorm.deadlines)
		}
		if wNorm.deadlines[0].Before(beforeNorm.Add(3*time.Second-250*time.Millisecond)) || wNorm.deadlines[0].After(afterNorm.Add(3*time.Second+250*time.Millisecond)) {
			t.Fatalf("normal read deadline = %v, want ~3s from [%v, %v]", wNorm.deadlines[0], beforeNorm, afterNorm)
		}

		// Overloaded (> 32 active slots): ~500ms read deadline.
		rels := make([]func(), 0, 33)
		for i := range 33 {
			rel, _ := x.dohGate.acquire(netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i+1)), nil)
			if rel == nil {
				t.Fatalf("reserve slot %d failed", i+1)
			}
			rels = append(rels, rel)
		}
		t.Cleanup(func() {
			for _, rel := range rels {
				rel()
			}
		})
		if !x.dohGate.overloaded() {
			t.Fatal("expected dohGate.overloaded() == true at 33/64")
		}

		wOver := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		beforeOver := time.Now()
		reqOver := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
		reqOver.RemoteAddr = "203.0.113.11:50001"
		reqOver.TLS = &tls.ConnectionState{}
		reqOver.Header.Set("Content-Type", dohMediaType)
		x.ServeHTTP(wOver, reqOver)
		afterOver := time.Now()
		if wOver.Code != http.StatusOK || len(wOver.deadlines) != 2 || !wOver.deadlines[1].IsZero() {
			t.Fatalf("overloaded POST: status=%d deadlines=%v", wOver.Code, wOver.deadlines)
		}
		if wOver.deadlines[0].Before(beforeOver.Add(500*time.Millisecond-150*time.Millisecond)) || wOver.deadlines[0].After(afterOver.Add(500*time.Millisecond+150*time.Millisecond)) {
			t.Fatalf("overloaded read deadline = %v, want ~500ms from [%v, %v]", wOver.deadlines[0], beforeOver, afterOver)
		}
	})

	t.Run("64 stalled POST requests from 8 origins do not lock out 9th GET or POST and keep evicted attackers bounded", func(t *testing.T) {
		t.Parallel()
		x := newTester(t)
		x.DoH = &recordingDoH{
			fn: func(_ context.Context, _ netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
				return q, false, true
			},
		}

		pipes := make([]*io.PipeWriter, 64)
		statuses := make([]int, 64)
		var wg sync.WaitGroup
		var closeOnce sync.Once
		closePipes := func() {
			closeOnce.Do(func() {
				for _, pw := range pipes {
					if pw != nil {
						_ = pw.Close()
					}
				}
			})
		}
		t.Cleanup(func() {
			closePipes()
			wg.Wait()
		})

		// Start 64 stalled POST /dns-query requests from 8 distinct origins (8 each, 0 body bytes sent).
		for i := range 64 {
			pr, pw := io.Pipe()
			pipes[i] = pw
			wg.Add(1)
			go func(idx int, body *io.PipeReader) {
				defer wg.Done()
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", body)
				req.RemoteAddr = fmt.Sprintf("198.51.100.%d:%d", 10+idx/8, 41000+idx)
				req.TLS = &tls.ConnectionState{}
				req.Header.Set("Content-Type", dohMediaType)
				req.ContentLength = int64(len(q))
				w := httptest.NewRecorder()
				x.ServeHTTP(w, req)
				statuses[idx] = w.Code
			}(i, pr)
		}

		// Wait until all 64 slow POST requests hold dohGate slots.
		deadline := time.Now().Add(5 * time.Second)
		for {
			x.dohGate.mu.Lock()
			total, sources := x.dohGate.total, len(x.dohGate.perSource)
			x.dohGate.mu.Unlock()
			if total == 64 && sources == 8 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for 64 slow POST slots: got total=%d sources=%d", total, sources)
			}
			time.Sleep(5 * time.Millisecond)
		}

		// A 9th request from one of the saturated attackers must still be rejected with 503 before reading body.
		atkBody := &trackingDoHBody{data: bytes.Clone(q)}
		reqAtk := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", atkBody)
		reqAtk.RemoteAddr = "198.51.100.10:49000"
		reqAtk.TLS = &tls.ConnectionState{}
		reqAtk.Header.Set("Content-Type", dohMediaType)
		wAtk := httptest.NewRecorder()
		x.ServeHTTP(wAtk, reqAtk)
		if wAtk.Code != http.StatusServiceUnavailable || atkBody.readCalled.Load() {
			t.Fatalf("saturated attacker 9th POST: status=%d bodyRead=%v, want 503 false", wAtk.Code, atkBody.readCalled.Load())
		}

		// 9th legitimate client GET must succeed immediately with 200 OK via fair preemption.
		startGet := time.Now()
		reqLegitGet := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, http.NoBody)
		reqLegitGet.RemoteAddr = "203.0.113.200:52000"
		reqLegitGet.TLS = &tls.ConnectionState{}
		wLegitGet := httptest.NewRecorder()
		x.ServeHTTP(wLegitGet, reqLegitGet)
		if wLegitGet.Code != http.StatusOK || time.Since(startGet) > time.Second {
			t.Fatalf("9th legitimate GET under 64 slow POSTs: status=%d took=%v body=%q, want 200 immediately",
				wLegitGet.Code, time.Since(startGet), wLegitGet.Body.String())
		}

		// 9th/10th legitimate client POST must also succeed immediately with 200 OK.
		startPost := time.Now()
		reqLegitPost := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
		reqLegitPost.RemoteAddr = "203.0.113.201:52001"
		reqLegitPost.TLS = &tls.ConnectionState{}
		reqLegitPost.Header.Set("Content-Type", dohMediaType)
		wLegitPost := httptest.NewRecorder()
		x.ServeHTTP(wLegitPost, reqLegitPost)
		if wLegitPost.Code != http.StatusOK || time.Since(startPost) > time.Second {
			t.Fatalf("legitimate POST under 64 slow POSTs: status=%d took=%v body=%q, want 200 immediately",
				wLegitPost.Code, time.Since(startPost), wLegitPost.Body.String())
		}

		// While the preempted attacker request is still blocked in body read (draining), its source
		// remains at perSource + draining == 8 and cannot open replacement slow readers.
		x.dohGate.mu.Lock()
		var drainingKey netip.Prefix
		for k, n := range x.dohGate.draining {
			if n > 0 {
				drainingKey = k
				break
			}
		}
		x.dohGate.mu.Unlock()
		if !drainingKey.IsValid() {
			t.Fatal("expected preempted attacker source to be tracked in dohGate.draining while still blocked")
		}
		repBody := &trackingDoHBody{data: bytes.Clone(q)}
		reqRep := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", repBody)
		reqRep.RemoteAddr = drainingKey.Addr().String() + ":49001"
		reqRep.TLS = &tls.ConnectionState{}
		reqRep.Header.Set("Content-Type", dohMediaType)
		wRep := httptest.NewRecorder()
		x.ServeHTTP(wRep, reqRep)
		if wRep.Code != http.StatusServiceUnavailable || repBody.readCalled.Load() {
			t.Fatalf("evicted attacker replacement POST: status=%d bodyRead=%v, want 503 false (draining accounted)", wRep.Code, repBody.readCalled.Load())
		}

		// Unblock all 64 slow POST bodies and verify zero leaks in dohGate (total, perSource, draining, order).
		closePipes()
		wg.Wait()
		preemptedCount := 0
		for _, code := range statuses {
			if code == http.StatusServiceUnavailable {
				preemptedCount++
			}
		}
		if preemptedCount == 0 {
			t.Fatalf("expected at least 1 preempted attacker POST to finish with 503, got statuses=%v", statuses)
		}

		x.dohGate.mu.Lock()
		total, sources, draining, queued := x.dohGate.total, len(x.dohGate.perSource), len(x.dohGate.draining), x.dohGate.order.Len()
		x.dohGate.mu.Unlock()
		if total != 0 || sources != 0 || draining != 0 || queued != 0 {
			t.Fatalf("dohGate leaked after cleanup: total=%d sources=%d draining=%d order=%d, want 0/0/0/0",
				total, sources, draining, queued)
		}
	})

	t.Run("real HTTP server with 64 slow POSTs from 8 proxied origins serves 9th client 200 OK immediately under -race", func(t *testing.T) {
		t.Parallel()
		x := newTester(t) // trusts 10.0.0.0/8; add 127.0.0.1/32 for local HTTP server test
		x.SetTrustedProxies([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
		x.DoH = &recordingDoH{
			fn: func(_ context.Context, _ netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
				return q, false, true
			},
		}

		var lc net.ListenConfig
		ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := Serve(t.Context(), ln, ServerOptions{
			Handler: x,
			Trusted: func(addr netip.Addr) bool { return addr == netip.MustParseAddr("127.0.0.1") },
			Failed:  func(err error) { t.Errorf("api server failed: %v", err) },
		})
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()

		addr := ln.Addr().String()
		slowConns := make([]net.Conn, 64)
		dialErrs := make([]error, 64)
		var dialWG sync.WaitGroup
		for i := range 64 {
			dialWG.Add(1)
			go func(idx int) {
				defer dialWG.Done()
				var d net.Dialer
				c, err := d.DialContext(t.Context(), "tcp", addr)
				if err != nil {
					dialErrs[idx] = err
					return
				}
				slowConns[idx] = c
				clientIP := fmt.Sprintf("2001:db8:41:%02x00::1", (idx/8)+1)
				rawReq := fmt.Sprintf(
					"POST /dns-query HTTP/1.1\r\nHost: ns1.example.net\r\nX-Forwarded-Proto: https\r\nX-Forwarded-For: %s\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\n\r\n",
					clientIP, len(q),
				)
				if _, err := io.WriteString(c, rawReq); err != nil {
					dialErrs[idx] = err
				}
			}(i)
		}
		dialWG.Wait()
		t.Cleanup(func() {
			for _, c := range slowConns {
				if c != nil {
					_ = c.Close()
				}
			}
		})
		for i, err := range dialErrs {
			if err != nil {
				t.Fatalf("slow POST %d setup failed: %v", i, err)
			}
		}

		// Wait until dohGate reaches overload / saturation (> 32 slots; allow quick convergence up to 64).
		waitDeadline := time.Now().Add(3 * time.Second)
		for {
			x.dohGate.mu.Lock()
			total := x.dohGate.total
			x.dohGate.mu.Unlock()
			if total == 64 {
				break
			}
			if time.Now().After(waitDeadline) {
				t.Fatalf("timed out waiting for 64 real slow POSTs to enter dohGate (total=%d)", total)
			}
			time.Sleep(5 * time.Millisecond)
		}

		// 9th legitimate client sends GET and POST over real HTTP/1.1 through the same server.
		client := &http.Client{Timeout: 2 * time.Second}
		baseURL := "http://" + addr + "/dns-query"

		reqGet, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"?dns="+enc, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		reqGet.Header.Set("X-Forwarded-Proto", "https")
		reqGet.Header.Set("X-Forwarded-For", "2001:db8:41:ff00::1")
		resGet, err := client.Do(reqGet)
		if err != nil {
			t.Fatalf("9th real GET /dns-query failed: %v", err)
		}
		_, _ = io.ReadAll(resGet.Body)
		_ = resGet.Body.Close()
		if resGet.StatusCode != http.StatusOK {
			t.Fatalf("9th real GET /dns-query status = %d, want 200", resGet.StatusCode)
		}

		reqPost, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL, bytes.NewReader(q))
		if err != nil {
			t.Fatal(err)
		}
		reqPost.Header.Set("X-Forwarded-Proto", "https")
		reqPost.Header.Set("X-Forwarded-For", "2001:db8:41:fe00::1")
		reqPost.Header.Set("Content-Type", dohMediaType)
		resPost, err := client.Do(reqPost)
		if err != nil {
			t.Fatalf("9th real POST /dns-query failed: %v", err)
		}
		_, _ = io.ReadAll(resPost.Body)
		_ = resPost.Body.Close()
		if resPost.StatusCode != http.StatusOK {
			t.Fatalf("9th real POST /dns-query status = %d, want 200", resPost.StatusCode)
		}

		for _, c := range slowConns {
			_ = c.Close()
		}
	})

	t.Run("preempting slow RespondDoH cancels victim context immediately", func(t *testing.T) {
		t.Parallel()
		x := newTester(t)

		entered := make(chan struct{}, 64)
		canceledCount := atomic.Int32{}
		unblock := make(chan struct{})
		var unblockOnce sync.Once
		t.Cleanup(func() { unblockOnce.Do(func() { close(unblock) }) })

		x.DoH = &recordingDoH{
			fn: func(ctx context.Context, source netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
				if source == netip.MustParseAddr("203.0.113.250") {
					return q, false, true
				}
				entered <- struct{}{}
				select {
				case <-ctx.Done():
					canceledCount.Add(1)
					return nil, false, false
				case <-unblock:
					return q, false, true
				}
			},
		}

		var wg sync.WaitGroup
		for i := range 64 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", bytes.NewReader(q))
				req.RemoteAddr = fmt.Sprintf("198.51.100.%d:%d", 10+idx/8, 42000+idx)
				req.TLS = &tls.ConnectionState{}
				req.Header.Set("Content-Type", dohMediaType)
				w := httptest.NewRecorder()
				x.ServeHTTP(w, req)
			}(i)
		}
		for range 64 {
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for 64 slow RespondDoH calls")
			}
		}

		// 9th brand-new source preempts oldest slot and cancels its RespondDoH context immediately.
		req9 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, http.NoBody)
		req9.RemoteAddr = "203.0.113.250:55555"
		req9.TLS = &tls.ConnectionState{}
		w9 := httptest.NewRecorder()
		x.ServeHTTP(w9, req9)
		if w9.Code != http.StatusOK {
			t.Fatalf("9th source GET: status=%d, want 200", w9.Code)
		}
		waitDeadline := time.Now().Add(2 * time.Second)
		for canceledCount.Load() == 0 {
			if time.Now().After(waitDeadline) {
				t.Fatal("expected preempted RespondDoH victim context to be canceled immediately")
			}
			time.Sleep(5 * time.Millisecond)
		}

		unblockOnce.Do(func() { close(unblock) })
		wg.Wait()
		x.dohGate.mu.Lock()
		total, sources, draining := x.dohGate.total, len(x.dohGate.perSource), len(x.dohGate.draining)
		x.dohGate.mu.Unlock()
		if total != 0 || sources != 0 || draining != 0 {
			t.Fatalf("dohGate after RespondDoH preemption cleanup = (%d, %d, %d), want (0, 0, 0)", total, sources, draining)
		}
	})
}

type syncDeadlineRecorder struct {
	*httptest.ResponseRecorder
	mu             sync.Mutex
	readDeadlines  []time.Time
	writeDeadlines []time.Time
}

func (s *syncDeadlineRecorder) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadlines = append(s.readDeadlines, t)
	s.mu.Unlock()
	return nil
}

func (s *syncDeadlineRecorder) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.writeDeadlines = append(s.writeDeadlines, t)
	s.mu.Unlock()
	return nil
}

func TestAudit052DoHActiveIOPreemptionAndDrainingCap(t *testing.T) {
	t.Parallel()

	// Literal checks on DoH concurrency and draining ceiling constants (<= 80 total slots <= 8 MiB budget).
	if dohMaxConcurrent != 64 {
		t.Fatalf("dohMaxConcurrent = %d, want 64", dohMaxConcurrent)
	}
	if dohMaxPerSource != 8 {
		t.Fatalf("dohMaxPerSource = %d, want 8", dohMaxPerSource)
	}
	if dohMaxDraining != 16 {
		t.Fatalf("dohMaxDraining = %d, want 16", dohMaxDraining)
	}

	q := packDNSQuery(t, "www.example.com.", dns.TypeA, false)
	enc := base64.RawURLEncoding.EncodeToString(q)
	largeReply := buildMaxSizeWireQuery(t, "www.example.com.", dns.TypeA)

	t.Run("dohGate global draining cap and overloadedFlag invariants across waves", func(t *testing.T) {
		t.Parallel()
		g := newDoHGate()

		assertInvariants := func(step string) {
			t.Helper()
			g.mu.Lock()
			total := g.total
			draining := g.totalDraining
			sumPerSource := 0
			for _, n := range g.perSource {
				sumPerSource += n
			}
			sumDraining := 0
			for _, n := range g.draining {
				sumDraining += n
			}
			orderLen := g.order.Len()
			g.mu.Unlock()

			if total < 0 || total > dohMaxConcurrent {
				t.Fatalf("%s: total=%d out of [0, %d]", step, total, dohMaxConcurrent)
			}
			if draining < 0 || draining > dohMaxDraining {
				t.Fatalf("%s: totalDraining=%d out of [0, %d]", step, draining, dohMaxDraining)
			}
			if total+draining > dohMaxConcurrent+dohMaxDraining {
				t.Fatalf("%s: total+totalDraining=%d exceeds %d", step, total+draining, dohMaxConcurrent+dohMaxDraining)
			}
			if sumPerSource != total || orderLen != total {
				t.Fatalf("%s: accounting mismatch total=%d sumPerSource=%d orderLen=%d", step, total, sumPerSource, orderLen)
			}
			if sumDraining != draining {
				t.Fatalf("%s: draining mismatch totalDraining=%d sumDraining=%d", step, draining, sumDraining)
			}
			wantOverload := total+draining > dohMaxConcurrent/2
			if g.overloaded() != wantOverload {
				t.Fatalf("%s: overloaded()=%v, want %v (total=%d totalDraining=%d)", step, g.overloaded(), wantOverload, total, draining)
			}
		}

		// 1. Fill 64 active slots from 8 attacker prefixes (8 each).
		type held struct {
			rel     func()
			evicted *atomic.Bool
		}
		attackers := make([]held, 0, dohMaxConcurrent)
		for i := range dohMaxConcurrent {
			src := netip.MustParseAddr(fmt.Sprintf("2001:db8:52:%02x00::1", (i/8)+1))
			rel, ev := g.acquire(src, nil)
			if rel == nil {
				t.Fatalf("attacker acquire %d failed", i)
			}
			attackers = append(attackers, held{rel: rel, evicted: ev})
		}
		assertInvariants("after 64 attackers")

		// 2. Wave A: 16 concurrent brand-new sources preempt 16 victims and stay active -> 64+16 = 80.
		preemptors := make([]func(), 0, dohMaxDraining)
		for i := range dohMaxDraining {
			src := netip.MustParseAddr(fmt.Sprintf("2001:db8:52a0:%02x00::1", i+1))
			rel, _ := g.acquire(src, nil)
			if rel == nil {
				t.Fatalf("preemptor %d failed while totalDraining < %d", i+1, dohMaxDraining)
			}
			preemptors = append(preemptors, rel)
			assertInvariants(fmt.Sprintf("preemptor %d", i+1))
		}
		g.mu.Lock()
		if g.total != 64 || g.totalDraining != 16 {
			g.mu.Unlock()
			t.Fatalf("at peak preemption: total=%d totalDraining=%d, want 64/16", g.total, g.totalDraining)
		}
		g.mu.Unlock()

		// 17th..200th brand-new sources MUST be rejected while totalDraining == 16.
		for i := range 184 {
			src := netip.MustParseAddr(fmt.Sprintf("2001:db8:52b0:%02x00::1", i+1))
			if rel, _ := g.acquire(src, nil); rel != nil {
				rel()
				t.Fatalf("extra origin %d unexpectedly acquired slot at totalDraining=%d", i, dohMaxDraining)
			}
		}
		assertInvariants("after 184 rejected origins at draining cap")

		// 3. Wave B: release all 16 preemptors -> total=48, totalDraining=16 (sum=64).
		//    Further arrivals (even brand-new origins) MUST still be rejected because total+totalDraining>=64 and totalDraining==16.
		for _, rel := range preemptors {
			rel()
		}
		assertInvariants("after preemptors released (48 active + 16 draining)")
		if rel, _ := g.acquire(netip.MustParseAddr("2001:db8:52c0:0100::1"), nil); rel != nil {
			rel()
			t.Fatal("brand-new origin unexpectedly acquired slot at 48 active + 16 draining")
		}

		// 4. Wave C: drain 2 evicted attackers -> total=48, totalDraining=14 (sum=62 < 64).
		//    Admit 2 active slots without preemption -> total=50, totalDraining=14 (sum=64).
		//    Then 2 brand-new origins can preempt (totalDraining 14->15->16, sum=66 <= 80), and a 3rd is rejected.
		drained := 0
		for _, h := range attackers {
			if h.evicted.Load() && drained < 2 {
				h.rel()
				drained++
			}
		}
		if drained != 2 {
			t.Fatalf("expected 2 evicted attackers to drain, got %d", drained)
		}
		assertInvariants("after draining 2 (48+14)")

		extraActive := make([]func(), 0, 4)
		for i := range 2 {
			rel, _ := g.acquire(netip.MustParseAddr(fmt.Sprintf("2001:db8:52d0:%02x00::1", i+1)), nil)
			if rel == nil {
				t.Fatalf("non-preempting acquire %d at 48+14 failed", i)
			}
			extraActive = append(extraActive, rel)
		}
		assertInvariants("at 50 active + 14 draining")

		for i := range 2 {
			rel, _ := g.acquire(netip.MustParseAddr(fmt.Sprintf("2001:db8:52e0:%02x00::1", i+1)), nil)
			if rel == nil {
				t.Fatalf("preempting acquire %d at 50+%d failed", i, 14+i)
			}
			extraActive = append(extraActive, rel)
			assertInvariants(fmt.Sprintf("after preempt %d from 50+14", i+1))
		}
		if rel, _ := g.acquire(netip.MustParseAddr("2001:db8:52e9:0100::1"), nil); rel != nil {
			rel()
			t.Fatal("3rd preemptor from 50+14 unexpectedly exceeded dohMaxDraining")
		}

		// 5. Wave D: overloadedFlag MUST stay true when total <= 32 but total + totalDraining > 32
		//    (e.g., 20 active + 13 draining = 33 > 32 -> true; 20 active + 12 draining = 32 -> false).
		for _, rel := range extraActive {
			rel()
		}
		activeReleased := 0
		for _, h := range attackers {
			if !h.evicted.Load() && activeReleased < 26 {
				h.rel()
				activeReleased++
			}
		}
		// Now active == 20 (64 - 18 evicted - 26 released), totalDraining == 16 (18 - 2).
		// Drain 3 more evicted slots -> 20 active + 13 draining = 33 > 32 => overloaded MUST be true!
		drainedMore := 0
		for _, h := range attackers {
			if h.evicted.Load() && drainedMore < 5 {
				// First 2 were already released (idempotent sync.Once), next 3 decrement totalDraining 16->13.
				h.rel()
				drainedMore++
			}
		}
		assertInvariants("at 20 active + 13 draining (overloaded == true)")
		g.mu.Lock()
		if g.total != 20 || g.totalDraining != 13 || !g.overloaded() {
			t.Fatalf("want total=20 totalDraining=13 overloaded=true, got %d/%d/%v", g.total, g.totalDraining, g.overloaded())
		}
		g.mu.Unlock()

		// Drain 1 more -> 20 active + 12 draining = 32 => overloaded MUST become false.
		for _, h := range attackers {
			if h.evicted.Load() {
				g.mu.Lock()
				d := g.totalDraining
				g.mu.Unlock()
				if d == 12 {
					break
				}
				h.rel()
			}
		}
		assertInvariants("at 20 active + 12 draining (overloaded == false)")
		if g.overloaded() {
			t.Fatal("expected overloaded() == false at 20 active + 12 draining == 32")
		}

		// 6. Release everything -> zero leaks.
		for _, h := range attackers {
			h.rel()
		}
		assertInvariants("after full release")
		g.mu.Lock()
		if g.total != 0 || g.totalDraining != 0 || len(g.perSource) != 0 || len(g.draining) != 0 || g.order.Len() != 0 {
			g.mu.Unlock()
			t.Fatalf("leaked dohGate state after full release: total=%d draining=%d perSource=%d drainingMap=%d order=%d",
				g.total, g.totalDraining, len(g.perSource), len(g.draining), g.order.Len())
		}
		g.mu.Unlock()
	})

	t.Run("ServeHTTP waves with stalled POSTs cap total+totalDraining <= 80 and keep overloaded true", func(t *testing.T) {
		t.Parallel()
		x := newTester(t)
		x.DoH = &recordingDoH{
			fn: func(_ context.Context, _ netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
				return q, false, true
			},
		}

		pipes := make([]*io.PipeWriter, dohMaxConcurrent)
		var wg sync.WaitGroup
		var closeOnce sync.Once
		closePipes := func() {
			closeOnce.Do(func() {
				for _, pw := range pipes {
					if pw != nil {
						_ = pw.Close()
					}
				}
			})
		}
		t.Cleanup(func() {
			closePipes()
			wg.Wait()
		})

		// Start 64 stalled POST requests from 8 origins (io.Pipe + ResponseRecorder keeps evicted victims draining).
		for i := range dohMaxConcurrent {
			pr, pw := io.Pipe()
			pipes[i] = pw
			wg.Add(1)
			go func(idx int, body *io.PipeReader) {
				defer wg.Done()
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ns1.example.net/dns-query", body)
				req.RemoteAddr = fmt.Sprintf("[2001:db8:5201:%02x00::1]:%d", (idx/8)+1, 41000+idx)
				req.TLS = &tls.ConnectionState{}
				req.Header.Set("Content-Type", dohMediaType)
				req.ContentLength = int64(len(q))
				w := httptest.NewRecorder()
				x.ServeHTTP(w, req)
			}(i, pr)
		}

		deadline := time.Now().Add(5 * time.Second)
		for {
			x.dohGate.mu.Lock()
			total := x.dohGate.total
			x.dohGate.mu.Unlock()
			if total == dohMaxConcurrent {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for 64 stalled POSTs (total=%d)", total)
			}
			time.Sleep(5 * time.Millisecond)
		}

		// Fire 120 distinct brand-new GET origins while the 64 POSTs remain blocked in draining.
		succeeded, rejected := 0, 0
		for i := range 120 {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, http.NoBody)
			req.RemoteAddr = fmt.Sprintf("[2001:db8:5202:%02x00::1]:%d", i+1, 50000+i)
			req.TLS = &tls.ConnectionState{}
			w := httptest.NewRecorder()
			x.ServeHTTP(w, req)
			switch w.Code {
			case http.StatusOK:
				succeeded++
			case http.StatusServiceUnavailable:
				rejected++
			default:
				t.Fatalf("wave GET %d unexpected status=%d body=%q", i, w.Code, w.Body.String())
			}

			x.dohGate.mu.Lock()
			tot, dr := x.dohGate.total, x.dohGate.totalDraining
			x.dohGate.mu.Unlock()
			if tot+dr > dohMaxConcurrent+dohMaxDraining || dr > dohMaxDraining {
				t.Fatalf("wave GET %d exceeded ceiling: total=%d totalDraining=%d", i, tot, dr)
			}
			if !x.dohGate.overloaded() {
				t.Fatalf("wave GET %d: overloaded()=false while total=%d totalDraining=%d", i, tot, dr)
			}
		}
		if succeeded != dohMaxDraining || rejected != 120-dohMaxDraining {
			t.Fatalf("wave GET results: succeeded=%d rejected=%d, want %d/%d", succeeded, rejected, dohMaxDraining, 120-dohMaxDraining)
		}

		closePipes()
		wg.Wait()
		x.dohGate.mu.Lock()
		if x.dohGate.total != 0 || x.dohGate.totalDraining != 0 || len(x.dohGate.perSource) != 0 || len(x.dohGate.draining) != 0 {
			x.dohGate.mu.Unlock()
			t.Fatalf("dohGate leaked after wave cleanup: total=%d totalDraining=%d perSource=%d draining=%d",
				x.dohGate.total, x.dohGate.totalDraining, len(x.dohGate.perSource), len(x.dohGate.draining))
		}
		x.dohGate.mu.Unlock()
	})

	t.Run("GET with Content-Length > 0 returns 400 before dohGate and never preempts active slots", func(t *testing.T) {
		t.Parallel()
		x := newTester(t)
		x.DoH = &recordingDoH{
			fn: func(_ context.Context, _ netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
				return q, false, true
			},
		}

		// Fill all 64 slots from 8 origins (8 each, all eligible preemption victims).
		rels := make([]func(), 0, dohMaxConcurrent)
		evictedFlags := make([]*atomic.Bool, 0, dohMaxConcurrent)
		var cancelCalled atomic.Int32
		for i := range dohMaxConcurrent {
			src := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", 10+i/8))
			rel, ev := x.dohGate.acquire(src, func() { cancelCalled.Add(1) })
			if rel == nil {
				t.Fatalf("fill slot %d failed", i)
			}
			rels = append(rels, rel)
			evictedFlags = append(evictedFlags, ev)
		}
		t.Cleanup(func() {
			for _, rel := range rels {
				rel()
			}
		})

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, bytes.NewReader([]byte("x")))
		req.RemoteAddr = "203.0.113.222:55000"
		req.TLS = &tls.ConnectionState{}
		w := httptest.NewRecorder()
		x.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest || w.Header().Get("Connection") != "close" {
			t.Fatalf("GET with Content-Length>0 under saturation: status=%d Connection=%q, want 400 close", w.Code, w.Header().Get("Connection"))
		}
		if cancelCalled.Load() != 0 {
			t.Fatalf("GET with Content-Length>0 preempted %d active slot(s), want 0", cancelCalled.Load())
		}
		for i, ev := range evictedFlags {
			if ev.Load() {
				t.Fatalf("slot %d was evicted by invalid GET with Content-Length>0", i)
			}
		}
		x.dohGate.mu.Lock()
		tot, dr := x.dohGate.total, x.dohGate.totalDraining
		x.dohGate.mu.Unlock()
		if tot != dohMaxConcurrent || dr != 0 {
			t.Fatalf("dohGate after invalid GET = (total=%d, draining=%d), want (64, 0)", tot, dr)
		}
	})

	t.Run("evicted handler does not extend write deadline to 5s in writeDoHError", func(t *testing.T) {
		t.Parallel()
		x := newTester(t)

		entered := make(chan struct{}, 1)
		x.DoH = &recordingDoH{
			fn: func(ctx context.Context, source netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
				if source == netip.MustParseAddr("203.0.113.240") {
					return q, false, true
				}
				entered <- struct{}{}
				<-ctx.Done()
				return nil, false, false
			},
		}

		// 1. Victim enters RespondDoH first so it sits at dohGate.order.Front().
		wVictim := &syncDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		victimDone := make(chan struct{})
		go func() {
			defer close(victimDone)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, http.NoBody)
			req.RemoteAddr = "198.51.100.77:43000"
			req.TLS = &tls.ConnectionState{}
			x.ServeHTTP(wVictim, req)
		}()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("victim did not enter RespondDoH")
		}

		// 2. Fill remaining 63 slots (including 1 more on the victim's source so perSource > 1).
		rels := make([]func(), 0, dohMaxConcurrent-1)
		relSame, _ := x.dohGate.acquire(netip.MustParseAddr("198.51.100.77"), nil)
		if relSame == nil {
			t.Fatal("second slot for victim source failed")
		}
		rels = append(rels, relSame)
		for i := range dohMaxConcurrent - 2 {
			rel, _ := x.dohGate.acquire(netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", 100+i/4)), nil)
			if rel == nil {
				t.Fatalf("filler slot %d failed", i)
			}
			rels = append(rels, rel)
		}
		t.Cleanup(func() {
			for _, rel := range rels {
				rel()
			}
		})

		// 3. Brand-new origin preempts victim.
		reqPreempt := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, http.NoBody)
		reqPreempt.RemoteAddr = "203.0.113.240:43001"
		reqPreempt.TLS = &tls.ConnectionState{}
		wPreempt := httptest.NewRecorder()
		x.ServeHTTP(wPreempt, reqPreempt)
		if wPreempt.Code != http.StatusOK {
			t.Fatalf("preemptor status=%d, want 200", wPreempt.Code)
		}

		select {
		case <-victimDone:
		case <-time.After(2 * time.Second):
			t.Fatal("evicted victim did not finish promptly")
		}
		if wVictim.Code != http.StatusServiceUnavailable || wVictim.Header().Get("Retry-After") != "1" {
			t.Fatalf("victim status=%d Retry-After=%q, want 503 1", wVictim.Code, wVictim.Header().Get("Retry-After"))
		}
		wVictim.mu.Lock()
		rDeadlines := append([]time.Time(nil), wVictim.readDeadlines...)
		wDeadlines := append([]time.Time(nil), wVictim.writeDeadlines...)
		wVictim.mu.Unlock()
		if len(rDeadlines) != 1 || rDeadlines[0].IsZero() || rDeadlines[0].After(time.Now()) {
			t.Fatalf("evicted victim readDeadlines = %v, want single immediate past deadline", rDeadlines)
		}
		if len(wDeadlines) != 1 || wDeadlines[0].IsZero() || wDeadlines[0].After(time.Now()) {
			t.Fatalf("evicted victim writeDeadlines = %v, want single immediate past deadline (no 5s extension, no zero clear)", wDeadlines)
		}
	})

	// Helper to saturate dohGate with 63 filler slots (1 sharing victimSource so the oldest
	// real request from victimSource is deterministically the FIFO preemption victim).
	saturateForVictim := func(t *testing.T, g *dohGate, victimSource netip.Addr) func() {
		t.Helper()
		rels := make([]func(), 0, dohMaxConcurrent-1)
		relSame, _ := g.acquire(victimSource, nil)
		if relSame == nil {
			t.Fatalf("acquire 2nd slot for victim %v failed", victimSource)
		}
		rels = append(rels, relSame)
		for i := range dohMaxConcurrent - 2 {
			rel, _ := g.acquire(netip.MustParseAddr(fmt.Sprintf("2001:db8:52ff:%02x00::1", (i/4)+1)), nil)
			if rel == nil {
				t.Fatalf("acquire filler slot %d failed", i)
			}
			rels = append(rels, rel)
		}
		var once sync.Once
		cleanup := func() {
			once.Do(func() {
				for _, rel := range rels {
					rel()
				}
			})
		}
		t.Cleanup(cleanup)
		return cleanup
	}

	waitForGateTotal := func(t *testing.T, g *dohGate, want int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			g.mu.Lock()
			got := g.total
			g.mu.Unlock()
			if got == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for dohGate.total == %d (got %d)", want, got)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}

	waitForZeroDraining := func(t *testing.T, g *dohGate) {
		t.Helper()
		deadline := time.Now().Add(200 * time.Millisecond)
		for {
			g.mu.Lock()
			dr := g.totalDraining
			g.mu.Unlock()
			if dr == 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out (>200ms) waiting for dohGate.totalDraining == 0 (got %d)", dr)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}

	t.Run("real HTTP/1.1 preemption aborts readDoHPostBody, checkDoHGetNoBody, and w.Write in <200ms with safe keep-alive under -race", func(t *testing.T) {
		t.Parallel()
		x := newTester(t)
		x.SetTrustedProxies([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
		x.DoH = &recordingDoH{
			fn: func(_ context.Context, _ netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
				return q, false, true
			},
		}

		var handlerDoneMu sync.Mutex
		var victimHandlerDone chan struct{}
		wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			isVictim := strings.HasPrefix(r.Header.Get("X-Forwarded-For"), "2001:db8:5211:")
			x.ServeHTTP(w, r)
			if isVictim {
				handlerDoneMu.Lock()
				ch := victimHandlerDone
				handlerDoneMu.Unlock()
				if ch != nil {
					close(ch)
				}
			}
		})

		var lc net.ListenConfig
		ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := Serve(t.Context(), ln, ServerOptions{
			Handler: wrapped,
			Trusted: func(addr netip.Addr) bool { return addr == netip.MustParseAddr("127.0.0.1") },
			Failed:  func(err error) { t.Errorf("HTTP/1.1 server failed: %v", err) },
		})
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()
		addr := ln.Addr().String()
		baseURL := "http://" + addr + "/dns-query"
		h1Client := &http.Client{Timeout: 3 * time.Second}
		defer h1Client.CloseIdleConnections()

		// (a) Blocked in readDoHPostBody (sent headers + 1 byte, stalled).
		runH1ReadPreempt := func(label, victimIP, preemptIP, rawReq string) {
			t.Helper()
			doneCh := make(chan struct{})
			handlerDoneMu.Lock()
			victimHandlerDone = doneCh
			handlerDoneMu.Unlock()

			var d net.Dialer
			c, err := d.DialContext(t.Context(), "tcp", addr)
			if err != nil {
				t.Fatalf("%s dial: %v", label, err)
			}
			defer func() { _ = c.Close() }()
			if _, err := io.WriteString(c, rawReq); err != nil {
				t.Fatalf("%s write req: %v", label, err)
			}
			waitForGateTotal(t, x.dohGate, 1)
			// Give the handler a moment to block inside h.Body.Read.
			time.Sleep(15 * time.Millisecond)
			select {
			case <-doneCh:
				t.Fatalf("%s victim handler exited before preemption", label)
			default:
			}

			releaseFillers := saturateForVictim(t, x.dohGate, netip.MustParseAddr(victimIP))
			start := time.Now()
			reqPre, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"?dns="+enc, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			reqPre.Header.Set("X-Forwarded-Proto", "https")
			reqPre.Header.Set("X-Forwarded-For", preemptIP)
			resPre, err := h1Client.Do(reqPre)
			if err != nil {
				t.Fatalf("%s preemptor GET: %v", label, err)
			}
			_, _ = io.ReadAll(resPre.Body)
			_ = resPre.Body.Close()
			if resPre.StatusCode != http.StatusOK {
				t.Fatalf("%s preemptor status=%d, want 200", label, resPre.StatusCode)
			}

			select {
			case <-doneCh:
				if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
					t.Fatalf("%s victim handler took %v to exit after preemption, want <200ms", label, elapsed)
				}
			case <-time.After(200 * time.Millisecond):
				t.Fatalf("%s victim handler did not exit within 200ms after preemption", label)
			}
			waitForZeroDraining(t, x.dohGate)
			releaseFillers()
		}

		runH1ReadPreempt(
			"H1 readDoHPostBody",
			"2001:db8:5211:1::1",
			"2001:db8:5299:1::1",
			"POST /dns-query HTTP/1.1\r\nHost: ns1.example.net\r\nX-Forwarded-Proto: https\r\nX-Forwarded-For: 2001:db8:5211:1::1\r\nContent-Type: application/dns-message\r\nContent-Length: 100\r\n\r\nA",
		)

		// (b) Blocked in checkDoHGetNoBody (chunked GET without terminating chunk).
		runH1ReadPreempt(
			"H1 checkDoHGetNoBody",
			"2001:db8:5211:2::1",
			"2001:db8:5299:2::1",
			fmt.Sprintf("GET /dns-query?dns=%s HTTP/1.1\r\nHost: ns1.example.net\r\nX-Forwarded-Proto: https\r\nX-Forwarded-For: 2001:db8:5211:2::1\r\nTransfer-Encoding: chunked\r\n\r\n", enc),
		)

		// (c) Blocked in w.Write(reply)/rc.Flush() over real HTTP/1.1 (net.Pipe client stops reading).
		t.Run("slowWrite", func(t *testing.T) {
			xW := newTester(t)
			xW.SetTrustedProxies([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
			inRespond := make(chan struct{}, 1)
			xW.DoH = &recordingDoH{
				fn: func(_ context.Context, source netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
					if source == netip.MustParseAddr("2001:db8:5211:3::1") {
						select {
						case inRespond <- struct{}{}:
						default:
						}
					}
					return q, false, true
				},
			}

			serverConn, clientConn := net.Pipe()
			defer func() { _ = clientConn.Close() }()
			pipeLn := &singleConnListener{
				ch:     make(chan net.Conn, 1),
				closed: make(chan struct{}),
				addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8443},
			}
			pipeLn.ch <- &stubAddrConn{Conn: serverConn, remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}}

			handlerDone := make(chan struct{})
			pipeSrv := &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					xW.ServeHTTP(w, r)
					close(handlerDone)
				}),
				ReadHeaderTimeout: time.Second,
			}
			defer func() { _ = pipeSrv.Close() }()
			go func() { _ = pipeSrv.Serve(pipeLn) }()

			rawReq := fmt.Sprintf("GET /dns-query?dns=%s HTTP/1.1\r\nHost: ns1.example.net\r\nX-Forwarded-Proto: https\r\nX-Forwarded-For: 2001:db8:5211:3::1\r\n\r\n", enc)
			if _, err := io.WriteString(clientConn, rawReq); err != nil {
				t.Fatalf("write H1 slow-write request: %v", err)
			}
			select {
			case <-inRespond:
			case <-time.After(2 * time.Second):
				t.Fatal("H1 slow-write victim did not reach RespondDoH")
			}
			// Give ServeDoH a moment to block in w.Write/rc.Flush on unbuffered net.Pipe.
			time.Sleep(15 * time.Millisecond)
			select {
			case <-handlerDone:
				t.Fatal("H1 slow-write victim exited before preemption")
			default:
			}

			releaseFillers := saturateForVictim(t, xW.dohGate, netip.MustParseAddr("2001:db8:5211:3::1"))
			start := time.Now()
			reqPre := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/dns-query?dns="+enc, http.NoBody)
			reqPre.RemoteAddr = "203.0.113.241:43010"
			reqPre.TLS = &tls.ConnectionState{}
			wPre := httptest.NewRecorder()
			xW.ServeHTTP(wPre, reqPre)
			if wPre.Code != http.StatusOK {
				t.Fatalf("H1 slow-write preemptor status=%d, want 200", wPre.Code)
			}

			select {
			case <-handlerDone:
				if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
					t.Fatalf("H1 slow-write victim took %v to exit after preemption, want <200ms", elapsed)
				}
			case <-time.After(200 * time.Millisecond):
				t.Fatal("H1 slow-write victim hung in w.Write/Flush instead of aborting on preemption")
			}
			waitForZeroDraining(t, xW.dohGate)
			releaseFillers()
		})

		// (d) Keep-alive reuse on HTTP/1.1 after normal requests works cleanly without races under -race.
		kaTr := &http.Transport{MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1}
		defer kaTr.CloseIdleConnections()
		kaClient := &http.Client{Transport: kaTr, Timeout: 3 * time.Second}
		for i := range 10 {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL, bytes.NewReader(q))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Forwarded-Proto", "https")
			req.Header.Set("X-Forwarded-For", "2001:db8:5288:1::1")
			req.Header.Set("Content-Type", dohMediaType)
			res, err := kaClient.Do(req)
			if err != nil {
				t.Fatalf("H1 keep-alive req %d: %v", i, err)
			}
			_, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("H1 keep-alive req %d status=%d, want 200", i, res.StatusCode)
			}
		}
	})

	t.Run("real HTTP/2 preemption aborts readDoHPostBody, checkDoHGetNoBody, and w.Write in <200ms under -race", func(t *testing.T) {
		t.Parallel()
		x := newTester(t)
		x.SetTrustedProxies([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
		inWriteRespond := make(chan struct{}, 1)
		x.DoH = &recordingDoH{
			fn: func(_ context.Context, source netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
				if source == netip.MustParseAddr("2001:db8:5222:3::1") {
					select {
					case inWriteRespond <- struct{}{}:
					default:
					}
					return largeReply, false, true
				}
				return q, false, true
			},
		}

		var doneMu sync.Mutex
		var victimDone chan struct{}
		var victimProto atomic.Int64
		wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			isVictim := strings.HasPrefix(r.Header.Get("X-Forwarded-For"), "2001:db8:5222:")
			if isVictim {
				victimProto.Store(int64(r.ProtoMajor))
			}
			x.ServeHTTP(w, r)
			if isVictim {
				doneMu.Lock()
				ch := victimDone
				doneMu.Unlock()
				if ch != nil {
					close(ch)
				}
			}
		})

		cert, pool := generateH3TestCert(t, "audit052-h2.example.net")
		var lc net.ListenConfig
		ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := Serve(t.Context(), ln, ServerOptions{
			Handler: wrapped,
			TLS:     &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
			Trusted: func(addr netip.Addr) bool { return addr == netip.MustParseAddr("127.0.0.1") },
			Failed:  func(err error) { t.Errorf("HTTP/2 server failed: %v", err) },
		})
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()

		baseURL := fmt.Sprintf("https://%s/dns-query", ln.Addr().String())
		h2Tr := &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "audit052-h2.example.net", MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: true,
		}
		defer h2Tr.CloseIdleConnections()
		h2Client := &http.Client{Transport: h2Tr, Timeout: 5 * time.Second}

		runH2Preempt := func(label, victimIP, preemptIP string, startVictim func() func(), waitReady func()) {
			t.Helper()
			doneCh := make(chan struct{})
			doneMu.Lock()
			victimDone = doneCh
			doneMu.Unlock()
			victimProto.Store(0)

			stopVictim := startVictim()
			defer stopVictim()
			waitReady()
			if got := victimProto.Load(); got != 2 {
				t.Fatalf("%s victim ProtoMajor = %d, want 2 (HTTP/2)", label, got)
			}
			select {
			case <-doneCh:
				t.Fatalf("%s victim handler exited before preemption", label)
			default:
			}

			releaseFillers := saturateForVictim(t, x.dohGate, netip.MustParseAddr(victimIP))
			start := time.Now()
			reqPre, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"?dns="+enc, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			reqPre.Header.Set("X-Forwarded-Proto", "https")
			reqPre.Header.Set("X-Forwarded-For", preemptIP)
			resPre, err := h2Client.Do(reqPre)
			if err != nil {
				t.Fatalf("%s preemptor H2 GET: %v", label, err)
			}
			_, _ = io.ReadAll(resPre.Body)
			_ = resPre.Body.Close()
			if resPre.StatusCode != http.StatusOK || resPre.ProtoMajor != 2 {
				t.Fatalf("%s preemptor status=%d proto=%s, want 200 HTTP/2", label, resPre.StatusCode, resPre.Proto)
			}

			select {
			case <-doneCh:
				if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
					t.Fatalf("%s victim handler took %v to exit after preemption, want <200ms", label, elapsed)
				}
			case <-time.After(200 * time.Millisecond):
				t.Fatalf("%s victim handler did not exit within 200ms after preemption", label)
			}
			waitForZeroDraining(t, x.dohGate)
			releaseFillers()
		}

		// (a) HTTP/2 slow POST blocked in readDoHPostBody.
		runH2Preempt("H2 readDoHPostBody", "2001:db8:5222:1::1", "2001:db8:5298:1::1",
			func() func() {
				pr, pw := io.Pipe()
				go func() { _, _ = pw.Write([]byte("A")) }()
				reqCtx, cancel := context.WithCancel(t.Context())
				go func() {
					req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, baseURL, pr)
					req.Header.Set("X-Forwarded-Proto", "https")
					req.Header.Set("X-Forwarded-For", "2001:db8:5222:1::1")
					req.Header.Set("Content-Type", dohMediaType)
					res, err := h2Client.Do(req)
					if err == nil {
						_, _ = io.ReadAll(res.Body)
						_ = res.Body.Close()
					}
				}()
				return func() {
					cancel()
					_ = pw.Close()
				}
			},
			func() {
				waitForGateTotal(t, x.dohGate, 1)
				time.Sleep(15 * time.Millisecond)
			},
		)

		// (b) HTTP/2 stalled GET body (no END_STREAM) blocked in checkDoHGetNoBody.
		runH2Preempt("H2 checkDoHGetNoBody", "2001:db8:5222:2::1", "2001:db8:5298:2::1",
			func() func() {
				pr, pw := io.Pipe()
				reqCtx, cancel := context.WithCancel(t.Context())
				go func() {
					req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+"?dns="+enc, pr)
					req.Header.Set("X-Forwarded-Proto", "https")
					req.Header.Set("X-Forwarded-For", "2001:db8:5222:2::1")
					res, err := h2Client.Do(req)
					if err == nil {
						_, _ = io.ReadAll(res.Body)
						_ = res.Body.Close()
					}
				}()
				return func() {
					cancel()
					_ = pw.Close()
				}
			},
			func() {
				waitForGateTotal(t, x.dohGate, 1)
				time.Sleep(15 * time.Millisecond)
			},
		)

		// (c) HTTP/2 slow reader with tiny 4 KiB stream receive window blocking server's w.Write(65535B reply).
		slowH2Tr := &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "audit052-h2.example.net", MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: true,
			HTTP2: &http.HTTP2Config{
				MaxReceiveBufferPerStream:     4 << 10,
				MaxReceiveBufferPerConnection: 64 << 10,
			},
		}
		defer slowH2Tr.CloseIdleConnections()
		slowH2Client := &http.Client{Transport: slowH2Tr, Timeout: 5 * time.Second}

		runH2Preempt("H2 w.Write", "2001:db8:5222:3::1", "2001:db8:5298:3::1",
			func() func() {
				reqCtx, cancel := context.WithCancel(t.Context())
				releaseResp := make(chan struct{})
				go func() {
					req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+"?dns="+enc, http.NoBody)
					req.Header.Set("X-Forwarded-Proto", "https")
					req.Header.Set("X-Forwarded-For", "2001:db8:5222:3::1")
					res, err := slowH2Client.Do(req)
					if err == nil {
						// Intentionally do NOT read res.Body so stream receive window (4 KiB) stays full
						// while the server attempts to write the 65,535-byte DNS reply.
						<-releaseResp
						_ = res.Body.Close()
					}
				}()
				return func() {
					close(releaseResp)
					cancel()
				}
			},
			func() {
				select {
				case <-inWriteRespond:
				case <-time.After(3 * time.Second):
					t.Fatal("H2 slow-write victim did not reach RespondDoH")
				}
				// Give ServeDoH a moment to block inside w.Write(largeReply) on flow control.
				time.Sleep(25 * time.Millisecond)
			},
		)
	})

	t.Run("real HTTP/3 preemption aborts readDoHPostBody, checkDoHGetNoBody, and w.Write in <200ms under -race", func(t *testing.T) {
		t.Parallel()
		x := newTester(t)
		x.SetTrustedProxies([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
		inWriteRespond := make(chan struct{}, 1)
		x.DoH = &recordingDoH{
			fn: func(_ context.Context, source netip.Addr, _ uint16, _ []byte) ([]byte, bool, bool) {
				if source == netip.MustParseAddr("2001:db8:5233:3::1") {
					select {
					case inWriteRespond <- struct{}{}:
					default:
					}
					return largeReply, false, true
				}
				return q, false, true
			},
		}

		var doneMu sync.Mutex
		var victimDone chan struct{}
		var victimProto atomic.Int64
		wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			isVictim := strings.HasPrefix(r.Header.Get("X-Forwarded-For"), "2001:db8:5233:")
			if isVictim {
				victimProto.Store(int64(r.ProtoMajor))
			}
			x.ServeHTTP(w, r)
			if isVictim {
				doneMu.Lock()
				ch := victimDone
				doneMu.Unlock()
				if ch != nil {
					close(ch)
				}
			}
		})

		cert, pool := generateH3TestCert(t, "audit052-h3.example.net")
		var lc net.ListenConfig
		ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		if err != nil {
			_ = ln.Close()
			t.Fatal(err)
		}
		srv := Serve(t.Context(), ln, ServerOptions{
			Handler:   wrapped,
			TLS:       &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
			HTTP3:     true,
			HTTP3Conn: pc,
			Trusted:   func(addr netip.Addr) bool { return addr == netip.MustParseAddr("127.0.0.1") },
			Failed:    func(err error) { t.Errorf("HTTP/3 server failed: %v", err) },
		})
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()

		ua, ok := srv.HTTP3Addr().(*net.UDPAddr)
		if !ok {
			t.Fatalf("HTTP3Addr = %T, want *net.UDPAddr", srv.HTTP3Addr())
		}
		baseURL := fmt.Sprintf("https://127.0.0.1:%d/dns-query", ua.Port)

		h3Tr := &http3.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "audit052-h3.example.net", MinVersion: tls.VersionTLS13},
		}
		defer func() { _ = h3Tr.Close() }()
		h3Client := &http.Client{Transport: h3Tr, Timeout: 5 * time.Second}

		runH3Preempt := func(label, victimIP, preemptIP string, startVictim func() func(), waitReady func()) {
			t.Helper()
			doneCh := make(chan struct{})
			doneMu.Lock()
			victimDone = doneCh
			doneMu.Unlock()
			victimProto.Store(0)

			stopVictim := startVictim()
			defer stopVictim()
			waitReady()
			if got := victimProto.Load(); got != 3 {
				t.Fatalf("%s victim ProtoMajor = %d, want 3 (HTTP/3)", label, got)
			}
			select {
			case <-doneCh:
				t.Fatalf("%s victim handler exited before preemption", label)
			default:
			}

			releaseFillers := saturateForVictim(t, x.dohGate, netip.MustParseAddr(victimIP))
			start := time.Now()
			reqPre, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"?dns="+enc, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			reqPre.Header.Set("X-Forwarded-Proto", "https")
			reqPre.Header.Set("X-Forwarded-For", preemptIP)
			resPre, err := h3Client.Do(reqPre)
			if err != nil {
				t.Fatalf("%s preemptor H3 GET: %v", label, err)
			}
			_, _ = io.ReadAll(resPre.Body)
			_ = resPre.Body.Close()
			if resPre.StatusCode != http.StatusOK || resPre.ProtoMajor != 3 {
				t.Fatalf("%s preemptor status=%d proto=%s, want 200 HTTP/3", label, resPre.StatusCode, resPre.Proto)
			}

			select {
			case <-doneCh:
				if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
					t.Fatalf("%s victim handler took %v to exit after preemption, want <200ms", label, elapsed)
				}
			case <-time.After(200 * time.Millisecond):
				t.Fatalf("%s victim handler did not exit within 200ms after preemption", label)
			}
			waitForZeroDraining(t, x.dohGate)
			releaseFillers()
		}

		// (a) HTTP/3 slow POST blocked in readDoHPostBody.
		runH3Preempt("H3 readDoHPostBody", "2001:db8:5233:1::1", "2001:db8:5297:1::1",
			func() func() {
				pr, pw := io.Pipe()
				go func() { _, _ = pw.Write([]byte("A")) }()
				reqCtx, cancel := context.WithCancel(t.Context())
				go func() {
					req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, baseURL, pr)
					req.Header.Set("X-Forwarded-Proto", "https")
					req.Header.Set("X-Forwarded-For", "2001:db8:5233:1::1")
					req.Header.Set("Content-Type", dohMediaType)
					res, err := h3Client.Do(req)
					if err == nil {
						_, _ = io.ReadAll(res.Body)
						_ = res.Body.Close()
					}
				}()
				return func() {
					cancel()
					_ = pw.Close()
				}
			},
			func() {
				waitForGateTotal(t, x.dohGate, 1)
				time.Sleep(15 * time.Millisecond)
			},
		)

		// (b) HTTP/3 stalled GET body (no FIN) blocked in checkDoHGetNoBody.
		runH3Preempt("H3 checkDoHGetNoBody", "2001:db8:5233:2::1", "2001:db8:5297:2::1",
			func() func() {
				pr, pw := io.Pipe()
				reqCtx, cancel := context.WithCancel(t.Context())
				go func() {
					req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+"?dns="+enc, pr)
					req.Header.Set("X-Forwarded-Proto", "https")
					req.Header.Set("X-Forwarded-For", "2001:db8:5233:2::1")
					res, err := h3Client.Do(req)
					if err == nil {
						_, _ = io.ReadAll(res.Body)
						_ = res.Body.Close()
					}
				}()
				return func() {
					cancel()
					_ = pw.Close()
				}
			},
			func() {
				waitForGateTotal(t, x.dohGate, 1)
				time.Sleep(15 * time.Millisecond)
			},
		)

		// (c) HTTP/3 slow reader with tiny 4 KiB QUIC stream receive window blocking server's w.Write(65535B reply).
		slowH3Tr := &http3.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "audit052-h3.example.net", MinVersion: tls.VersionTLS13},
			QUICConfig: &quic.Config{
				InitialStreamReceiveWindow:     4 << 10,
				MaxStreamReceiveWindow:         4 << 10,
				InitialConnectionReceiveWindow: 8 << 10,
				MaxConnectionReceiveWindow:     8 << 10,
			},
		}
		defer func() { _ = slowH3Tr.Close() }()
		slowH3Client := &http.Client{Transport: slowH3Tr, Timeout: 5 * time.Second}

		runH3Preempt("H3 w.Write", "2001:db8:5233:3::1", "2001:db8:5297:3::1",
			func() func() {
				reqCtx, cancel := context.WithCancel(t.Context())
				releaseResp := make(chan struct{})
				go func() {
					req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+"?dns="+enc, http.NoBody)
					req.Header.Set("X-Forwarded-Proto", "https")
					req.Header.Set("X-Forwarded-For", "2001:db8:5233:3::1")
					res, err := slowH3Client.Do(req)
					if err == nil {
						// Intentionally do NOT read res.Body so the 4 KiB QUIC stream receive window
						// stalls the server's w.Write(65535B reply) until preemption aborts it.
						<-releaseResp
						_ = res.Body.Close()
					}
				}()
				return func() {
					close(releaseResp)
					cancel()
				}
			},
			func() {
				select {
				case <-inWriteRespond:
				case <-time.After(3 * time.Second):
					t.Fatal("H3 slow-write victim did not reach RespondDoH")
				}
				// Give ServeDoH a moment to block inside SendStream.Write on QUIC flow control.
				time.Sleep(25 * time.Millisecond)
			},
		)
	})
}

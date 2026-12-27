package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/server"
)

func generateH3TestCert(t *testing.T, cn string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{cn, "localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

func buildWireQuery(t *testing.T, qname string, qtype dns.Type) []byte {
	t.Helper()
	var b dns.Builder
	buf := make([]byte, dns.MaxMessageLen)
	b.Reset(buf, dns.Header{ID: 0x4242, RecursionDesired: true})
	n, err := dns.ParseName(qname)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddQuestion(dns.Question{Name: n, Type: qtype, Class: dns.ClassIN}); err != nil {
		t.Fatal(err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), wire...)
}

func TestF14DoHHTTP3AltSvcAndHotReload(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	x.put("example.com", "www", "A", "198.51.100.77")

	var logMu sync.Mutex
	var logged []server.QueryLogEvent
	resp := server.NewResponderWithOptions(server.ResponderOptions{
		Source: x.store.Store,
		OnQueryLog: func(ev server.QueryLogEvent) {
			logMu.Lock()
			logged = append(logged, ev)
			logMu.Unlock()
		},
	})
	resp.SetLogging(true, false)
	x.DoH = resp

	certA, poolA := generateH3TestCert(t, "doh-a.example.net")
	certB, poolB := generateH3TestCert(t, "doh-b.example.net")
	var currentCert atomic.Pointer[tls.Certificate]
	currentCert.Store(&certA)

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := Serve(t.Context(), ln, ServerOptions{
		Handler: Site(x.API, http.NotFoundHandler()),
		TLS: &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return currentCert.Load(), nil
			},
		},
		HTTP3:  true,
		Failed: func(err error) { t.Errorf("server failed: %v", err) },
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	h3Addr := srv.HTTP3Addr()
	if h3Addr == nil {
		t.Fatal("HTTP3Addr is nil")
	}
	ua, ok := h3Addr.(*net.UDPAddr)
	if !ok {
		t.Fatalf("HTTP3Addr = %T, want *net.UDPAddr", h3Addr)
	}
	port := ua.Port
	baseURL := fmt.Sprintf("https://127.0.0.1:%d/dns-query", port)
	qWire := buildWireQuery(t, "www.example.com.", dns.TypeA)

	// 1. HTTPS H1/H2 response advertises Alt-Svc: h3=":<port>"; ma=86400.
	h2Client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: poolA, ServerName: "doh-a.example.net", MinVersion: tls.VersionTLS12},
		},
	}
	defer h2Client.CloseIdleConnections()
	reqH2, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL, bytes.NewReader(qWire))
	if err != nil {
		t.Fatal(err)
	}
	reqH2.Header.Set("Content-Type", dohMediaType)
	reqH2.Header.Set("Accept", dohMediaType)
	resH2, err := h2Client.Do(reqH2)
	if err != nil {
		t.Fatalf("H2 POST /dns-query: %v", err)
	}
	_, _ = io.ReadAll(resH2.Body)
	_ = resH2.Body.Close()
	if resH2.StatusCode != http.StatusOK {
		t.Fatalf("H2 status = %d, want 200", resH2.StatusCode)
	}
	wantAltSvc := fmt.Sprintf(`h3=":%d"; ma=86400`, port)
	if got := resH2.Header.Get("Alt-Svc"); got != wantAltSvc {
		t.Fatalf("Alt-Svc = %q, want %q", got, wantAltSvc)
	}

	// 2. DoH over HTTP/3 (POST and GET) using independent quic-go/http3.Transport!
	h3TrA := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: poolA, ServerName: "doh-a.example.net", MinVersion: tls.VersionTLS13},
	}
	defer func() { _ = h3TrA.Close() }()
	h3ClientA := &http.Client{Transport: h3TrA}

	// POST over HTTP/3.
	reqPost, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL, bytes.NewReader(qWire))
	if err != nil {
		t.Fatal(err)
	}
	reqPost.Header.Set("Content-Type", dohMediaType)
	reqPost.Header.Set("Accept", dohMediaType)
	resPost, err := h3ClientA.Do(reqPost)
	if err != nil {
		t.Fatalf("HTTP/3 POST /dns-query: %v", err)
	}
	bodyPost, _ := io.ReadAll(resPost.Body)
	_ = resPost.Body.Close()
	if resPost.StatusCode != http.StatusOK || resPost.ProtoMajor != 3 {
		t.Fatalf("HTTP/3 POST status=%d proto=%s, want 200 HTTP/3", resPost.StatusCode, resPost.Proto)
	}
	var mPost dns.Message
	if err := mPost.Unpack(bodyPost); err != nil || mPost.Header.RCode != dns.RCodeNoError {
		t.Fatalf("HTTP/3 POST reply unpack err=%v rcode=%v", err, mPost.Header.RCode)
	}

	// GET over HTTP/3.
	getURL := baseURL + "?dns=" + base64.RawURLEncoding.EncodeToString(qWire)
	reqGet, err := http.NewRequestWithContext(t.Context(), http.MethodGet, getURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	reqGet.Header.Set("Accept", dohMediaType)
	resGet, err := h3ClientA.Do(reqGet)
	if err != nil {
		t.Fatalf("HTTP/3 GET /dns-query: %v", err)
	}
	bodyGet, _ := io.ReadAll(resGet.Body)
	_ = resGet.Body.Close()
	if resGet.StatusCode != http.StatusOK || resGet.ProtoMajor != 3 {
		t.Fatalf("HTTP/3 GET status=%d proto=%s, want 200 HTTP/3", resGet.StatusCode, resGet.Proto)
	}
	var mGet dns.Message
	if err := mGet.Unpack(bodyGet); err != nil || mGet.Header.RCode != dns.RCodeNoError {
		t.Fatalf("HTTP/3 GET reply unpack err=%v rcode=%v", err, mGet.Header.RCode)
	}
	foundIP := false
	for r := range mGet.Records(dns.SectionAnswer) {
		if r.Type == dns.TypeA && len(r.Data) == 4 && netip.AddrFrom4([4]byte(r.Data)).String() == "198.51.100.77" {
			foundIP = true
		}
	}
	if !foundIP {
		t.Fatal("HTTP/3 GET reply missing 198.51.100.77")
	}

	// 3. Hot-reload TLS cert A -> B: existing h3ClientA keeps working, new h3ClientB sees certB!
	currentCert.Store(&certB)
	reqStill, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, getURL, nil)
	reqStill.Header.Set("Accept", dohMediaType)
	resStill, err := h3ClientA.Do(reqStill)
	if err != nil {
		t.Fatalf("existing HTTP/3 session failed after cert hot-reload: %v", err)
	}
	_, _ = io.ReadAll(resStill.Body)
	_ = resStill.Body.Close()
	if resStill.StatusCode != http.StatusOK {
		t.Fatalf("existing HTTP/3 status after hot-reload = %d, want 200", resStill.StatusCode)
	}

	h3TrB := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: poolB, ServerName: "doh-b.example.net", MinVersion: tls.VersionTLS13},
	}
	defer func() { _ = h3TrB.Close() }()
	h3ClientB := &http.Client{Transport: h3TrB}
	reqB, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, getURL, nil)
	reqB.Header.Set("Accept", dohMediaType)
	resB, err := h3ClientB.Do(reqB)
	if err != nil {
		t.Fatalf("new HTTP/3 client after cert hot-reload failed: %v", err)
	}
	_, _ = io.ReadAll(resB.Body)
	_ = resB.Body.Close()
	if resB.StatusCode != http.StatusOK || resB.TLS == nil || resB.TLS.PeerCertificates[0].Subject.CommonName != "doh-b.example.net" {
		t.Fatalf("new HTTP/3 client cert mismatch: status=%d tls=%v", resB.StatusCode, resB.TLS)
	}

	// 4. Verify metrics & query logs distinguish "doh" vs "doh-h3".
	stats := resp.DoHStats()
	var dohCount, h3Count uint64
	for _, a := range stats.Answers {
		switch a.Transport {
		case server.DoH:
			dohCount += a.Count
		case server.DoHH3:
			h3Count += a.Count
		}
	}
	if dohCount != 1 || h3Count != 4 {
		t.Fatalf("DoHStats counts: doh=%d doh-h3=%d, want 1 and 4 (all=%+v)", dohCount, h3Count, stats.Answers)
	}

	logMu.Lock()
	var logDoH, logH3 int
	for _, ev := range logged {
		switch ev.Transport {
		case server.DoH:
			logDoH++
		case server.DoHH3:
			logH3++
		}
	}
	logMu.Unlock()
	if logDoH != 1 || logH3 != 4 {
		t.Fatalf("query log counts: doh=%d doh-h3=%d, want 1 and 4", logDoH, logH3)
	}

	// 5. Verify /query-log/export accepts transport=doh-h3 and transport=doq.
	admin := x.signedIn("admin", true, false)
	for _, tr := range []string{"doh-h3", "doq"} {
		res := x.do(call{method: http.MethodGet, path: "/query-log/export?transport=" + tr, session: admin})
		if res.status == http.StatusBadRequest && strings.Contains(string(res.raw), "transport") {
			t.Errorf("export rejected valid transport=%s: %s", tr, res.raw)
		}
	}

	// 6. Verify bodyless API routes work over real HTTP/3 (where quic-go/http3 sets ContentLength=-1)
	// and still reject non-empty bodies with 400.
	apiURL := fmt.Sprintf("https://127.0.0.1:%d/api/v1/openapi.json", port)
	reqAPI, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, apiURL, nil)
	resAPI, err := h3ClientB.Do(reqAPI)
	if err != nil {
		t.Fatalf("HTTP/3 GET /api/v1/openapi.json: %v", err)
	}
	_, _ = io.ReadAll(resAPI.Body)
	_ = resAPI.Body.Close()
	if resAPI.StatusCode != http.StatusOK || resAPI.ProtoMajor != 3 {
		t.Fatalf("HTTP/3 GET /api/v1/openapi.json status=%d proto=%s, want 200 HTTP/3", resAPI.StatusCode, resAPI.Proto)
	}
	reqAPIBody, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, apiURL, bytes.NewReader([]byte("x")))
	resAPIBody, err := h3ClientB.Do(reqAPIBody)
	if err != nil {
		t.Fatalf("HTTP/3 GET with body: %v", err)
	}
	_, _ = io.ReadAll(resAPIBody.Body)
	_ = resAPIBody.Body.Close()
	if resAPIBody.StatusCode != http.StatusBadRequest {
		t.Fatalf("HTTP/3 GET with body status=%d, want 400", resAPIBody.StatusCode)
	}

	// Direct unit check for unknown ContentLength (-1) with empty vs non-empty body on a bodyless route.
	hEmpty := (&call{method: http.MethodGet, path: "/me", session: admin}).request(t)
	hEmpty.ContentLength = -1
	hEmpty.Body = io.NopCloser(bytes.NewReader(nil))
	if status, body := x.serveRaw(hEmpty); status != http.StatusOK {
		t.Fatalf("GET /me with ContentLength=-1 and empty body: %d %v", status, body)
	}
	hNonEmpty := (&call{method: http.MethodGet, path: "/me", session: admin}).request(t)
	hNonEmpty.ContentLength = -1
	hNonEmpty.Body = io.NopCloser(bytes.NewReader([]byte("{}")))
	if status, body := x.serveRaw(hNonEmpty); status != http.StatusBadRequest {
		t.Fatalf("GET /me with ContentLength=-1 and non-empty body: %d %v", status, body)
	}
}

type deadlineSpyWriter struct {
	hdr           http.Header
	status        int
	body          bytes.Buffer
	readDeadlines []time.Time
	writeDeadline []time.Time
	events        []string
	writeErr      error
}

func (w *deadlineSpyWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = make(http.Header)
	}
	return w.hdr
}

func (w *deadlineSpyWriter) WriteHeader(code int) { w.status = code }

func (w *deadlineSpyWriter) Write(p []byte) (int, error) {
	w.events = append(w.events, "write")
	if w.writeErr != nil {
		return 0, w.writeErr
	}
	return w.body.Write(p)
}

func (w *deadlineSpyWriter) Flush() {
	w.events = append(w.events, "flush")
}

func (w *deadlineSpyWriter) SetReadDeadline(t time.Time) error {
	w.readDeadlines = append(w.readDeadlines, t)
	if t.IsZero() {
		w.events = append(w.events, "clearRead")
	} else {
		w.events = append(w.events, "setRead")
	}
	return nil
}

func (w *deadlineSpyWriter) SetWriteDeadline(t time.Time) error {
	w.writeDeadline = append(w.writeDeadline, t)
	if t.IsZero() {
		w.events = append(w.events, "clearWrite")
	} else {
		w.events = append(w.events, "setWrite")
	}
	return nil
}

type singleConnListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
	addr   net.Addr
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	select {
	case c, ok := <-l.ch:
		if !ok {
			return nil, net.ErrClosed
		}
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *singleConnListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr { return l.addr }

func TestAudit006HTTP3BodyAndWriteDeadlines(t *testing.T) {
	// 1. Verify API.readBody and API.write deadline ordering:
	//    - HTTP/1.1 flushes BEFORE clearing SetWriteDeadline (preserving WriteTimeout across buffered writes).
	//    - HTTP/3 leaves per-stream read/write deadlines armed through END_STREAM/FIN.
	t.Run("ResponseControllerDeadlinesAndFlushOrder", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)

		// HTTP/1.1 bodyful POST route
		hPost := (&call{
			method:  http.MethodPost,
			path:    "/tools/tlsa-from-pem",
			session: admin,
			body:    map[string]any{"pem": "invalid"},
		}).request(t)
		hPost.ProtoMajor = 1
		spyPost := &deadlineSpyWriter{}
		x.ServeHTTP(spyPost, hPost)
		if len(spyPost.readDeadlines) < 2 || spyPost.readDeadlines[0].IsZero() || !spyPost.readDeadlines[len(spyPost.readDeadlines)-1].IsZero() {
			t.Fatalf("HTTP/1.1 POST read deadlines = %v, want non-zero followed by zero clear", spyPost.readDeadlines)
		}
		wantOrder := []string{"setRead", "clearRead", "setWrite", "write", "flush", "clearWrite"}
		if strings.Join(spyPost.events, ",") != strings.Join(wantOrder, ",") {
			t.Fatalf("HTTP/1.1 POST events = %v, want %v", spyPost.events, wantOrder)
		}

		// HTTP/3 bodyless GET route with ContentLength == -1: deadlines stay armed on single-use stream.
		hGet := (&call{method: http.MethodGet, path: "/zones", session: admin}).request(t)
		hGet.ProtoMajor = 3
		hGet.ContentLength = -1
		hGet.Body = io.NopCloser(bytes.NewReader(nil))
		spyGet := &deadlineSpyWriter{}
		x.ServeHTTP(spyGet, hGet)
		if spyGet.status != http.StatusOK {
			t.Fatalf("HTTP/3 GET /zones status = %d, want 200", spyGet.status)
		}
		wantH3 := []string{"setRead", "setWrite", "write"}
		if strings.Join(spyGet.events, ",") != strings.Join(wantH3, ",") {
			t.Fatalf("HTTP/3 GET events = %v, want %v", spyGet.events, wantH3)
		}
	})

	// 2. Real slow-reader write timeout on a small (< 2 KiB) HTTP/1.1 response proves Flush happens
	//    under writeTimeout rather than after SetWriteDeadline(zero).
	t.Run("RealSlowWriteTimeout", func(t *testing.T) {
		x := newTester(t)
		x.writeTimeout = 120 * time.Millisecond
		admin := x.signedIn("admin", true, false)
		_, viewerTok := x.addToken(admin, auth.NewToken{
			Name:  "slow-writer",
			Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
		})

		serverConn, clientConn := net.Pipe()
		defer func() { _ = clientConn.Close() }()
		ln := &singleConnListener{
			ch:     make(chan net.Conn, 1),
			closed: make(chan struct{}),
			addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8443},
		}
		ln.ch <- &stubAddrConn{Conn: serverConn, remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}}

		handlerDone := make(chan time.Duration, 1)
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				start := time.Now()
				x.ServeHTTP(w, r)
				handlerDone <- time.Since(start)
			}),
			ReadHeaderTimeout: time.Second,
		}
		defer func() { _ = srv.Close() }()
		go func() { _ = srv.Serve(ln) }()

		// Send small HTTP/1.1 request (< 2 KiB JSON reply) and NEVER read from clientConn.
		reqText := fmt.Sprintf("GET /api/v1/zones HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer %s\r\n\r\n", viewerTok)
		if _, err := io.WriteString(clientConn, reqText); err != nil {
			t.Fatalf("write request: %v", err)
		}
		select {
		case dur := <-handlerDone:
			if dur < 80*time.Millisecond || dur > 2*time.Second {
				t.Fatalf("slow-reader handler finished in %v, expected ~120ms writeTimeout", dur)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("API.write hung on slow-reader client instead of timing out at writeTimeout")
		}
	})

	// 3. Real HTTP/3 slowloris body (authenticated + anonymous), bodyless stream without FIN,
	//    and default HTTP/3 wrapper deadlines for non-API handlers (web.Handler() equivalent).
	t.Run("RealHTTP3SlowBodyNoFINAndWrapper", func(t *testing.T) {
		x := newTester(t)
		x.readTimeout = 150 * time.Millisecond
		x.writeTimeout = 2 * time.Second
		admin := x.signedIn("admin", true, false)
		_, viewerTok := x.addToken(admin, auth.NewToken{
			Name:  "slow-viewer",
			Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
		})

		cert, pool := generateH3TestCert(t, "audit006.example.net")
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
		staticHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		})
		srv := Serve(t.Context(), ln, ServerOptions{
			Handler: Site(x.API, staticHandler),
			TLS: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{cert},
			},
			HTTP3:     true,
			HTTP3Conn: pc,
			Failed:    func(err error) { t.Errorf("server failed: %v", err) },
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
		base := fmt.Sprintf("https://127.0.0.1:%d/api/v1", ua.Port)

		h3Tr := &http3.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "audit006.example.net", MinVersion: tls.VersionTLS13},
		}
		defer func() { _ = h3Tr.Close() }()
		client := &http.Client{Transport: h3Tr}

		assertBodyTimeout := func(label string, res *http.Response) {
			t.Helper()
			raw, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusBadRequest || res.ProtoMajor != 3 {
				t.Fatalf("%s status=%d proto=%s body=%s, want 400 HTTP/3", label, res.StatusCode, res.Proto, raw)
			}
			if !strings.Contains(string(raw), `"malformed_request"`) || !strings.Contains(string(raw), "The body did not arrive whole, or in time.") {
				t.Fatalf("%s body = %s, want malformed_request with body timeout detail", label, raw)
			}
		}

		// (a) Authenticated viewer slowloris POST /tools/tlsa-from-pem without Content-Length or FIN.
		pr1, pw1 := io.Pipe()
		go func() { _, _ = pw1.Write([]byte("{")) }() // send 1 byte and stall
		defer func() { _ = pw1.Close() }()
		reqCtx1, cancel1 := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel1()
		req1, _ := http.NewRequestWithContext(reqCtx1, http.MethodPost, base+"/tools/tlsa-from-pem", pr1)
		req1.Header.Set("Authorization", "Bearer "+viewerTok)
		req1.Header.Set("Content-Type", "application/json")
		res1, err := client.Do(req1)
		if err != nil {
			t.Fatalf("HTTP/3 slow authenticated POST failed: %v", err)
		}
		defer func() { _ = res1.Body.Close() }()
		assertBodyTimeout("HTTP/3 slow authenticated POST", res1)

		// (b) Anonymous slowloris POST /session without Content-Length or FIN.
		pr2, pw2 := io.Pipe()
		go func() { _, _ = pw2.Write([]byte("{")) }()
		defer func() { _ = pw2.Close() }()
		reqCtx2, cancel2 := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel2()
		req2, _ := http.NewRequestWithContext(reqCtx2, http.MethodPost, base+"/session", pr2)
		req2.Header.Set("Content-Type", "application/json")
		req2.Header.Set("X-UDNS-Request", "web")
		res2, err := client.Do(req2)
		if err != nil {
			t.Fatalf("HTTP/3 slow anonymous POST failed: %v", err)
		}
		defer func() { _ = res2.Body.Close() }()
		assertBodyTimeout("HTTP/3 slow anonymous POST", res2)

		// (c) Bodyless GET /zones with stalled stream (no FIN) must time out and release rate slot.
		pr3, pw3 := io.Pipe()
		defer func() { _ = pw3.Close() }()
		reqCtx3, cancel3 := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel3()
		req3, _ := http.NewRequestWithContext(reqCtx3, http.MethodGet, base+"/zones", pr3)
		req3.Header.Set("Authorization", "Bearer "+viewerTok)
		res3, err := client.Do(req3)
		if err != nil {
			t.Fatalf("HTTP/3 stalled GET /zones failed: %v", err)
		}
		defer func() { _ = res3.Body.Close() }()
		assertBodyTimeout("HTTP/3 stalled GET /zones", res3)

		// (d) Verify non-API handler mounted via srv.h3.Handler receives default deadlines.
		spyH3 := &deadlineSpyWriter{}
		hStatic, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		srv.h3.Handler.ServeHTTP(spyH3, hStatic)
		if len(spyH3.readDeadlines) != 1 || spyH3.readDeadlines[0].IsZero() ||
			len(spyH3.writeDeadline) != 1 || spyH3.writeDeadline[0].IsZero() {
			t.Fatalf("HTTP/3 wrapper deadlines on static handler: read=%v write=%v, want 1 non-zero each", spyH3.readDeadlines, spyH3.writeDeadline)
		}

		// Budgets AND active rate slots must all be returned to 0.
		if bodiesUsed, anonUsed := x.bodies.total(), x.anonymous.total(); bodiesUsed != 0 || anonUsed != 0 {
			t.Fatalf("budgets leaked after HTTP/3 slowloris: bodies=%d anonymous=%d, want 0/0", bodiesUsed, anonUsed)
		}
		x.rate.mu.Lock()
		for _, k := range []rateKey{credentialKey(viewerTok), addressKey(netip.MustParseAddr("127.0.0.1"))} {
			if e := x.rate.keys[k]; e != nil {
				if r, ok := e.Value.(*rated); ok && r.active != 0 {
					x.rate.mu.Unlock()
					t.Fatalf("rate limiter leaked active=%d slots after HTTP/3 slowloris", r.active)
				}
			}
		}
		x.rate.mu.Unlock()

		reqOK, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/zones", nil)
		reqOK.Header.Set("Authorization", "Bearer "+viewerTok)
		resOK, err := client.Do(reqOK)
		if err != nil {
			t.Fatalf("HTTP/3 follow-up GET /zones failed: %v", err)
		}
		_, _ = io.ReadAll(resOK.Body)
		_ = resOK.Body.Close()
		if resOK.StatusCode != http.StatusOK {
			t.Fatalf("HTTP/3 follow-up GET /zones status=%d, want 200", resOK.StatusCode)
		}
	})
}

func TestAudit005HTTP3ConnectionLimitsAndShutdown(t *testing.T) {
	cert, pool := generateH3TestCert(t, "audit005.example.net")
	startH3 := func(t *testing.T, conns *connections, handler http.Handler) (*Server, int) {
		t.Helper()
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
		srv := serve(t.Context(), ln, ServerOptions{
			Handler:   handler,
			TLS:       &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
			HTTP3:     true,
			HTTP3Conn: pc,
			Trusted:   conns.trusted,
			Failed:    func(err error) { t.Errorf("server failed: %v", err) },
		}, conns)
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		})
		ua, ok := srv.HTTP3Addr().(*net.UDPAddr)
		if !ok {
			t.Fatalf("HTTP3Addr = %T, want *net.UDPAddr", srv.HTTP3Addr())
		}
		return srv, ua.Port
	}

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})

	// 1. Per-source connection limit refuses excess QUIC connections and reports them in Server.Connections().
	t.Run("PerSourceLimit", func(t *testing.T) {
		srv, port := startH3(t, &connections{limit: 10, ofPeer: 2}, okHandler)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		dialTLS := &tls.Config{RootCAs: pool, ServerName: "audit005.example.net", NextProtos: []string{http3.NextProtoH3}, MinVersion: tls.VersionTLS13}

		var conns []*quic.Conn
		for i := range 2 {
			c, err := quic.DialAddr(t.Context(), addr, dialTLS, nil)
			if err != nil {
				t.Fatalf("dial #%d: %v", i+1, err)
			}
			defer func() { _ = c.CloseWithError(0, "") }()
			conns = append(conns, c)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			open, _, _ := srv.Connections()
			if open == 2 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if open, _, _ := srv.Connections(); open != 2 {
			t.Fatalf("open connections = %d, want 2", open)
		}

		// Dial 3 more from the same source: all must be refused with ErrCodeExcessiveLoad and counted.
		wantCode := quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad)
		for i := range 3 {
			c, err := quic.DialAddr(t.Context(), addr, dialTLS, nil)
			var closeErr error
			if err != nil {
				closeErr = err
			} else {
				defer func() { _ = c.CloseWithError(0, "") }()
				select {
				case <-c.Context().Done():
					closeErr = context.Cause(c.Context())
				case <-time.After(2 * time.Second):
					t.Fatalf("excess H3 connection #%d was not closed by per-source limit", i+1)
				}
			}
			var appErr *quic.ApplicationError
			if !errors.As(closeErr, &appErr) || appErr.ErrorCode != wantCode {
				t.Fatalf("excess H3 connection #%d error = %v, want *quic.ApplicationError code %#x", i+1, closeErr, wantCode)
			}
		}
		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			_, refused, _ := srv.Connections()
			if refused >= 3 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		open, refused, _ := srv.Connections()
		if open != 2 || refused < 3 {
			t.Fatalf("Connections() = (open=%d, refused=%d), want (2, >=3)", open, refused)
		}

		// Closing the 2 valid connections drops open count back to 0.
		for _, c := range conns {
			_ = c.CloseWithError(0, "")
		}
		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if o, _, _ := srv.Connections(); o == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if o, _, _ := srv.Connections(); o != 0 {
			t.Fatalf("open connections after close = %d, want 0", o)
		}
	})

	// 2. Global connection limit evicts the least-recently-used idle HTTP/3 connection.
	t.Run("GlobalLRUEviction", func(t *testing.T) {
		srv, port := startH3(t, &connections{limit: 2, ofPeer: 5}, okHandler)
		url := fmt.Sprintf("https://127.0.0.1:%d/", port)
		makeClient := func() (*http.Client, func()) {
			tr := &http3.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "audit005.example.net", MinVersion: tls.VersionTLS13},
			}
			return &http.Client{Transport: tr}, func() { _ = tr.Close() }
		}
		doGet := func(c *http.Client) {
			t.Helper()
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
			res, err := c.Do(req)
			if err != nil {
				t.Fatalf("H3 GET failed: %v", err)
			}
			_, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK || res.ProtoMajor != 3 {
				t.Fatalf("H3 GET status=%d proto=%s, want 200 HTTP/3", res.StatusCode, res.Proto)
			}
		}

		c1, close1 := makeClient()
		defer close1()
		doGet(c1)

		c2, close2 := makeClient()
		defer close2()
		doGet(c2)

		// Refresh c1 so c2 becomes the least-recently-used idle connection.
		doGet(c1)

		c3, close3 := makeClient()
		defer close3()
		doGet(c3)

		open, _, evicted := srv.Connections()
		if open != 2 || evicted != 1 {
			t.Fatalf("Connections() after 3rd client at limit=2: open=%d evicted=%d, want (2, 1)", open, evicted)
		}
		// c1 (refreshed) and c3 must reuse their existing connections without triggering any new eviction.
		doGet(c1)
		doGet(c3)
		if open, _, evicted := srv.Connections(); open != 2 || evicted != 1 {
			t.Fatalf("Connections() after reusing c1 and c3: open=%d evicted=%d, want (2, 1) (c1 or c3 was wrongly evicted)", open, evicted)
		}
		// Calling c2 must force a transparent redial and evict the now-LRU c1 (evicted increments to 2).
		doGet(c2)
		if open, _, evicted := srv.Connections(); open != 2 || evicted != 2 {
			t.Fatalf("Connections() after redialing evicted c2: open=%d evicted=%d, want (2, 2)", open, evicted)
		}
	})

	// 2b. End-to-end busy-connection protection over real HTTP/3 proves ConnContext + beginRequest/endRequest
	//     prevent evicting a connection with an active in-flight request.
	t.Run("RealHTTP3BusyConnectionNotEvicted", func(t *testing.T) {
		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		busyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/hold" {
				select {
				case entered <- struct{}{}:
				default:
				}
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "done")
		})
		srv, port := startH3(t, &connections{limit: 1, ofPeer: 5}, busyHandler)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		holdURL := fmt.Sprintf("https://127.0.0.1:%d/hold", port)

		tr1 := &http3.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "audit005.example.net", MinVersion: tls.VersionTLS13},
		}
		defer func() { _ = tr1.Close() }()
		client1 := &http.Client{Transport: tr1}

		reqDone := make(chan error, 1)
		go func() {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, holdURL, nil)
			res, err := client1.Do(req)
			if err != nil {
				reqDone <- err
				return
			}
			_, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK {
				reqDone <- fmt.Errorf("status=%d", res.StatusCode)
				return
			}
			reqDone <- nil
		}()

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("busy HTTP/3 handler did not start")
		}

		// With the sole connection busy (limit=1), a second connection MUST be refused with ErrCodeExcessiveLoad
		// rather than evicting the active in-flight request.
		dialTLS := &tls.Config{RootCAs: pool, ServerName: "audit005.example.net", NextProtos: []string{http3.NextProtoH3}, MinVersion: tls.VersionTLS13}
		wantCode := quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad)
		c2, err := quic.DialAddr(t.Context(), addr, dialTLS, nil)
		var closeErr error
		if err != nil {
			closeErr = err
		} else {
			defer func() { _ = c2.CloseWithError(0, "") }()
			select {
			case <-c2.Context().Done():
				closeErr = context.Cause(c2.Context())
			case <-time.After(2 * time.Second):
				t.Fatal("2nd H3 connection was not refused while sole connection was busy")
			}
		}
		var appErr *quic.ApplicationError
		if !errors.As(closeErr, &appErr) || appErr.ErrorCode != wantCode {
			t.Fatalf("2nd H3 connection error = %v, want *quic.ApplicationError code %#x", closeErr, wantCode)
		}
		if open, refused, evicted := srv.Connections(); open != 1 || refused < 1 || evicted != 0 {
			t.Fatalf("while busy: Connections() = (open=%d, refused=%d, evicted=%d), want (1, >=1, 0)", open, refused, evicted)
		}

		// Release the active request; client1 completes 200 OK and now becomes quiet/evictable.
		close(release)
		if err := <-reqDone; err != nil {
			t.Fatalf("busy HTTP/3 request failed: %v", err)
		}

		// Now a new connection succeeds by evicting the now-quiet client1 connection.
		tr2 := &http3.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "audit005.example.net", MinVersion: tls.VersionTLS13},
		}
		defer func() { _ = tr2.Close() }()
		client2 := &http.Client{Transport: tr2}
		req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", port), nil)
		res2, err := client2.Do(req2)
		if err != nil {
			t.Fatalf("client2 GET after client1 became quiet failed: %v", err)
		}
		_, _ = io.ReadAll(res2.Body)
		_ = res2.Body.Close()
		if open, _, evicted := srv.Connections(); open != 1 || evicted != 1 {
			t.Fatalf("after quiet eviction: Connections() = (open=%d, evicted=%d), want (1, 1)", open, evicted)
		}
	})

	// 3. Shutdown drains h3Done promptly even with idle QUIC connections open.
	t.Run("ShutdownDrainsIdleConnections", func(t *testing.T) {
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
			Handler:   okHandler,
			TLS:       &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
			HTTP3:     true,
			HTTP3Conn: pc,
			Failed:    func(err error) { t.Errorf("server failed: %v", err) },
		})
		ua, ok := srv.HTTP3Addr().(*net.UDPAddr)
		if !ok {
			t.Fatalf("HTTP3Addr = %T, want *net.UDPAddr", srv.HTTP3Addr())
		}
		dialTLS := &tls.Config{RootCAs: pool, ServerName: "audit005.example.net", NextProtos: []string{http3.NextProtoH3}, MinVersion: tls.VersionTLS13}
		idle, err := quic.DialAddr(t.Context(), fmt.Sprintf("127.0.0.1:%d", ua.Port), dialTLS, nil)
		if err != nil {
			t.Fatalf("dial idle: %v", err)
		}
		defer func() { _ = idle.CloseWithError(0, "") }()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if o, _, _ := srv.Connections(); o == 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if o, _, _ := srv.Connections(); o != 1 {
			t.Fatalf("open connections before Shutdown = %d, want 1", o)
		}
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		start := time.Now()
		if err := srv.Shutdown(shutCtx); err != nil {
			t.Fatalf("Shutdown with idle QUIC conn returned error: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Fatalf("Shutdown with idle QUIC conn took %v, expected prompt closeQuiet drain", elapsed)
		}
		select {
		case <-srv.h3Done:
		default:
			t.Fatal("h3Done was not closed after Shutdown")
		}
	})

	// 4. Unit test for IPv6 /56 grouping, trusted proxy exemption, fair busy preemption (060),
	//    busy non-eviction for single-conn/trusted peers, quiet eviction, and zero peer map leak.
	t.Run("IPv6Slash56TrustedAndBusyRefusal", func(t *testing.T) {
		trustedProxy := netip.MustParseAddr("2001:db8::ffff")
		qc := newQUICConnections(3, 2, func(a netip.Addr) bool { return a == trustedProxy })

		c1 := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1001})
		c2 := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::2"), Port: 1002})
		c3 := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::3"), Port: 1003})
		cTrusted := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::ffff"), Port: 1004})
		cOther := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("2001:db8:0:100::1"), Port: 1005})
		cThird := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("2001:db8:0:200::1"), Port: 1006})

		if !qc.add(c1) || !qc.add(c2) {
			t.Fatal("first 2 conns in /56 must succeed")
		}
		// 3rd distinct IPv6 in same /56 must be refused.
		if qc.add(c3) {
			t.Fatal("3rd distinct IPv6 in same /56 should be refused")
		}
		// Trusted proxy in the saturated /56 is exempted and admitted.
		if !qc.add(cTrusted) {
			t.Fatal("trusted proxy inside saturated /56 should be exempted")
		}
		// Mark all 3 open connections as busy. Because 2001:db8::/56 holds 2 untrusted busy
		// connections, cOther from a new /56 fairly preempts oldest c1 (task 060).
		qc.beginRequest(c1)
		qc.beginRequest(c2)
		qc.beginRequest(cTrusted)
		if !qc.add(cOther) {
			t.Fatal("cOther should fairly preempt oldest busy conn of multi-connection untrusted /56")
		}
		if !c1.closed.Load() || cTrusted.closed.Load() {
			t.Fatalf("closed flags: c1=%v cTrusted=%v, want true/false", c1.closed.Load(), cTrusted.closed.Load())
		}
		// Now every untrusted /56 holds only 1 busy connection (plus trusted proxy):
		// a new /56 (cThird) MUST be refused (never evict single-conn or trusted busy conns).
		qc.beginRequest(cOther)
		if qc.add(cThird) {
			t.Fatal("should refuse new conn when only single-conn untrusted and trusted conns are busy")
		}
		// Finish request on c2 (making c2 quiet) -> cThird evicts quiet c2 cleanly.
		qc.endRequest(c2)
		if !qc.add(cThird) {
			t.Fatal("cThird should succeed by evicting quiet c2")
		}
		if !c2.closed.Load() {
			t.Fatal("evicted c2 should have been closed")
		}
		open, refused, evicted := qc.stats()
		if open != 3 || refused != 2 || evicted != 2 {
			t.Fatalf("stats = (%d, %d, %d), want (3, 2, 2)", open, refused, evicted)
		}
		// Remove remaining conns -> peers and untrusted maps must be completely empty.
		qc.remove(cTrusted)
		qc.remove(cOther)
		qc.remove(cThird)
		qc.mu.Lock()
		remPeers, remUntrusted := len(qc.peers), len(qc.untrusted)
		qc.mu.Unlock()
		if open, _, _ := qc.stats(); open != 0 || remPeers != 0 || remUntrusted != 0 {
			t.Fatalf("after cleanup: open=%d peers=%d untrusted=%d, want 0/0/0", open, remPeers, remUntrusted)
		}
	})
}

type fakeQUICConn struct {
	remote    net.Addr
	ctx       context.Context
	cancel    context.CancelFunc
	closed    atomic.Bool
	closeCode atomic.Uint64
}

func newFakeQUICConn(remote net.Addr) *fakeQUICConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &fakeQUICConn{remote: remote, ctx: ctx, cancel: cancel}
}

func (f *fakeQUICConn) RemoteAddr() net.Addr     { return f.remote }
func (f *fakeQUICConn) Context() context.Context { return f.ctx }
func (f *fakeQUICConn) CloseWithError(code quic.ApplicationErrorCode, _ string) error {
	f.closeCode.Store(uint64(code))
	f.closed.Store(true)
	f.cancel()
	return nil
}

func buildMaxSizeWireQuery(t *testing.T, qname string, qtype dns.Type) []byte {
	t.Helper()
	n, err := dns.ParseName(qname)
	if err != nil {
		t.Fatal(err)
	}
	// Header (12) + QNAME + QTYPE/QCLASS (4) + OPT RR fixed (11) + Padding opt hdr (4).
	padLen := dns.MaxMessageLen - (12 + n.Len() + 4 + 11 + 4)
	padOpts, err := dns.Options(nil).Append(dns.OptionPadding, make([]byte, padLen))
	if err != nil {
		t.Fatalf("append EDNS padding: %v", err)
	}
	var b dns.Builder
	buf := make([]byte, dns.MaxMessageLen)
	b.Reset(buf, dns.Header{ID: 0x4299, RecursionDesired: true})
	if err := b.SetEDNS(dns.EDNS{UDPSize: 4096, Options: padOpts}); err != nil {
		t.Fatalf("SetEDNS: %v", err)
	}
	if err := b.AddQuestion(dns.Question{Name: n, Type: qtype, Class: dns.ClassIN}); err != nil {
		t.Fatalf("AddQuestion: %v", err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if len(wire) != dns.MaxMessageLen {
		t.Fatalf("wire query len = %d, want %d", len(wire), dns.MaxMessageLen)
	}
	return append([]byte(nil), wire...)
}

func TestAudit029HTTP3QUICWindowsAndStreamLimits(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	x.put("example.com", "www", "A", "198.51.100.77")
	admin := x.signedIn("admin", true, false)
	_, editorTok := x.addToken(admin, auth.NewToken{
		Name:  "h3-large-import",
		Scope: auth.Scope{Role: auth.Editor, AllZones: true},
	})
	x.DoH = server.NewResponderWithOptions(server.ResponderOptions{Source: x.store.Store})

	cert, pool := generateH3TestCert(t, "audit029.example.net")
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
		Handler:   Site(x.API, http.NotFoundHandler()),
		TLS:       &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
		HTTP3:     true,
		HTTP3Conn: pc,
		Failed:    func(err error) { t.Errorf("server failed: %v", err) },
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	// 1. Inspect the server's QUICConfig directly to verify all ceilings against HTTP/2 parity.
	qcfg := srv.h3.QUICConfig
	if qcfg == nil {
		t.Fatal("srv.h3.QUICConfig is nil")
	}
	if qcfg.MaxIncomingStreams <= 0 || qcfg.MaxIncomingStreams > 20 {
		t.Fatalf("MaxIncomingStreams = %d, want in (0, 20]", qcfg.MaxIncomingStreams)
	}
	if qcfg.MaxIncomingUniStreams <= 0 || qcfg.MaxIncomingUniStreams > 8 {
		t.Fatalf("MaxIncomingUniStreams = %d, want in (0, 8]", qcfg.MaxIncomingUniStreams)
	}
	if qcfg.InitialStreamReceiveWindow == 0 || qcfg.InitialStreamReceiveWindow > 64<<10 || qcfg.MaxStreamReceiveWindow != qcfg.InitialStreamReceiveWindow {
		t.Fatalf("stream receive window = (%d, %d), want fixed <= 64 KiB", qcfg.InitialStreamReceiveWindow, qcfg.MaxStreamReceiveWindow)
	}
	if qcfg.InitialConnectionReceiveWindow == 0 || qcfg.InitialConnectionReceiveWindow > 128<<10 || qcfg.MaxConnectionReceiveWindow != qcfg.InitialConnectionReceiveWindow {
		t.Fatalf("connection receive window = (%d, %d), want fixed <= 128 KiB", qcfg.InitialConnectionReceiveWindow, qcfg.MaxConnectionReceiveWindow)
	}
	if qcfg.Allow0RTT {
		t.Fatal("Allow0RTT must remain false")
	}

	ua, ok := srv.HTTP3Addr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("HTTP3Addr = %T, want *net.UDPAddr", srv.HTTP3Addr())
	}
	addr := fmt.Sprintf("127.0.0.1:%d", ua.Port)

	// 2. Raw QUIC client (ALPN h3) cannot open more than 8 concurrent unidirectional streams
	//    or more than 20 concurrent bidirectional streams.
	t.Run("UniAndBidiStreamLimits", func(t *testing.T) {
		dialTLS := &tls.Config{
			RootCAs:    pool,
			ServerName: "audit029.example.net",
			NextProtos: []string{http3.NextProtoH3},
			MinVersion: tls.VersionTLS13,
		}
		qconn, err := quic.DialAddr(t.Context(), addr, dialTLS, nil)
		if err != nil {
			t.Fatalf("quic.DialAddr: %v", err)
		}
		defer func() { _ = qconn.CloseWithError(0, "") }()

		for i := range int(qcfg.MaxIncomingUniStreams) {
			if _, err := qconn.OpenUniStream(); err != nil {
				t.Fatalf("OpenUniStream #%d failed unexpectedly: %v", i+1, err)
			}
		}
		if _, err := qconn.OpenUniStream(); err == nil {
			t.Fatalf("expected OpenUniStream #%d to fail under MaxIncomingUniStreams=%d", qcfg.MaxIncomingUniStreams+1, qcfg.MaxIncomingUniStreams)
		}
		uniCtx, uniCancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		defer uniCancel()
		if _, err := qconn.OpenUniStreamSync(uniCtx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("OpenUniStreamSync past limit err = %v, want context.DeadlineExceeded", err)
		}

		for i := range int(qcfg.MaxIncomingStreams) {
			if _, err := qconn.OpenStream(); err != nil {
				t.Fatalf("OpenStream #%d failed unexpectedly: %v", i+1, err)
			}
		}
		if _, err := qconn.OpenStream(); err == nil {
			t.Fatalf("expected OpenStream #%d to fail under MaxIncomingStreams=%d", qcfg.MaxIncomingStreams+1, qcfg.MaxIncomingStreams)
		}
		bidiCtx, bidiCancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		defer bidiCancel()
		if _, err := qconn.OpenStreamSync(bidiCtx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("OpenStreamSync past limit err = %v, want context.DeadlineExceeded", err)
		}
	})

	// 3. Real HTTP/3 client succeeds with a 65,535-byte DoH POST query and a ~900 KiB API POST body
	//    (near the 1 MiB maxBody limit) over the fixed 64 KiB stream / 128 KiB connection windows.
	t.Run("MaxSizeDoHAndNear1MiBAPIBodyOverHTTP3", func(t *testing.T) {
		h3Tr := &http3.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "audit029.example.net", MinVersion: tls.VersionTLS13},
		}
		defer func() { _ = h3Tr.Close() }()
		client := &http.Client{Transport: h3Tr}

		// (a) 65,535-byte DoH POST query.
		maxQuery := buildMaxSizeWireQuery(t, "www.example.com.", dns.TypeA)
		dohURL := fmt.Sprintf("https://127.0.0.1:%d/dns-query", ua.Port)
		reqDoH, err := http.NewRequestWithContext(t.Context(), http.MethodPost, dohURL, bytes.NewReader(maxQuery))
		if err != nil {
			t.Fatal(err)
		}
		reqDoH.Header.Set("Content-Type", dohMediaType)
		reqDoH.Header.Set("Accept", dohMediaType)
		resDoH, err := client.Do(reqDoH)
		if err != nil {
			t.Fatalf("HTTP/3 65535B DoH POST failed: %v", err)
		}
		dohBody, _ := io.ReadAll(resDoH.Body)
		_ = resDoH.Body.Close()
		if resDoH.StatusCode != http.StatusOK || resDoH.ProtoMajor != 3 {
			t.Fatalf("HTTP/3 65535B DoH POST status=%d proto=%s, want 200 HTTP/3", resDoH.StatusCode, resDoH.Proto)
		}
		var m dns.Message
		if err := m.Unpack(dohBody); err != nil || m.Header.RCode != dns.RCodeNoError {
			t.Fatalf("HTTP/3 65535B DoH reply unpack err=%v rcode=%v", err, m.Header.RCode)
		}
		foundIP := false
		for r := range m.Records(dns.SectionAnswer) {
			if r.Type == dns.TypeA && len(r.Data) == 4 && netip.AddrFrom4([4]byte(r.Data)).String() == "198.51.100.77" {
				foundIP = true
			}
		}
		if !foundIP {
			t.Fatal("HTTP/3 65535B DoH reply missing 198.51.100.77")
		}

		// (b) ~950 KiB API POST /zones/example.com/import?dry_run=true body over HTTP/3
		//     (900 multi-string TXT records stays within the 1000-change atomic limit while
		//     streaming near the 1 MiB maxBody ceiling across 15+ 64 KiB QUIC stream windows).
		var zoneBuf strings.Builder
		zoneBuf.WriteString("$ORIGIN example.com.\n$TTL 300\n")
		chunk := strings.Repeat("a", 200)
		for i := range 900 {
			fmt.Fprintf(&zoneBuf, "h%04d 300 IN TXT %q %q %q %q %q\n", i, chunk, chunk, chunk, chunk, chunk)
		}
		payload, err := json.Marshal(map[string]any{
			"format":  "bind",
			"content": zoneBuf.String(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(payload) < 850<<10 || len(payload) >= maxBody {
			t.Fatalf("large API payload len = %d, want in [850 KiB, 1 MiB)", len(payload))
		}
		importURL := fmt.Sprintf("https://127.0.0.1:%d/api/v1/zones/example.com/import?dry_run=true", ua.Port)
		reqImp, err := http.NewRequestWithContext(t.Context(), http.MethodPost, importURL, bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		reqImp.Header.Set("Authorization", "Bearer "+editorTok)
		reqImp.Header.Set("Content-Type", "application/json")
		resImp, err := client.Do(reqImp)
		if err != nil {
			t.Fatalf("HTTP/3 large API POST failed: %v", err)
		}
		impBody, _ := io.ReadAll(resImp.Body)
		_ = resImp.Body.Close()
		if resImp.StatusCode != http.StatusOK || resImp.ProtoMajor != 3 {
			t.Fatalf("HTTP/3 large API POST status=%d proto=%s body=%s, want 200 HTTP/3", resImp.StatusCode, resImp.Proto, impBody)
		}
	})
}

func TestAudit060HTTP3BusyPreemptionAndAdaptiveOverloadWrite(t *testing.T) {
	t.Run("QUIC4x64BusySaturationPreemptsOldestAttacker", func(t *testing.T) {
		qc := newQUICConnections(maxConnections, peerConnections, nil)
		if qc.overloaded() {
			t.Fatal("empty quicConnections should not be overloaded")
		}

		attackers := make([][]*fakeQUICConn, 4)
		totalAdded := 0
		for p := range 4 {
			attackers[p] = make([]*fakeQUICConn, 0, peerConnections)
			for i := 1; i <= peerConnections; i++ {
				ip := fmt.Sprintf("2001:db8:1:%x::%x", p<<8, i)
				c := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP(ip), Port: 50000 + p*100 + i})
				if !qc.add(c) {
					t.Fatalf("attacker %d QUIC conn %d (%s) unexpectedly refused", p, i, ip)
				}
				qc.beginRequest(c)
				attackers[p] = append(attackers[p], c)
				totalAdded++
				if totalAdded == maxConnections/2 && qc.overloaded() {
					t.Fatalf("overloaded() = true at %d/%d, want false at 50%%", totalAdded, maxConnections)
				}
				if totalAdded == maxConnections/2+1 && !qc.overloaded() {
					t.Fatalf("overloaded() = false at %d/%d, want true above 50%%", totalAdded, maxConnections)
				}
			}
		}

		// Simulate overlapping HTTP/3 stream churn (busy 1 -> 2 -> 1) on oldest attacker conn:
		// must NOT refresh its age or move it to the back of LRU.
		qc.beginRequest(attackers[0][0])
		qc.endRequest(attackers[0][0])

		// 65th connection from attacker 0 must still be refused by peerConnections=64.
		extraAtk := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("2001:db8:1:0::ff"), Port: 60001})
		if qc.add(extraAtk) {
			t.Fatal("65th QUIC connection from saturated attacker /56 should be refused")
		}

		// 4 new legitimate origins must each succeed immediately, evicting attackers[0..3][0] in order.
		legit := make([]*fakeQUICConn, 0, 4)
		for l := range 4 {
			ip := fmt.Sprintf("2001:db8:2:%x::1", l<<8)
			c := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP(ip), Port: 61000 + l})
			if !qc.add(c) {
				t.Fatalf("legitimate QUIC origin #%d (%s) refused under 4x64 busy saturation", l+1, ip)
			}
			qc.beginRequest(c)
			legit = append(legit, c)
			if !attackers[l][0].closed.Load() {
				t.Fatalf("attackers[%d][0] was not closed on busy preemption", l)
			}
			if got := quic.ApplicationErrorCode(attackers[l][0].closeCode.Load()); got != quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad) {
				t.Fatalf("attackers[%d][0] close code = %#x, want ErrCodeExcessiveLoad (%#x)", l, got, http3.ErrCodeExcessiveLoad)
			}
		}

		open, refused, evicted := qc.stats()
		if open != maxConnections || refused != 1 || evicted != 4 {
			t.Fatalf("stats = (open=%d, refused=%d, evicted=%d), want (%d, 1, 4)", open, refused, evicted, maxConnections)
		}

		for p := range 4 {
			for i := 1; i < peerConnections; i++ {
				qc.remove(attackers[p][i])
			}
		}
		for _, c := range legit {
			qc.remove(c)
		}
		qc.mu.Lock()
		remPeers, remUntrusted := len(qc.peers), len(qc.untrusted)
		qc.mu.Unlock()
		if open, _, _ := qc.stats(); open != 0 || remPeers != 0 || remUntrusted != 0 || qc.overloaded() {
			t.Fatalf("after cleanup: open=%d peers=%d untrusted=%d overloaded=%v, want 0/0/0/false",
				open, remPeers, remUntrusted, qc.overloaded())
		}
	})

	t.Run("QUICTrustedProxyBusyNeverPreempted", func(t *testing.T) {
		proxyAddr := netip.MustParseAddr("2001:db8::ffff")
		qc := newQUICConnections(4, 2, func(a netip.Addr) bool { return a == proxyAddr })

		proxies := make([]*fakeQUICConn, 0, 4)
		for i := range 4 {
			c := newFakeQUICConn(&net.UDPAddr{IP: proxyAddr.AsSlice(), Port: 62000 + i})
			if !qc.add(c) {
				t.Fatalf("trusted proxy QUIC conn #%d refused", i+1)
			}
			qc.beginRequest(c)
			proxies = append(proxies, c)
		}
		if qc.add(newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("2001:db8:9::1"), Port: 62100})) {
			t.Fatal("untrusted peer must never preempt busy trusted proxy QUIC connections")
		}

		// Replace 3 trusted slots with 2 untrusted attacker conns + 1 single-conn untrusted peer.
		qc.remove(proxies[1])
		qc.remove(proxies[2])
		qc.remove(proxies[3])
		atk1 := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("2001:db8:300::1"), Port: 62101})
		atk2 := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("2001:db8:300::2"), Port: 62102})
		single := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("2001:db8:400::1"), Port: 62103})
		if !qc.add(atk1) || !qc.add(atk2) || !qc.add(single) {
			t.Fatal("attacker and single conns should be admitted")
		}
		qc.beginRequest(atk1)
		qc.beginRequest(atk2)
		qc.beginRequest(single)

		incoming := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("2001:db8:500::1"), Port: 62104})
		if !qc.add(incoming) {
			t.Fatal("incoming legitimate peer should preempt multi-connection untrusted attacker")
		}
		if !atk1.closed.Load() || proxies[0].closed.Load() || single.closed.Load() {
			t.Fatalf("closed flags: atk1=%v proxy=%v single=%v, want true/false/false",
				atk1.closed.Load(), proxies[0].closed.Load(), single.closed.Load())
		}
	})

	t.Run("QUICSingleConnAndSameOriginNoSelfEviction", func(t *testing.T) {
		singleQC := newQUICConnections(4, 4, nil)
		for i := range 4 {
			c := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP(fmt.Sprintf("198.51.100.%d", i+1)), Port: 63000 + i})
			if !singleQC.add(c) {
				t.Fatalf("single QUIC conn #%d refused", i+1)
			}
			singleQC.beginRequest(c)
		}
		if singleQC.add(newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("198.51.100.99"), Port: 63099})) {
			t.Fatal("5th peer must be refused when every QUIC peer has only 1 busy connection")
		}
		if _, refused, evicted := singleQC.stats(); refused != 1 || evicted != 0 {
			t.Fatalf("single-conn QUIC stats: refused=%d evicted=%d, want (1, 0)", refused, evicted)
		}

		sameQC := newQUICConnections(4, 10, nil)
		for i := range 4 {
			c := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 63100 + i})
			if !sameQC.add(c) {
				t.Fatalf("same-origin QUIC conn #%d refused", i+1)
			}
			sameQC.beginRequest(c)
		}
		if sameQC.add(newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 63199})) {
			t.Fatal("same origin must never self-evict its own busy QUIC connections")
		}
		if _, refused, evicted := sameQC.stats(); refused != 1 || evicted != 0 {
			t.Fatalf("same-origin QUIC stats: refused=%d evicted=%d, want (1, 0)", refused, evicted)
		}
	})

	t.Run("HTTP3AdaptiveOverloadWriteDeadline", func(t *testing.T) {
		x := newTester(t)
		staticHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "asset")
		})
		cert, _ := generateH3TestCert(t, "audit060.example.net")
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
			Handler:   Site(x.API, staticHandler),
			TLS:       &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
			HTTP3:     true,
			HTTP3Conn: pc,
			Failed:    func(err error) { t.Errorf("server failed: %v", err) },
		})
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()

		checkDeadlines := func(label, rawURL string, want time.Duration, wantStatus int) {
			t.Helper()
			spy := &deadlineSpyWriter{}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.ProtoMajor = 3
			req.RemoteAddr = "198.51.100.70:44300"
			before := time.Now()
			srv.h3.Handler.ServeHTTP(spy, req)
			if spy.status != wantStatus {
				t.Fatalf("%s status = %d, want %d", label, spy.status, wantStatus)
			}
			if len(spy.writeDeadline) == 0 {
				t.Fatalf("%s recorded no write deadlines", label)
			}
			for i, dl := range spy.writeDeadline {
				if dl.IsZero() {
					t.Fatalf("%s writeDeadline[%d] unexpectedly cleared on HTTP/3", label, i)
				}
				if d := dl.Sub(before); d < want-2*time.Second || d > want+2*time.Second {
					t.Fatalf("%s writeDeadline[%d] = %v, want ~%v", label, i, d, want)
				}
			}
		}

		// Below 50%: normal writeTime (60s) on /assets/* and /api/v1/openapi.json.
		checkDeadlines("normal_h3_asset", "https://ns1.example.net/assets/app.js", writeTime, http.StatusOK)
		checkDeadlines("normal_h3_openapi", "https://ns1.example.net/api/v1/openapi.json", writeTime, http.StatusOK)

		// Push h3Conns above 50% (129/256) using fake QUIC connections across distinct /56 prefixes.
		fakes := make([]*fakeQUICConn, 0, maxConnections/2+1)
		for i := range maxConnections/2 + 1 {
			ip := fmt.Sprintf("2001:db8:5:%x::%x", (i/peerConnections)<<8, (i%peerConnections)+1)
			fc := newFakeQUICConn(&net.UDPAddr{IP: net.ParseIP(ip), Port: 55000 + i})
			if !srv.h3Conns.add(fc) {
				t.Fatalf("fake h3 conn #%d refused", i+1)
			}
			fakes = append(fakes, fc)
		}
		if !srv.h3Conns.overloaded() {
			t.Fatal("expected srv.h3Conns.overloaded() == true at 129/256")
		}

		// Above 50%: overloadWriteTime (5s) on /assets/*, /api/v1/openapi.json, and 404.
		checkDeadlines("overloaded_h3_asset", "https://ns1.example.net/assets/app.js", overloadWriteTime, http.StatusOK)
		checkDeadlines("overloaded_h3_openapi", "https://ns1.example.net/api/v1/openapi.json", overloadWriteTime, http.StatusOK)
		checkDeadlines("overloaded_h3_404", "https://ns1.example.net/api/v1/no-such-route", overloadWriteTime, http.StatusNotFound)

		// Drain fakes back to 0 -> returns to writeTime (60s).
		for _, fc := range fakes {
			srv.h3Conns.remove(fc)
		}
		if srv.h3Conns.overloaded() {
			t.Fatal("expected srv.h3Conns.overloaded() == false after draining")
		}
		checkDeadlines("recovered_h3_asset", "https://ns1.example.net/assets/app.js", writeTime, http.StatusOK)
	})
}

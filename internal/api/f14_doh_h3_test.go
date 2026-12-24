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

	"github.com/quic-go/quic-go/http3"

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

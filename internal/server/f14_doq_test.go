package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func generateTestTLSCert(t *testing.T, cn string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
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
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: cert}, pool
}

func doqRoundTrip(t *testing.T, conn *quic.Conn, query []byte) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync: %v", err)
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(query)&0xffff))
	if _, err := st.Write(hdr[:]); err != nil {
		t.Fatalf("write len: %v", err)
	}
	if _, err := st.Write(query); err != nil {
		t.Fatalf("write query: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	var respHdr [2]byte
	if _, err := io.ReadFull(st, respHdr[:]); err != nil {
		t.Fatalf("read resp len: %v", err)
	}
	respLen := int(binary.BigEndian.Uint16(respHdr[:]))
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(st, resp); err != nil {
		t.Fatalf("read resp body: %v", err)
	}
	return resp
}

func TestF14DoQQueriesConcurrencyHotReloadAndLimits(t *testing.T) {
	s := newSigning(t)
	s.zone("example.com", 0)
	s.set("example.com", "www", dns.TypeA, "198.51.100.42")

	var logMu sync.Mutex
	var logged []QueryLogEvent
	resp := NewResponderWithOptions(ResponderOptions{
		Source: s.Store,
		Logger: &logs{},
		OnQueryLog: func(ev QueryLogEvent) {
			logMu.Lock()
			logged = append(logged, ev)
			logMu.Unlock()
		},
	})
	resp.SetLogging(true, false)

	// Hot-reloadable cert provider: start with certA, later swap to certB.
	certA, poolA := generateTestTLSCert(t, "doq-a.example.net")
	certB, poolB := generateTestTLSCert(t, "doq-b.example.net")
	var currentCert atomic.Pointer[tls.Certificate]
	currentCert.Store(&certA)

	l, err := Listen(context.Background(), Options{
		DoQAddress: "127.0.0.1:0",
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return currentCert.Load(), nil
			},
		},
		Handler: resp.Respond,
		Logger:  &logs{},
	})
	if err != nil {
		t.Fatalf("Listen DoQ: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = l.Shutdown(ctx)
	}()

	addrs := l.DoQAddrs()
	if len(addrs) != 1 {
		t.Fatalf("DoQAddrs = %v, want 1 addr", addrs)
	}
	addr := addrs[0].String()

	// 1. Dial DoQ connection with ALPN "doq" and TLS 1.3.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	connA, err := quic.DialAddr(ctx, addr, &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"doq"},
		RootCAs:    poolA,
		ServerName: "doq-a.example.net",
	}, nil)
	if err != nil {
		t.Fatalf("quic.DialAddr(A): %v", err)
	}
	defer func() { _ = connA.CloseWithError(DoQNoError, "") }()

	// Query with non-zero Message ID (RFC 9250 §4.2.1 tolerance & echo).
	qWire := buildECSQuery(t, "www.example.com.", dns.TypeA, false, nil)
	replyWire := doqRoundTrip(t, connA, qWire)
	m := unpackReply(t, replyWire)
	if m.Header.ID != 0x1337 || m.Header.RCode != dns.RCodeNoError {
		t.Fatalf("DoQ reply header = %+v, want ID=0x1337 NOERROR", m.Header)
	}
	if got := replyFirstA(t, &m); got != "198.51.100.42" {
		t.Fatalf("DoQ reply A = %s, want 198.51.100.42", got)
	}

	// Unhosted zone returns REFUSED over DoQ.
	qRefused := buildECSQuery(t, "unhosted.invalid.", dns.TypeA, false, nil)
	mRef := unpackReply(t, doqRoundTrip(t, connA, qRefused))
	if mRef.Header.RCode != dns.RCodeRefused {
		t.Fatalf("DoQ unhosted rcode = %v, want REFUSED", mRef.Header.RCode)
	}

	// 2. Concurrent bidirectional streams on the same DoQ connection.
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			r := doqRoundTrip(t, connA, qWire)
			rm := unpackReply(t, r)
			if rm.Header.RCode != dns.RCodeNoError || replyFirstA(t, &rm) != "198.51.100.42" {
				t.Errorf("concurrent DoQ stream unexpected reply: %+v", rm.Header)
			}
		})
	}
	wg.Wait()

	// 3. Hot-reload certificate from certA -> certB:
	// Existing connA stays alive AND new connB receives certB!
	currentCert.Store(&certB)
	mStillAlive := unpackReply(t, doqRoundTrip(t, connA, qWire))
	if replyFirstA(t, &mStillAlive) != "198.51.100.42" {
		t.Fatal("existing DoQ connection broke after certificate hot-reload")
	}

	connB, err := quic.DialAddr(ctx, addr, &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"doq"},
		RootCAs:    poolB,
		ServerName: "doq-b.example.net",
	}, nil)
	if err != nil {
		t.Fatalf("quic.DialAddr(B after hot-reload): %v", err)
	}
	defer func() { _ = connB.CloseWithError(DoQNoError, "") }()
	if got := connB.ConnectionState().TLS.PeerCertificates[0].Subject.CommonName; got != "doq-b.example.net" {
		t.Fatalf("new DoQ conn cert CN = %q, want doq-b.example.net", got)
	}
	mB := unpackReply(t, doqRoundTrip(t, connB, qWire))
	if replyFirstA(t, &mB) != "198.51.100.42" {
		t.Fatal("new DoQ connection after hot-reload failed")
	}

	// 4. Malformed framing (zero-length message) closes hostile connection with DoQProtocolError without affecting server.
	badConn, err := quic.DialAddr(ctx, addr, &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"doq"},
		RootCAs:    poolB,
		ServerName: "doq-b.example.net",
	}, nil)
	if err != nil {
		t.Fatalf("dial badConn: %v", err)
	}
	badStream, err := badConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open badStream: %v", err)
	}
	_, _ = badStream.Write([]byte{0, 0})
	_ = badStream.Close()
	buf := make([]byte, 16)
	if _, err := badStream.Read(buf); err == nil {
		t.Error("expected error reading response for zero-length DoQ frame")
	}
	_ = badConn.CloseWithError(DoQNoError, "")

	// 5. Verify DoQ stats and query log transport = "doq".
	stats := l.Stats()
	foundDoQ := false
	for _, a := range stats.Answers {
		if a.Transport == DoQ && a.Type == "A" && a.RCode == "NOERROR" && a.Count >= 14 {
			foundDoQ = true
		}
	}
	if !foundDoQ {
		t.Fatalf("Stats.Answers missing DoQ A/NOERROR >= 14: %+v", stats.Answers)
	}
	if stats.Times[DoQ].Sum < 0 {
		t.Fatalf("invalid DoQ times: %+v", stats.Times[DoQ])
	}
	logMu.Lock()
	doqLogs := 0
	for _, ev := range logged {
		if ev.Transport == DoQ {
			doqLogs++
		}
	}
	logMu.Unlock()
	if doqLogs < 14 {
		t.Fatalf("QueryLogEvents with Transport=DoQ = %d, want >= 14", doqLogs)
	}
}

func TestF14DoQConfigAndConnectionLimit(t *testing.T) {
	if _, err := prepareDoQConfig(nil); err == nil {
		t.Fatal("prepareDoQConfig(nil) should fail")
	}
	cert, pool := generateTestTLSCert(t, "limit.example.net")
	if _, err := prepareDoQConfig(&tls.Config{ //nolint:gosec // G402: intentionally testing MaxVersion < TLS 1.3 rejection
		Certificates: []tls.Certificate{cert},
		MaxVersion:   tls.VersionTLS12,
	}); err == nil {
		t.Fatal("prepareDoQConfig with MaxVersion TLS 1.2 should fail")
	}

	// Enforce perSource connection limit of 1.
	tun := defaultTuning()
	tun.perSource = 1
	l, err := listen(context.Background(), Options{
		DoQAddress: "127.0.0.1:0",
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		Handler: func(buf []byte, q Query) Reply {
			return bare(buf, q.Message, dns.RCodeNoError)
		},
		Logger: &logs{},
	}, tun)
	if err != nil {
		t.Fatalf("listen DoQ: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = l.Shutdown(ctx)
	}()

	addr := l.DoQAddrs()[0].String()
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"doq"}, RootCAs: pool, ServerName: "limit.example.net"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c1, err := quic.DialAddr(ctx, addr, clientTLS, nil)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer func() { _ = c1.CloseWithError(DoQNoError, "") }()
	// Ensure c1 is registered by running a query.
	_ = doqRoundTrip(t, c1, buildECSQuery(t, "www.example.com.", dns.TypeA, false, nil))

	// Second connection from same source should be closed with DoQInternalError and increment refused counter.
	c2, err := quic.DialAddr(ctx, addr, clientTLS, nil)
	if err == nil {
		defer func() { _ = c2.CloseWithError(DoQNoError, "") }()
		st, serr := c2.OpenStreamSync(ctx)
		if serr == nil {
			q := buildECSQuery(t, "www.example.com.", dns.TypeA, false, nil)
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(q)&0xffff))
			_, _ = st.Write(hdr[:])
			_, _ = st.Write(q)
			_ = st.Close()
			var b [4]byte
			_, _ = st.Read(b[:])
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if l.Stats().ConnectionsRefused >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if l.Stats().ConnectionsRefused < 1 {
		t.Fatalf("expected ConnectionsRefused >= 1, got %d", l.Stats().ConnectionsRefused)
	}

	// Verify Transport.String for all 6 transports.
	wantNames := map[Transport]string{
		UDP: "udp", TCP: "tcp", DoT: "dot", DoH: "doh", DoHH3: "doh-h3", DoQ: "doq",
	}
	for tr, want := range wantNames {
		if got := tr.String(); got != want {
			t.Errorf("Transport(%d).String() = %q, want %q", tr, got, want)
		}
	}

	// Also test RespondDoHHTTP3 directly.
	r := NewResponderWithOptions(ResponderOptions{Source: emptySource{}, Logger: &logs{}})
	if _, _, ok := r.RespondDoHHTTP3(ctx, netip.MustParseAddr("198.51.100.1"), 443, buildECSQuery(t, "a.example.", dns.TypeA, false, nil)); !ok {
		t.Fatal("RespondDoHHTTP3 failed")
	}
	if len(r.DoHStats().Answers) == 0 || r.DoHStats().Answers[0].Transport != DoHH3 {
		t.Fatalf("DoHStats = %+v, want DoHH3 answer", r.DoHStats().Answers)
	}
}

type emptySource struct{}

func (emptySource) Zones() *dns.Zones { return dns.NewZones(nil) }

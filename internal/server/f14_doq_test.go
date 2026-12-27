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
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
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
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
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

func buildMaxSizeDoQQuery(t *testing.T, qname string, qtype dns.Type) []byte {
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
	b.Reset(buf, dns.Header{ID: 0x2929, RecursionDesired: true})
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

func TestAudit029DoQAndXoQQUICWindowsAndStreamLimits(t *testing.T) {
	// 1. Unit check on doqConnTable.allowWindowIncrease global growth cap & cleanup.
	t.Run("DoQAllowWindowIncreaseCap", func(t *testing.T) {
		tab := newDoQConnTable(10, 10, 64<<10)
		c1 := new(quic.Conn)
		c2 := new(quic.Conn)
		untracked := new(quic.Conn)

		// Untracked/nil/zero/overflow requests must be denied without mutating state.
		if tab.allowWindowIncrease(nil, 1024) || tab.allowWindowIncrease(untracked, 1024) {
			t.Fatal("allowWindowIncrease must reject nil and untracked connections")
		}
		dc1, ok := tab.add(netip.MustParseAddr("192.0.2.1"), c1)
		if !ok {
			t.Fatal("add c1 failed")
		}
		dc2, ok := tab.add(netip.MustParseAddr("192.0.2.2"), c2)
		if !ok {
			t.Fatal("add c2 failed")
		}
		if tab.allowWindowIncrease(c1, 0) || tab.allowWindowIncrease(c1, math.MaxUint64) {
			t.Fatal("allowWindowIncrease must reject zero and overflow deltas")
		}
		if !tab.allowWindowIncrease(c1, 48<<10) {
			t.Fatal("expected first 48 KiB window growth to succeed")
		}
		if tab.allowWindowIncrease(c2, 32<<10) {
			t.Fatal("expected 32 KiB growth on c2 to fail (48 + 32 > 64 KiB cap)")
		}
		if !tab.allowWindowIncrease(c2, 16<<10) {
			t.Fatal("expected 16 KiB growth on c2 to fit exactly in 64 KiB cap")
		}
		if got := tab.windowExtraBytes(); got != 64<<10 {
			t.Fatalf("windowExtraBytes = %d, want %d", got, 64<<10)
		}
		// Removing c1 frees its 48 KiB immediately; removing c2 drops total back to 0.
		tab.remove(dc1)
		if got := tab.windowExtraBytes(); got != 16<<10 {
			t.Fatalf("windowExtraBytes after remove(c1) = %d, want %d", got, 16<<10)
		}
		if tab.allowWindowIncrease(c1, 1024) {
			t.Fatal("removed connection must not be granted window growth")
		}
		tab.remove(dc2)
		if got := tab.windowExtraBytes(); got != 0 {
			t.Fatalf("windowExtraBytes after remove(c2) = %d, want 0", got)
		}
	})

	// 2. Max-size 65,535-byte DoQ query (65,537 bytes framed) works under the tightened
	//    16 KiB -> 68 KiB stream and 32 KiB -> 128 KiB connection windows, both with default
	//    budget and when window growth is capped; unidirectional streams stay rejected.
	t.Run("MaxSize65535ByteDoQQueryAndNoUniStreams", func(t *testing.T) {
		s := newSigning(t)
		s.zone("example.com", 0)
		s.set("example.com", "www", dns.TypeA, "198.51.100.42")
		resp := NewResponderWithOptions(ResponderOptions{Source: s.Store, Logger: &logs{}})

		cert, pool := generateTestTLSCert(t, "doq-029.example.net")
		l, err := Listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler:    resp.Respond,
			Logger:     &logs{},
		})
		if err != nil {
			t.Fatalf("Listen DoQ: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = l.Shutdown(ctx)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := quic.DialAddr(ctx, l.DoQAddrs()[0].String(), &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"doq"},
			RootCAs:    pool,
			ServerName: "doq-029.example.net",
		}, nil)
		if err != nil {
			t.Fatalf("quic.DialAddr: %v", err)
		}
		defer func() { _ = conn.CloseWithError(DoQNoError, "") }()

		// Unidirectional streams are disabled on DoQ (MaxIncomingUniStreams = -1).
		if _, err := conn.OpenUniStream(); err == nil {
			t.Fatal("expected OpenUniStream on DoQ to fail under MaxIncomingUniStreams=-1")
		}

		// Send multiple back-to-back max-size (65,535 B) DNS queries on the same connection.
		maxQ := buildMaxSizeDoQQuery(t, "www.example.com.", dns.TypeA)
		for i := range 3 {
			replyWire := doqRoundTrip(t, conn, maxQ)
			m := unpackReply(t, replyWire)
			if m.Header.ID != 0x2929 || m.Header.RCode != dns.RCodeNoError {
				t.Fatalf("65535B DoQ query #%d header = %+v, want ID=0x2929 NOERROR", i+1, m.Header)
			}
			if got := replyFirstA(t, &m); got != "198.51.100.42" {
				t.Fatalf("65535B DoQ query #%d A = %s, want 198.51.100.42", i+1, got)
			}
			if len(replyWire)%dns.PaddingBlockSize != 0 {
				t.Fatalf("65535B DoQ query #%d reply len %d not padded to %d", i+1, len(replyWire), dns.PaddingBlockSize)
			}
		}

		// Even when aggregate window-growth budget is exhausted, sliding-window flow control
		// still delivers a full 65,535-byte query cleanly.
		l.doqTable.mu.Lock()
		l.doqTable.maxWindowExtra = 0
		l.doqTable.mu.Unlock()
		connNoGrowth, err := quic.DialAddr(ctx, l.DoQAddrs()[0].String(), &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"doq"},
			RootCAs:    pool,
			ServerName: "doq-029.example.net",
		}, nil)
		if err != nil {
			t.Fatalf("quic.DialAddr(noGrowth): %v", err)
		}
		defer func() { _ = connNoGrowth.CloseWithError(DoQNoError, "") }()
		mNoGrowth := unpackReply(t, doqRoundTrip(t, connNoGrowth, maxQ))
		if mNoGrowth.Header.RCode != dns.RCodeNoError || replyFirstA(t, &mNoGrowth) != "198.51.100.42" {
			t.Fatalf("65535B DoQ query without window growth failed: %+v", mNoGrowth.Header)
		}
	})

	// 3. Large multi-message XoQ (AXFR over QUIC, > 250 KiB across multiple ~60 KiB messages)
	//    succeeds end-to-end with tightened server and client QUIC windows, and the XoQ client
	//    config disables server-initiated streams.
	t.Run("LargeMultiMessageXoQAndClientConfig", func(t *testing.T) {
		cfg := xoqClientQUICConfig()
		if cfg.MaxIncomingStreams >= 0 || cfg.MaxIncomingUniStreams >= 0 {
			t.Fatalf("xoqClientQUICConfig incoming streams = (%d, %d), want negative (-1)", cfg.MaxIncomingStreams, cfg.MaxIncomingUniStreams)
		}
		if cfg.InitialConnectionReceiveWindow == 0 || cfg.InitialConnectionReceiveWindow > 128<<10 ||
			cfg.MaxConnectionReceiveWindow == 0 || cfg.MaxConnectionReceiveWindow > 256<<10 {
			t.Fatalf("xoqClientQUICConfig conn windows = (%d, %d), want bounded <= 128 KiB / 256 KiB",
				cfg.InitialConnectionReceiveWindow, cfg.MaxConnectionReceiveWindow)
		}
		if cfg.InitialStreamReceiveWindow == 0 || cfg.InitialStreamReceiveWindow > 64<<10 ||
			cfg.MaxStreamReceiveWindow == 0 || cfg.MaxStreamReceiveWindow > 128<<10 {
			t.Fatalf("xoqClientQUICConfig stream windows = (%d, %d), want bounded <= 64 KiB / 128 KiB",
				cfg.InitialStreamReceiveWindow, cfg.MaxStreamReceiveWindow)
		}

		ctx := context.Background()
		primary := startF15Node(t, nil, nil)
		secondary := startF15Node(t, nil, nil)

		z := mustNameF15(t, "bigxoq.example.")
		const numRecords = 500
		items := make([]store.EditItem, 0, numRecords)
		chunk := strings.Repeat("x", 220)
		txtVal := fmt.Sprintf("%q %q %q", chunk, chunk, chunk)
		for i := range numRecords {
			owner := mustNameF15(t, fmt.Sprintf("r%04d.bigxoq.example.", i))
			rr, err := dns.ParseRRset(owner, dns.TypeTXT, 300, []string{txtVal}, z)
			if err != nil {
				t.Fatalf("ParseRRset %d: %v", i, err)
			}
			items = append(items, store.EditItem{
				Key:   store.RRsetKey(z, owner, dns.TypeTXT),
				Value: store.Value{RRset: &rr},
			})
		}
		createPrimaryZoneF15(t, primary.store, "bigxoq.example.", items, &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{
				CIDRs:      []string{"127.0.0.0/8"},
				Transports: []string{"xoq"},
			}},
		})

		sets, soa, _, _, _, err := secondary.tm.transferZoneFromPrimary(ctx, z, store.PrimaryEndpoint{
			Address:    "127.0.0.1",
			Port:       int(primary.doqAddr.Port()),
			Transport:  "doq",
			CertSHA256: primary.certPin,
		}, false, 0, nil)
		if err != nil {
			t.Fatalf("large multi-message XoQ AXFR failed: %v", err)
		}
		if soa.Serial == 0 || len(sets) < numRecords+2 {
			t.Fatalf("large XoQ AXFR got %d RRsets (serial=%d), want >= %d", len(sets), soa.Serial, numRecords+2)
		}

		// Verify a hostile XoQ peer cannot open server-initiated bidi or uni streams toward the client.
		cert, pool := generateTestTLSCert(t, "hostile-xoq.example.net")
		hostileTLS := &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"doq"},
		}
		ql, err := quic.ListenAddr("127.0.0.1:0", hostileTLS, nil)
		if err != nil {
			t.Fatalf("quic.ListenAddr: %v", err)
		}
		defer func() { _ = ql.Close() }()

		serverResult := make(chan error, 1)
		go func() {
			c, aerr := ql.Accept(ctx)
			if aerr != nil {
				serverResult <- aerr
				return
			}
			defer func() { _ = c.CloseWithError(DoQNoError, "") }()
			if _, serr := c.OpenStream(); serr == nil {
				serverResult <- errors.New("server unexpectedly opened bidi stream to XoQ client")
				return
			}
			if _, uerr := c.OpenUniStream(); uerr == nil {
				serverResult <- errors.New("server unexpectedly opened uni stream to XoQ client")
				return
			}
			serverResult <- nil
		}()

		dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
		defer dialCancel()
		clientConn, err := quic.DialAddr(dialCtx, ql.Addr().String(), &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"doq"},
			RootCAs:    pool,
			ServerName: "hostile-xoq.example.net",
		}, xoqClientQUICConfig())
		if err != nil {
			t.Fatalf("quic.DialAddr(hostile): %v", err)
		}
		defer func() { _ = clientConn.CloseWithError(DoQNoError, "") }()
		if err := <-serverResult; err != nil {
			t.Fatal(err)
		}
	})
}

func doqRoundTripErr(ctx context.Context, conn *quic.Conn, query []byte) ([]byte, error) {
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(query)&0xffff))
	if _, err := st.Write(hdr[:]); err != nil {
		return nil, err
	}
	if _, err := st.Write(query); err != nil {
		return nil, err
	}
	if err := st.Close(); err != nil {
		return nil, err
	}
	var respHdr [2]byte
	if _, err := io.ReadFull(st, respHdr[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(respHdr[:]))
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(st, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func TestAudit043DoQUpdateQueueAndHeldResponseBuffers(t *testing.T) {
	cert, pool := generateTestTLSCert(t, "doq-043.example.net")
	clientTLS := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"doq"},
		RootCAs:    pool,
		ServerName: "doq-043.example.net",
	}
	buildDoQUpdate := func(t *testing.T, id uint16, zone string) []byte {
		t.Helper()
		var b dns.Builder
		b.Reset(make([]byte, 512), dns.Header{ID: id, Opcode: dns.OpcodeUpdate})
		if err := b.AddQuestion(dns.Question{Name: mustNameF15(t, zone), Type: dns.TypeSOA, Class: dns.ClassIN}); err != nil {
			t.Fatalf("AddQuestion: %v", err)
		}
		w, err := b.Finish()
		if err != nil {
			t.Fatalf("Finish: %v", err)
		}
		return append([]byte(nil), w...)
	}

	// 1. Per-source updateGate (8/source) + updateWorkers (4) isolate DoQ DNS UPDATE bursts
	//    and release doqStreamGate immediately so normal DoQ queries keep answering.
	t.Run("DoQUpdateQueuePerSourceAndQueryIsolation", func(t *testing.T) {
		s := newSigning(t)
		s.zone("example.com", 0)
		s.set("example.com", "www", dns.TypeA, "198.51.100.42")
		resp := NewResponderWithOptions(ResponderOptions{Source: s.Store, Logger: &logs{}})

		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		defer unblock()

		started := make(chan struct{}, 32)
		var activeUpd, peakUpd atomic.Int32

		tun := defaultTuning()
		// Deliberately set doqStreamsPerSource (4) < updateQueuePerSource (8) to prove
		// enqueued UPDATEs release doqStreamGate before waiting on l.updates/updateWorkers.
		tun.doqStreams = 8
		tun.doqStreamsPerSource = 4

		l, err := listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler: func(buf []byte, q Query) Reply {
				if isUpdateMessage(q.Message) {
					cur := activeUpd.Add(1)
					for {
						prev := peakUpd.Load()
						if cur <= prev || peakUpd.CompareAndSwap(prev, cur) {
							break
						}
					}
					started <- struct{}{}
					<-release
					activeUpd.Add(-1)
				}
				return resp.Respond(buf, q)
			},
			Logger: &logs{},
		}, tun)
		if err != nil {
			t.Fatalf("listen DoQ: %v", err)
		}
		defer func() {
			unblock()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = l.Shutdown(ctx)
		}()

		if cap(l.updates) != 64 || l.updateGate.maxPerSource != 8 || l.tuning.updateWorkers != 4 {
			t.Fatalf("DoQ update queue defaults = (workers=%d, global=%d, perSource=%d), want (4, 64, 8)",
				l.tuning.updateWorkers, cap(l.updates), l.updateGate.maxPerSource)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := quic.DialAddr(ctx, l.DoQAddrs()[0].String(), clientTLS, nil)
		if err != nil {
			t.Fatalf("dial DoQ: %v", err)
		}
		defer func() { _ = conn.CloseWithError(DoQNoError, "") }()

		// Send 14 concurrent DNS UPDATEs from 127.0.0.1:
		// 4 enter updateWorkers, 4 wait in l.updates (total 8 = per-source cap), 6 get immediate SERVFAIL.
		const totalUpdates = 14
		type updResult struct {
			rcode dns.RCode
			err   error
		}
		results := make(chan updResult, totalUpdates)
		var updWG sync.WaitGroup
		for i := range totalUpdates {
			updWire := buildDoQUpdate(t, uint16(0x4300+i), "example.com.")
			updWG.Go(func() {
				wire, rerr := doqRoundTripErr(ctx, conn, updWire)
				if rerr != nil {
					results <- updResult{err: rerr}
					return
				}
				var m dns.Message
				if uerr := m.Unpack(wire); uerr != nil {
					results <- updResult{err: uerr}
					return
				}
				results <- updResult{rcode: m.Header.RCode}
			})
		}

		// Wait until all 4 update workers are busy and per-source updateGate reaches 8/8.
		for range 4 {
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("timed out waiting for 4 updateWorkers to start")
			}
		}
		eventually(t, "DoQ updateGate full at 8/1", func() bool {
			total, sources := updateGateCounts(l.updateGate)
			return total == 8 && sources == 1
		})

		// Collect the 6 overflow SERVFAIL replies while all 4 update workers are STILL blocked!
		servfails := 0
		for range totalUpdates - 8 {
			select {
			case res := <-results:
				if res.err != nil {
					t.Fatalf("overflow DoQ UPDATE failed: %v", res.err)
				}
				if res.rcode != dns.RCodeServFail {
					t.Fatalf("overflow DoQ UPDATE rcode = %v, want SERVFAIL", res.rcode)
				}
				servfails++
			case <-ctx.Done():
				t.Fatalf("timed out waiting for immediate SERVFAIL replies (got %d/6)", servfails)
			}
		}

		if got := peakUpd.Load(); got != 4 {
			t.Fatalf("peak concurrent DoQ UPDATE workers = %d, want 4", got)
		}

		// While all 4 update workers remain blocked and updateGate is 8/8 full,
		// regular DoQ QUERY requests (both on the same conn and a second conn) must answer immediately!
		connQ, err := quic.DialAddr(ctx, l.DoQAddrs()[0].String(), clientTLS, nil)
		if err != nil {
			t.Fatalf("dial DoQ query conn: %v", err)
		}
		defer func() { _ = connQ.CloseWithError(DoQNoError, "") }()

		qWire := buildECSQuery(t, "www.example.com.", dns.TypeA, false, nil)
		var qWG sync.WaitGroup
		for i := range 8 {
			target := conn
			if i%2 == 1 {
				target = connQ
			}
			qWG.Go(func() {
				r := doqRoundTrip(t, target, qWire)
				m := unpackReply(t, r)
				if m.Header.RCode != dns.RCodeNoError || replyFirstA(t, &m) != "198.51.100.42" {
					t.Errorf("concurrent DoQ query during UPDATE burst got %+v", m.Header)
				}
			})
		}
		qWG.Wait()

		// Unblock update workers and verify the 8 accepted updates finish cleanly (REFUSED because unsigned).
		unblock()
		updWG.Wait()
		close(results)
		refused := 0
		for res := range results {
			if res.err != nil {
				t.Fatalf("accepted DoQ UPDATE failed: %v", res.err)
			}
			if res.rcode != dns.RCodeRefused {
				t.Fatalf("accepted unsigned DoQ UPDATE rcode = %v, want REFUSED", res.rcode)
			}
			refused++
		}
		if refused != 8 {
			t.Fatalf("accepted DoQ UPDATE count = %d, want 8", refused)
		}
		if got := peakUpd.Load(); got != 4 {
			t.Fatalf("final peak concurrent DoQ UPDATE workers = %d, want 4", got)
		}
		eventually(t, "DoQ updateGate drained to 0/0", func() bool {
			total, sources := updateGateCounts(l.updateGate)
			return total == 0 && sources == 0
		})
		eventually(t, "doqTable.heldBytes drained to 0", func() bool {
			return l.doqTable.heldBytes() == 0
		})

		// Verify DoQ stats recorded both immediate SERVFAIL drops and completed worker replies.
		stats := l.Stats()
		var gotServFail, gotRefused uint64
		for _, a := range stats.Answers {
			if a.Transport == DoQ && a.RCode == "SERVFAIL" {
				gotServFail += a.Count
			}
			if a.Transport == DoQ && a.RCode == "REFUSED" {
				gotRefused += a.Count
			}
		}
		if gotServFail < 6 || gotRefused < 8 {
			t.Fatalf("DoQ stats SERVFAIL=%d REFUSED=%d, want >=6 and >=8 (answers=%+v)", gotServFail, gotRefused, stats.Answers)
		}
	})

	// 2. Global l.updates queue capacity bounds total queued DoQ updates even when per-source cap is higher.
	t.Run("DoQUpdateGlobalQueueCap", func(t *testing.T) {
		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		defer unblock()
		started := make(chan struct{}, 8)

		tun := defaultTuning()
		tun.updateWorkers = 2
		tun.updateQueue = 3
		tun.updateQueuePerSource = 10

		l, err := listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler: func(buf []byte, q Query) Reply {
				if isUpdateMessage(q.Message) {
					started <- struct{}{}
					<-release
				}
				return bare(buf, q.Message, dns.RCodeNoError)
			},
			Logger: &logs{},
		}, tun)
		if err != nil {
			t.Fatalf("listen DoQ: %v", err)
		}
		defer func() {
			unblock()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = l.Shutdown(ctx)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := quic.DialAddr(ctx, l.DoQAddrs()[0].String(), clientTLS, nil)
		if err != nil {
			t.Fatalf("dial DoQ: %v", err)
		}
		defer func() { _ = conn.CloseWithError(DoQNoError, "") }()

		// 2 active + 3 queued = 5 accepted; 4 overflow -> immediate SERVFAIL.
		const total = 9
		rcodes := make(chan dns.RCode, total)
		var wg sync.WaitGroup
		for i := range total {
			u := buildDoQUpdate(t, uint16(0x4400+i), "example.com.")
			wg.Go(func() {
				wire, rerr := doqRoundTripErr(ctx, conn, u)
				if rerr != nil {
					t.Errorf("DoQ update %d err: %v", i, rerr)
					return
				}
				m := unpackReply(t, wire)
				rcodes <- m.Header.RCode
			})
		}
		for range 2 {
			<-started
		}
		eventually(t, "global updateQueue filled (5 in flight)", func() bool {
			totalInFlight, _ := updateGateCounts(l.updateGate)
			return totalInFlight == 5
		})
		for range total - 5 {
			select {
			case rc := <-rcodes:
				if rc != dns.RCodeServFail {
					t.Fatalf("global queue overflow rcode = %v, want SERVFAIL", rc)
				}
			case <-ctx.Done():
				t.Fatal("timed out waiting for global queue SERVFAIL")
			}
		}
		unblock()
		wg.Wait()
		close(rcodes)
		okCount := 0
		for rc := range rcodes {
			if rc == dns.RCodeNoError {
				okCount++
			}
		}
		if okCount != 5 {
			t.Fatalf("accepted updates = %d, want 5", okCount)
		}
		eventually(t, "updateGate drained", func() bool {
			totalInFlight, sources := updateGateCounts(l.updateGate)
			return totalInFlight == 0 && sources == 0
		})
	})

	// 3. Preserves 004 (firewall before update queue), 254 (preAllow before updateGate), and
	//    259 (committedUpdate NOERROR is never dropped by postAllow while TSIG cost charges all).
	t.Run("DoQUpdateFirewallPreAllowAndCommittedUpdate259", func(t *testing.T) {
		ctx := context.Background()
		env := newUpdateEnv(t)
		edKey := env.addKey("doq259-ed", "example", "editor", dns.TSIGHMACSHA256, false, "")

		var logMu sync.Mutex
		var logged []QueryLogEvent
		env.resp.onQueryLog = func(ev QueryLogEvent) {
			logMu.Lock()
			logged = append(logged, ev)
			logMu.Unlock()
		}
		env.resp.SetLogging(true, false)

		clock := &sharedClock{t: env.now()}
		tun := defaultTuning()
		tun.now = clock.now

		fw, err := CompileFirewall([]string{"qname:blocked043.example"})
		if err != nil {
			t.Fatalf("CompileFirewall: %v", err)
		}
		l, err := listen(ctx, Options{
			DoQAddress:       "127.0.0.1:0",
			TLSConfig:        &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler:          env.resp.Respond,
			Firewall:         fw,
			RateLimit:        1,
			RateLimitNetwork: 1,
			Logger:           &logs{},
		}, tun)
		if err != nil {
			t.Fatalf("listen DoQ: %v", err)
		}
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = l.Shutdown(sctx)
		}()

		dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
		defer dialCancel()
		conn, err := quic.DialAddr(dialCtx, l.DoQAddrs()[0].String(), clientTLS, nil)
		if err != nil {
			t.Fatalf("dial DoQ: %v", err)
		}
		defer func() { _ = conn.CloseWithError(DoQNoError, "") }()

		// (a) Firewall-blocked UPDATE drops silently BEFORE preAllow and updateGate (004).
		blockedUpd := buildDoQUpdate(t, 0x2590, "blocked043.example.")
		if wire, rerr := doqRoundTripErr(dialCtx, conn, blockedUpd); rerr == nil || len(wire) > 0 {
			t.Fatalf("firewall-blocked DoQ UPDATE expected stream cancel, got %d bytes err=%v", len(wire), rerr)
		}
		if got := fw.Dropped(); got != 1 {
			t.Fatalf("fw.Dropped() = %d, want 1", got)
		}
		if got := l.Stats().AnswersDropped; got != 0 {
			t.Fatalf("AnswersDropped = %d, want 0 (firewall must run before doqLimiter)", got)
		}

		// (b) Valid TSIG-signed DNS UPDATE with RateLimit=1 / RateLimitNetwork=1 commits and
		//     MUST return NOERROR (never dropped by postAllow; task 259), while charging TSIG cost.
		aRec := dns.Record{
			Name:  mustNameF15(t, "upd043.example."),
			Type:  dns.TypeA,
			Class: dns.ClassIN,
			TTL:   300,
			Data:  []byte{198, 51, 100, 43},
		}
		rawUpd := buildUpdate(t, 0x2591, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{aRec})
		signedUpd, reqMAC := edKey.sign(t, rawUpd, clock.now())
		replyWire := doqRoundTrip(t, conn, signedUpd)
		m := unpackReply(t, replyWire)
		if m.Header.ID != 0x2591 || m.Header.RCode != dns.RCodeNoError {
			t.Fatalf("committed DoQ UPDATE reply = %+v, want ID=0x2591 NOERROR", m.Header)
		}
		edKey.verifyAnswer(t, replyWire, reqMAC, 0)

		// (c) Immediate 2nd UPDATE in the same second is rejected by preAllow BEFORE updateGate/commit.
		aRec2 := dns.Record{
			Name:  mustNameF15(t, "blocked2.example."),
			Type:  dns.TypeA,
			Class: dns.ClassIN,
			TTL:   300,
			Data:  []byte{198, 51, 100, 44},
		}
		rawUpd2 := buildUpdate(t, 0x2592, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{aRec2})
		signedUpd2, _ := edKey.sign(t, rawUpd2, clock.now())
		if wire, rerr := doqRoundTripErr(dialCtx, conn, signedUpd2); rerr == nil || len(wire) > 0 {
			t.Fatalf("rate-limited 2nd DoQ UPDATE expected drop, got %d bytes err=%v", len(wire), rerr)
		}
		eventually(t, "rate-limited DoQ UPDATE dropped", func() bool {
			return l.Stats().AnswersDropped >= 1
		})
		if totalInFlight, sources := updateGateCounts(l.updateGate); totalInFlight != 0 || sources != 0 {
			t.Fatalf("updateGate not clean after rate-limited UPDATE: total=%d sources=%d", totalInFlight, sources)
		}

		// Advance clock past TSIG cost window so normal queries pass; verify upd043.example committed and blocked2 did not.
		clock.add(5 * time.Second)
		mA := unpackReply(t, doqRoundTrip(t, conn, buildECSQuery(t, "upd043.example.", dns.TypeA, false, nil)))
		if mA.Header.RCode != dns.RCodeNoError || replyFirstA(t, &mA) != "198.51.100.43" {
			t.Fatalf("committed record lookup over DoQ failed: %+v", mA.Header)
		}
		clock.add(2 * time.Second)
		mB := unpackReply(t, doqRoundTrip(t, conn, buildECSQuery(t, "blocked2.example.", dns.TypeA, false, nil)))
		if mB.Header.RCode != dns.RCodeNXDomain {
			t.Fatalf("rate-limited 2nd UPDATE should not have committed, lookup rcode = %v", mB.Header.RCode)
		}
		logMu.Lock()
		doqLogged := 0
		for _, ev := range logged {
			if ev.Transport == DoQ {
				doqLogged++
			}
		}
		logMu.Unlock()
		if doqLogged < 3 {
			t.Fatalf("DoQ QueryLogEvents = %d, want >= 3", doqLogged)
		}
	})

	// 4. Response scratch and reply buffers are accounted inside doqTable.held (no getDoHBuffer),
	//    scratch is bounded and global-only (never charged to dc.held), never exceeds l.tuning.held
	//    under concurrent bursts, and returns to 0.
	t.Run("DoQResponseBuffersHeldAndCompacted", func(t *testing.T) {
		// (a) Unit verification of doqConnTable.acquireScratch accounting & eviction safety.
		tab := newDoQConnTable(10, 10, 256<<10)
		dc1, ok := tab.add(netip.MustParseAddr("192.0.2.1"), nil)
		if !ok {
			t.Fatal("add dc1 failed")
		}
		if tab.scratchWeight != dns.MaxMessageLen || cap(tab.scratchSlots) != 2 {
			t.Fatalf("256 KiB table scratch config = (weight=%d, cap=%d), want (%d, 2)",
				tab.scratchWeight, cap(tab.scratchSlots), dns.MaxMessageLen)
		}
		scratch, releaseScratch, ok := tab.acquireScratch(context.Background(), context.Background())
		if !ok || len(scratch) != dns.MaxMessageLen {
			t.Fatalf("acquireScratch = (len=%d, ok=%v), want (%d, true)", len(scratch), ok, dns.MaxMessageLen)
		}
		if got := tab.heldBytes(); got != dns.MaxMessageLen {
			t.Fatalf("heldBytes after acquireScratch = %d, want %d", got, dns.MaxMessageLen)
		}
		if dc1.held != 0 {
			t.Fatalf("dc1.held = %d, want 0 (scratch must not charge per-connection held)", dc1.held)
		}
		replyBuf := tab.take(dc1, 64)
		if replyBuf == nil {
			t.Fatal("take 64B replyBuf failed")
		}
		if got := tab.heldBytes(); got != dns.MaxMessageLen+buffers[0].size {
			t.Fatalf("heldBytes with scratch+replyBuf = %d, want %d", got, dns.MaxMessageLen+buffers[0].size)
		}
		releaseScratch()
		releaseScratch() // idempotent
		if got := tab.heldBytes(); got != buffers[0].size {
			t.Fatalf("heldBytes after releaseScratch = %d, want %d", got, buffers[0].size)
		}
		tab.give(dc1, replyBuf)
		if got := tab.heldBytes(); got != 0 {
			t.Fatalf("heldBytes after give = %d, want 0", got)
		}
		// Removing a connection while scratch is active must keep scratch accounted until released,
		// then drain cleanly back to 0 without going negative.
		_, rel2, ok := tab.acquireScratch(context.Background(), context.Background())
		if !ok {
			t.Fatal("second acquireScratch failed")
		}
		b2 := tab.take(dc1, lengthLen+dns.MaxMessageLen)
		tab.remove(dc1)
		if got := tab.heldBytes(); got != dns.MaxMessageLen {
			t.Fatalf("heldBytes after remove with active scratch = %d, want %d", got, dns.MaxMessageLen)
		}
		tab.give(dc1, b2)
		rel2()
		if got := tab.heldBytes(); got != 0 {
			t.Fatalf("heldBytes after post-remove give+releaseScratch = %d, want 0", got)
		}

		// (b) Live concurrent burst under tight 256 KiB budget: proves response buffer is accounted
		//     in doqTable.held during l.respond and strictly capped <= l.tuning.held.
		tun := defaultTuning()
		tun.held = 256 << 10 // fits ~3 concurrent 64 KiB response buffers
		tun.perSource = 16
		tun.doqStreams = 64
		tun.doqStreamsPerSource = 32

		var peakHeld atomic.Int64
		var sawResponseBufInHeld atomic.Bool
		var listenerPtr atomic.Pointer[Listener]
		l, err := listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler: func(buf []byte, q Query) Reply {
				if curL := listenerPtr.Load(); curL != nil {
					cur := int64(curL.doqTable.heldBytes())
					if cur >= int64(lengthLen+dns.MaxMessageLen) {
						sawResponseBufInHeld.Store(true)
					}
					for {
						prev := peakHeld.Load()
						if cur <= prev || peakHeld.CompareAndSwap(prev, cur) {
							break
						}
					}
				}
				time.Sleep(10 * time.Millisecond)
				return bare(buf, q.Message, dns.RCodeNoError)
			},
			Logger: &logs{},
		}, tun)
		if err != nil {
			t.Fatalf("listen DoQ: %v", err)
		}
		listenerPtr.Store(l)
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = l.Shutdown(sctx)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		qWire := buildECSQuery(t, "www.example.com.", dns.TypeA, false, nil)
		var conns []*quic.Conn
		for range 6 {
			c, cerr := quic.DialAddr(ctx, l.DoQAddrs()[0].String(), clientTLS, nil)
			if cerr != nil {
				t.Fatalf("dial DoQ: %v", cerr)
			}
			conns = append(conns, c)
		}
		var wg sync.WaitGroup
		for _, c := range conns {
			for range 4 {
				wg.Go(func() {
					_, _ = doqRoundTripErr(ctx, c, qWire)
				})
			}
		}
		wg.Wait()
		for _, c := range conns {
			_ = c.CloseWithError(DoQNoError, "")
		}

		if !sawResponseBufInHeld.Load() {
			t.Fatalf("doqTable.heldBytes() never accounted 64 KiB response buffer during l.respond (peak=%d)", peakHeld.Load())
		}
		if got := peakHeld.Load(); got > int64(tun.held) {
			t.Fatalf("peak doqTable.heldBytes() = %d, exceeded tuning.held = %d", got, tun.held)
		}
		eventually(t, "doqTable.heldBytes returned to 0 after close", func() bool {
			return l.doqTable.heldBytes() == 0
		})

		// (c) Default 8 MiB budget under a 64-stream concurrent burst: all succeed, held <= 8 MiB, drains to 0.
		var defaultPeak atomic.Int64
		var defaultLPtr atomic.Pointer[Listener]
		lDef, err := Listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler: func(buf []byte, q Query) Reply {
				if curL := defaultLPtr.Load(); curL != nil {
					cur := int64(curL.doqTable.heldBytes())
					for {
						prev := defaultPeak.Load()
						if cur <= prev || defaultPeak.CompareAndSwap(prev, cur) {
							break
						}
					}
				}
				return bare(buf, q.Message, dns.RCodeNoError)
			},
			Logger: &logs{},
		})
		if err != nil {
			t.Fatalf("Listen default DoQ: %v", err)
		}
		defaultLPtr.Store(lDef)
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = lDef.Shutdown(sctx)
		}()
		var defConns []*quic.Conn
		for range 4 {
			c, cerr := quic.DialAddr(ctx, lDef.DoQAddrs()[0].String(), clientTLS, nil)
			if cerr != nil {
				t.Fatalf("dial default DoQ: %v", cerr)
			}
			defConns = append(defConns, c)
		}
		var defWG sync.WaitGroup
		for _, c := range defConns {
			for range 16 {
				defWG.Go(func() {
					m := unpackReply(t, doqRoundTrip(t, c, qWire))
					if m.Header.RCode != dns.RCodeNoError {
						t.Errorf("default DoQ burst rcode = %v, want NOERROR", m.Header.RCode)
					}
				})
			}
		}
		defWG.Wait()
		for _, c := range defConns {
			_ = c.CloseWithError(DoQNoError, "")
		}
		if got := defaultPeak.Load(); got < int64(lengthLen+dns.MaxMessageLen) || got > int64(defaultTuning().held) {
			t.Fatalf("default DoQ burst peak heldBytes = %d, want in [%d, %d]", got, lengthLen+dns.MaxMessageLen, defaultTuning().held)
		}
		eventually(t, "default doqTable.heldBytes returned to 0", func() bool {
			return lDef.doqTable.heldBytes() == 0
		})
	})

	// 5. Clean Shutdown under -race while DoQ UPDATEs are both executing and queued in l.updates.
	t.Run("DoQUpdateCleanShutdown", func(t *testing.T) {
		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		defer unblock()
		started := make(chan struct{}, 8)

		tun := defaultTuning()
		tun.updateWorkers = 2
		tun.updateQueue = 8
		tun.updateQueuePerSource = 8

		l, err := listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler: func(buf []byte, q Query) Reply {
				if isUpdateMessage(q.Message) {
					started <- struct{}{}
					<-release
				}
				return bare(buf, q.Message, dns.RCodeNoError)
			},
			Logger: &logs{},
		}, tun)
		if err != nil {
			t.Fatalf("listen DoQ: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := quic.DialAddr(ctx, l.DoQAddrs()[0].String(), clientTLS, nil)
		if err != nil {
			t.Fatalf("dial DoQ: %v", err)
		}
		defer func() { _ = conn.CloseWithError(DoQNoError, "") }()

		var reqWG sync.WaitGroup
		for i := range 6 {
			u := buildDoQUpdate(t, uint16(0x4500+i), "example.com.")
			reqWG.Go(func() {
				_, _ = doqRoundTripErr(ctx, conn, u)
			})
		}
		for range 2 {
			<-started
		}
		eventually(t, "6 DoQ updates in flight (2 running + 4 queued)", func() bool {
			total, _ := updateGateCounts(l.updateGate)
			return total == 6
		})

		// Trigger Shutdown while 2 updates are running and 4 are queued in l.updates;
		// unblock running workers shortly after so Shutdown drains cleanly.
		go func() {
			time.Sleep(25 * time.Millisecond)
			unblock()
		}()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		if err := l.Shutdown(shutCtx); err != nil {
			t.Fatalf("Shutdown failed: %v", err)
		}
		reqWG.Wait()
		if got := l.doqTable.heldBytes(); got != 0 {
			t.Fatalf("doqTable.heldBytes after Shutdown = %d, want 0", got)
		}
		if total, sources := updateGateCounts(l.updateGate); total != 0 || sources != 0 {
			t.Fatalf("updateGate after Shutdown = (%d, %d), want (0, 0)", total, sources)
		}
	})
}

func TestAudit058DoQScratchPoolAndHighLoadThreshold(t *testing.T) {
	// 1. doqStreamGate.isHighLoad() must trigger at >= maxTotal/2 (128 of 256 streams).
	t.Run("StreamGateHighLoadAt128", func(t *testing.T) {
		gate := newDoQStreamGate(doqMaxConcurrentStreams, doqMaxStreamsPerSource)
		if gate.isHighLoad() {
			t.Fatal("fresh gate should not report highLoad")
		}

		ctx := context.Background()
		releases := make([]func(), 0, 128)
		// 8 IPv6 /56 attacker sources inside a single /48: 7*16 + 1*15 = 127 streams.
		for s := range 8 {
			count := 16
			if s == 7 {
				count = 15
			}
			src := netip.MustParseAddr(fmt.Sprintf("2001:db8:cafe:%02x00::1", s+1))
			for range count {
				rel, ok := gate.acquire(ctx, ctx, src)
				if !ok {
					t.Fatalf("acquire failed at len=%d", len(releases))
				}
				releases = append(releases, rel)
			}
		}
		if len(releases) != 127 {
			t.Fatalf("acquired = %d, want 127", len(releases))
		}
		if gate.isHighLoad() {
			t.Fatal("gate.isHighLoad() = true at 127/256, want false")
		}

		// 128th stream reaches 50% (128 >= 256/2) and MUST activate highLoad.
		rel128, ok := gate.acquire(ctx, ctx, netip.MustParseAddr("2001:db8:beef::1"))
		if !ok {
			t.Fatal("128th acquire failed")
		}
		if !gate.isHighLoad() {
			t.Fatal("gate.isHighLoad() = false at 128/256, want true")
		}

		// Releasing back to 127 clears highLoad; releasing all drains cleanly.
		rel128()
		if gate.isHighLoad() {
			t.Fatal("gate.isHighLoad() = true after release to 127/256, want false")
		}
		for _, rel := range releases {
			rel()
		}
		if gate.isHighLoad() {
			t.Fatal("gate.isHighLoad() = true when idle, want false")
		}

		// Tiny maxTotal=1 gate must not report highLoad when idle.
		tiny := newDoQStreamGate(1, 1)
		if tiny.isHighLoad() {
			t.Fatal("tiny gate highLoad = true when idle, want false")
		}
		relTiny, ok := tiny.acquire(ctx, ctx, netip.MustParseAddr("192.0.2.1"))
		if !ok || !tiny.isHighLoad() {
			t.Fatalf("tiny gate acquire = (%v, highLoad=%v), want (true, true)", ok, tiny.isHighLoad())
		}
		relTiny()
		if tiny.isHighLoad() {
			t.Fatal("tiny gate highLoad = true after release, want false")
		}
	})

	// 2. Deterministic 8-source 127-attacker table test + live end-to-end QUIC DoQ test:
	//    127 slow connections holding 65,537 B each (8,323,199 B) must NOT cause a legitimate
	//    40-byte query to self-evict; an attacker (65,537 B) is evicted and legit gets NOERROR.
	t.Run("Slow127AttackersEvictedLegitGetsNoError", func(t *testing.T) {
		// (a) Exact 8-source table test under default production limits (1000, 50, 8 MiB).
		tab := newDoQConnTable(1000, 50, 8<<20)
		if cap(tab.scratchSlots) != doqMaxScratchBuffers || tab.scratchWeight != dns.MaxMessageLen {
			t.Fatalf("default table scratch = (cap=%d, weight=%d), want (%d, %d)",
				cap(tab.scratchSlots), tab.scratchWeight, doqMaxScratchBuffers, dns.MaxMessageLen)
		}
		type attackerSlot struct {
			dc  *doqConn
			buf *buffer
		}
		attackers := make([]attackerSlot, 0, 127)
		for s := range 8 {
			count := 16
			if s == 7 {
				count = 15
			}
			src := netip.MustParseAddr(fmt.Sprintf("2001:db8:cafe:%02x00::1", s+1))
			for range count {
				dc, ok := tab.add(src, nil)
				if !ok {
					t.Fatalf("add attacker #%d failed", len(attackers))
				}
				b := tab.take(dc, dns.MaxMessageLen)
				if b == nil {
					t.Fatalf("attacker #%d take(65535) failed", len(attackers))
				}
				attackers = append(attackers, attackerSlot{dc: dc, buf: b})
			}
		}
		wantAttackerHeld := 127 * (lengthLen + dns.MaxMessageLen)
		if got := tab.heldBytes(); got != wantAttackerHeld {
			t.Fatalf("heldBytes with 127 attackers = %d, want %d", got, wantAttackerHeld)
		}

		dcLegit, ok := tab.add(netip.MustParseAddr("2001:db8:beef::1"), nil)
		if !ok {
			t.Fatal("add dcLegit failed")
		}
		msgBuf := tab.take(dcLegit, 40)
		if msgBuf == nil {
			t.Fatal("dcLegit take(40) failed")
		}
		if dcLegit.held != buffers[0].size {
			t.Fatalf("dcLegit.held = %d, want %d", dcLegit.held, buffers[0].size)
		}

		scratch, releaseScratch, ok := tab.acquireScratch(context.Background(), context.Background())
		if !ok || len(scratch) != dns.MaxMessageLen {
			t.Fatalf("dcLegit acquireScratch = (len=%d, ok=%v), want (%d, true)", len(scratch), ok, dns.MaxMessageLen)
		}
		if dcLegit.place == nil {
			t.Fatal("dcLegit was self-evicted during acquireScratch")
		}
		if dcLegit.held != buffers[0].size {
			t.Fatalf("dcLegit.held after acquireScratch = %d, want %d (must not include scratch)", dcLegit.held, buffers[0].size)
		}
		if attackers[0].dc.place != nil {
			t.Fatal("oldest attacker (65,537 B) was not evicted")
		}
		_, _, evicted := tab.stats()
		if evicted != 1 {
			t.Fatalf("evicted = %d, want 1", evicted)
		}
		if got := tab.heldBytes(); got > tab.maxHeld {
			t.Fatalf("heldBytes = %d, exceeded maxHeld = %d", got, tab.maxHeld)
		}

		// Simulate handleDoQStream: release msgBuf, take actual reply ansBuf (1 KiB), release scratch.
		tab.give(dcLegit, msgBuf)
		ansBuf := tab.take(dcLegit, 60)
		if ansBuf == nil {
			t.Fatal("dcLegit take(ansBuf) failed")
		}
		releaseScratch()
		tab.give(dcLegit, ansBuf)
		tab.remove(dcLegit)
		for _, a := range attackers {
			tab.give(a.dc, a.buf)
			tab.remove(a.dc)
		}
		if got := tab.heldBytes(); got != 0 {
			t.Fatalf("heldBytes after cleanup = %d, want 0", got)
		}

		// (b) Live end-to-end QUIC DoQ server with 8 MiB budget and 127 stalled 65,535 B streams.
		s := newSigning(t)
		s.zone("example.com", 0)
		s.set("example.com", "client0001", dns.TypeA, "198.51.100.58")
		resp := NewResponderWithOptions(ResponderOptions{Source: s.Store, Logger: &logs{}})

		cert, pool := generateTestTLSCert(t, "doq-058-slow.example.net")
		clientTLS := &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"doq"},
			RootCAs:    pool,
			ServerName: "doq-058-slow.example.net",
		}

		tun := defaultTuning()
		tun.held = 8 << 20
		tun.doqStreams = doqMaxConcurrentStreams
		// Allow loopback 127.0.0.1 to open all 127 slow connections + legit connection
		// (representing 8 distinct attacker sources + 1 legitimate client on a single test host).
		tun.perSource = 200
		tun.doqStreamsPerSource = 200

		l, err := listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler:    resp.Respond,
			Logger:     &logs{},
		}, tun)
		if err != nil {
			t.Fatalf("listen DoQ: %v", err)
		}
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = l.Shutdown(sctx)
		}()

		clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		tr := &quic.Transport{Conn: clientUDP}
		defer func() {
			_ = tr.Close()
			_ = clientUDP.Close()
		}()
		srvAddr := net.UDPAddrFromAddrPort(l.DoQAddrs()[0])

		// Build an exact 40-byte wire DNS query ("client0001.example.com." A, no EDNS).
		var qb dns.Builder
		qb.Reset(make([]byte, 64), dns.Header{ID: 0x0058, RecursionDesired: true})
		if err := qb.AddQuestion(dns.Question{Name: mustNameF15(t, "client0001.example.com."), Type: dns.TypeA, Class: dns.ClassIN}); err != nil {
			t.Fatalf("AddQuestion: %v", err)
		}
		q40, err := qb.Finish()
		if err != nil {
			t.Fatalf("Finish q40: %v", err)
		}
		q40 = append([]byte(nil), q40...)
		if len(q40) != 40 {
			t.Fatalf("len(q40) = %d, want 40", len(q40))
		}
		var slowHdr [14]byte
		binary.BigEndian.PutUint16(slowHdr[0:2], dns.MaxMessageLen)
		copy(slowHdr[2:], q40[:12])

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		const numSlow = 127
		slowConns := make([]*quic.Conn, numSlow)
		dialSem := make(chan struct{}, 16)
		var dialWG sync.WaitGroup
		var dialErr atomic.Pointer[error]
		for i := range numSlow {
			dialSem <- struct{}{}
			dialWG.Go(func() {
				defer func() { <-dialSem }()
				c, cerr := tr.Dial(ctx, srvAddr, clientTLS, nil)
				if cerr != nil {
					dialErr.CompareAndSwap(nil, &cerr)
					return
				}
				st, serr := c.OpenStreamSync(ctx)
				if serr != nil {
					_ = c.CloseWithError(DoQNoError, "")
					dialErr.CompareAndSwap(nil, &serr)
					return
				}
				if _, werr := st.Write(slowHdr[:]); werr != nil {
					_ = c.CloseWithError(DoQNoError, "")
					dialErr.CompareAndSwap(nil, &werr)
					return
				}
				slowConns[i] = c
			})
		}
		dialWG.Wait()
		if ep := dialErr.Load(); ep != nil {
			t.Fatalf("dial/write slow attacker failed: %v", *ep)
		}
		defer func() {
			for _, c := range slowConns {
				if c != nil {
					_ = c.CloseWithError(DoQNoError, "")
				}
			}
		}()

		eventually(t, "127 slow DoQ connections holding 8,323,199 B", func() bool {
			return l.doqTable.heldBytes() == wantAttackerHeld
		})
		if got := l.Stats().ConnectionsEvicted; got != 0 {
			t.Fatalf("ConnectionsEvicted before legit query = %d, want 0", got)
		}
		if l.doqStreamGate.isHighLoad() {
			t.Fatal("doqStreamGate.isHighLoad() = true at 127 streams, want false")
		}

		// Legitimate client connects and sends a 40-byte query: must succeed with NOERROR,
		// must NOT be evicted, and must evict an attacker holding 65,537 B instead.
		legit, err := tr.Dial(ctx, srvAddr, clientTLS, nil)
		if err != nil {
			t.Fatalf("dial legit: %v", err)
		}
		defer func() { _ = legit.CloseWithError(DoQNoError, "") }()

		m := unpackReply(t, doqRoundTrip(t, legit, q40))
		if m.Header.RCode != dns.RCodeNoError || replyFirstA(t, &m) != "198.51.100.58" {
			t.Fatalf("legit 40B DoQ reply = %+v, want NOERROR 198.51.100.58", m.Header)
		}
		if legit.Context().Err() != nil {
			t.Fatalf("legit connection was evicted: %v", legit.Context().Err())
		}
		// Second query confirms the legitimate session remains open and healthy.
		m2 := unpackReply(t, doqRoundTrip(t, legit, q40))
		if m2.Header.RCode != dns.RCodeNoError || replyFirstA(t, &m2) != "198.51.100.58" {
			t.Fatalf("second legit DoQ reply = %+v, want NOERROR 198.51.100.58", m2.Header)
		}

		if got := l.Stats().ConnectionsEvicted; got < 1 {
			t.Fatalf("ConnectionsEvicted = %d, want >= 1 (attacker evicted)", got)
		}
		if got := l.doqTable.heldBytes(); got > tun.held {
			t.Fatalf("heldBytes = %d, exceeded 8 MiB budget %d", got, tun.held)
		}
		eventually(t, "at least one slow attacker connection closed by eviction", func() bool {
			for _, c := range slowConns {
				if c != nil && c.Context().Err() != nil {
					return true
				}
			}
			return false
		})

		_ = legit.CloseWithError(DoQNoError, "")
		for _, c := range slowConns {
			if c != nil {
				_ = c.CloseWithError(DoQNoError, "")
			}
		}
		eventually(t, "doqTable.heldBytes drained to 0 after closing all connections", func() bool {
			return l.doqTable.heldBytes() == 0
		})
	})

	// 3. Burst of 256 concurrent legitimate DoQ streams under the default 8 MiB budget:
	//    0 evictions, 100% NOERROR, heldBytes() <= 8 MiB throughout, drains back to 0.
	t.Run("Burst256LegitimateStreamsZeroEvictions", func(t *testing.T) {
		s := newSigning(t)
		s.zone("example.com", 0)
		s.set("example.com", "burst", dns.TypeA, "198.51.100.88")
		resp := NewResponderWithOptions(ResponderOptions{Source: s.Store, Logger: &logs{}})

		cert, pool := generateTestTLSCert(t, "doq-058-burst.example.net")
		clientTLS := &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"doq"},
			RootCAs:    pool,
			ServerName: "doq-058-burst.example.net",
		}

		tun := defaultTuning()
		tun.held = 8 << 20
		tun.doqStreams = doqMaxConcurrentStreams
		tun.perSource = 256
		tun.doqStreamsPerSource = 256

		var peakHeld atomic.Int64
		var activeInHandler, peakInHandler atomic.Int32
		var sawHighLoad atomic.Bool
		var listenerPtr atomic.Pointer[Listener]

		l, err := listen(context.Background(), Options{
			DoQAddress: "127.0.0.1:0",
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			Handler: func(buf []byte, q Query) Reply {
				curAct := activeInHandler.Add(1)
				for {
					prev := peakInHandler.Load()
					if curAct <= prev || peakInHandler.CompareAndSwap(prev, curAct) {
						break
					}
				}
				if curL := listenerPtr.Load(); curL != nil {
					if curL.doqStreamGate.isHighLoad() {
						sawHighLoad.Store(true)
					}
					cur := int64(curL.doqTable.heldBytes())
					for {
						prev := peakHeld.Load()
						if cur <= prev || peakHeld.CompareAndSwap(prev, cur) {
							break
						}
					}
				}
				time.Sleep(2 * time.Millisecond)
				activeInHandler.Add(-1)
				return resp.Respond(buf, q)
			},
			Logger: &logs{},
		}, tun)
		if err != nil {
			t.Fatalf("listen DoQ: %v", err)
		}
		listenerPtr.Store(l)
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = l.Shutdown(sctx)
		}()

		clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		tr := &quic.Transport{Conn: clientUDP}
		defer func() {
			_ = tr.Close()
			_ = clientUDP.Close()
		}()
		srvAddr := net.UDPAddrFromAddrPort(l.DoQAddrs()[0])

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		// 32 connections × 8 multiplexed streams = 256 concurrent legitimate streams.
		const numConns = 32
		const streamsPerConn = 8
		conns := make([]*quic.Conn, numConns)
		for i := range numConns {
			c, cerr := tr.Dial(ctx, srvAddr, clientTLS, nil)
			if cerr != nil {
				t.Fatalf("dial conn %d: %v", i, cerr)
			}
			conns[i] = c
		}
		defer func() {
			for _, c := range conns {
				if c != nil {
					_ = c.CloseWithError(DoQNoError, "")
				}
			}
		}()

		qWire := buildECSQuery(t, "burst.example.com.", dns.TypeA, false, nil)
		startGate := make(chan struct{})
		var readyWG, doneWG sync.WaitGroup
		var okCount atomic.Int32
		for _, c := range conns {
			for range streamsPerConn {
				readyWG.Add(1)
				doneWG.Go(func() {
					readyWG.Done()
					<-startGate
					wire, rerr := doqRoundTripErr(ctx, c, qWire)
					if rerr != nil {
						t.Errorf("burst DoQ stream failed: %v", rerr)
						return
					}
					var m dns.Message
					if uerr := m.Unpack(wire); uerr != nil {
						t.Errorf("unpack burst reply: %v", uerr)
						return
					}
					if m.Header.RCode != dns.RCodeNoError {
						t.Errorf("burst reply rcode = %v, want NOERROR", m.Header.RCode)
						return
					}
					okCount.Add(1)
				})
			}
		}
		readyWG.Wait()
		close(startGate)
		doneWG.Wait()

		const totalStreams = numConns * streamsPerConn
		if got := okCount.Load(); got != totalStreams {
			t.Fatalf("NOERROR replies = %d, want %d", got, totalStreams)
		}
		if got := l.Stats().ConnectionsEvicted; got != 0 {
			t.Fatalf("ConnectionsEvicted during 256-stream legitimate burst = %d, want 0", got)
		}
		if got := peakHeld.Load(); got < int64(dns.MaxMessageLen) || got > int64(tun.held) {
			t.Fatalf("peak heldBytes = %d, want in [%d, %d]", got, dns.MaxMessageLen, tun.held)
		}
		if got := peakInHandler.Load(); got > doqMaxScratchBuffers {
			t.Fatalf("peak concurrent handlers = %d, exceeded scratch pool cap %d", got, doqMaxScratchBuffers)
		}
		if !sawHighLoad.Load() {
			t.Log("note: burst completed before 128 streams overlapped simultaneously in Handler")
		}

		for _, c := range conns {
			_ = c.CloseWithError(DoQNoError, "")
		}
		eventually(t, "doqTable.heldBytes drained to 0 after 256-stream burst", func() bool {
			return l.doqTable.heldBytes() == 0
		})
	})

	// 4. Unit edge cases for acquireScratch: nil receiver, pool blocking/cancellation,
	//    small-budget zero-weight serialization, and closeAll unblocking waiters.
	t.Run("AcquireScratchEdgeCasesAndCancel", func(t *testing.T) {
		var nilTab *doqConnTable
		if _, _, ok := nilTab.acquireScratch(context.Background(), context.Background()); ok {
			t.Fatal("nil table acquireScratch should return false")
		}

		// Small synthetic budget (< 128 KiB): 1 serialized scratch with 0 held weight
		// so a 1 KiB connection inside a 1 KiB budget is never evicted.
		small := newDoQConnTable(10, 10, 1024)
		if small.scratchWeight != 0 || cap(small.scratchSlots) != 1 {
			t.Fatalf("small budget scratch = (weight=%d, cap=%d), want (0, 1)", small.scratchWeight, cap(small.scratchSlots))
		}
		dcSmall, ok := small.add(netip.MustParseAddr("192.0.2.10"), nil)
		if !ok {
			t.Fatal("add dcSmall failed")
		}
		bSmall := small.take(dcSmall, 40)
		if bSmall == nil {
			t.Fatal("take 40B in 1 KiB budget failed")
		}
		sBuf, sRel, ok := small.acquireScratch(context.Background(), context.Background())
		if !ok || len(sBuf) != dns.MaxMessageLen {
			t.Fatalf("small acquireScratch = (len=%d, ok=%v), want (%d, true)", len(sBuf), ok, dns.MaxMessageLen)
		}
		if dcSmall.place == nil || small.heldBytes() != 1024 {
			t.Fatalf("small budget scratch disrupted dcSmall: place=%v held=%d", dcSmall.place, small.heldBytes())
		}

		// While the single slot is held, blocked callers respect ctx and connCtx cancellation.
		cCtx, cCancel := context.WithCancel(context.Background())
		cCancel()
		if _, _, ok := small.acquireScratch(cCtx, context.Background()); ok {
			t.Fatal("canceled ctx acquireScratch should fail")
		}
		if _, _, ok := small.acquireScratch(context.Background(), cCtx); ok {
			t.Fatal("canceled connCtx acquireScratch should fail")
		}

		// Blocked waiter unblocks when closeAll() closes stopCh.
		waitDone := make(chan bool, 1)
		go func() {
			_, _, acquired := small.acquireScratch(context.Background(), context.Background())
			waitDone <- acquired
		}()
		time.Sleep(15 * time.Millisecond)
		small.closeAll()
		small.closeAll() // idempotent
		select {
		case acquired := <-waitDone:
			if acquired {
				t.Fatal("blocked acquireScratch after closeAll should return false")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("blocked acquireScratch did not unblock on closeAll")
		}
		sRel()
		small.give(dcSmall, bSmall)
		small.remove(dcSmall)
		if got := small.heldBytes(); got != 0 {
			t.Fatalf("small heldBytes after cleanup = %d, want 0", got)
		}
		// Stopped table rejects new acquireScratch even when slot is free.
		if _, _, ok := small.acquireScratch(context.Background(), context.Background()); ok {
			t.Fatal("stopped table acquireScratch should return false")
		}

		// Already-canceled context when slot is free must return slot without leaking or charging held.
		tab := newDoQConnTable(10, 10, 256<<10)
		if _, _, ok := tab.acquireScratch(cCtx, context.Background()); ok {
			t.Fatal("canceled ctx with free slot should return false")
		}
		if got := tab.heldBytes(); got != 0 || len(tab.scratchSlots) != 2 {
			t.Fatalf("after canceled acquireScratch: held=%d freeSlots=%d, want (0, 2)", got, len(tab.scratchSlots))
		}
	})
}

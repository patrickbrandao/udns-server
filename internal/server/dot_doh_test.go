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
	"maps"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

func signTestZone(t testing.TB, base *dns.Zone, key *dnssec.PrivateKey, now time.Time) *dns.Zone {
	t.Helper()
	apexSets, err := dnssec.ApexSets(base.Name(), 3600, dnssec.NSEC3, key.Public())
	must(t, err)
	withApex := base.WithApexSets(apexSets...)
	signing, err := dnssec.Start(withApex, dnssec.Config{Keys: []*dnssec.PrivateKey{key}, Denial: dnssec.NSEC3}, nil)
	must(t, err)
	must(t, signing.Sign(now, signing.Missing()))
	signed, err := signing.Finish()
	must(t, err)
	return withApex.With(signed)
}

// testSelfSignedCert generates an in-memory ECDSA P-256 certificate for DoT tests.
func testSelfSignedCert(t testing.TB, cn string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	must(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn, "localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(t, err)
	leaf, err := x509.ParseCertificate(der)
	must(t, err)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}
}

func testDoTTLSConfig(cert *tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return cert, nil
		},
	}
}

func dialDoT(t testing.TB, addr netip.AddrPort, cfg *tls.Config) *tls.Conn {
	t.Helper()
	if cfg == nil {
		cfg = &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test certificate
			NextProtos:         []string{"dot"},
			MinVersion:         tls.VersionTLS12,
		}
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: patience},
		Config:    cfg,
	}
	raw, err := d.DialContext(t.Context(), "tcp", addr.String())
	must(t, err)
	tc, ok := raw.(*tls.Conn)
	if !ok {
		_ = raw.Close()
		t.Fatalf("unexpected conn type %T", raw)
	}
	t.Cleanup(func() { _ = tc.Close() })
	must(t, tc.SetDeadline(time.Now().Add(patience)))
	return tc
}

func dotSend(t testing.TB, c net.Conn, msg []byte) {
	t.Helper()
	_, err := c.Write(framed(len(msg), msg))
	must(t, err)
}

func dotRecv(t testing.TB, c net.Conn) []byte {
	t.Helper()
	var head [2]byte
	_, err := io.ReadFull(c, head[:])
	must(t, err)
	buf := make([]byte, binary.BigEndian.Uint16(head[:]))
	_, err = io.ReadFull(c, buf)
	must(t, err)
	return buf
}

func dotAsk(t testing.TB, c net.Conn, msg []byte) []byte {
	t.Helper()
	dotSend(t, c, msg)
	return dotRecv(t, c)
}

func TestTransportString(t *testing.T) {
	if TransportDoT != DoT || TransportDoH != DoH {
		t.Fatalf("aliases mismatch: TransportDoT=%v DoT=%v TransportDoH=%v DoH=%v", TransportDoT, DoT, TransportDoH, DoH)
	}
	for tr, want := range map[Transport]string{
		UDP:           "udp",
		TCP:           "tcp",
		DoT:           "dot",
		DoH:           "doh",
		Transport(99): "tcp",
	} {
		if got := tr.String(); got != want {
			t.Errorf("Transport(%d).String() = %q, want %q", tr, got, want)
		}
	}
}

func TestDoTBasicVersionsAndALPN(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		lines := apex + "www A 192.0.2.1\n"
		for i := range 30 {
			lines += fmt.Sprintf("huge TXT %d%s\n", i, strings.Repeat("x", 150))
		}
		key := testKey(t, 1)
		z := signTestZone(t, zoneOf(t, "example", lines), key, time.Now())

		r, _ := newResponder(zonesOf(z))
		cert := testSelfSignedCert(t, "dot.example")
		// Intentionally omit MinVersion and NextProtos to confirm prepareDoTConfig enforces TLS 1.2+ and ALPN "dot".
		tlsCfg := &tls.Config{
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return &cert, nil
			},
		}
		l := startAt(t, Options{DoTAddress: address, TLSConfig: tlsCfg, Handler: r.Respond}, testTuning())
		if len(l.Addrs()) != 0 {
			t.Fatalf("expected no plain DNS addrs, got %v", l.Addrs())
		}
		dotAddrs := l.DoTAddrs()
		if len(dotAddrs) != 1 {
			t.Fatalf("expected 1 DoT addr, got %v", dotAddrs)
		}

		for _, ver := range []struct {
			name string
			v    uint16
		}{
			{"TLS1.2", tls.VersionTLS12},
			{"TLS1.3", tls.VersionTLS13},
		} {
			t.Run(ver.name, func(t *testing.T) {
				c := dialDoT(t, dotAddrs[0], &tls.Config{
					InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test certificate
					MinVersion:         ver.v,
					MaxVersion:         ver.v,
					NextProtos:         []string{"dot"},
				})
				st := c.ConnectionState()
				if st.Version != ver.v {
					t.Fatalf("TLS version = %#x, want %#x", st.Version, ver.v)
				}
				if st.NegotiatedProtocol != "dot" {
					t.Fatalf("ALPN = %q, want %q", st.NegotiatedProtocol, "dot")
				}

				// Standard A query.
				got := show(t, dotAsk(t, c, ask("www.example", dns.TypeA).pack(t)))
				if !strings.HasPrefix(got, "NOERROR AA") || !strings.Contains(got, "192.0.2.1") {
					t.Errorf("A query: %s", got)
				}

				// Large TXT response (> 1232 bytes) must not truncate even when client advertises 512 B EDNS UDP size.
				bigQ := ask("huge.example", dns.TypeTXT)
				bigQ.edns = &dns.EDNS{UDPSize: 512}
				bigReply := dotAsk(t, c, bigQ.pack(t))
				var bigMsg dns.Message
				must(t, bigMsg.Unpack(bigReply))
				if len(bigReply) <= MaxUDPSize || bigMsg.Header.Truncated || bigMsg.Header.RCode != dns.RCodeNoError {
					t.Errorf("large DoT reply: len=%d tc=%v rcode=%v", len(bigReply), bigMsg.Header.Truncated, bigMsg.Header.RCode)
				}

				// DNSSEC query (DO=1) returns RRSIG records.
				secReply := dotAsk(t, c, askDO("www.example", dns.TypeA, 0).pack(t))
				var secMsg dns.Message
				must(t, secMsg.Unpack(secReply))
				hasRRSIG := false
				for rec := range secMsg.Records(dns.SectionAnswer) {
					if rec.Type == dns.TypeRRSIG {
						hasRRSIG = true
					}
				}
				if !hasRRSIG {
					t.Errorf("expected RRSIG in DoT DNSSEC reply")
				}

				// Unhosted zone returns REFUSED (specs/018:18).
				refused := show(t, dotAsk(t, c, ask("www.unhosted.invalid", dns.TypeA).pack(t)))
				if !strings.HasPrefix(refused, "REFUSED") {
					t.Errorf("unhosted zone: %s", refused)
				}

				// NXDOMAIN.
				nxd := show(t, dotAsk(t, c, ask("missing.example", dns.TypeA).pack(t)))
				if !strings.HasPrefix(nxd, "NXDOMAIN AA") {
					t.Errorf("NXDOMAIN: %s", nxd)
				}
			})
		}

		// Malformed query returns FORMERR and closes connection cleanly.
		cBad := dialDoT(t, dotAddrs[0], nil)
		badQ := ask("www.example", dns.TypeA).pack(t)
		badQ[5] = 2 // QDCOUNT=2 -> FORMERR
		badRep := dotAsk(t, cBad, badQ)
		if dns.RCode(badRep[3]&0xf) != dns.RCodeFormErr {
			t.Errorf("expected FORMERR, got %v", dns.RCode(badRep[3]&0xf))
		}
		if n, err := io.Copy(io.Discard, cBad); n != 0 || err != nil {
			t.Errorf("expected clean EOF after FORMERR, got n=%d err=%v", n, err)
		}

		must(t, l.Shutdown(t.Context()))
		stats := l.Stats()
		gotCounts := counts(t, stats)
		if gotCounts["dot A NOERROR"] != 4 || gotCounts["dot TXT NOERROR"] != 2 || gotCounts["dot A REFUSED"] != 2 || gotCounts["dot A NXDOMAIN"] != 2 || gotCounts["dot none FORMERR"] != 1 {
			t.Errorf("unexpected DoT stats: %v", gotCounts)
		}
	})
}

func TestDoTPipelining(t *testing.T) {
	r, _ := newResponder(testZones(t))
	const pipelineN = 16
	var arrived atomic.Int32
	allArrived := make(chan struct{})
	cert := testSelfSignedCert(t, "pipe.example")

	l := startAt(t, Options{
		DoTAddress: "127.0.0.1:0",
		TLSConfig:  testDoTTLSConfig(&cert),
		Handler: func(buf []byte, q Query) Reply {
			if q.Transport != DoT {
				t.Errorf("expected DoT transport, got %v", q.Transport)
			}
			if arrived.Add(1) == pipelineN {
				close(allArrived)
			}
			<-allArrived
			return r.Respond(buf, q)
		},
	}, testTuning())

	c := dialDoT(t, l.DoTAddrs()[0], nil)
	baseQ := ask("www.example", dns.TypeA).pack(t)
	for i := range pipelineN {
		dotSend(t, c, withID(baseQ, 100+i))
	}
	seen := make(map[uint16]bool, pipelineN)
	for range pipelineN {
		rep := dotRecv(t, c)
		id := binary.BigEndian.Uint16(rep[:2])
		if seen[id] {
			t.Fatalf("duplicate reply ID %d", id)
		}
		seen[id] = true
		if dns.RCode(rep[3]&0xf) != dns.RCodeNoError {
			t.Errorf("id %d: rcode %v", id, dns.RCode(rep[3]&0xf))
		}
	}
	if len(seen) != pipelineN {
		t.Fatalf("got %d replies, want %d", len(seen), pipelineN)
	}
}

// TestDoTCertificateRotationKeepsActiveConnections verifies specs/018:36:
// replacing the certificate returned by GetCertificate never drops in-flight or open DoT
// connections, while new connections immediately receive the new certificate.
func TestDoTCertificateRotationKeepsActiveConnections(t *testing.T) {
	cert1 := testSelfSignedCert(t, "cert-one.example")
	cert2 := testSelfSignedCert(t, "cert-two.example")

	var current atomic.Pointer[tls.Certificate]
	current.Store(&cert1)

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return current.Load(), nil
		},
	}

	l := startAt(t, Options{DoTAddress: "127.0.0.1:0", TLSConfig: tlsCfg}, testTuning())
	addr := l.DoTAddrs()[0]

	// Open connection A before rotation.
	connA := dialDoT(t, addr, nil)
	if got := connA.ConnectionState().PeerCertificates[0].Subject.CommonName; got != "cert-one.example" {
		t.Fatalf("connA cert CN = %q, want cert-one.example", got)
	}
	q := ask("www.example", dns.TypeA).pack(t)
	if got := show(t, dotAsk(t, connA, withID(q, 1))); !strings.HasPrefix(got, "NOERROR AA") {
		t.Fatalf("connA query 1 before rotation: %s", got)
	}

	// Swap certificate dynamically without restarting the listener.
	current.Store(&cert2)

	// Existing connection A must stay open and answer subsequent queries.
	if got := show(t, dotAsk(t, connA, withID(q, 2))); !strings.HasPrefix(got, "NOERROR AA") {
		t.Fatalf("connA query 2 after rotation: %s", got)
	}

	// New connection B must immediately present cert2.
	connB := dialDoT(t, addr, nil)
	if got := connB.ConnectionState().PeerCertificates[0].Subject.CommonName; got != "cert-two.example" {
		t.Fatalf("connB cert CN = %q, want cert-two.example", got)
	}
	if got := show(t, dotAsk(t, connB, withID(q, 3))); !strings.HasPrefix(got, "NOERROR AA") {
		t.Fatalf("connB query 3: %s", got)
	}

	// Connection A still works after connection B negotiated the new certificate.
	if got := show(t, dotAsk(t, connA, withID(q, 4))); !strings.HasPrefix(got, "NOERROR AA") {
		t.Fatalf("connA query 4 after connB: %s", got)
	}
}

func TestDoTRejectsOldTLSAndPlaintext(t *testing.T) {
	cert := testSelfSignedCert(t, "strict.example")
	var failCert atomic.Bool
	// Intentionally omit MinVersion and NextProtos to verify prepareDoTConfig enforces TLS 1.2+
	// automatically without mutating the caller's tls.Config.
	tlsCfg := &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if failCert.Load() {
				return nil, errors.New("certificate temporarily unavailable")
			}
			return &cert, nil
		},
	}
	l := startAt(t, Options{DoTAddress: "127.0.0.1:0", TLSConfig: tlsCfg}, testTuning())
	if tlsCfg.MinVersion != 0 || len(tlsCfg.NextProtos) != 0 {
		t.Fatalf("Listen mutated caller TLSConfig: MinVersion=%#x NextProtos=%v", tlsCfg.MinVersion, tlsCfg.NextProtos)
	}
	addr := l.DoTAddrs()[0]

	// TLS 1.1 client must be rejected.
	oldDialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: patience},
		Config: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // G402: testing server rejection of TLS 1.1
			MinVersion:         tls.VersionTLS10,
			MaxVersion:         tls.VersionTLS11,
		},
	}
	if c, err := oldDialer.DialContext(t.Context(), "tcp", addr.String()); err == nil {
		_ = c.Close()
		t.Fatal("expected TLS 1.1 handshake to fail")
	}

	// Plain-text DNS query sent to DoT port must be rejected cleanly.
	var d net.Dialer
	plain, err := d.DialContext(t.Context(), "tcp", addr.String())
	must(t, err)
	must(t, plain.SetDeadline(time.Now().Add(patience)))
	q := ask("www.example", dns.TypeA).pack(t)
	_, _ = plain.Write(framed(len(q), q))
	buf := make([]byte, 256)
	for {
		_, rerr := plain.Read(buf)
		if rerr != nil {
			break
		}
	}
	_ = plain.Close()

	// Plain HTTP text sent to DoT port must be rejected cleanly.
	httpPlain, err := d.DialContext(t.Context(), "tcp", addr.String())
	must(t, err)
	must(t, httpPlain.SetDeadline(time.Now().Add(patience)))
	_, _ = httpPlain.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"))
	for {
		_, rerr := httpPlain.Read(buf)
		if rerr != nil {
			break
		}
	}
	_ = httpPlain.Close()

	// GetCertificate returning an error closes the connection cleanly without harming the listener.
	failCert.Store(true)
	errDialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: patience},
		Config: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test certificate
			MinVersion:         tls.VersionTLS12,
		},
	}
	if c, err := errDialer.DialContext(t.Context(), "tcp", addr.String()); err == nil {
		_ = c.Close()
		t.Fatal("expected handshake to fail when GetCertificate returns an error")
	}
	failCert.Store(false)

	// No leaked connections, and valid TLS 1.3 queries continue working.
	eventually(t, "rejected DoT connections cleaned up", func() bool { return l.Stats().Connections == 0 })
	valid := dialDoT(t, addr, nil)
	if got := show(t, dotAsk(t, valid, q)); !strings.HasPrefix(got, "NOERROR AA") {
		t.Errorf("valid DoT query after rejections: %s", got)
	}
}

func TestDoTHandshakeTimeoutAndShutdown(t *testing.T) {
	cert := testSelfSignedCert(t, "timeout.example")

	t.Run("handshake timeout", func(t *testing.T) {
		tun := testTuning()
		tun.handshake = 40 * time.Millisecond
		l := startAt(t, Options{DoTAddress: "127.0.0.1:0", TLSConfig: testDoTTLSConfig(&cert)}, tun)
		var d net.Dialer
		stalled, err := d.DialContext(t.Context(), "tcp", l.DoTAddrs()[0].String())
		must(t, err)
		defer func() { _ = stalled.Close() }()
		must(t, stalled.SetDeadline(time.Now().Add(patience)))
		// Client sends nothing; server must abort after handshake timeout.
		if _, err := stalled.Read(make([]byte, 16)); err == nil {
			t.Fatal("expected stalled handshake connection to be closed")
		}
		eventually(t, "stalled handshake removed", func() bool { return l.Stats().Connections == 0 })
	})

	t.Run("shutdown cancels stalled handshake", func(t *testing.T) {
		tun := testTuning()
		tun.handshake = 30 * time.Second
		r, _ := newResponder(testZones(t))
		l, err := listen(t.Context(), Options{DoTAddress: "127.0.0.1:0", TLSConfig: testDoTTLSConfig(&cert), Handler: r.Respond, Logger: &logs{}}, tun)
		must(t, err)
		var d net.Dialer
		stalled, err := d.DialContext(t.Context(), "tcp", l.DoTAddrs()[0].String())
		must(t, err)
		defer func() { _ = stalled.Close() }()
		eventually(t, "stalled handshake admitted", func() bool { return l.Stats().Connections == 1 })

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := l.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown blocked on stalled TLS handshake: %v", err)
		}
	})
}

func TestDoTConnectionLimitsAndSharedTable(t *testing.T) {
	cert := testSelfSignedCert(t, "limits.example")

	t.Run("per-source shared across TCP and DoT", func(t *testing.T) {
		tun := testTuning()
		tun.conns = 10
		tun.perSource = 2
		l := startAt(t, Options{Address: "127.0.0.1:0", DoTAddress: "127.0.0.1:0", TLSConfig: testDoTTLSConfig(&cert)}, tun)

		c1 := dialDoT(t, l.DoTAddrs()[0], nil)
		c2 := dialDoT(t, l.DoTAddrs()[0], nil)
		q := ask("www.example", dns.TypeA).pack(t)
		_ = dotAsk(t, c1, q)
		_ = dotAsk(t, c2, q)

		// 3rd DoT connection from same IP must be refused.
		d3 := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: patience},
			Config:    &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // G402: self-signed test cert
		}
		if c3, err := d3.DialContext(t.Context(), "tcp", l.DoTAddrs()[0].String()); err == nil {
			_ = c3.Close()
			t.Fatal("expected 3rd DoT connection from same source to be refused")
		}
		// Plain TCP connection from same IP must also be refused because connTable is shared.
		// On fast loopback stacks (e.g. macOS), the server's SetLinger(0) RST may arrive before
		// DialContext even returns; either a dial error or an immediate closed/reset read proves refusal.
		var rawDial net.Dialer
		if raw, err := rawDial.DialContext(t.Context(), "tcp", l.Addrs()[0].String()); err == nil {
			defer func() { _ = raw.Close() }()
			must(t, raw.SetDeadline(time.Now().Add(patience)))
			client{t, raw}.wantClosed("plain TCP refused when DoT holds perSource slots")
		}
		eventually(t, "ConnectionsRefused >= 2", func() bool { return l.Stats().ConnectionsRefused >= 2 })
		// Existing DoT connections still work.
		if got := show(t, dotAsk(t, c1, q)); !strings.HasPrefix(got, "NOERROR AA") {
			t.Errorf("c1 after refusal: %s", got)
		}
	})

	t.Run("total limit evicts oldest idle DoT connection", func(t *testing.T) {
		tun := testTuning()
		tun.conns = 2
		tun.perSource = 5
		logOut := &logs{}
		l := startAt(t, Options{DoTAddress: "127.0.0.1:0", TLSConfig: testDoTTLSConfig(&cert), Logger: logOut}, tun)

		c1 := dialDoT(t, l.DoTAddrs()[0], nil)
		c2 := dialDoT(t, l.DoTAddrs()[0], nil)
		q := ask("www.example", dns.TypeA).pack(t)
		_ = dotAsk(t, c1, q)
		_ = dotAsk(t, c2, q)

		c3 := dialDoT(t, l.DoTAddrs()[0], nil)
		if got := show(t, dotAsk(t, c3, q)); !strings.HasPrefix(got, "NOERROR AA") {
			t.Errorf("c3: %s", got)
		}
		// c1 was longest without use and should have been evicted.
		if _, err := c1.Read(make([]byte, 16)); err == nil {
			t.Error("expected oldest idle DoT connection c1 to be evicted")
		}
		if s := l.Stats(); s.ConnectionsEvicted < 1 {
			t.Errorf("ConnectionsEvicted = %d, want >= 1", s.ConnectionsEvicted)
		}
		logOut.mu.Lock()
		loggedEvict := false
		for _, line := range logOut.lines {
			if strings.Contains(line, "warn too many TCP/DoT connections") {
				loggedEvict = true
				break
			}
		}
		logOut.mu.Unlock()
		if !loggedEvict {
			t.Errorf("expected TCP/DoT eviction log, got %v", logOut.lines)
		}
	})
}

func TestDoTRateLimitAndUpdate(t *testing.T) {
	cert := testSelfSignedCert(t, "rl.example")

	t.Run("per-source rate limit", func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			DoTAddress:       "127.0.0.1:0",
			TLSConfig:        testDoTTLSConfig(&cert),
			RateLimit:        3,
			RateLimitNetwork: 5,
		}, tun)
		addr := l.DoTAddrs()[0]

		q1 := ask("www.example", dns.TypeA).pack(t)
		q2 := ask("mail.example", dns.TypeMX).pack(t)

		c := dialDoT(t, addr, nil)
		for i := range 3 {
			if got := show(t, dotAsk(t, c, withID(q1, i+1))); !strings.HasPrefix(got, "NOERROR AA") {
				t.Fatalf("query %d: %s", i+1, got)
			}
		}
		// 4th identical query exceeds RateLimit=3: answer is dropped and stream closes.
		dotSend(t, c, withID(q1, 4))
		if _, err := c.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected rate-limited DoT query to be dropped without reply")
		}
		eventually(t, "DoT answer dropped", func() bool { return l.Stats().AnswersDropped >= 1 })

		// Different name still passes up to RateLimitNetwork=5 (3 already counted + 2 = 5).
		c2 := dialDoT(t, addr, nil)
		for i := range 2 {
			if got := show(t, dotAsk(t, c2, withID(q2, 10+i))); !strings.HasPrefix(got, "NOERROR AA") {
				t.Fatalf("q2 #%d: %s", i+1, got)
			}
		}
		// 6th total query exceeds RateLimitNetwork=5.
		dotSend(t, c2, withID(q2, 12))
		if _, err := c2.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected network-limited DoT query to be dropped")
		}
		eventually(t, "network-limited DoT answer dropped", func() bool { return l.Stats().AnswersDropped >= 2 })

		// After advancing the clock, queries succeed again.
		clock.add(2 * time.Second)
		c3 := dialDoT(t, addr, nil)
		if got := show(t, dotAsk(t, c3, withID(q1, 20))); !strings.HasPrefix(got, "NOERROR AA") {
			t.Errorf("after window reset: %s", got)
		}
	})

	t.Run("exempt prefix", func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			DoTAddress:       "127.0.0.1:0",
			TLSConfig:        testDoTTLSConfig(&cert),
			RateLimit:        1,
			RateLimitNetwork: 1,
			RateLimitExempt:  []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		}, tun)
		c := dialDoT(t, l.DoTAddrs()[0], nil)
		q := ask("www.example", dns.TypeA).pack(t)
		for i := range 5 {
			if got := show(t, dotAsk(t, c, withID(q, i+1))); !strings.HasPrefix(got, "NOERROR AA") {
				t.Fatalf("exempt query %d: %s", i+1, got)
			}
		}
		if s := l.Stats(); s.AnswersDropped != 0 {
			t.Errorf("AnswersDropped = %d, want 0", s.AnswersDropped)
		}
	})

	t.Run("dedicated DoT limiter isolated from UDP flood", func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			Address:          "127.0.0.1:0",
			DoTAddress:       "127.0.0.1:0",
			TLSConfig:        testDoTTLSConfig(&cert),
			RateLimit:        3,
			RateLimitNetwork: 5,
		}, tun)
		q := ask("www.example", dns.TypeA).pack(t)

		// Exhaust UDP per-answer and per-network limits from 127.0.0.1 (including drops).
		udp := dial(t, l, "udp")
		for i := range 3 {
			rep := udp.ask(withID(q, i+1))
			if rep[2]&0x02 != 0 {
				t.Fatalf("UDP query %d unexpectedly truncated", i+1)
			}
		}
		// 4th UDP gets TC, 5th UDP gets dropped.
		if rep4 := udp.ask(withID(q, 4)); rep4[2]&0x02 == 0 {
			t.Fatalf("expected 4th UDP query to be truncated (TC)")
		}
		must(t, udp.SetWriteDeadline(time.Now().Add(patience)))
		_, err := udp.Write(withID(q, 5))
		must(t, err)
		eventually(t, "UDP drop counted", func() bool { return l.Stats().AnswersDropped >= 1 })
		udpDrops := l.Stats().AnswersDropped

		// Even while UDP from 127.0.0.1 is fully saturated, DoT from the same IP has its own budget.
		c := dialDoT(t, l.DoTAddrs()[0], nil)
		for i := range 3 {
			if got := show(t, dotAsk(t, c, withID(q, 100+i))); !strings.HasPrefix(got, "NOERROR AA") {
				t.Fatalf("DoT query %d after UDP flood: %s", i+1, got)
			}
		}
		// 4th identical DoT query exceeds DoT's own RateLimit=3 and adds to Listener.Stats().AnswersDropped.
		dotSend(t, c, withID(q, 104))
		if _, err := c.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected 4th DoT query to be dropped by dotLimiter")
		}
		eventually(t, "DoT drop summed into Stats.AnswersDropped", func() bool {
			return l.Stats().AnswersDropped >= udpDrops+1
		})

		// Advance clock past window, saturate DoT first, and verify UDP is unaffected.
		clock.add(2 * time.Second)
		c2 := dialDoT(t, l.DoTAddrs()[0], nil)
		for i := range 3 {
			if got := show(t, dotAsk(t, c2, withID(q, 200+i))); !strings.HasPrefix(got, "NOERROR AA") {
				t.Fatalf("DoT query %d after window reset: %s", i+1, got)
			}
		}
		dotSend(t, c2, withID(q, 204))
		if _, err := c2.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected DoT query after saturation to be dropped")
		}
		// UDP from same IP must still get full non-truncated answers.
		for i := range 3 {
			rep := udp.ask(withID(q, 300+i))
			if rep[2]&0x02 != 0 || !strings.HasPrefix(show(t, rep), "NOERROR AA") {
				t.Fatalf("UDP query %d affected by DoT saturation: %s", i+1, show(t, rep))
			}
		}
	})

	t.Run("DNS UPDATE over DoT", func(t *testing.T) {
		l := startAt(t, Options{DoTAddress: "127.0.0.1:0", TLSConfig: testDoTTLSConfig(&cert)}, testTuning())
		c := dialDoT(t, l.DoTAddrs()[0], nil)
		upd := buildUpdate(t, 0x3344, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
		rep := dotAsk(t, c, upd)
		if dns.RCode(rep[3]&0xf) != dns.RCodeRefused {
			t.Errorf("unsigned UPDATE over DoT: rcode = %v, want REFUSED", dns.RCode(rep[3]&0xf))
		}
	})

	t.Run("DNS UPDATE over DoT isolated from UDP flood", func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			Address:          "127.0.0.1:0",
			DoTAddress:       "127.0.0.1:0",
			TLSConfig:        testDoTTLSConfig(&cert),
			RateLimit:        2,
			RateLimitNetwork: 2,
		}, tun)
		q := ask("www.example", dns.TypeA).pack(t)
		upd := buildUpdate(t, 0x4401, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)

		// Exhaust UDP per-network rate limit (l.limiter) from 127.0.0.1.
		udp := dial(t, l, "udp")
		for i := range 2 {
			rep := udp.ask(withID(q, i+1))
			if rep[2]&0x02 != 0 {
				t.Fatalf("UDP query %d unexpectedly truncated", i+1)
			}
		}
		if rep3 := udp.ask(withID(q, 3)); rep3[2]&0x02 == 0 {
			t.Fatalf("expected 3rd UDP query to be truncated (TC)")
		}
		must(t, udp.SetWriteDeadline(time.Now().Add(patience)))
		_, err := udp.Write(withID(q, 4))
		must(t, err)
		eventually(t, "UDP drop counted", func() bool { return l.Stats().AnswersDropped >= 1 })
		udpDrops := l.Stats().AnswersDropped

		// While l.limiter is saturated for 127.0.0.1, DNS UPDATE over DoT must use l.dotLimiter
		// and still receive its full per-source budget (2 replies before being dropped).
		c := dialDoT(t, l.DoTAddrs()[0], nil)
		for i := range 2 {
			rep := dotAsk(t, c, withID(upd, 100+i))
			if dns.RCode(rep[3]&0xf) != dns.RCodeRefused {
				t.Fatalf("DoT UPDATE %d during UDP flood: rcode=%v, want REFUSED", i+1, dns.RCode(rep[3]&0xf))
			}
		}
		// 3rd DoT UPDATE exceeds dotLimiter's own RateLimit=2 and is dropped.
		dotSend(t, c, withID(upd, 102))
		if _, err := c.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected 3rd DoT UPDATE to be dropped by dotLimiter")
		}
		eventually(t, "DoT UPDATE drop counted", func() bool { return l.Stats().AnswersDropped >= udpDrops+1 })

		// Advance past rate-limit window, saturate dotLimiter with DoT UPDATEs, and verify UDP UPDATE is unaffected.
		clock.add(2 * time.Second)
		c2 := dialDoT(t, l.DoTAddrs()[0], nil)
		for i := range 2 {
			rep := dotAsk(t, c2, withID(upd, 200+i))
			if dns.RCode(rep[3]&0xf) != dns.RCodeRefused {
				t.Fatalf("DoT UPDATE %d after reset: rcode=%v, want REFUSED", i+1, dns.RCode(rep[3]&0xf))
			}
		}
		dotSend(t, c2, withID(upd, 202))
		if _, err := c2.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected 3rd DoT UPDATE after reset to be dropped")
		}
		repUDP := udp.ask(withID(upd, 300))
		if repUDP[2]&0x02 != 0 || dns.RCode(repUDP[3]&0xf) != dns.RCodeRefused {
			t.Fatalf("UDP UPDATE affected by DoT UPDATE saturation: tc=%v rcode=%v", repUDP[2]&0x02 != 0, dns.RCode(repUDP[3]&0xf))
		}
	})

	t.Run("DNS UPDATE over DoT rate-limited and queue-full", func(t *testing.T) {
		release := make(chan struct{})
		started := make(chan struct{}, 2)
		r, _ := newResponder(testZones(t))
		tun := testTuning()
		tun.updateWorkers = 1
		tun.updateQueue = 1
		clock := &sharedClock{t: time.Now()}
		tun.now = clock.now
		l := startAt(t, Options{
			DoTAddress: "127.0.0.1:0",
			TLSConfig:  testDoTTLSConfig(&cert),
			RateLimit:  1,
			Handler: func(buf []byte, q Query) Reply {
				if isUpdateMessage(q.Message) {
					select {
					case started <- struct{}{}:
					default:
					}
					<-release
				}
				return r.Respond(buf, q)
			},
		}, tun)
		c := dialDoT(t, l.DoTAddrs()[0], nil)
		u1 := buildUpdate(t, 1, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
		u2 := buildUpdate(t, 2, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
		u3 := buildUpdate(t, 3, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
		dotSend(t, c, u1)
		<-started
		dotSend(t, c, u2) // fills updateQueue (len 1)
		dotSend(t, c, u3) // overflows updateQueue -> immediate SERVFAIL via dotDropTally
		rep := dotRecv(t, c)
		if binary.BigEndian.Uint16(rep[:2]) != 3 || dns.RCode(rep[3]&0xf) != dns.RCodeServFail {
			t.Errorf("expected SERVFAIL for overflowed DoT update, got id=%d rcode=%v", binary.BigEndian.Uint16(rep[:2]), dns.RCode(rep[3]&0xf))
		}
		close(release)
		// u1 gets REFUSED, u2 gets rate-limited (RateLimit=1 on same REFUSED reply).
		rep1 := dotRecv(t, c)
		if dns.RCode(rep1[3]&0xf) != dns.RCodeRefused {
			t.Errorf("expected REFUSED for u1, got %v", dns.RCode(rep1[3]&0xf))
		}
		eventually(t, "DoT update dropped by rate limit", func() bool { return l.Stats().AnswersDropped >= 1 })
	})
}

func TestDoTConfigAndOpenErrors(t *testing.T) {
	cert := testSelfSignedCert(t, "err.example")
	r, _ := newResponder(testZones(t))

	cases := []struct {
		name string
		opt  Options
		want string
	}{
		{"missing both addresses", Options{Handler: r.Respond, Logger: &logs{}}, "missing address"},
		{"nil TLSConfig", Options{DoTAddress: "127.0.0.1:0", Handler: r.Respond, Logger: &logs{}}, "TLS configuration"},
		{"empty TLSConfig", Options{DoTAddress: "127.0.0.1:0", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, Handler: r.Respond, Logger: &logs{}}, "TLS configuration"},
		{"MaxVersion below TLS 1.2", Options{
			DoTAddress: "127.0.0.1:0",
			TLSConfig: &tls.Config{ //nolint:gosec // G402: testing validation of MaxVersion < TLS 1.2
				Certificates: []tls.Certificate{cert},
				MaxVersion:   tls.VersionTLS11,
			},
			Handler: r.Respond,
			Logger:  &logs{},
		}, "below TLS 1.2"},
		{"MaxVersion below MinVersion", Options{
			DoTAddress: "127.0.0.1:0",
			TLSConfig: &tls.Config{ //nolint:gosec // G402: testing validation of MaxVersion < MinVersion
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS12,
			},
			Handler: r.Respond,
			Logger:  &logs{},
		}, "below MinVersion"},
		{"bad DoT port", Options{DoTAddress: "127.0.0.1:bad", TLSConfig: testDoTTLSConfig(&cert), Handler: r.Respond, Logger: &logs{}}, "listening address: port"},
		{"unassignable DoT IP", Options{DoTAddress: "192.0.2.1:0", TLSConfig: testDoTTLSConfig(&cert), Handler: r.Respond, Logger: &logs{}}, "assign"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, err := Listen(t.Context(), tc.opt)
			if err == nil {
				_ = l.Shutdown(t.Context())
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}

	// If Address succeeds and DoTAddress fails, plain UDP/TCP sockets are closed cleanly.
	occupied, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	must(t, err)
	defer func() { _ = occupied.Close() }()
	if l, err := Listen(t.Context(), Options{
		Address:    "127.0.0.1:0",
		DoTAddress: occupied.Addr().String(),
		TLSConfig:  testDoTTLSConfig(&cert),
		Handler:    r.Respond,
		Logger:     &logs{},
	}); err == nil {
		_ = l.Shutdown(t.Context())
		t.Fatal("expected error for occupied DoT address")
	}

	// Wildcard DoTAddress ":0" opens cleanly via public Listen without mutating caller TLSConfig.
	callerTLS := &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil },
		NextProtos:     []string{"h2"},
	}
	l, err := Listen(t.Context(), Options{
		DoTAddress: ":0",
		TLSConfig:  callerTLS,
		Handler:    r.Respond,
		Logger:     &logs{},
	})
	must(t, err)
	if callerTLS.MinVersion != 0 || len(callerTLS.NextProtos) != 1 || callerTLS.NextProtos[0] != "h2" {
		t.Fatalf("Listen mutated caller TLSConfig: MinVersion=%#x NextProtos=%v", callerTLS.MinVersion, callerTLS.NextProtos)
	}
	if len(l.DoTAddrs()) == 0 {
		t.Fatal("expected at least one DoTAddr for :0")
	}
	must(t, l.Shutdown(t.Context()))
}

func TestRespondDoH(t *testing.T) {
	lines := apex + "www A 192.0.2.1\n"
	for i := range 30 {
		lines += fmt.Sprintf("huge TXT %d%s\n", i, strings.Repeat("y", 150))
	}
	key := testKey(t, 2)
	z := signTestZone(t, zoneOf(t, "example", lines), key, time.Now())

	clock := &sharedClock{t: time.Now()}
	tsigClient, tsigKey := newTSIGClient(t, "doh-key.example", dns.TSIGHMACSHA256)

	r := NewResponderWithOptions(ResponderOptions{
		Source: zonesOf(z),
		Logger: &logs{},
		Keys:   staticTSIGKeys{tsigClient.name: {Key: tsigKey}},
		Now:    clock.now,
	})
	clientIP := netip.MustParseAddr("::ffff:192.0.2.50") // IPv4-in-IPv6 mapped

	// 1. Standard A query.
	rep1, limited, ok := r.RespondDoH(t.Context(), clientIP, 44321, ask("www.example", dns.TypeA).pack(t))
	if !ok || limited {
		t.Fatalf("A query: ok=%v limited=%v", ok, limited)
	}
	if got := show(t, rep1); !strings.HasPrefix(got, "NOERROR AA") || !strings.Contains(got, "192.0.2.1") {
		t.Errorf("A query: %s", got)
	}

	// 2. Large TXT (> 1232 bytes) with small EDNS UDP size still returns full wire answer.
	bigQ := ask("huge.example", dns.TypeTXT)
	bigQ.edns = &dns.EDNS{UDPSize: 512}
	repBig, limited, ok := r.RespondDoH(t.Context(), clientIP, 44322, bigQ.pack(t))
	if !ok || limited || len(repBig) <= MaxUDPSize {
		t.Fatalf("large DoH query: ok=%v limited=%v len=%d", ok, limited, len(repBig))
	}
	var bigMsg dns.Message
	must(t, bigMsg.Unpack(repBig))
	if bigMsg.Header.Truncated {
		t.Error("expected DoH response not to be truncated")
	}
	// Ensure rep1 was cloned and not overwritten by subsequent pooled buffer use.
	if got := show(t, rep1); !strings.HasPrefix(got, "NOERROR AA") || !strings.Contains(got, "192.0.2.1") {
		t.Errorf("rep1 mutated after subsequent call: %s", got)
	}

	// 3. DNSSEC (DO=1).
	repSec, limited, ok := r.RespondDoH(t.Context(), netip.MustParseAddr("fe80::1%eth0"), 44323, askDO("www.example", dns.TypeA, 0).pack(t))
	if !ok || limited {
		t.Fatalf("DNSSEC DoH query: ok=%v limited=%v", ok, limited)
	}
	var secMsg dns.Message
	must(t, secMsg.Unpack(repSec))
	hasRRSIG := false
	for rec := range secMsg.Records(dns.SectionAnswer) {
		if rec.Type == dns.TypeRRSIG {
			hasRRSIG = true
		}
	}
	if !hasRRSIG {
		t.Error("expected RRSIG in DoH DNSSEC response")
	}

	// 4. Unhosted zone -> REFUSED (specs/018:18).
	repRef, limited, ok := r.RespondDoH(t.Context(), clientIP, 44324, ask("www.unhosted.invalid", dns.TypeA).pack(t))
	if !ok || limited || !strings.HasPrefix(show(t, repRef), "REFUSED") {
		t.Errorf("unhosted DoH query: ok=%v limited=%v reply=%s", ok, limited, show(t, repRef))
	}

	// 5. NXDOMAIN, FORMERR, BADVERS, NOTIMP.
	repNX, _, ok := r.RespondDoH(t.Context(), clientIP, 44325, ask("nope.example", dns.TypeA).pack(t))
	if !ok || !strings.HasPrefix(show(t, repNX), "NXDOMAIN AA") {
		t.Errorf("NXDOMAIN: ok=%v %s", ok, show(t, repNX))
	}
	badQ := ask("www.example", dns.TypeA).pack(t)
	badQ[5] = 2
	repForm, _, ok := r.RespondDoH(t.Context(), clientIP, 44326, badQ)
	if !ok || dns.RCode(repForm[3]&0xf) != dns.RCodeFormErr {
		t.Errorf("FORMERR: ok=%v", ok)
	}
	verQ := ask("www.example", dns.TypeA)
	verQ.edns = &dns.EDNS{UDPSize: 1232, Version: 1}
	repVer, _, ok := r.RespondDoH(t.Context(), clientIP, 44327, verQ.pack(t))
	if !ok {
		t.Fatal("BADVERS: expected ok=true")
	}
	var verMsg dns.Message
	must(t, verMsg.Unpack(repVer))
	if verMsg.Header.RCode != dns.RCodeBadVers {
		t.Errorf("BADVERS rcode = %v", verMsg.Header.RCode)
	}
	notifyQ := ask("www.example", dns.TypeSOA)
	notifyQ.header.Opcode = dns.OpcodeNotify
	repNI, _, ok := r.RespondDoH(t.Context(), clientIP, 44328, notifyQ.pack(t))
	if !ok || dns.RCode(repNI[3]&0xf) != dns.RCodeNotImp {
		t.Errorf("NOTIMP: ok=%v", ok)
	}

	// 6. TSIG-signed query over DoH.
	signedReq, _ := tsigClient.sign(t, ask("www.example", dns.TypeA).pack(t), clock.now())
	repTSIG, limited, ok := r.RespondDoH(t.Context(), clientIP, 44329, signedReq)
	if !ok || limited {
		t.Fatalf("TSIG DoH query: ok=%v limited=%v", ok, limited)
	}
	var tsigMsg dns.Message
	must(t, tsigMsg.Unpack(repTSIG))
	if tsigMsg.Header.RCode != dns.RCodeNoError || !tsigMsg.HasTSIG() {
		t.Errorf("TSIG DoH response: rcode=%v hasTSIG=%v", tsigMsg.Header.RCode, tsigMsg.HasTSIG())
	}

	// 7. Invalid / no-reply inputs must return (nil, false, false) and not increment stats.
	respPkt := ask("www.example", dns.TypeA).pack(t)
	respPkt[2] |= 0x80 // QR=1 response
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		msg  []byte
	}{
		{"nil", t.Context(), nil},
		{"too short", t.Context(), []byte{1, 2, 3}},
		{"oversized", t.Context(), make([]byte, dns.MaxMessageLen+1)},
		{"response packet", t.Context(), respPkt},
		{"canceled ctx", canceled, ask("www.example", dns.TypeA).pack(t)},
	} {
		rep, lim, gotOK := r.RespondDoH(tc.ctx, clientIP, 44330, tc.msg)
		if rep != nil || lim || gotOK {
			t.Errorf("%s: got (len=%d, limited=%v, ok=%v), want (nil, false, false)", tc.name, len(rep), lim, gotOK)
		}
	}

	// Verify DoHStats counts and times.
	stats := r.DoHStats()
	gotCounts := counts(t, stats)
	wantCounts := map[string]uint64{
		"doh A NOERROR":    3, // A + DNSSEC + TSIG
		"doh TXT NOERROR":  1,
		"doh A REFUSED":    1,
		"doh A NXDOMAIN":   1,
		"doh none FORMERR": 1,
		"doh A BADVERS":    1,
		"doh SOA NOTIMP":   1,
	}
	if !maps.Equal(gotCounts, wantCounts) {
		t.Errorf("DoHStats = %v\nwant %v", gotCounts, wantCounts)
	}
	if stats.AnswersDropped != 0 {
		t.Errorf("AnswersDropped = %d, want 0", stats.AnswersDropped)
	}
}

type dohUpdateFunc func(ctx context.Context, key TSIGKey, u *dns.Update) dns.RCode

func (f dohUpdateFunc) ApplyUpdate(ctx context.Context, key TSIGKey, u *dns.Update) dns.RCode {
	return f(ctx, key, u)
}

func TestRespondDoHUpdateAndContextPropagation(t *testing.T) {
	type ctxKey struct{}
	clock := &sharedClock{t: time.Now()}
	tsigClient, tsigKey := newTSIGClient(t, "doh-upd.example", dns.TSIGHMACSHA256)
	clientIP := netip.MustParseAddr("192.0.2.77")

	var sawVal atomic.Pointer[string]
	block := make(chan struct{})
	started := make(chan struct{})
	canceled := make(chan struct{})

	r := NewResponderWithOptions(ResponderOptions{
		Source: testZones(t),
		Logger: &logs{},
		Keys:   staticTSIGKeys{tsigClient.name: {Key: tsigKey}},
		Now:    clock.now,
		Update: dohUpdateFunc(func(ctx context.Context, _ TSIGKey, _ *dns.Update) dns.RCode {
			if v, ok := ctx.Value(ctxKey{}).(string); ok {
				sawVal.Store(&v)
				if v == "cancel-me" {
					close(started)
					select {
					case <-ctx.Done():
						close(canceled)
						return dns.RCodeServFail
					case <-block:
						return dns.RCodeNoError
					}
				}
			}
			return dns.RCodeNoError
		}),
	})

	// 1. Unsigned UPDATE over DoH -> REFUSED.
	unsignedUpd := buildUpdate(t, 0x4101, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
	rep, lim, ok := r.RespondDoH(t.Context(), clientIP, 44340, unsignedUpd)
	if !ok || lim || dns.RCode(rep[3]&0xf) != dns.RCodeRefused {
		t.Fatalf("unsigned DoH UPDATE: ok=%v lim=%v rcode=%v", ok, lim, dns.RCode(rep[3]&0xf))
	}

	// 2. Signed UPDATE over DoH propagates caller context into ApplyUpdate and returns signed NOERROR.
	signedUpd1, _ := tsigClient.sign(t, buildUpdate(t, 0x4102, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil), clock.now())
	ctx1 := context.WithValue(t.Context(), ctxKey{}, "propagated-value")
	rep1, lim, ok := r.RespondDoH(ctx1, clientIP, 44341, signedUpd1)
	if !ok || lim {
		t.Fatalf("signed DoH UPDATE: ok=%v lim=%v", ok, lim)
	}
	var m1 dns.Message
	must(t, m1.Unpack(rep1))
	if m1.Header.RCode != dns.RCodeNoError || !m1.HasTSIG() {
		t.Errorf("signed DoH UPDATE reply: rcode=%v hasTSIG=%v", m1.Header.RCode, m1.HasTSIG())
	}
	if v := sawVal.Load(); v == nil || *v != "propagated-value" {
		t.Errorf("ApplyUpdate did not receive caller context value: got %v", v)
	}

	// 3. Canceling ctx during ApplyUpdate promptly unblocks ApplyUpdate via context cancellation.
	clock.add(time.Second)
	signedUpd2, _ := tsigClient.sign(t, buildUpdate(t, 0x4103, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil), clock.now())
	ctx2, cancel2 := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "cancel-me"))
	done := make(chan struct{})
	var rep2 []byte
	var ok2 bool
	go func() {
		defer close(done)
		rep2, _, ok2 = r.RespondDoH(ctx2, clientIP, 44342, signedUpd2)
	}()
	select {
	case <-started:
	case <-time.After(patience):
		close(block)
		t.Fatal("ApplyUpdate did not start")
	}
	cancel2()
	select {
	case <-canceled:
	case <-time.After(patience):
		close(block)
		t.Fatal("ApplyUpdate did not observe context cancellation")
	}
	<-done
	if !ok2 || len(rep2) < headerLen || dns.RCode(rep2[3]&0xf) != dns.RCodeServFail {
		t.Errorf("canceled DoH UPDATE reply: ok=%v len=%d", ok2, len(rep2))
	}
}

func TestRespondDoHRateLimit(t *testing.T) {
	clock := &sharedClock{t: time.Now()}
	r := NewResponderWithOptions(ResponderOptions{
		Source:           testZones(t),
		Logger:           &logs{},
		Now:              clock.now,
		RateLimit:        3,
		RateLimitNetwork: 5,
		RateLimitExempt:  []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	})

	q1 := ask("www.example", dns.TypeA).pack(t)
	q2 := ask("mail.example", dns.TypeMX).pack(t)

	// Same IPv4 /24 shares the equal-answer bucket.
	for i := range 3 {
		src := netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1))
		rep, lim, ok := r.RespondDoH(t.Context(), src, 50000, q1)
		if !ok || lim || len(rep) == 0 {
			t.Fatalf("query %d: ok=%v lim=%v", i+1, ok, lim)
		}
	}
	// 4th equal query from same /24 is rate-limited.
	rep, lim, ok := r.RespondDoH(t.Context(), netip.MustParseAddr("192.0.2.200"), 50001, q1)
	if ok || !lim || rep != nil {
		t.Fatalf("4th equal query: got (len=%d, lim=%v, ok=%v), want (nil, true, false)", len(rep), lim, ok)
	}

	// Different name still gets 2 more answers up to RateLimitNetwork=5.
	for i := range 2 {
		rep, lim, ok := r.RespondDoH(t.Context(), netip.MustParseAddr("192.0.2.50"), 50002, q2)
		if !ok || lim || len(rep) == 0 {
			t.Fatalf("different name #%d: ok=%v lim=%v", i+1, ok, lim)
		}
	}
	// 6th total query from same /24 hits RateLimitNetwork.
	rep, lim, ok = r.RespondDoH(t.Context(), netip.MustParseAddr("192.0.2.51"), 50003, q2)
	if ok || !lim || rep != nil {
		t.Fatalf("6th network query: got (len=%d, lim=%v, ok=%v), want (nil, true, false)", len(rep), lim, ok)
	}

	// IPv6 /56 grouping.
	for i := range 3 {
		src := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:1%02x::1", i))
		if _, lim, ok := r.RespondDoH(t.Context(), src, 50010, q1); !ok || lim {
			t.Fatalf("IPv6 /56 query %d: ok=%v lim=%v", i+1, ok, lim)
		}
	}
	if _, lim, ok := r.RespondDoH(t.Context(), netip.MustParseAddr("2001:db8:1:1ff::9"), 50011, q1); ok || !lim {
		t.Fatalf("IPv6 /56 4th query: ok=%v lim=%v, want (false, true)", ok, lim)
	}

	// Exempt prefix is never rate-limited.
	for i := range 10 {
		if _, lim, ok := r.RespondDoH(t.Context(), netip.MustParseAddr("198.51.100.7"), 50020, withID(q1, i)); !ok || lim {
			t.Fatalf("exempt query %d: ok=%v lim=%v", i+1, ok, lim)
		}
	}

	stats := r.DoHStats()
	if stats.AnswersDropped != 3 {
		t.Errorf("AnswersDropped = %d, want 3", stats.AnswersDropped)
	}

	// Advance clock past window -> rate limit resets.
	clock.add(2 * time.Second)
	if _, lim, ok := r.RespondDoH(t.Context(), netip.MustParseAddr("192.0.2.1"), 50030, q1); !ok || lim {
		t.Fatalf("after reset: ok=%v lim=%v", ok, lim)
	}
}

func TestDoTAndDoHQueryLogAndDebugEvents(t *testing.T) {
	var mu sync.Mutex
	var qEvents []QueryLogEvent
	var dEvents []DebugEvent

	r := NewResponderWithOptions(ResponderOptions{
		Source:          testZones(t),
		Logger:          &logs{},
		QueryLogEnabled: true,
		DebugEnabled:    true,
		OnQueryLog: func(ev QueryLogEvent) {
			mu.Lock()
			qEvents = append(qEvents, ev)
			mu.Unlock()
		},
		OnDebug: func(ev DebugEvent) {
			mu.Lock()
			dEvents = append(dEvents, ev)
			mu.Unlock()
		},
	})

	cert := testSelfSignedCert(t, "logs.example")
	l := startAt(t, Options{DoTAddress: "127.0.0.1:0", TLSConfig: testDoTTLSConfig(&cert), Handler: r.Respond}, testTuning())

	// 1. DoT query.
	c := dialDoT(t, l.DoTAddrs()[0], nil)
	_ = dotAsk(t, c, ask("www.example", dns.TypeA).pack(t))

	// 2. DoH query.
	dohIP := netip.MustParseAddr("198.51.100.42")
	rep, lim, ok := r.RespondDoH(t.Context(), dohIP, 54321, ask("mail.example", dns.TypeMX).pack(t))
	if !ok || lim || len(rep) == 0 {
		t.Fatalf("RespondDoH failed: ok=%v lim=%v", ok, lim)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(qEvents) != 2 {
		t.Fatalf("got %d QueryLogEvents, want 2: %+v", len(qEvents), qEvents)
	}
	if len(dEvents) != 2 {
		t.Fatalf("got %d DebugEvents, want 2: %+v", len(dEvents), dEvents)
	}

	if qEvents[0].Transport != TransportDoT || qEvents[0].Transport.String() != "dot" || qEvents[0].Zone != "example" || qEvents[0].Name != "www.example" || qEvents[0].Type != dns.TypeA || qEvents[0].RCode != dns.RCodeNoError {
		t.Errorf("DoT QueryLogEvent = %+v", qEvents[0])
	}
	if qEvents[1].Transport != TransportDoH || qEvents[1].Transport.String() != "doh" || qEvents[1].Source != dohIP || qEvents[1].Port != 54321 || qEvents[1].Zone != "example" || qEvents[1].Name != "mail.example" || qEvents[1].Type != dns.TypeMX || qEvents[1].RCode != dns.RCodeNoError {
		t.Errorf("DoH QueryLogEvent = %+v", qEvents[1])
	}
	if dEvents[0].Transport != TransportDoT || !dEvents[0].HasReply || dEvents[0].Response.RCode != dns.RCodeNoError {
		t.Errorf("DoT DebugEvent = %+v", dEvents[0])
	}
	if dEvents[1].Transport != TransportDoH || dEvents[1].Source != dohIP || dEvents[1].Port != 54321 || !dEvents[1].HasReply || dEvents[1].Response.RCode != dns.RCodeNoError {
		t.Errorf("DoH DebugEvent = %+v", dEvents[1])
	}
}

func TestMergeStats(t *testing.T) {
	r := NewResponderWithOptions(ResponderOptions{Source: testZones(t), Logger: &logs{}})
	cert := testSelfSignedCert(t, "merge.example")
	l := startAt(t, Options{Address: "127.0.0.1:0", DoTAddress: "127.0.0.1:0", TLSConfig: testDoTTLSConfig(&cert), Handler: r.Respond}, testTuning())

	q := ask("www.example", dns.TypeA).pack(t)
	_ = dial(t, l, "udp").ask(q)
	_ = dial(t, l, "tcp").ask(q)
	_ = dotAsk(t, dialDoT(t, l.DoTAddrs()[0], nil), q)
	_, _, ok := r.RespondDoH(t.Context(), netip.MustParseAddr("192.0.2.10"), 44300, q)
	if !ok {
		t.Fatal("RespondDoH failed")
	}

	must(t, l.Shutdown(t.Context()))
	merged := MergeStats(l.Stats(), r.DoHStats())
	got := counts(t, merged)
	want := map[string]uint64{
		"udp A NOERROR": 1,
		"tcp A NOERROR": 1,
		"dot A NOERROR": 1,
		"doh A NOERROR": 1,
	}
	if !maps.Equal(got, want) {
		t.Errorf("MergeStats counts = %v, want %v", got, want)
	}

	// Merging overlapping AnswerCount entries sums them without duplicates.
	dup := MergeStats(r.DoHStats(), r.DoHStats())
	if gotDup := counts(t, dup); gotDup["doh A NOERROR"] != 2 {
		t.Errorf("MergeStats duplicate = %v, want 2", gotDup)
	}

	// Synthetic Stats with distinct non-zero scalar counters and per-transport Times/Sum values.
	a := Stats{
		Connections:        3,
		ConnectionsRefused: 7,
		ConnectionsEvicted: 11,
		AnswersTruncated:   13,
		AnswersDropped:     17,
		Answers: []AnswerCount{
			{Transport: UDP, Type: "A", RCode: "NOERROR", Count: 5},
			{Transport: TCP, Type: "A", RCode: "NOERROR", Count: 4},
			{Transport: DoT, Type: "AAAA", RCode: "NXDOMAIN", Count: 6},
			{Transport: DoH, Type: "TXT", RCode: "NOERROR", Count: 8},
		},
	}
	a.Times[UDP].Counts[0] = 2
	a.Times[UDP].Counts[3] = 3
	a.Times[UDP].Sum = 120 * time.Microsecond
	a.Times[TCP].Counts[1] = 4
	a.Times[TCP].Sum = 250 * time.Microsecond
	a.Times[DoT].Counts[2] = 6
	a.Times[DoT].Sum = 380 * time.Microsecond
	a.Times[DoH].Counts[4] = 8
	a.Times[DoH].Sum = 510 * time.Microsecond

	b := Stats{
		Connections:        19,
		ConnectionsRefused: 23,
		ConnectionsEvicted: 29,
		AnswersTruncated:   31,
		AnswersDropped:     37,
		Answers: []AnswerCount{
			{Transport: UDP, Type: "A", RCode: "NOERROR", Count: 11},
			{Transport: TCP, Type: "A", RCode: "NOERROR", Count: 5},
			{Transport: DoT, Type: "AAAA", RCode: "NXDOMAIN", Count: 7},
			{Transport: DoH, Type: "TXT", RCode: "NOERROR", Count: 9},
		},
	}
	b.Times[UDP].Counts[0] = 10
	b.Times[UDP].Counts[5] = 1
	b.Times[UDP].Sum = 400 * time.Microsecond
	b.Times[TCP].Counts[1] = 5
	b.Times[TCP].Sum = 600 * time.Microsecond
	b.Times[DoT].Counts[2] = 7
	b.Times[DoT].Sum = 700 * time.Microsecond
	b.Times[DoH].Counts[4] = 9
	b.Times[DoH].Sum = 800 * time.Microsecond

	sum := MergeStats(a, b)
	if sum.Connections != 22 || sum.ConnectionsRefused != 30 || sum.ConnectionsEvicted != 40 ||
		sum.AnswersTruncated != 44 || sum.AnswersDropped != 54 {
		t.Fatalf("MergeStats scalars = %+v, want conn=22 refused=30 evicted=40 trunc=44 drop=54", sum)
	}
	wantSums := [transports]time.Duration{
		UDP: 520 * time.Microsecond,
		TCP: 850 * time.Microsecond,
		DoT: 1080 * time.Microsecond,
		DoH: 1310 * time.Microsecond,
	}
	for tr := range transports {
		if sum.Times[tr].Sum != wantSums[tr] {
			t.Errorf("MergeStats Times[%v].Sum = %v, want %v", Transport(tr), sum.Times[tr].Sum, wantSums[tr])
		}
	}
	if sum.Times[UDP].Counts[0] != 12 || sum.Times[UDP].Counts[3] != 3 || sum.Times[UDP].Counts[5] != 1 ||
		sum.Times[TCP].Counts[1] != 9 || sum.Times[DoT].Counts[2] != 13 || sum.Times[DoH].Counts[4] != 17 {
		t.Errorf("MergeStats Times.Counts mismatch: %+v", sum.Times)
	}
	wantAns := map[string]uint64{
		"udp A NOERROR":     16,
		"tcp A NOERROR":     9,
		"dot AAAA NXDOMAIN": 13,
		"doh TXT NOERROR":   17,
	}
	if gotAns := counts(t, sum); !maps.Equal(gotAns, wantAns) {
		t.Errorf("MergeStats synthetic answers = %v, want %v", gotAns, wantAns)
	}
}

type staticTSIGKeys map[dns.Name]TSIGKey

func (m staticTSIGKeys) LookupTSIGKey(name dns.Name) (TSIGKey, bool) {
	for k, v := range m {
		if k.Equal(name) {
			return v, true
		}
	}
	return TSIGKey{}, false
}

type countingTSIGKeys struct {
	inner   TSIGKeys
	lookups atomic.Int32
}

func (c *countingTSIGKeys) LookupTSIGKey(name dns.Name) (TSIGKey, bool) {
	c.lookups.Add(1)
	return c.inner.LookupTSIGKey(name)
}

func TestRespondDoHRateLimitPrecheckSkipsWork(t *testing.T) {
	t.Run("network-limited client skips unpack TSIG query-log debug and update handler", func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		tsigClient, tsigKey := newTSIGClient(t, "precheck.example", dns.TSIGHMACSHA512)
		keys := &countingTSIGKeys{inner: staticTSIGKeys{tsigClient.name: {Key: tsigKey}}}

		var qLogs, dLogs, updCalls atomic.Int32
		r := NewResponderWithOptions(ResponderOptions{
			Source:           testZones(t),
			Logger:           &logs{},
			Keys:             keys,
			Now:              clock.now,
			RateLimit:        2,
			RateLimitNetwork: 3,
			QueryLogEnabled:  true,
			DebugEnabled:     true,
			OnQueryLog:       func(QueryLogEvent) { qLogs.Add(1) },
			OnDebug:          func(DebugEvent) { dLogs.Add(1) },
			Update: dohUpdateFunc(func(context.Context, TSIGKey, *dns.Update) dns.RCode {
				updCalls.Add(1)
				return dns.RCodeNoError
			}),
		})

		src := netip.MustParseAddr("192.0.2.10")
		// Exhaust the per-network budget (3) using distinct names (so equal=2 does not fire first).
		for i, qname := range []string{"www.example", "mail.example", "other.example"} {
			rep, lim, ok := r.RespondDoH(t.Context(), src, 51000, ask(qname, dns.TypeA).pack(t))
			if !ok || lim || len(rep) == 0 {
				t.Fatalf("warmup query %d (%s): ok=%v lim=%v", i+1, qname, ok, lim)
			}
		}
		if qLogs.Load() != 3 || dLogs.Load() != 3 {
			t.Fatalf("warmup logs: query=%d debug=%d, want 3/3", qLogs.Load(), dLogs.Load())
		}

		// Now the network bucket is saturated: signed QUERY, signed UPDATE, and malformed packets
		// must all be rejected in preAllowDoH with zero TSIG lookups, zero update calls, and zero logs.
		signedQ, _ := tsigClient.sign(t, ask("www.example", dns.TypeA).pack(t), clock.now())
		signedUpd, _ := tsigClient.sign(t, buildUpdate(t, 0x5101, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil), clock.now())
		for _, tc := range []struct {
			name string
			msg  []byte
		}{
			{"plain query", ask("www.example", dns.TypeA).pack(t)},
			{"signed SHA-512 query", signedQ},
			{"signed SHA-512 update", signedUpd},
		} {
			rep, lim, ok := r.RespondDoH(t.Context(), netip.MustParseAddr("192.0.2.99"), 51001, tc.msg)
			if rep != nil || !lim || ok {
				t.Fatalf("%s when saturated: got (len=%d, lim=%v, ok=%v), want (nil, true, false)", tc.name, len(rep), lim, ok)
			}
		}
		if got := keys.lookups.Load(); got != 0 {
			t.Errorf("LookupTSIGKey called %d times for pre-limited requests, want 0", got)
		}
		if got := updCalls.Load(); got != 0 {
			t.Errorf("ApplyUpdate called %d times for pre-limited requests, want 0", got)
		}
		if got := qLogs.Load(); got != 3 {
			t.Errorf("QueryLogEvent count = %d, want 3 (pre-limited requests must not emit query log)", got)
		}
		if got := dLogs.Load(); got != 3 {
			t.Errorf("DebugEvent count = %d, want 3 (pre-limited requests must not emit debug log)", got)
		}
		if got := r.DoHStats().AnswersDropped; got != 3 {
			t.Errorf("AnswersDropped = %d, want 3", got)
		}
	})

	t.Run("TSIG extra cost charges network bucket and trips precheck", func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		tsigClient, tsigKey := newTSIGClient(t, "heavy.example", dns.TSIGHMACSHA512)
		keys := &countingTSIGKeys{inner: staticTSIGKeys{tsigClient.name: {Key: tsigKey}}}
		var qLogs atomic.Int32

		r := NewResponderWithOptions(ResponderOptions{
			Source:           testZones(t),
			Logger:           &logs{},
			Keys:             keys,
			Now:              clock.now,
			RateLimit:        20,
			RateLimitNetwork: 5,
			QueryLogEnabled:  true,
			OnQueryLog:       func(QueryLogEvent) { qLogs.Add(1) },
		})

		// Build a signed UPDATE with ~2 KiB payload so tsigCost > RateLimitNetwork (5).
		bigTXT := mustParseData(t, dns.TypeTXT, `"`+strings.Repeat("a", 200)+`"`, "example")
		var recs []dns.Record
		for i := range 10 {
			recs = append(recs, dns.Record{
				Name:  name(t, fmt.Sprintf("r%d.example", i)),
				Type:  dns.TypeTXT,
				Class: dns.ClassIN,
				TTL:   60,
				Data:  bigTXT,
			})
		}
		heavyUpd, _ := tsigClient.sign(t, buildUpdate(t, 0x5201, "example", dns.TypeSOA, dns.ClassIN, nil, nil, recs), clock.now())
		if tsigCost(len(heavyUpd)) <= 5 {
			t.Fatalf("expected heavyUpd tsigCost > 5, got %d (len=%d)", tsigCost(len(heavyUpd)), len(heavyUpd))
		}

		src := netip.MustParseAddr("198.51.100.10")
		// 1st request enters with credit available and gets charged full TSIG cost in postAllowDoH.
		rep, lim, ok := r.RespondDoH(t.Context(), src, 52000, heavyUpd)
		if !ok || lim || len(rep) == 0 {
			t.Fatalf("1st heavy TSIG request: ok=%v lim=%v", ok, lim)
		}
		if keys.lookups.Load() != 1 || qLogs.Load() != 1 {
			t.Fatalf("after 1st heavy request: lookups=%d qLogs=%d, want 1/1", keys.lookups.Load(), qLogs.Load())
		}

		// 2nd immediate request must trip preAllowDoH before Unpack/TSIG/query-log.
		heavyUpd2, _ := tsigClient.sign(t, buildUpdate(t, 0x5202, "example", dns.TypeSOA, dns.ClassIN, nil, nil, recs), clock.now())
		rep, lim, ok = r.RespondDoH(t.Context(), src, 52001, heavyUpd2)
		if rep != nil || !lim || ok {
			t.Fatalf("2nd heavy TSIG request: got (len=%d, lim=%v, ok=%v), want (nil, true, false)", len(rep), lim, ok)
		}
		if keys.lookups.Load() != 1 || qLogs.Load() != 1 {
			t.Fatalf("precheck did not short-circuit 2nd heavy request: lookups=%d qLogs=%d, want 1/1", keys.lookups.Load(), qLogs.Load())
		}
	})

	t.Run("repeated large TSIG hitting equal limit still charges network bucket", func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		tsigClient, tsigKey := newTSIGClient(t, "heavy-eq.example", dns.TSIGHMACSHA512)
		keys := &countingTSIGKeys{inner: staticTSIGKeys{tsigClient.name: {Key: tsigKey}}}

		r := NewResponderWithOptions(ResponderOptions{
			Source:           testZones(t),
			Logger:           &logs{},
			Keys:             keys,
			Now:              clock.now,
			RateLimit:        2,
			RateLimitNetwork: 10,
		})

		bigTXT := mustParseData(t, dns.TypeTXT, `"`+strings.Repeat("b", 200)+`"`, "example")
		var recs []dns.Record
		for i := range 12 {
			recs = append(recs, dns.Record{
				Name:  name(t, fmt.Sprintf("e%d.example", i)),
				Type:  dns.TypeTXT,
				Class: dns.ClassIN,
				TTL:   60,
				Data:  bigTXT,
			})
		}
		src := netip.MustParseAddr("203.0.113.20")
		// 1st signed request (~2.6 KiB -> cost ~7) exhausts equal=2 and charges 7/10 of network.
		u1, _ := tsigClient.sign(t, buildUpdate(t, 0x5301, "example", dns.TypeSOA, dns.ClassIN, nil, nil, recs), clock.now())
		if _, lim, ok := r.RespondDoH(t.Context(), src, 53000, u1); !ok || lim {
			t.Fatalf("1st request: ok=%v lim=%v", ok, lim)
		}
		// 2nd signed request to same bucket is rejected by equal, AND charges remaining cost (~6)
		// to the network bucket (7 + 7 = 14 > 10), saturating preAllowDoH.
		u2, _ := tsigClient.sign(t, buildUpdate(t, 0x5302, "example", dns.TypeSOA, dns.ClassIN, nil, nil, recs), clock.now())
		if _, lim, ok := r.RespondDoH(t.Context(), src, 53001, u2); ok || !lim {
			t.Fatalf("2nd request: ok=%v lim=%v, want (false, true)", ok, lim)
		}
		lookupsAfter2 := keys.lookups.Load()
		// 3rd request must now be rejected immediately in preAllowDoH without touching TSIG.
		u3, _ := tsigClient.sign(t, buildUpdate(t, 0x5303, "example", dns.TypeSOA, dns.ClassIN, nil, nil, recs), clock.now())
		if _, lim, ok := r.RespondDoH(t.Context(), src, 53002, u3); ok || !lim {
			t.Fatalf("3rd request: ok=%v lim=%v, want (false, true)", ok, lim)
		}
		if keys.lookups.Load() != lookupsAfter2 {
			t.Errorf("3rd request invoked TSIG lookup (%d -> %d); expected precheck rejection", lookupsAfter2, keys.lookups.Load())
		}
	})

	t.Run("no-reply packets refund pre-charged network unit and equal-only mode still works", func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		r := NewResponderWithOptions(ResponderOptions{
			Source:           testZones(t),
			Logger:           &logs{},
			Now:              clock.now,
			RateLimit:        2,
			RateLimitNetwork: 2,
		})
		src := netip.MustParseAddr("192.0.2.40")
		// Invalid / too-short messages produce no reply and must not consume network quota.
		for range 3 {
			if rep, lim, ok := r.RespondDoH(t.Context(), src, 54000, []byte{1, 2, 3}); rep != nil || lim || ok {
				t.Fatalf("too-short packet: got (len=%d, lim=%v, ok=%v), want (nil, false, false)", len(rep), lim, ok)
			}
		}
		q := ask("www.example", dns.TypeA).pack(t)
		for i := range 2 {
			if _, lim, ok := r.RespondDoH(t.Context(), src, 54001, withID(q, i+1)); !ok || lim {
				t.Fatalf("valid query %d after refunds: ok=%v lim=%v", i+1, ok, lim)
			}
		}
		if _, lim, ok := r.RespondDoH(t.Context(), src, 54002, withID(q, 3)); ok || !lim {
			t.Fatalf("3rd valid query: ok=%v lim=%v, want (false, true)", ok, lim)
		}

		// Equal-only configuration (RateLimitNetwork=0) continues to rate-limit equal answers.
		rEqOnly := NewResponderWithOptions(ResponderOptions{
			Source:           testZones(t),
			Logger:           &logs{},
			Now:              clock.now,
			RateLimit:        2,
			RateLimitNetwork: 0,
		})
		for i := range 2 {
			if _, lim, ok := rEqOnly.RespondDoH(t.Context(), src, 54010, withID(q, i+10)); !ok || lim {
				t.Fatalf("equal-only query %d: ok=%v lim=%v", i+1, ok, lim)
			}
		}
		if _, lim, ok := rEqOnly.RespondDoH(t.Context(), src, 54011, withID(q, 12)); ok || !lim {
			t.Fatalf("equal-only 3rd query: ok=%v lim=%v, want (false, true)", ok, lim)
		}
	})
}

func TestRespondDoHUpdateQueueLimits(t *testing.T) {
	// Verify default DoH UPDATE concurrency and wait queue bounds mirror TCP/DoT (4 / 64).
	def := NewResponderWithOptions(ResponderOptions{Source: testZones(t), Logger: &logs{}})
	if cap(def.dohUpdateSlots) != updateWorkers || def.dohUpdateQueueLimit != updateQueue {
		t.Fatalf("default DoH UPDATE limits = (%d workers, %d queue), want (%d, %d)",
			cap(def.dohUpdateSlots), def.dohUpdateQueueLimit, updateWorkers, updateQueue)
	}

	t.Run("bounded concurrency queue overflow returns SERVFAIL without blocking queries", func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		tsigClient, tsigKey := newTSIGClient(t, "doh-q.example", dns.TSIGHMACSHA256)
		started := make(chan struct{}, 8)
		release := make(chan struct{})
		var inFlight, maxInFlight atomic.Int32

		r := NewResponderWithOptions(ResponderOptions{
			Source: testZones(t),
			Logger: &logs{},
			Keys:   staticTSIGKeys{tsigClient.name: {Key: tsigKey}},
			Now:    clock.now,
			Update: dohUpdateFunc(func(ctx context.Context, _ TSIGKey, _ *dns.Update) dns.RCode {
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				started <- struct{}{}
				defer inFlight.Add(-1)
				select {
				case <-release:
					return dns.RCodeNoError
				case <-ctx.Done():
					return dns.RCodeServFail
				}
			}),
		})
		// Small deterministic limits: 2 concurrent workers + 2 waiting in queue.
		r.dohUpdateSlots = make(chan struct{}, 2)
		r.dohUpdateQueueLimit = 2

		src := netip.MustParseAddr("192.0.2.88")
		makeSignedUpd := func(id uint16) []byte {
			clock.add(time.Second)
			raw := buildUpdate(t, id, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
			signed, _ := tsigClient.sign(t, raw, clock.now())
			return signed
		}

		type res struct {
			id  uint16
			rep []byte
			lim bool
			ok  bool
		}
		results := make(chan res, 4)
		launch := func(id uint16) {
			msg := makeSignedUpd(id)
			go func() {
				rep, lim, ok := r.RespondDoH(t.Context(), src, 55000, msg)
				results <- res{id: id, rep: rep, lim: lim, ok: ok}
			}()
		}

		// Fill both execution slots.
		launch(1)
		launch(2)
		for range 2 {
			select {
			case <-started:
			case <-time.After(patience):
				close(release)
				t.Fatal("timed out waiting for active DoH UPDATE workers to start")
			}
		}

		// Fill both wait-queue slots.
		launch(3)
		launch(4)
		eventually(t, "DoH UPDATE wait queue full (2/2)", func() bool {
			return r.dohUpdateWaiting.Load() == 2
		})

		// 5th concurrent UPDATE overflows the wait queue and immediately returns SERVFAIL.
		overflowMsg := makeSignedUpd(5)
		rep5, lim5, ok5 := r.RespondDoH(t.Context(), src, 55005, overflowMsg)
		if !ok5 || lim5 || len(rep5) < headerLen {
			t.Fatalf("overflow DoH UPDATE: ok=%v lim=%v len=%d", ok5, lim5, len(rep5))
		}
		if binary.BigEndian.Uint16(rep5[:2]) != 5 || dns.RCode(rep5[3]&0xf) != dns.RCodeServFail {
			t.Errorf("overflow DoH UPDATE reply: id=%d rcode=%v, want id=5 SERVFAIL",
				binary.BigEndian.Uint16(rep5[:2]), dns.RCode(rep5[3]&0xf))
		}

		// Normal DNS QUERY over DoH must not be blocked while UPDATE slots/queue are saturated.
		qRep, qLim, qOk := r.RespondDoH(t.Context(), src, 55006, ask("www.example", dns.TypeA).pack(t))
		if !qOk || qLim || !strings.HasPrefix(show(t, qRep), "NOERROR AA") {
			t.Fatalf("concurrent DoH QUERY during UPDATE saturation: ok=%v lim=%v reply=%s", qOk, qLim, show(t, qRep))
		}

		// Release blocked workers: all 4 admitted updates complete with NOERROR and concurrency <= 2.
		close(release)
		for range 4 {
			select {
			case got := <-results:
				if !got.ok || got.lim {
					t.Errorf("update id=%d: ok=%v lim=%v", got.id, got.ok, got.lim)
					continue
				}
				var m dns.Message
				must(t, m.Unpack(got.rep))
				if m.Header.RCode != dns.RCodeNoError || !m.HasTSIG() {
					t.Errorf("update id=%d: rcode=%v hasTSIG=%v", got.id, m.Header.RCode, m.HasTSIG())
				}
			case <-time.After(patience):
				t.Fatal("timed out waiting for queued DoH UPDATEs to finish")
			}
		}
		if got := maxInFlight.Load(); got > 2 {
			t.Errorf("max concurrent DoH UPDATE executions = %d, want <= 2", got)
		}
		if got := r.dohUpdateWaiting.Load(); got != 0 {
			t.Errorf("dohUpdateWaiting after drain = %d, want 0", got)
		}
	})

	t.Run("canceled context while queued returns promptly and refunds rate limit", func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		tsigClient, tsigKey := newTSIGClient(t, "doh-qcancel.example", dns.TSIGHMACSHA256)
		started := make(chan struct{}, 1)
		release := make(chan struct{})

		r := NewResponderWithOptions(ResponderOptions{
			Source:           testZones(t),
			Logger:           &logs{},
			Keys:             staticTSIGKeys{tsigClient.name: {Key: tsigKey}},
			Now:              clock.now,
			RateLimit:        5,
			RateLimitNetwork: 5,
			Update: dohUpdateFunc(func(ctx context.Context, _ TSIGKey, _ *dns.Update) dns.RCode {
				started <- struct{}{}
				select {
				case <-release:
					return dns.RCodeNoError
				case <-ctx.Done():
					return dns.RCodeServFail
				}
			}),
		})
		r.dohUpdateSlots = make(chan struct{}, 1)
		r.dohUpdateQueueLimit = 2

		src := netip.MustParseAddr("198.51.100.77")
		u1, _ := tsigClient.sign(t, buildUpdate(t, 0x6101, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil), clock.now())
		clock.add(time.Second)
		u2, _ := tsigClient.sign(t, buildUpdate(t, 0x6102, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil), clock.now())

		done1 := make(chan struct{})
		go func() {
			defer close(done1)
			_, _, _ = r.RespondDoH(t.Context(), src, 56001, u1)
		}()
		select {
		case <-started:
		case <-time.After(patience):
			close(release)
			t.Fatal("1st UPDATE did not start")
		}

		waitCtx, cancelWait := context.WithCancel(t.Context())
		done2 := make(chan struct{})
		var rep2 []byte
		var lim2, ok2 bool
		go func() {
			defer close(done2)
			rep2, lim2, ok2 = r.RespondDoH(waitCtx, src, 56002, u2)
		}()
		eventually(t, "2nd UPDATE queued", func() bool { return r.dohUpdateWaiting.Load() == 1 })
		cancelWait()

		select {
		case <-done2:
		case <-time.After(patience):
			close(release)
			t.Fatal("queued DoH UPDATE did not exit promptly after context cancellation")
		}
		if rep2 != nil || lim2 || ok2 {
			t.Errorf("canceled queued DoH UPDATE: got (len=%d, lim=%v, ok=%v), want (nil, false, false)", len(rep2), lim2, ok2)
		}
		if got := r.dohUpdateWaiting.Load(); got != 0 {
			t.Errorf("dohUpdateWaiting after cancel = %d, want 0", got)
		}
		close(release)
		<-done1
	})
}

func TestDoTRateLimitPrecheckSkipsWork(t *testing.T) {
	cert := testSelfSignedCert(t, "dot-prelimit.example")

	t.Run("network-limited DoT signed DNS UPDATE and queries skip respond TSIG updater and logs", func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		tsigClient, tsigKey := newTSIGClient(t, "dot-upd.example", dns.TSIGHMACSHA256)
		keys := &countingTSIGKeys{inner: staticTSIGKeys{tsigClient.name: {Key: tsigKey}}}

		var handlerCalls, qLogs, dLogs, updCalls atomic.Int32
		r := NewResponderWithOptions(ResponderOptions{
			Source:          testZones(t),
			Logger:          &logs{},
			Keys:            keys,
			Now:             clock.now,
			QueryLogEnabled: true,
			DebugEnabled:    true,
			OnQueryLog:      func(QueryLogEvent) { qLogs.Add(1) },
			OnDebug:         func(DebugEvent) { dLogs.Add(1) },
			Update: dohUpdateFunc(func(context.Context, TSIGKey, *dns.Update) dns.RCode {
				updCalls.Add(1)
				return dns.RCodeNoError
			}),
		})

		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			DoTAddress:       "127.0.0.1:0",
			TLSConfig:        testDoTTLSConfig(&cert),
			RateLimit:        2,
			RateLimitNetwork: 3,
			Handler: func(buf []byte, q Query) Reply {
				handlerCalls.Add(1)
				return r.Respond(buf, q)
			},
		}, tun)
		addr := l.DoTAddrs()[0]

		// Exhaust RateLimitNetwork=3 with 3 distinct names so equal=2 does not fire first.
		c := dialDoT(t, addr, nil)
		for i, qname := range []string{"www.example", "mail.example", "other.example"} {
			got := show(t, dotAsk(t, c, withID(ask(qname, dns.TypeA).pack(t), i+1)))
			if !strings.HasPrefix(got, "NOERROR AA") && !strings.HasPrefix(got, "NXDOMAIN AA") {
				t.Fatalf("warmup query %d (%s): %s", i+1, qname, got)
			}
		}
		if handlerCalls.Load() != 3 || qLogs.Load() != 3 || dLogs.Load() != 3 || l.Stats().AnswersDropped != 0 {
			t.Fatalf("warmup state: handler=%d qLogs=%d dLogs=%d dropped=%d, want 3/3/3/0",
				handlerCalls.Load(), qLogs.Load(), dLogs.Load(), l.Stats().AnswersDropped)
		}

		// 1. Valid TSIG-signed DNS UPDATE over DoT while saturated must be blocked BEFORE respond:
		// zero handler calls, zero TSIG lookups, zero updater commits, zero logs, and dropped++ with stream closed.
		txtData := mustParseData(t, dns.TypeTXT, `"acme-token"`, "example")
		updRecs := []dns.Record{{
			Name:  name(t, "_acme-challenge.example"),
			Type:  dns.TypeTXT,
			Class: dns.ClassIN,
			TTL:   60,
			Data:  txtData,
		}}
		signedUpd, _ := tsigClient.sign(t, buildUpdate(t, 0x7101, "example", dns.TypeSOA, dns.ClassIN, nil, nil, updRecs), clock.now())
		dotSend(t, c, signedUpd)
		if _, err := c.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected pre-limited DoT signed UPDATE to be dropped without reply")
		}
		eventually(t, "DoT pre-limited UPDATE dropped", func() bool { return l.Stats().AnswersDropped == 1 })
		if handlerCalls.Load() != 3 || keys.lookups.Load() != 0 || updCalls.Load() != 0 || qLogs.Load() != 3 || dLogs.Load() != 3 {
			t.Fatalf("pre-limited DoT UPDATE ran work: handler=%d tsigLookups=%d updCalls=%d qLogs=%d dLogs=%d, want 3/0/0/3/3",
				handlerCalls.Load(), keys.lookups.Load(), updCalls.Load(), qLogs.Load(), dLogs.Load())
		}

		// 2. Plain and TSIG-signed DoT queries while saturated must also be blocked BEFORE respond.
		cQ1 := dialDoT(t, addr, nil)
		dotSend(t, cQ1, withID(ask("www.example", dns.TypeA).pack(t), 10))
		if _, err := cQ1.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected pre-limited plain DoT query to be dropped")
		}
		eventually(t, "DoT pre-limited plain query dropped", func() bool { return l.Stats().AnswersDropped == 2 })

		signedQ, _ := tsigClient.sign(t, withID(ask("www.example", dns.TypeA).pack(t), 11), clock.now())
		cQ2 := dialDoT(t, addr, nil)
		dotSend(t, cQ2, signedQ)
		if _, err := cQ2.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected pre-limited signed DoT query to be dropped")
		}
		eventually(t, "DoT pre-limited signed query dropped", func() bool { return l.Stats().AnswersDropped == 3 })

		if handlerCalls.Load() != 3 || keys.lookups.Load() != 0 || updCalls.Load() != 0 || qLogs.Load() != 3 || dLogs.Load() != 3 {
			t.Fatalf("pre-limited DoT queries ran work: handler=%d tsigLookups=%d updCalls=%d qLogs=%d dLogs=%d, want 3/0/0/3/3",
				handlerCalls.Load(), keys.lookups.Load(), updCalls.Load(), qLogs.Load(), dLogs.Load())
		}
		if got := l.Stats().AnswersDropped; got != 3 {
			t.Fatalf("AnswersDropped = %d, want 3", got)
		}

		// 3. After window resets, the same valid TSIG-signed UPDATE succeeds and executes ApplyUpdate once.
		clock.add(2 * time.Second)
		signedUpdAfter, _ := tsigClient.sign(t, buildUpdate(t, 0x7102, "example", dns.TypeSOA, dns.ClassIN, nil, nil, updRecs), clock.now())
		cAfter := dialDoT(t, addr, nil)
		rep := dotAsk(t, cAfter, signedUpdAfter)
		var m dns.Message
		must(t, m.Unpack(rep))
		if m.Header.RCode != dns.RCodeNoError || !m.HasTSIG() {
			t.Fatalf("signed DoT UPDATE after reset: rcode=%v hasTSIG=%v, want NOERROR + TSIG", m.Header.RCode, m.HasTSIG())
		}
		if updCalls.Load() != 1 || keys.lookups.Load() != 1 || handlerCalls.Load() != 4 || qLogs.Load() != 4 || dLogs.Load() != 4 {
			t.Fatalf("after reset state: updCalls=%d tsigLookups=%d handler=%d qLogs=%d dLogs=%d, want 1/1/4/4/4",
				updCalls.Load(), keys.lookups.Load(), handlerCalls.Load(), qLogs.Load(), dLogs.Load())
		}
	})

	t.Run("DoT no-reply refunds pre-charged unit and heavy TSIG charges extra cost", func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		tsigClient, tsigKey := newTSIGClient(t, "dot-heavy.example", dns.TSIGHMACSHA512)
		keys := &countingTSIGKeys{inner: staticTSIGKeys{tsigClient.name: {Key: tsigKey}}}
		var dropNext atomic.Bool
		var handlerCalls atomic.Int32

		r := NewResponderWithOptions(ResponderOptions{
			Source: testZones(t),
			Logger: &logs{},
			Keys:   keys,
			Now:    clock.now,
			Update: dohUpdateFunc(func(context.Context, TSIGKey, *dns.Update) dns.RCode { return dns.RCodeNoError }),
		})
		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			DoTAddress:       "127.0.0.1:0",
			TLSConfig:        testDoTTLSConfig(&cert),
			RateLimit:        20,
			RateLimitNetwork: 2,
			Handler: func(buf []byte, q Query) Reply {
				handlerCalls.Add(1)
				if dropNext.Swap(false) {
					return Reply{} // produces no DNS reply -> must refund pre-charged network unit
				}
				return r.Respond(buf, q)
			},
		}, tun)
		addr := l.DoTAddrs()[0]

		// Trigger a no-reply response; pre-charged unit must be refunded so both remaining units stay usable.
		dropNext.Store(true)
		c0 := dialDoT(t, addr, nil)
		dotSend(t, c0, withID(ask("www.example", dns.TypeA).pack(t), 1))
		if _, err := c0.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected no-reply connection to close")
		}
		eventually(t, "no-reply handled", func() bool { return handlerCalls.Load() == 1 })
		if l.Stats().AnswersDropped != 0 {
			t.Fatalf("no-reply should not increment AnswersDropped, got %d", l.Stats().AnswersDropped)
		}

		// Both network quota units (RateLimitNetwork=2) must still succeed.
		c1 := dialDoT(t, addr, nil)
		for i := range 2 {
			if got := show(t, dotAsk(t, c1, withID(ask("www.example", dns.TypeA).pack(t), i+2))); !strings.HasPrefix(got, "NOERROR AA") {
				t.Fatalf("post-refund query %d: %s", i+1, got)
			}
		}

		// Advance window and send a heavy TSIG-signed UPDATE (cost > RateLimitNetwork=2).
		clock.add(2 * time.Second)
		bigTXT := mustParseData(t, dns.TypeTXT, `"`+strings.Repeat("x", 200)+`"`, "example")
		var recs []dns.Record
		for i := range 6 {
			recs = append(recs, dns.Record{
				Name:  name(t, fmt.Sprintf("h%d.example", i)),
				Type:  dns.TypeTXT,
				Class: dns.ClassIN,
				TTL:   60,
				Data:  bigTXT,
			})
		}
		heavy1, _ := tsigClient.sign(t, buildUpdate(t, 0x7201, "example", dns.TypeSOA, dns.ClassIN, nil, nil, recs), clock.now())
		if tsigCost(len(heavy1)) <= 2 {
			t.Fatalf("expected heavy1 tsigCost > 2, got %d", tsigCost(len(heavy1)))
		}
		c2 := dialDoT(t, addr, nil)
		rep := dotAsk(t, c2, heavy1)
		if dns.RCode(rep[3]&0xf) != dns.RCodeNoError {
			t.Fatalf("1st heavy DoT UPDATE: rcode=%v, want NOERROR", dns.RCode(rep[3]&0xf))
		}
		callsAfterHeavy := handlerCalls.Load()
		lookupsAfterHeavy := keys.lookups.Load()

		// 2nd immediate DoT query must trip preAllow before calling Handler or TSIG.
		dotSend(t, c2, withID(ask("www.example", dns.TypeA).pack(t), 99))
		if _, err := c2.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected 2nd request after heavy TSIG to be pre-limited")
		}
		eventually(t, "heavy TSIG triggered preAllow drop", func() bool { return l.Stats().AnswersDropped == 1 })
		if handlerCalls.Load() != callsAfterHeavy || keys.lookups.Load() != lookupsAfterHeavy {
			t.Fatalf("preAllow did not short-circuit after heavy TSIG: handler=%d (want %d), lookups=%d (want %d)",
				handlerCalls.Load(), callsAfterHeavy, keys.lookups.Load(), lookupsAfterHeavy)
		}
	})
}

func dotGateCounts(g *dotHandshakeGate) (total, sources int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.total, len(g.perSource)
}

func TestDoTHandshakeConcurrencyLimit(t *testing.T) {
	if dotMaxConcurrentHandshakes != 64 {
		t.Fatalf("dotMaxConcurrentHandshakes = %d, want 64", dotMaxConcurrentHandshakes)
	}
	if dotMaxHandshakesPerSource != 8 {
		t.Fatalf("dotMaxHandshakesPerSource = %d, want 8", dotMaxHandshakesPerSource)
	}
	if got := defaultTuning().dotHandshakes; got != 64 {
		t.Fatalf("defaultTuning().dotHandshakes = %d, want 64", got)
	}
	if got := defaultTuning().dotHandshakesPerSource; got != 8 {
		t.Fatalf("defaultTuning().dotHandshakesPerSource = %d, want 8", got)
	}
	if got := defaultTuning().handshake; got != 5*time.Second {
		t.Fatalf("defaultTuning().handshake = %v, want 5s", got)
	}
	if got := defaultTuning().overloadHandshake; got != time.Second {
		t.Fatalf("defaultTuning().overloadHandshake = %v, want 1s", got)
	}

	cert := testSelfSignedCert(t, "hs-limit.example")

	t.Run("default and zero tuning configure gate limits 64 global and 8 per source", func(t *testing.T) {
		gDef := newDoTHandshakeGate(0, 0)
		if gDef.maxTotal != 64 || gDef.maxPerSource != 8 {
			t.Fatalf("newDoTHandshakeGate(0, 0) = (%d, %d), want (64, 8)", gDef.maxTotal, gDef.maxPerSource)
		}
		lDef := startAt(t, Options{DoTAddress: "127.0.0.1:0", TLSConfig: testDoTTLSConfig(&cert)}, defaultTuning())
		if lDef.dotHandshakeGate.maxTotal != 64 || lDef.dotHandshakeGate.maxPerSource != 8 {
			t.Fatalf("default gate limits = (%d, %d), want (64, 8)", lDef.dotHandshakeGate.maxTotal, lDef.dotHandshakeGate.maxPerSource)
		}
		tunZero := testTuning()
		tunZero.dotHandshakes = 0
		tunZero.dotHandshakesPerSource = 0
		lZero := startAt(t, Options{DoTAddress: "127.0.0.1:0", TLSConfig: testDoTTLSConfig(&cert)}, tunZero)
		if lZero.dotHandshakeGate.maxTotal != 64 || lZero.dotHandshakeGate.maxPerSource != 8 {
			t.Fatalf("zero-tuning gate limits = (%d, %d), want (64, 8)", lZero.dotHandshakeGate.maxTotal, lZero.dotHandshakeGate.maxPerSource)
		}
	})

	t.Run("gate enforces per-source 8 across IPv4 unmapped and IPv6 /56, global 64, idempotency, and zero leak", func(t *testing.T) {
		g := newDoTHandshakeGate(0, 0)

		// 1. Single IPv4 source (including IPv4-mapped IPv6) saturates at 8; 9th is rejected while a 2nd source succeeds.
		src1 := netip.MustParseAddr("192.0.2.1")
		src1Mapped := netip.MustParseAddr("::ffff:192.0.2.1")
		src2 := netip.MustParseAddr("192.0.2.2")
		rels := make([]func(), 0, 8)
		for i := range 8 {
			addr := src1
			if i >= 4 {
				addr = src1Mapped
			}
			rel, ok := g.acquire(addr, nil)
			if !ok || rel == nil {
				t.Fatalf("src1 acquire #%d failed, want ok", i+1)
			}
			rels = append(rels, rel)
		}
		if rel, ok := g.acquire(src1, nil); ok || rel != nil {
			t.Fatal("expected 9th acquire from src1 IPv4 to be rejected")
		}
		if rel, ok := g.acquire(src1Mapped, nil); ok || rel != nil {
			t.Fatal("expected 9th acquire from src1 IPv4-mapped IPv6 to be rejected")
		}
		relOther, ok := g.acquire(src2, nil)
		if !ok || relOther == nil {
			t.Fatal("expected distinct source src2 to succeed while src1 is saturated at 8")
		}
		if total, sources := dotGateCounts(g); total != 9 || sources != 2 {
			t.Fatalf("gate counts = (total=%d, sources=%d), want (9, 2)", total, sources)
		}
		relOther()
		for _, rel := range rels {
			rel()
		}
		if total, sources := dotGateCounts(g); total != 0 || sources != 0 {
			t.Fatalf("after IPv4 release: gate counts = (total=%d, sources=%d), want (0, 0)", total, sources)
		}

		// 2. Two distinct IPv6 addresses in the same /56 share the 8-slot per-source limit; a different /56 still succeeds.
		v6a := netip.MustParseAddr("2001:db8:1:aa01::1")
		v6b := netip.MustParseAddr("2001:db8:1:aaff::2%eth0")
		v6cSame56 := netip.MustParseAddr("2001:db8:1:aa55::9")
		v6Other56 := netip.MustParseAddr("2001:db8:1:ab00::1")
		rels = rels[:0]
		for i := range 8 {
			addr := v6a
			if i >= 4 {
				addr = v6b
			}
			rel, ok := g.acquire(addr, nil)
			if !ok || rel == nil {
				t.Fatalf("IPv6 /56 acquire #%d failed, want ok", i+1)
			}
			rels = append(rels, rel)
		}
		if total, sources := dotGateCounts(g); total != 8 || sources != 1 {
			t.Fatalf("same IPv6 /56 counts = (total=%d, sources=%d), want (8, 1)", total, sources)
		}
		if rel, ok := g.acquire(v6cSame56, nil); ok || rel != nil {
			t.Fatal("expected 9th acquire in same IPv6 /56 to be rejected")
		}
		relV6Other, ok := g.acquire(v6Other56, nil)
		if !ok || relV6Other == nil {
			t.Fatal("expected distinct IPv6 /56 to succeed while first /56 is saturated at 8")
		}
		relV6Other()
		for _, rel := range rels {
			rel()
		}
		if total, sources := dotGateCounts(g); total != 0 || sources != 0 {
			t.Fatalf("after IPv6 release: gate counts = (total=%d, sources=%d), want (0, 0)", total, sources)
		}

		// 3a. 64 distinct sources (1 slot each = 64, no preemption victim) reject 65th; double-release is idempotent.
		allRels := make([]func(), 0, 64)
		for s := range 64 {
			src := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", s+1))
			rel, ok := g.acquire(src, nil)
			if !ok || rel == nil {
				t.Fatalf("global fill distinct source %d failed", s+1)
			}
			allRels = append(allRels, rel)
		}
		if total, sources := dotGateCounts(g); total != 64 || sources != 64 {
			t.Fatalf("global saturated distinct counts = (total=%d, sources=%d), want (64, 64)", total, sources)
		}
		extraSrc := netip.MustParseAddr("198.51.100.200")
		if rel, ok := g.acquire(extraSrc, nil); ok || rel != nil {
			t.Fatal("expected 65th acquire to be rejected when all 64 sources hold 1 slot each")
		}
		// Calling the same release twice must decrement only once (64 -> 63, not 62).
		allRels[0]()
		allRels[0]()
		if total, sources := dotGateCounts(g); total != 63 || sources != 63 {
			t.Fatalf("after idempotent double release: counts = (total=%d, sources=%d), want (63, 63)", total, sources)
		}
		rel64, ok := g.acquire(extraSrc, nil)
		if !ok || rel64 == nil {
			t.Fatal("expected 1 slot to be available after releasing 1 of 64")
		}
		if rel, ok := g.acquire(netip.MustParseAddr("198.51.100.201"), nil); ok || rel != nil {
			t.Fatal("expected 65th acquire to be rejected again after refilling to 64 distinct sources")
		}
		rel64()
		for _, rel := range allRels[1:] {
			rel()
		}
		if total, sources := dotGateCounts(g); total != 0 || sources != 0 {
			t.Fatalf("after releasing all 64 slots: counts = (total=%d, sources=%d), want (0, 0)", total, sources)
		}

		// 3b. Fair FIFO preemption: 8 sources x 8 slots (= 64) allow a brand-new 9th source to
		// preempt the oldest slot of a source holding > 1 slot without exceeding 64 or double-decrementing.
		evictedCalls := make([]atomic.Int32, 64)
		multiRels := make([]func(), 0, 64)
		for s := range 8 {
			src := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", s+1))
			for j := range 8 {
				idx := s*8 + j
				rel, ok := g.acquire(src, func() { evictedCalls[idx].Add(1) })
				if !ok || rel == nil {
					t.Fatalf("multi-source fill %d/%d failed", s+1, j+1)
				}
				multiRels = append(multiRels, rel)
			}
		}
		ninthSrc := netip.MustParseAddr("198.51.100.99")
		relNinth, ok := g.acquire(ninthSrc, nil)
		if !ok || relNinth == nil {
			t.Fatal("expected brand-new 9th source to preempt oldest multi-slot source under global saturation")
		}
		if evictedCalls[0].Load() != 1 {
			t.Fatalf("oldest slot cancel count = %d, want 1", evictedCalls[0].Load())
		}
		for i := 1; i < len(evictedCalls); i++ {
			if evictedCalls[i].Load() != 0 {
				t.Fatalf("slot %d unexpectedly canceled (%d times)", i, evictedCalls[i].Load())
			}
		}
		if total, sources := dotGateCounts(g); total != 64 || sources != 9 {
			t.Fatalf("after preemption counts = (total=%d, sources=%d), want (64, 9)", total, sources)
		}
		// A 2nd acquire from ninthSrc (now perSource == 1 != 0) must be rejected while total == 64.
		if rel, ok := g.acquire(ninthSrc, nil); ok || rel != nil {
			t.Fatal("expected already-active source (perSource=1) to be rejected under global saturation")
		}
		// Calling the evicted victim's release twice must be a no-op (never double-decrement total/perSource).
		multiRels[0]()
		multiRels[0]()
		if total, sources := dotGateCounts(g); total != 64 || sources != 9 {
			t.Fatalf("after evicted victim release: counts = (total=%d, sources=%d), want (64, 9)", total, sources)
		}
		relNinth()
		for _, rel := range multiRels[1:] {
			rel()
		}
		if total, sources := dotGateCounts(g); total != 0 || sources != 0 {
			t.Fatalf("after releasing all preempted-test slots: counts = (total=%d, sources=%d), want (0, 0)", total, sources)
		}

		// 4. Concurrent acquire/release/preemption stress under -race.
		var wg sync.WaitGroup
		for worker := range 16 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				addr := netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", (id%4)+1))
				for range 50 {
					if rel, ok := g.acquire(addr, func() {}); ok {
						rel()
						rel()
					}
				}
			}(worker)
		}
		wg.Wait()
		if total, sources := dotGateCounts(g); total != 0 || sources != 0 {
			t.Fatalf("after concurrent stress: counts = (total=%d, sources=%d), want (0, 0)", total, sources)
		}
	})

	t.Run("single source saturating 8 handshakes is rejected at 9th without starving a second source", func(t *testing.T) {
		tun := testTuning()
		tun.handshake = 30 * time.Second
		l := startAt(t, Options{
			DoTAddress: ":0",
			TLSConfig:  testDoTTLSConfig(&cert),
		}, tun)
		if l.dotHandshakeGate.maxTotal != 64 || l.dotHandshakeGate.maxPerSource != 8 {
			t.Fatalf("gate limits = (%d, %d), want (64, 8)", l.dotHandshakeGate.maxTotal, l.dotHandshakeGate.maxPerSource)
		}

		var v4Addr, v6Addr netip.AddrPort
		for _, a := range l.DoTAddrs() {
			if a.Addr().Is4() {
				v4Addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), a.Port())
			} else {
				v6Addr = netip.AddrPortFrom(netip.MustParseAddr("::1"), a.Port())
			}
		}
		if !v4Addr.IsValid() || !v6Addr.IsValid() {
			t.Fatalf("expected both IPv4 and IPv6 DoT addrs on :0, got %v", l.DoTAddrs())
		}

		// Saturate all 8 per-source handshake slots from 127.0.0.1 with stalled TLS handshakes
		// (sending only the 5-byte TLS handshake record header so they enter dotHandshakeGate).
		var d net.Dialer
		partialTLSRecord := []byte{0x16, 0x03, 0x01, 0x00, 0x40}
		stalled := make([]net.Conn, 8)
		for i := range stalled {
			conn, err := d.DialContext(t.Context(), "tcp", v4Addr.String())
			must(t, err)
			_, err = conn.Write(partialTLSRecord)
			must(t, err)
			stalled[i] = conn
			t.Cleanup(func() { _ = conn.Close() })
		}
		eventually(t, "source 1 saturated at 8/8 per-source handshake slots", func() bool {
			total, sources := dotGateCounts(l.dotHandshakeGate)
			return total == 8 && sources == 1
		})

		// 9th DoT connection from the same source (127.0.0.1) must be rejected immediately.
		rejectDialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: patience},
			Config:    &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"dot"}, MinVersion: tls.VersionTLS12}, //nolint:gosec // G402: self-signed test cert
		}
		rejectCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if rejected, err := rejectDialer.DialContext(rejectCtx, "tcp", v4Addr.String()); err == nil {
			_ = rejected.Close()
			t.Fatal("expected 9th DoT connection from saturated source to be rejected")
		} else if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected immediate rejection at 9th per-source handshake, timed out instead: %v", err)
		}

		// A distinct second source (::1) must still complete TLS handshake and answer DoT queries without starvation.
		q := ask("www.example", dns.TypeA).pack(t)
		otherConn := dialDoT(t, v6Addr, nil)
		if got := show(t, dotAsk(t, otherConn, withID(q, 1))); !strings.HasPrefix(got, "NOERROR AA") {
			t.Fatalf("second source DoT query while first source saturated: %s", got)
		}
		eventually(t, "second source released its handshake slot", func() bool {
			total, sources := dotGateCounts(l.dotHandshakeGate)
			return total == 8 && sources == 1
		})

		// Closing one stalled connection frees a slot for 127.0.0.1 so a DoT handshake immediately succeeds.
		must(t, stalled[0].Close())
		eventually(t, "one per-source slot freed (7/8)", func() bool {
			total, sources := dotGateCounts(l.dotHandshakeGate)
			return total == 7 && sources == 1
		})
		recovered := dialDoT(t, v4Addr, nil)
		if got := show(t, dotAsk(t, recovered, withID(q, 2))); !strings.HasPrefix(got, "NOERROR AA") {
			t.Fatalf("recovered source-1 DoT query: %s", got)
		}

		// Closing the remaining 7 stalled connections returns gate usage and perSource map to 0 (no leak).
		for _, c := range stalled[1:] {
			must(t, c.Close())
		}
		eventually(t, "all per-source handshake slots freed without map leak", func() bool {
			total, sources := dotGateCounts(l.dotHandshakeGate)
			return total == 0 && sources == 0
		})
	})

	t.Run("multiple sources saturating global 64 limit reject 65th without affecting established DoT or plain TCP", func(t *testing.T) {
		tun := testTuning()
		tun.handshake = 30 * time.Second
		l := startAt(t, Options{
			Address:    "127.0.0.1:0",
			DoTAddress: "127.0.0.1:0",
			TLSConfig:  testDoTTLSConfig(&cert),
		}, tun)
		dotAddr := l.DoTAddrs()[0]
		q := ask("www.example", dns.TypeA).pack(t)

		// Established DoT connection completes handshake and releases its gate slot.
		established := dialDoT(t, dotAddr, nil)
		if got := show(t, dotAsk(t, established, withID(q, 1))); !strings.HasPrefix(got, "NOERROR AA") {
			t.Fatalf("established DoT query: %s", got)
		}
		eventually(t, "handshake slot released after TLS handshake", func() bool {
			total, sources := dotGateCounts(l.dotHandshakeGate)
			return total == 0 && sources == 0
		})

		// Saturate all 64 global handshake slots across 64 distinct source networks (1 slot each),
		// leaving 127.0.0.1 with 0/8 per-source slots used and no multi-slot preemption victim
		// so only the strict global 64 ceiling applies.
		releases := make([]func(), 0, 64)
		for s := range 64 {
			src := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", s+1))
			rel, ok := l.dotHandshakeGate.acquire(src, nil)
			if !ok || rel == nil {
				t.Fatalf("failed to reserve global slot for distinct source %d", s+1)
			}
			releases = append(releases, rel)
		}
		t.Cleanup(func() {
			for _, rel := range releases {
				rel()
			}
		})
		if total, sources := dotGateCounts(l.dotHandshakeGate); total != 64 || sources != 64 {
			t.Fatalf("saturated global gate = (total=%d, sources=%d), want (64, 64)", total, sources)
		}

		// A 65th DoT connection from 127.0.0.1 must be rejected immediately by the global 64 cap.
		rejectDialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: patience},
			Config:    &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"dot"}, MinVersion: tls.VersionTLS12}, //nolint:gosec // G402: self-signed test cert
		}
		rejectCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if rejected, err := rejectDialer.DialContext(rejectCtx, "tcp", dotAddr.String()); err == nil {
			_ = rejected.Close()
			t.Fatal("expected 65th DoT connection above global 64 limit to be rejected")
		} else if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected immediate rejection when global 64 limit is full, timed out instead: %v", err)
		}

		// Existing established DoT connection and plain TCP listener must remain completely unaffected.
		if got := show(t, dotAsk(t, established, withID(q, 2))); !strings.HasPrefix(got, "NOERROR AA") {
			t.Fatalf("established DoT query during global handshake saturation: %s", got)
		}
		if got := show(t, dial(t, l, "tcp").ask(withID(q, 3))); !strings.HasPrefix(got, "NOERROR AA") {
			t.Fatalf("plain TCP query during global DoT handshake saturation: %s", got)
		}

		// Releasing 1 slot (twice, verifying idempotency) opens 1 global slot so a new DoT connection succeeds.
		releases[0]()
		releases[0]()
		if total, sources := dotGateCounts(l.dotHandshakeGate); total != 63 || sources != 63 {
			t.Fatalf("after releasing 1 slot: (total=%d, sources=%d), want (63, 63)", total, sources)
		}
		recovered := dialDoT(t, dotAddr, nil)
		if got := show(t, dotAsk(t, recovered, withID(q, 4))); !strings.HasPrefix(got, "NOERROR AA") {
			t.Fatalf("recovered DoT query after freeing 1 global slot: %s", got)
		}

		// Releasing all remaining slots drains both total and perSource map to 0.
		for _, rel := range releases[1:] {
			rel()
		}
		eventually(t, "all global handshake slots freed without map leak", func() bool {
			total, sources := dotGateCounts(l.dotHandshakeGate)
			return total == 0 && sources == 0
		})
	})

	t.Run("connTable per-source refusal does not leak handshake gate slot", func(t *testing.T) {
		tun := testTuning()
		tun.conns = 4
		tun.perSource = 1
		l := startAt(t, Options{
			DoTAddress: "127.0.0.1:0",
			TLSConfig:  testDoTTLSConfig(&cert),
		}, tun)
		dotAddr := l.DoTAddrs()[0]

		c1 := dialDoT(t, dotAddr, nil)
		_ = dotAsk(t, c1, ask("www.example", dns.TypeA).pack(t))
		eventually(t, "c1 released handshake slot", func() bool {
			total, sources := dotGateCounts(l.dotHandshakeGate)
			return total == 0 && sources == 0
		})

		// 2nd connection passes dotHandshakeGate but is refused by connTable perSource=1 and must release its gate slot.
		d2 := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: patience},
			Config:    &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // G402: self-signed test cert
		}
		if c2, err := d2.DialContext(t.Context(), "tcp", dotAddr.String()); err == nil {
			_ = c2.Close()
			t.Fatal("expected 2nd DoT connection to be refused by perSource=1")
		}
		eventually(t, "ConnectionsRefused == 1", func() bool { return l.Stats().ConnectionsRefused == 1 })
		if total, sources := dotGateCounts(l.dotHandshakeGate); total != 0 || sources != 0 {
			t.Fatalf("dotHandshakeGate leaked after per-source refusal: total=%d sources=%d, want 0/0", total, sources)
		}
	})
}

func TestAudit041DoTNoLockoutAndAdaptiveHandshakeTimeout(t *testing.T) {
	cert := testSelfSignedCert(t, "audit041.example")
	q := ask("www.example", dns.TypeA).pack(t)

	t.Run("64 silent 0-byte TCP connections and non-TLS garbage never enter dotHandshakeGate or block legitimate DoT", func(t *testing.T) {
		tun := testTuning()
		tun.conns = 200
		tun.perSource = 100
		tun.handshake = 30 * time.Second
		l := startAt(t, Options{
			DoTAddress: ":0",
			TLSConfig:  testDoTTLSConfig(&cert),
		}, tun)
		v4Addr, v6Addr := splitV4V6Addrs(t, l.DoTAddrs())

		// Open 64 silent TCP connections (0 bytes sent) across loopback sockets.
		var d net.Dialer
		silent := make([]net.Conn, 64)
		for i := range silent {
			target := v4Addr.String()
			if i >= 32 {
				target = v6Addr.String()
			}
			c, err := d.DialContext(t.Context(), "tcp", target)
			must(t, err)
			silent[i] = c
			t.Cleanup(func() { _ = c.Close() })
		}
		eventually(t, "all 64 silent connections admitted to connTable", func() bool {
			return l.Stats().Connections == 64
		})

		// None of the 64 silent connections may occupy dotHandshakeGate.
		if total, sources := dotGateCounts(l.dotHandshakeGate); total != 0 || sources != 0 {
			t.Fatalf("silent 0-byte connections consumed dotHandshakeGate: total=%d sources=%d, want 0/0", total, sources)
		}

		// Non-TLS plaintext and malformed TLS record headers (zero length, >16384 bytes) are
		// rejected before acquiring dotHandshakeGate.
		for _, payload := range [][]byte{
			[]byte("GET / HTTP/1.1\r\n"),
			{0x16, 0x03, 0x01, 0x00, 0x00}, // zero-length TLS record
			{0x16, 0x03, 0x01, 0x40, 0x01}, // 16385 > 16384 max plaintext TLS record
			{0x17, 0x03, 0x03, 0x00, 0x20}, // application_data instead of handshake
		} {
			bad, err := d.DialContext(t.Context(), "tcp", v4Addr.String())
			must(t, err)
			_, _ = bad.Write(payload)
			must(t, bad.SetDeadline(time.Now().Add(patience)))
			if _, rerr := bad.Read(make([]byte, 16)); rerr == nil {
				_ = bad.Close()
				t.Fatalf("expected non-TLS payload %x to be aborted", payload)
			}
			_ = bad.Close()
		}
		if total, sources := dotGateCounts(l.dotHandshakeGate); total != 0 || sources != 0 {
			t.Fatalf("non-TLS payloads consumed dotHandshakeGate: total=%d sources=%d, want 0/0", total, sources)
		}

		// Legitimate DoT client completes TLS handshake and DNS query cleanly while 64 silent
		// connections remain open.
		legit := dialDoT(t, v4Addr, nil)
		if got := show(t, dotAsk(t, legit, withID(q, 1))); !strings.HasPrefix(got, "NOERROR AA") {
			t.Fatalf("legitimate DoT query with 64 silent connections open: %s", got)
		}
		for _, c := range silent {
			must(t, c.Close())
		}
	})

	t.Run("64 partial TLS handshakes from 8 IPv6 /56 prefixes preempt fairly for a 9th legitimate client", func(t *testing.T) {
		tun := testTuning()
		tun.handshake = 30 * time.Second
		tun.overloadHandshake = 30 * time.Second
		l := startAt(t, Options{
			DoTAddress: "127.0.0.1:0",
			TLSConfig:  testDoTTLSConfig(&cert),
		}, tun)
		dotAddr := l.DoTAddrs()[0]

		// Saturate all 64 slots across 8 distinct IPv6 /56 prefixes (8 slots each).
		canceled := make([]atomic.Bool, 64)
		releases := make([]func(), 0, 64)
		for p := range 8 {
			prefixAddr := netip.MustParseAddr(fmt.Sprintf("2001:db8:41:%02x00::1", p+1))
			for s := range 8 {
				idx := p*8 + s
				rel, ok := l.dotHandshakeGate.acquire(prefixAddr, func() { canceled[idx].Store(true) })
				if !ok || rel == nil {
					t.Fatalf("failed to fill IPv6 /56 #%d slot #%d", p+1, s+1)
				}
				releases = append(releases, rel)
			}
		}
		t.Cleanup(func() {
			for _, rel := range releases {
				rel()
			}
		})
		if total, sources := dotGateCounts(l.dotHandshakeGate); total != 64 || sources != 8 {
			t.Fatalf("pre-saturated gate = (total=%d, sources=%d), want (64, 8)", total, sources)
		}

		// 9th legitimate client (127.0.0.1, perSource=0) must preempt the oldest slot (index 0),
		// complete TLS handshake, and receive NOERROR AA immediately.
		legit := dialDoT(t, dotAddr, nil)
		if got := show(t, dotAsk(t, legit, withID(q, 41))); !strings.HasPrefix(got, "NOERROR AA") {
			t.Fatalf("9th legitimate DoT client under 8x8 saturation: %s", got)
		}
		if !canceled[0].Load() {
			t.Fatal("expected oldest multi-slot handshake (index 0) to be canceled by fair preemption")
		}
		eventually(t, "9th client released its handshake slot (63 remaining)", func() bool {
			total, sources := dotGateCounts(l.dotHandshakeGate)
			return total == 63 && sources == 8
		})
		// Calling the evicted victim's release is a no-op; releasing remaining 63 drains to 0/0.
		releases[0]()
		if total, sources := dotGateCounts(l.dotHandshakeGate); total != 63 || sources != 8 {
			t.Fatalf("evicted victim release modified gate counts: (%d, %d), want (63, 8)", total, sources)
		}
		for _, rel := range releases[1:] {
			rel()
		}
		if total, sources := dotGateCounts(l.dotHandshakeGate); total != 0 || sources != 0 {
			t.Fatalf("gate leaked after releasing all slots: (%d, %d), want (0, 0)", total, sources)
		}
	})

	t.Run("real stalled partial TLS handshakes are aborted on fair preemption by a new source", func(t *testing.T) {
		tun := testTuning()
		tun.dotHandshakes = 4
		tun.dotHandshakesPerSource = 4
		tun.handshake = 30 * time.Second
		tun.overloadHandshake = 30 * time.Second
		l := startAt(t, Options{
			DoTAddress: ":0",
			TLSConfig:  testDoTTLSConfig(&cert),
		}, tun)
		v4Addr, v6Addr := splitV4V6Addrs(t, l.DoTAddrs())

		var d net.Dialer
		partialTLSRecord := []byte{0x16, 0x03, 0x01, 0x00, 0x40}
		stalled := make([]net.Conn, 4)
		for i := range stalled {
			c, err := d.DialContext(t.Context(), "tcp", v4Addr.String())
			must(t, err)
			_, err = c.Write(partialTLSRecord)
			must(t, err)
			stalled[i] = c
			t.Cleanup(func() { _ = c.Close() })
		}
		eventually(t, "all 4/4 handshake slots occupied by 127.0.0.1", func() bool {
			total, sources := dotGateCounts(l.dotHandshakeGate)
			return total == 4 && sources == 1
		})

		// Brand-new source ::1 arrives and must preempt one stalled 127.0.0.1 handshake,
		// complete TLS handshake, and answer a DNS query.
		legit := dialDoT(t, v6Addr, nil)
		if got := show(t, dotAsk(t, legit, withID(q, 42))); !strings.HasPrefix(got, "NOERROR AA") {
			t.Fatalf("new source ::1 DoT query under 4/4 saturation: %s", got)
		}

		// At least one of the stalled connections must have been aborted immediately by preemption.
		aborted := false
		for _, c := range stalled {
			_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			if _, err := c.Read(make([]byte, 16)); err != nil {
				var ne net.Error
				if !errors.As(err, &ne) || !ne.Timeout() {
					aborted = true
					break
				}
			}
		}
		if !aborted {
			t.Fatal("expected preempted stalled DoT connection to be aborted immediately")
		}
		for _, c := range stalled {
			_ = c.Close()
		}
		eventually(t, "all handshake slots drained cleanly", func() bool {
			total, sources := dotGateCounts(l.dotHandshakeGate)
			return total == 0 && sources == 0
		})
	})

	t.Run("adaptive handshake timeout shrinks when dotHandshakeGate exceeds 50 percent", func(t *testing.T) {
		tun := testTuning()
		tun.dotHandshakes = 4
		tun.dotHandshakesPerSource = 4
		tun.handshake = 5 * time.Second
		tun.overloadHandshake = 80 * time.Millisecond
		l := startAt(t, Options{
			DoTAddress: "127.0.0.1:0",
			TLSConfig:  testDoTTLSConfig(&cert),
		}, tun)
		dotAddr := l.DoTAddrs()[0]

		// Fill 2/4 slots (50%, not overloaded) then 3/4 slots (> 50%, overloaded).
		var rels []func()
		for i := range 2 {
			rel, ok := l.dotHandshakeGate.acquire(netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i+1)), nil)
			if !ok {
				t.Fatalf("reserve slot %d failed", i+1)
			}
			rels = append(rels, rel)
		}
		if l.dotHandshakeGate.overloaded() {
			t.Fatal("dotHandshakeGate reported overloaded at 2/4 (50%), want false")
		}
		rel3, ok := l.dotHandshakeGate.acquire(netip.MustParseAddr("198.51.100.3"), nil)
		if !ok {
			t.Fatal("reserve slot 3 failed")
		}
		rels = append(rels, rel3)
		t.Cleanup(func() {
			for _, rel := range rels {
				rel()
			}
		})
		if !l.dotHandshakeGate.overloaded() {
			t.Fatal("dotHandshakeGate reported not overloaded at 3/4 (> 50%), want true")
		}

		// A stalled partial TLS handshake entering slot 4 must be aborted near 80ms (not 5s).
		var d net.Dialer
		stalled, err := d.DialContext(t.Context(), "tcp", dotAddr.String())
		must(t, err)
		defer func() { _ = stalled.Close() }()
		start := time.Now()
		_, err = stalled.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x40})
		must(t, err)
		must(t, stalled.SetReadDeadline(time.Now().Add(2*time.Second)))
		if _, err := stalled.Read(make([]byte, 16)); err == nil {
			t.Fatal("expected stalled handshake under >50% load to be aborted")
		}
		elapsed := time.Since(start)
		if elapsed > time.Second {
			t.Fatalf("overloaded handshake took %v to abort, expected adaptive ~80ms timeout (not 5s)", elapsed)
		}
		eventually(t, "timed-out handshake released slot 4", func() bool {
			total, _ := dotGateCounts(l.dotHandshakeGate)
			return total == 3
		})
	})
}

func TestDoTUpdatePreEnqueueRateLimitAndPerSourceCap(t *testing.T) {
	if updateQueuePerSource != 8 {
		t.Fatalf("updateQueuePerSource = %d, want 8", updateQueuePerSource)
	}
	if updateQueue != 64 {
		t.Fatalf("updateQueue = %d, want 64", updateQueue)
	}
	cert := testSelfSignedCert(t, "dot-upd-cap.example")

	t.Run("DoT rate-limited UPDATE is rejected before l.updates without occupying updateGate or blocking another source", func(t *testing.T) {
		clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		cli, k := newTSIGClient(t, "dot-rl-pre.example", dns.TSIGHMACSHA256)
		keys := &countingTSIGKeys{inner: staticTSIGKeys{cli.name: {Key: k}}}

		var handlerCalls atomic.Int32
		r := NewResponderWithOptions(ResponderOptions{
			Source: testZones(t),
			Logger: &logs{},
			Keys:   keys,
			Now:    clock.now,
			Update: dohUpdateFunc(func(context.Context, TSIGKey, *dns.Update) dns.RCode { return dns.RCodeNoError }),
		})

		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			DoTAddress:       ":0",
			TLSConfig:        testDoTTLSConfig(&cert),
			RateLimit:        20,
			RateLimitNetwork: 2,
			Handler: func(buf []byte, q Query) Reply {
				handlerCalls.Add(1)
				return r.Respond(buf, q)
			},
		}, tun)
		v4Addr, v6Addr := splitV4V6Addrs(t, l.DoTAddrs())

		// Exhaust 127.0.0.1's RateLimitNetwork=2 with 2 DoT queries.
		cV4 := dialDoT(t, v4Addr, nil)
		for i, qname := range []string{"www.example", "mail.example"} {
			if got := show(t, dotAsk(t, cV4, withID(ask(qname, dns.TypeA).pack(t), i+1))); !strings.HasPrefix(got, "NOERROR AA") && !strings.HasPrefix(got, "NXDOMAIN AA") {
				t.Fatalf("warmup DoT query %d: %s", i+1, got)
			}
		}
		callsAfterWarmup := handlerCalls.Load()
		lookupsAfterWarmup := keys.lookups.Load()

		// Send a signed DoT UPDATE from saturated 127.0.0.1: must be rejected in conn.serve BEFORE l.updates!
		uV4, _ := cli.sign(t, buildUpdate(t, 0x8101, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil), clock.now())
		dotSend(t, cV4, uV4)
		if _, err := cV4.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected pre-limited DoT UPDATE to be dropped and close stream")
		}
		eventually(t, "DoT pre-limited UPDATE dropped", func() bool { return l.Stats().AnswersDropped == 1 })
		if handlerCalls.Load() != callsAfterWarmup || keys.lookups.Load() != lookupsAfterWarmup {
			t.Fatalf("pre-limited DoT UPDATE ran work: handler=%d (want %d), lookups=%d (want %d)",
				handlerCalls.Load(), callsAfterWarmup, keys.lookups.Load(), lookupsAfterWarmup)
		}
		if total, sources := updateGateCounts(l.updateGate); total != 0 || sources != 0 {
			t.Fatalf("pre-limited DoT UPDATE occupied updateGate: total=%d sources=%d", total, sources)
		}

		// Distinct source ::1 still enqueues and completes signed DoT UPDATE with NOERROR.
		cV6 := dialDoT(t, v6Addr, nil)
		uV6, macV6 := cli.sign(t, buildUpdate(t, 0x8102, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil), clock.now())
		repV6 := dotAsk(t, cV6, uV6)
		var mV6 dns.Message
		must(t, mV6.Unpack(repV6))
		if mV6.Header.RCode != dns.RCodeNoError {
			t.Fatalf("second source DoT UPDATE while v4 limited: rcode=%s, want NOERROR", mV6.Header.RCode)
		}
		cli.verifyAnswer(t, repV6, macV6, 0)
	})

	t.Run("DoT rate-limited UPDATE is rejected immediately before updateGate and l.updates while all update workers are blocked", func(t *testing.T) {
		clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		cli, k := newTSIGClient(t, "dot-rl-blocked.example", dns.TSIGHMACSHA256)
		keys := &countingTSIGKeys{inner: staticTSIGKeys{cli.name: {Key: k}}}

		blockSrc := netip.MustParseAddr("::1")
		started := make(chan struct{}, 8)
		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }

		var handlerCalls atomic.Int32
		r := NewResponderWithOptions(ResponderOptions{
			Source: testZones(t),
			Logger: &logs{},
			Keys:   keys,
			Now:    clock.now,
			Update: dohUpdateFunc(func(context.Context, TSIGKey, *dns.Update) dns.RCode { return dns.RCodeNoError }),
		})

		const workers = 4
		tun := testTuning()
		tun.now = clock.now
		tun.updateWorkers = workers
		l := startAt(t, Options{
			DoTAddress:       ":0",
			TLSConfig:        testDoTTLSConfig(&cert),
			RateLimit:        20,
			RateLimitNetwork: workers,
			Handler: func(buf []byte, q Query) Reply {
				handlerCalls.Add(1)
				if isUpdateMessage(q.Message) && q.Source == blockSrc {
					started <- struct{}{}
					<-release
				}
				return r.Respond(buf, q)
			},
		}, tun)
		// Registered after startAt so LIFO cleanup unblocks workers before Shutdown runs.
		t.Cleanup(unblock)
		v4Addr, v6Addr := splitV4V6Addrs(t, l.DoTAddrs())

		// 1. Occupy all 4 l.updates workers with blocked DoT UPDATEs from ::1.
		cV6 := dialDoT(t, v6Addr, nil)
		wantMACs := make(map[uint16][]byte, workers)
		for i := range workers {
			id := uint16(0x9100 + i)
			raw := buildUpdate(t, id, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
			msg, mac := cli.sign(t, raw, clock.now().Add(time.Duration(i)*time.Second))
			wantMACs[id] = mac
			dotSend(t, cV6, msg)
			<-started
		}
		eventually(t, "all 4 update workers hold ::1 slots with empty queue", func() bool {
			total, sources := updateGateCounts(l.updateGate)
			return total == workers && sources == 1 && len(l.updates) == 0
		})

		// 2. Exhaust 127.0.0.1's RateLimitNetwork=4 via DoT QUERY (served on l.jobs, independent of l.updates).
		cV4 := dialDoT(t, v4Addr, nil)
		qnames := []string{"www.example", "mail.example", "a.example", "b.example"}
		for i, qname := range qnames {
			if got := show(t, dotAsk(t, cV4, withID(ask(qname, dns.TypeA).pack(t), i+1))); !strings.HasPrefix(got, "NOERROR AA") && !strings.HasPrefix(got, "NXDOMAIN AA") {
				t.Fatalf("warmup DoT query %d: %s", i+1, got)
			}
		}
		callsAfterWarmup := handlerCalls.Load()
		lookupsAfterWarmup := keys.lookups.Load()

		// 3. While all 4 update workers remain blocked, send a signed DoT UPDATE from saturated 127.0.0.1.
		// conn.serve must reject it via preAllow BEFORE acquiring updateGate or enqueueing into l.updates.
		uV4, _ := cli.sign(t, buildUpdate(t, 0x9201, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil), clock.now())
		dotSend(t, cV4, uV4)
		if _, err := cV4.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected pre-limited DoT UPDATE to be dropped and close stream while workers are blocked")
		}
		eventually(t, "DoT pre-limited UPDATE dropped immediately", func() bool {
			return l.Stats().AnswersDropped == 1
		})
		if total, sources := updateGateCounts(l.updateGate); total != workers || sources != 1 {
			t.Fatalf("pre-limited DoT UPDATE acquired updateGate slot: total=%d sources=%d, want %d/1", total, sources, workers)
		}
		if qlen := len(l.updates); qlen != 0 {
			t.Fatalf("pre-limited DoT UPDATE entered l.updates: len=%d, want 0", qlen)
		}
		if handlerCalls.Load() != callsAfterWarmup || keys.lookups.Load() != lookupsAfterWarmup {
			t.Fatalf("pre-limited DoT UPDATE ran work: handler=%d (want %d), lookups=%d (want %d)",
				handlerCalls.Load(), callsAfterWarmup, keys.lookups.Load(), lookupsAfterWarmup)
		}

		// 4. Release the 4 blocked ::1 workers and verify they finish NOERROR and drain updateGate to 0/0.
		unblock()
		for range workers {
			rep := dotRecv(t, cV6)
			var m dns.Message
			must(t, m.Unpack(rep))
			if m.Header.RCode != dns.RCodeNoError {
				t.Fatalf("unblocked ::1 DoT UPDATE id=%d rcode=%s, want NOERROR", m.Header.ID, m.Header.RCode)
			}
			cli.verifyAnswer(t, rep, wantMACs[m.Header.ID], 0)
		}
		eventually(t, "DoT updateGate drained to 0/0", func() bool {
			total, sources := updateGateCounts(l.updateGate)
			return total == 0 && sources == 0
		})
	})

	t.Run("DoT single source saturating 8 updateQueuePerSource slots gets immediate SERVFAIL on 9th while second source completes NOERROR", func(t *testing.T) {
		now := time.Unix(1_800_000_000, 0).UTC()
		cli, k := newTSIGClient(t, "dot-cap.example", dns.TSIGHMACSHA256)
		keys := &countingTSIGKeys{inner: staticTSIGKeys{cli.name: {Key: k}}}

		blockSrc := netip.MustParseAddr("127.0.0.1")
		started := make(chan struct{}, 16)
		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(unblock)

		var handlerCalls atomic.Int32
		r := NewResponderWithOptions(ResponderOptions{
			Source: testZones(t),
			Logger: &logs{},
			Keys:   keys,
			Now:    func() time.Time { return now },
			Update: dohUpdateFunc(func(context.Context, TSIGKey, *dns.Update) dns.RCode { return dns.RCodeNoError }),
		})

		tun := testTuning()
		tun.updateWorkers = 9
		l := startAt(t, Options{
			DoTAddress: ":0",
			TLSConfig:  testDoTTLSConfig(&cert),
			Handler: func(buf []byte, q Query) Reply {
				handlerCalls.Add(1)
				if isUpdateMessage(q.Message) && q.Source == blockSrc {
					started <- struct{}{}
					<-release
				}
				return r.Respond(buf, q)
			},
		}, tun)
		if cap(l.updates) != 64 || l.updateGate.maxPerSource != 8 {
			t.Fatalf("DoT update queue limits = (global=%d, perSource=%d), want (64, 8)", cap(l.updates), l.updateGate.maxPerSource)
		}
		v4Addr, v6Addr := splitV4V6Addrs(t, l.DoTAddrs())

		makeUpd := func(id uint16) ([]byte, []byte) {
			raw := buildUpdate(t, id, "example", dns.TypeSOA, dns.ClassIN, nil, nil, []dns.Record{
				{Name: name(t, fmt.Sprintf("dot%d.example", id)), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: mustParseData(t, dns.TypeTXT, `"v"`, "example")},
			})
			return cli.sign(t, raw, now.Add(time.Duration(id)*time.Second))
		}

		cV4 := dialDoT(t, v4Addr, nil)
		wantMACs := make(map[uint16][]byte, 8)
		for i := range 8 {
			id := uint16(i + 1)
			msg, mac := makeUpd(id)
			wantMACs[id] = mac
			dotSend(t, cV4, msg)
			<-started
		}
		eventually(t, "DoT src1 holds 8/8 per-source slots", func() bool {
			total, sources := updateGateCounts(l.updateGate)
			return total == 8 && sources == 1
		})
		callsAt8 := handlerCalls.Load()
		lookupsAt8 := keys.lookups.Load()

		// 9th DoT UPDATE from 127.0.0.1 gets immediate SERVFAIL without calling Handler or TSIG.
		u9, _ := makeUpd(9)
		dotSend(t, cV4, u9)
		rep9 := dotRecv(t, cV4)
		var m9 dns.Message
		must(t, m9.Unpack(rep9))
		if m9.Header.ID != 9 || m9.Header.RCode != dns.RCodeServFail {
			t.Fatalf("9th DoT UPDATE from saturated source: id=%d rcode=%s, want id=9 SERVFAIL", m9.Header.ID, m9.Header.RCode)
		}
		if handlerCalls.Load() != callsAt8 || keys.lookups.Load() != lookupsAt8 {
			t.Fatalf("9th DoT UPDATE executed work: handler=%d (want %d), lookups=%d (want %d)",
				handlerCalls.Load(), callsAt8, keys.lookups.Load(), lookupsAt8)
		}

		// Second distinct source (::1) completes signed DoT UPDATE with NOERROR while src1 is still saturated.
		cV6 := dialDoT(t, v6Addr, nil)
		uOther, macOther := makeUpd(101)
		repOther := dotAsk(t, cV6, uOther)
		var mOther dns.Message
		must(t, mOther.Unpack(repOther))
		if mOther.Header.RCode != dns.RCodeNoError {
			t.Fatalf("second source DoT UPDATE while src1 saturated: rcode=%s, want NOERROR", mOther.Header.RCode)
		}
		cli.verifyAnswer(t, repOther, macOther, 0)

		// Release src1 updates -> all 8 complete and gate drains cleanly to (0, 0).
		unblock()
		for range 8 {
			rep := dotRecv(t, cV4)
			var m dns.Message
			must(t, m.Unpack(rep))
			if m.Header.RCode != dns.RCodeNoError {
				t.Fatalf("drained DoT UPDATE id=%d rcode=%s, want NOERROR", m.Header.ID, m.Header.RCode)
			}
			cli.verifyAnswer(t, rep, wantMACs[m.Header.ID], 0)
		}
		eventually(t, "DoT updateGate drained to 0/0", func() bool {
			total, sources := updateGateCounts(l.updateGate)
			return total == 0 && sources == 0
		})
	})
}

func TestCommittedUpdateNeverDroppedDoTAndDoH(t *testing.T) {
	cert := testSelfSignedCert(t, "commit-upd.example")

	// 1. Burst of 15 valid large (>= 1024 B, tsigCost >= 4) TSIG-signed UPDATEs over DoT and DoH
	// under RateLimit=4, RateLimit=20 (RateLimitNetwork=200), and equal-only (RateLimit=4, RateLimitNetwork=0):
	// all 15/15 must receive NOERROR without closing the DoT connection or returning HTTP 429 on DoH.
	for _, cfg := range []struct {
		label      string
		rateLimit  int
		networkLim int
	}{
		{"equal=4 network=200", 4, 200},
		{"equal=20 network=200", 20, 200},
		{"equal=4 network=0", 4, 0},
	} {
		t.Run("burst 15 over DoT and DoH "+cfg.label, func(t *testing.T) {
			env := newUpdateEnv(t)
			clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
			env.nowSec.Store(clock.now().Unix())
			if su, ok := env.resp.update.(*storeUpdater); ok {
				su.now = clock.now
			}
			edCli := env.addKey("dot-doh-ed.example", "example", "editor", dns.TSIGHMACSHA256, false, "")
			dohResp := NewResponderWithOptions(ResponderOptions{
				Source:           env.store,
				Logger:           &logs{},
				Keys:             env.keys,
				Update:           env.resp.update,
				Now:              clock.now,
				RateLimit:        cfg.rateLimit,
				RateLimitNetwork: cfg.networkLim,
			})
			dohResp.replay.reset(clock.now().Add(-time.Second))

			tun := testTuning()
			tun.now = clock.now
			l := startAt(t, Options{
				DoTAddress:       "127.0.0.1:0",
				TLSConfig:        testDoTTLSConfig(&cert),
				Handler:          dohResp.Respond,
				RateLimit:        cfg.rateLimit,
				RateLimitNetwork: cfg.networkLim,
			}, tun)

			// DoT: 15/15 on a single persistent TLS stream without closing it.
			c := dialDoT(t, l.DoTAddrs()[0], nil)
			for i := range 15 {
				owner := fmt.Sprintf("dot-burst-%d.example", i)
				val := fmt.Sprintf("dot-val-%d", i)
				msg, mac := buildLargeSignedUpdate(t, edCli, clock.now(), uint16(600+i), owner, val)
				ans := dotAsk(t, c, msg)
				var rm dns.Message
				must(t, rm.Unpack(ans))
				if rm.Header.RCode != dns.RCodeNoError || rm.Header.Truncated {
					t.Fatalf("DoT burst #%d: rcode=%s tc=%v, want NOERROR/false", i+1, rm.Header.RCode, rm.Header.Truncated)
				}
				edCli.verifyAnswer(t, ans, mac, 0)
			}
			// Stream remains open and serves normal queries immediately after all 15 committed UPDATEs.
			if got := show(t, dotAsk(t, c, ask("dot-burst-14.example", dns.TypeTXT).pack(t))); !strings.Contains(got, `"dot-val-14"`) {
				t.Fatalf("DoT post-burst query on same stream: %s", got)
			}
			if got := l.Stats().AnswersDropped; got != 0 {
				t.Fatalf("DoT burst AnswersDropped=%d, want 0", got)
			}

			// DoH: 15/15 return (rep, limited=false, ok=true) with NOERROR and zero HTTP 429s.
			dohSrc := netip.MustParseAddr("192.0.2.80")
			for i := range 15 {
				owner := fmt.Sprintf("doh-burst-%d.example", i)
				val := fmt.Sprintf("doh-val-%d", i)
				msg, mac := buildLargeSignedUpdate(t, edCli, clock.now(), uint16(700+i), owner, val)
				ans, limited, ok := dohResp.RespondDoH(t.Context(), dohSrc, 44300, msg)
				if !ok || limited || len(ans) == 0 {
					t.Fatalf("DoH burst #%d: ok=%v limited=%v len=%d, want (true, false, >0)", i+1, ok, limited, len(ans))
				}
				var rm dns.Message
				must(t, rm.Unpack(ans))
				if rm.Header.RCode != dns.RCodeNoError || rm.Header.Truncated {
					t.Fatalf("DoH burst #%d: rcode=%s tc=%v, want NOERROR/false", i+1, rm.Header.RCode, rm.Header.Truncated)
				}
				edCli.verifyAnswer(t, ans, mac, 0)
			}
			if got := dohResp.DoHStats().AnswersDropped; got != 0 {
				t.Fatalf("DoH burst AnswersDropped=%d, want 0", got)
			}

			// Verify all 30 committed records exist in SQLite-backed zones.
			for i := range 15 {
				for _, prefix := range []string{"dot", "doh"} {
					owner := fmt.Sprintf("%s-burst-%d.example", prefix, i)
					want := fmt.Sprintf(`"%s-val-%d"`, prefix, i)
					got := show(t, respond(t, dohResp, ask(owner, dns.TypeTXT).pack(t), TCP).Message)
					if !strings.Contains(got, want) {
						t.Fatalf("committed record %s missing in store: %s", owner, got)
					}
				}
			}
		})
	}

	// 2. Extra TSIG cost of committed UPDATEs is still debited against l.all so exceeding
	// RateLimitNetwork blocks the next UPDATE in preAllow BEFORE writing to SQLite.
	t.Run("TSIG extra cost blocks subsequent UPDATE in preAllow before SQLite commit over DoT and DoH", func(t *testing.T) {
		env := newUpdateEnv(t)
		clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		env.nowSec.Store(clock.now().Unix())
		if su, ok := env.resp.update.(*storeUpdater); ok {
			su.now = clock.now
		}
		edCli := env.addKey("dot-doh-cap.example", "example", "editor", dns.TSIGHMACSHA256, false, "")
		dohResp := NewResponderWithOptions(ResponderOptions{
			Source:           env.store,
			Logger:           &logs{},
			Keys:             env.keys,
			Update:           env.resp.update,
			Now:              clock.now,
			RateLimit:        4,
			RateLimitNetwork: 10, // 3 large UPDATEs at tsigCost=4 debit 12 > 10 -> 4th must trip preAllow!
		})
		dohResp.replay.reset(clock.now().Add(-time.Second))

		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			DoTAddress:       "127.0.0.1:0",
			TLSConfig:        testDoTTLSConfig(&cert),
			Handler:          dohResp.Respond,
			RateLimit:        4,
			RateLimitNetwork: 10,
		}, tun)

		// DoT: 3 large UPDATEs commit and receive NOERROR; 4th trips preAllow with ZERO SQLite write.
		c := dialDoT(t, l.DoTAddrs()[0], nil)
		for i := range 3 {
			owner := fmt.Sprintf("dot-ok-%d.example", i)
			msg, mac := buildLargeSignedUpdate(t, edCli, clock.now(), uint16(800+i), owner, "ok")
			ans := dotAsk(t, c, msg)
			var rm dns.Message
			must(t, rm.Unpack(ans))
			if rm.Header.RCode != dns.RCodeNoError {
				t.Fatalf("DoT committed #%d: rcode=%s, want NOERROR", i+1, rm.Header.RCode)
			}
			edCli.verifyAnswer(t, ans, mac, 0)
		}
		blockedDoT, _ := buildLargeSignedUpdate(t, edCli, clock.now(), 899, "blocked-dot.example", "must-not-write")
		dotSend(t, c, blockedDoT)
		if _, err := c.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected 4th DoT UPDATE exceeding RateLimitNetwork via TSIG cost to be dropped in preAllow")
		}
		eventually(t, "4th DoT UPDATE pre-dropped", func() bool {
			return l.dotLimiter.dropped.Load() == 1
		})
		if got := show(t, respond(t, dohResp, ask("blocked-dot.example", dns.TypeTXT).pack(t), UDP).Message); !strings.HasPrefix(got, "NXDOMAIN") {
			t.Fatalf("preAllow-blocked DoT UPDATE unexpectedly wrote to SQLite: %s", got)
		}

		// DoH: 3 large UPDATEs commit and receive NOERROR; 4th returns HTTP 429 (limited=true) with ZERO SQLite write.
		dohSrc := netip.MustParseAddr("192.0.2.81")
		for i := range 3 {
			owner := fmt.Sprintf("doh-ok-%d.example", i)
			msg, mac := buildLargeSignedUpdate(t, edCli, clock.now(), uint16(900+i), owner, "ok")
			ans, limited, ok := dohResp.RespondDoH(t.Context(), dohSrc, 44301, msg)
			if !ok || limited || len(ans) == 0 {
				t.Fatalf("DoH committed #%d: ok=%v limited=%v len=%d", i+1, ok, limited, len(ans))
			}
			var rm dns.Message
			must(t, rm.Unpack(ans))
			if rm.Header.RCode != dns.RCodeNoError {
				t.Fatalf("DoH committed #%d: rcode=%s, want NOERROR", i+1, rm.Header.RCode)
			}
			edCli.verifyAnswer(t, ans, mac, 0)
		}
		blockedDoH, _ := buildLargeSignedUpdate(t, edCli, clock.now(), 999, "blocked-doh.example", "must-not-write")
		if ans, limited, ok := dohResp.RespondDoH(t.Context(), dohSrc, 44301, blockedDoH); ans != nil || !limited || ok {
			t.Fatalf("4th DoH UPDATE: got (len=%d, limited=%v, ok=%v), want (nil, true, false)", len(ans), limited, ok)
		}
		if got := dohResp.DoHStats().AnswersDropped; got != 1 {
			t.Fatalf("DoH preAllow AnswersDropped=%d, want 1", got)
		}
		if got := show(t, respond(t, dohResp, ask("blocked-doh.example", dns.TypeTXT).pack(t), UDP).Message); !strings.HasPrefix(got, "NXDOMAIN") {
			t.Fatalf("preAllow-blocked DoH UPDATE unexpectedly wrote to SQLite: %s", got)
		}
	})

	// 3. Refused/invalid UPDATEs (REFUSED and NOTAUTH) remain rate-limited by equal + all over DoT and DoH.
	t.Run("refused and NOTAUTH UPDATEs remain rate-limited by equal bucket over DoT and DoH", func(t *testing.T) {
		env := newUpdateEnv(t)
		clock := &sharedClock{t: time.Unix(1_800_000_000, 0).UTC()}
		env.nowSec.Store(clock.now().Unix())
		if su, ok := env.resp.update.(*storeUpdater); ok {
			su.now = clock.now
		}
		otherCli := env.addKey("dot-ref-oth.other", "other", "admin", dns.TSIGHMACSHA256, false, "")
		unknownCli, _ := newTSIGClient(t, "dot-ref-unk.example", dns.TSIGHMACSHA256)

		dohResp := NewResponderWithOptions(ResponderOptions{
			Source:           env.store,
			Logger:           &logs{},
			Keys:             env.keys,
			Update:           env.resp.update,
			Now:              clock.now,
			RateLimit:        4, // small signed UPDATE has tsigCost=2 -> 2 pass per equal key, 3rd limited
			RateLimitNetwork: 200,
		})
		dohResp.replay.reset(clock.now().Add(-time.Second))

		tun := testTuning()
		tun.now = clock.now
		l := startAt(t, Options{
			DoTAddress:       "127.0.0.1:0",
			TLSConfig:        testDoTTLSConfig(&cert),
			Handler:          dohResp.Respond,
			RateLimit:        4,
			RateLimitNetwork: 200,
		}, tun)

		makeSmall := func(cli testTSIGClient, id uint16) []byte {
			raw := buildUpdate(t, id, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)
			signed, _ := cli.sign(t, raw, clock.now())
			return signed
		}

		// DoT REFUSED: 2 pass, 3rd dropped by equal.
		cRef := dialDoT(t, l.DoTAddrs()[0], nil)
		for i := range 2 {
			rep := dotAsk(t, cRef, makeSmall(otherCli, uint16(1000+i)))
			if dns.RCode(rep[3]&0xf) != dns.RCodeRefused {
				t.Fatalf("DoT REFUSED #%d: rcode=%s, want REFUSED", i+1, dns.RCode(rep[3]&0xf))
			}
		}
		dotSend(t, cRef, makeSmall(otherCli, 1002))
		if _, err := cRef.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected 3rd DoT REFUSED UPDATE to be dropped by equal limit")
		}
		eventually(t, "DoT REFUSED equal drop", func() bool { return l.dotLimiter.dropped.Load() == 1 })

		// DoT NOTAUTH: 2 pass, 3rd dropped by equal.
		cNotAuth := dialDoT(t, l.DoTAddrs()[0], nil)
		for i := range 2 {
			rep := dotAsk(t, cNotAuth, makeSmall(unknownCli, uint16(1010+i)))
			if dns.RCode(rep[3]&0xf) != dns.RCodeNotAuth {
				t.Fatalf("DoT NOTAUTH #%d: rcode=%s, want NOTAUTH", i+1, dns.RCode(rep[3]&0xf))
			}
		}
		dotSend(t, cNotAuth, makeSmall(unknownCli, 1012))
		if _, err := cNotAuth.Read(make([]byte, 64)); err == nil {
			t.Fatal("expected 3rd DoT NOTAUTH UPDATE to be dropped by equal limit")
		}
		eventually(t, "DoT NOTAUTH equal drop", func() bool { return l.dotLimiter.dropped.Load() == 2 })

		// DoH REFUSED: 2 pass, 3rd returns HTTP 429 (limited=true).
		dohSrc := netip.MustParseAddr("192.0.2.82")
		for i := range 2 {
			rep, lim, ok := dohResp.RespondDoH(t.Context(), dohSrc, 44302, makeSmall(otherCli, uint16(1020+i)))
			if !ok || lim || dns.RCode(rep[3]&0xf) != dns.RCodeRefused {
				t.Fatalf("DoH REFUSED #%d: ok=%v lim=%v rcode=%s", i+1, ok, lim, dns.RCode(rep[3]&0xf))
			}
		}
		if rep, lim, ok := dohResp.RespondDoH(t.Context(), dohSrc, 44302, makeSmall(otherCli, 1022)); rep != nil || !lim || ok {
			t.Fatalf("3rd DoH REFUSED: got (len=%d, lim=%v, ok=%v), want (nil, true, false)", len(rep), lim, ok)
		}

		// DoH NOTAUTH: 2 pass, 3rd returns HTTP 429 (limited=true).
		for i := range 2 {
			rep, lim, ok := dohResp.RespondDoH(t.Context(), dohSrc, 44302, makeSmall(unknownCli, uint16(1030+i)))
			if !ok || lim || dns.RCode(rep[3]&0xf) != dns.RCodeNotAuth {
				t.Fatalf("DoH NOTAUTH #%d: ok=%v lim=%v rcode=%s", i+1, ok, lim, dns.RCode(rep[3]&0xf))
			}
		}
		if rep, lim, ok := dohResp.RespondDoH(t.Context(), dohSrc, 44302, makeSmall(unknownCli, 1032)); rep != nil || !lim || ok {
			t.Fatalf("3rd DoH NOTAUTH: got (len=%d, lim=%v, ok=%v), want (nil, true, false)", len(rep), lim, ok)
		}
		if got := dohResp.DoHStats().AnswersDropped; got != 2 {
			t.Fatalf("DoH refused/NOTAUTH AnswersDropped=%d, want 2", got)
		}
	})
}

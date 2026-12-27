package log

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Independent pure-Go Protobuf + fstrm decoder used in tests to verify wire conformance
// against dnstap.proto and the Frame Streams specification.
type decodedDNSTAP struct {
	Identity string
	Version  string
	Type     uint64
	Msg      decodedDNSTAPMsg
}

type decodedDNSTAPMsg struct {
	Type            uint64
	SocketFamily    uint64
	SocketProtocol  uint64
	QueryAddress    []byte
	QueryPort       uint64
	QueryTimeSec    uint64
	QueryTimeNsec   uint32
	QueryMessage    []byte
	QueryZone       []byte
	ResponseTimeSec uint64
	ResponseNsec    uint32
	ResponseMessage []byte
}

func decodeProtoDNSTAP(t *testing.T, data []byte) decodedDNSTAP {
	t.Helper()
	var out decodedDNSTAP
	for len(data) > 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 {
			t.Fatalf("invalid varint tag in Dnstap envelope")
		}
		data = data[n:]
		field, wireType := tag>>3, tag&7
		switch wireType {
		case 0:
			v, m := binary.Uvarint(data)
			if m <= 0 {
				t.Fatalf("invalid varint value for field %d", field)
			}
			data = data[m:]
			if field == 15 {
				out.Type = v
			}
		case 2:
			l, m := binary.Uvarint(data)
			if m <= 0 || l > uint64(len(data[m:])) {
				t.Fatalf("invalid length-delimited field %d", field)
			}
			n := int(l) //nolint:gosec // G115: bounded by len(data[m:])
			val := data[m : m+n]
			data = data[m+n:]
			switch field {
			case 1:
				out.Identity = string(val)
			case 2:
				out.Version = string(val)
			case 14:
				out.Msg = decodeProtoDNSTAPMsg(t, val)
			}
		default:
			t.Fatalf("unexpected wire type %d for Dnstap field %d", wireType, field)
		}
	}
	return out
}

func decodeProtoDNSTAPMsg(t *testing.T, data []byte) decodedDNSTAPMsg {
	t.Helper()
	var out decodedDNSTAPMsg
	for len(data) > 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 {
			t.Fatalf("invalid varint tag in Message")
		}
		data = data[n:]
		field, wireType := tag>>3, tag&7
		switch wireType {
		case 0:
			v, m := binary.Uvarint(data)
			if m <= 0 {
				t.Fatalf("invalid varint for Message field %d", field)
			}
			data = data[m:]
			switch field {
			case 1:
				out.Type = v
			case 2:
				out.SocketFamily = v
			case 3:
				out.SocketProtocol = v
			case 6:
				out.QueryPort = v
			case 8:
				out.QueryTimeSec = v
			case 12:
				out.ResponseTimeSec = v
			}
		case 2:
			l, m := binary.Uvarint(data)
			if m <= 0 || l > uint64(len(data[m:])) {
				t.Fatalf("invalid bytes for Message field %d", field)
			}
			n := int(l) //nolint:gosec // G115: bounded by len(data[m:])
			val := append([]byte(nil), data[m:m+n]...)
			data = data[m+n:]
			switch field {
			case 4:
				out.QueryAddress = val
			case 10:
				out.QueryMessage = val
			case 11:
				out.QueryZone = val
			case 14:
				out.ResponseMessage = val
			}
		case 5:
			if len(data) < 4 {
				t.Fatalf("truncated fixed32 for Message field %d", field)
			}
			v := binary.LittleEndian.Uint32(data[:4])
			data = data[4:]
			switch field {
			case 9:
				out.QueryTimeNsec = v
			case 13:
				out.ResponseNsec = v
			}
		default:
			t.Fatalf("unexpected wire type %d for Message field %d", wireType, field)
		}
	}
	return out
}

// testFstrmCollector accepts fstrm bidirectional connections and collects all data frames.
type testFstrmCollector struct {
	ln     net.Listener
	mu     sync.Mutex
	frames [][]byte
	stops  int
	wg     sync.WaitGroup
}

func startFstrmCollector(t *testing.T, ln net.Listener) *testFstrmCollector {
	t.Helper()
	c := &testFstrmCollector{ln: ln}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c.wg.Add(1)
			go func(conn net.Conn) {
				defer c.wg.Done()
				defer func() { _ = conn.Close() }()
				c.serveConn(conn)
			}(conn)
		}
	}()
	return c
}

func (c *testFstrmCollector) serveConn(conn net.Conn) {
	// Bidirectional handshake: READY -> ACCEPT -> START
	ctrl, ct, err := readFstrmControlFrame(conn)
	if err != nil || ctrl != fstrmControlReady {
		return
	}
	accept := appendFstrmControlFrame(nil, fstrmControlAccept, ct)
	if _, err := conn.Write(accept); err != nil {
		return
	}
	ctrl, _, err = readFstrmControlFrame(conn)
	if err != nil || ctrl != fstrmControlStart {
		return
	}
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		frameLen := binary.BigEndian.Uint32(hdr[:])
		if frameLen == 0 {
			// Control frame
			var lenBuf [4]byte
			if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
				return
			}
			bodyLen := binary.BigEndian.Uint32(lenBuf[:])
			if bodyLen < 4 || bodyLen > fstrmControlMaxLen {
				return
			}
			body := make([]byte, bodyLen)
			if _, err := io.ReadFull(conn, body); err != nil {
				return
			}
			if binary.BigEndian.Uint32(body[:4]) == fstrmControlStop {
				c.mu.Lock()
				c.stops++
				c.mu.Unlock()
				fin := appendFstrmControlFrame(nil, fstrmControlFinish, "")
				_, _ = conn.Write(fin)
				return
			}
			continue
		}
		payload := make([]byte, frameLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		c.mu.Lock()
		c.frames = append(c.frames, payload)
		c.mu.Unlock()
	}
}

func (c *testFstrmCollector) close() {
	_ = c.ln.Close()
	c.wg.Wait()
}

func (c *testFstrmCollector) snapshot() (frames [][]byte, stops int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.frames))
	copy(out, c.frames)
	return out, c.stops
}

func generateTestMTLS(t *testing.T) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-dnstap-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	makeLeaf := func(cn string, isServer bool) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			tmpl.DNSNames = []string{"localhost"}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}

	serverTLS = &tls.Config{
		Certificates: []tls.Certificate{makeLeaf("collector", true)},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	clientTLS = &tls.Config{
		Certificates: []tls.Certificate{makeLeaf("udns-client", false)},
		RootCAs:      pool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS12,
	}
	return serverTLS, clientTLS
}

func TestDNSTAPValidation(t *testing.T) {
	if _, err := New(Options{Service: []Destination{DestDNSTAP}, DNSTAP: DNSTAPOptions{Address: "tcp://127.0.0.1:6000"}}); err == nil {
		t.Fatal("expected error when dnstap is used for service logs")
	}
	if _, err := New(Options{Debug: []Destination{DestDNSTAP}, DNSTAP: DNSTAPOptions{Address: "tcp://127.0.0.1:6000"}}); err == nil {
		t.Fatal("expected error when dnstap is used for debug logs")
	}
	if _, err := New(Options{Query: []Destination{DestDNSTAP}}); err == nil {
		t.Fatal("expected error when dnstap address is empty")
	}
	for _, bad := range []string{"udp://127.0.0.1:6000", "unix://relative.sock", "tcp://127.0.0.1", "tcp://127.0.0.1:0", "http://127.0.0.1:6000"} {
		if _, err := parseDNSTAPAddress(bad); err == nil {
			t.Errorf("parseDNSTAPAddress(%q) succeeded, want error", bad)
		}
	}
	if d, err := ParseDestination("dnstap"); err != nil || d != DestDNSTAP {
		t.Fatalf("ParseDestination(dnstap) = %q, %v", d, err)
	}
}

func TestDNSTAPTransportsAndWireFormat(t *testing.T) {
	srvTLS, cliTLS := generateTestMTLS(t)

	type caseSpec struct {
		name      string
		setup     func(t *testing.T) (addr string, tlsCfg *tls.Config, col *testFstrmCollector)
		client    netip.Addr
		transport string
		wantFam   uint64
		wantProto uint64
	}
	cases := []caseSpec{
		{
			name: "unix-udp-ipv4",
			setup: func(t *testing.T) (string, *tls.Config, *testFstrmCollector) {
				dir, err := os.MkdirTemp("", "dt")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(dir) })
				sock := filepath.Join(dir, "s.sock")
				var lc net.ListenConfig
				ln, err := lc.Listen(t.Context(), "unix", sock)
				if err != nil {
					t.Fatal(err)
				}
				return "unix://" + sock, nil, startFstrmCollector(t, ln)
			},
			client:    netip.MustParseAddr("192.0.2.42"),
			transport: "udp",
			wantFam:   dnstapFamilyInet,
			wantProto: dnstapProtoUDP,
		},
		{
			name: "tcp-doq-ipv6",
			setup: func(t *testing.T) (string, *tls.Config, *testFstrmCollector) {
				var lc net.ListenConfig
				ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				return "tcp://" + ln.Addr().String(), nil, startFstrmCollector(t, ln)
			},
			client:    netip.MustParseAddr("2001:db8::99"),
			transport: "doq",
			wantFam:   dnstapFamilyInet6,
			wantProto: dnstapProtoDoQ,
		},
		{
			name: "tls-mtls-doh-h3",
			setup: func(t *testing.T) (string, *tls.Config, *testFstrmCollector) {
				ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
				if err != nil {
					t.Fatal(err)
				}
				return "tls://" + ln.Addr().String(), cliTLS, startFstrmCollector(t, ln)
			},
			client:    netip.MustParseAddr("198.51.100.7"),
			transport: "doh-h3",
			wantFam:   dnstapFamilyInet,
			wantProto: dnstapProtoDoH,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, tlsCfg, col := tc.setup(t)
			defer col.close()

			logger, err := New(Options{
				Server:  "ns1.example.net",
				Service: []Destination{DestStdout},
				Query:   []Destination{DestDNSTAP},
				Stdout:  io.Discard,
				DNSTAP: DNSTAPOptions{
					Address:   addr,
					Identity:  "udns-edge-1",
					Version:   "udns-server 0.13.0",
					TLSConfig: tlsCfg,
				},
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if !logger.DNSTAPEnabled() {
				t.Fatal("DNSTAPEnabled() = false, want true")
			}

			qTime := time.Date(2026, 12, 25, 10, 20, 30, 123456789, time.UTC)
			rTime := qTime.Add(450 * time.Microsecond)
			qWire := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
			rWire := []byte{0x12, 0x34, 0x84, 0x00, 0x00, 0x01, 0, 1, 0, 0, 0, 0}

			logger.LogDNSTAP(DNSTAPEvent{
				Client:       tc.client,
				Port:         53123,
				Transport:    tc.transport,
				Zone:         "Example.COM",
				QueryTime:    qTime,
				ResponseTime: rTime,
				QueryWire:    qWire,
				ResponseWire: rWire,
			})

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := logger.Shutdown(ctx); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}

			st := logger.Stats()
			var dnstapStat *DestinationStats
			for i := range st.Destinations {
				if st.Destinations[i].Destination == DestDNSTAP {
					dnstapStat = &st.Destinations[i]
				}
			}
			if dnstapStat == nil || dnstapStat.Written != 1 || dnstapStat.Dropped != 0 || dnstapStat.Failed != 0 {
				t.Fatalf("unexpected DNSTAP stats: %+v", dnstapStat)
			}

			frames, stops := col.snapshot()
			if len(frames) != 2 {
				t.Fatalf("got %d frames, want 2 (AUTH_QUERY + AUTH_RESPONSE)", len(frames))
			}
			if stops != 1 {
				t.Fatalf("got %d CONTROL_STOP frames, want 1", stops)
			}

			wantZoneWire := []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
			qFrame := decodeProtoDNSTAP(t, frames[0])
			if qFrame.Identity != "udns-edge-1" || qFrame.Version != "udns-server 0.13.0" || qFrame.Type != dnstapTypeMessage {
				t.Fatalf("bad AUTH_QUERY envelope: %+v", qFrame)
			}
			if qFrame.Msg.Type != dnstapMsgAuthQuery || qFrame.Msg.SocketFamily != tc.wantFam || qFrame.Msg.SocketProtocol != tc.wantProto {
				t.Fatalf("bad AUTH_QUERY msg header: %+v", qFrame.Msg)
			}
			wantQSec := uint64(qTime.Unix()) //nolint:gosec // G115: year 2026 > 1970
			wantQNsec := uint32(qTime.Nanosecond() & 0x7fff_ffff)
			if qFrame.Msg.QueryPort != 53123 || qFrame.Msg.QueryTimeSec != wantQSec || qFrame.Msg.QueryTimeNsec != wantQNsec {
				t.Fatalf("bad AUTH_QUERY time/port: %+v", qFrame.Msg)
			}
			if !bytes.Equal(qFrame.Msg.QueryMessage, qWire) || !bytes.Equal(qFrame.Msg.QueryZone, wantZoneWire) {
				t.Fatalf("bad AUTH_QUERY wire/zone: wire=%x zone=%x", qFrame.Msg.QueryMessage, qFrame.Msg.QueryZone)
			}

			rFrame := decodeProtoDNSTAP(t, frames[1])
			wantRSec := uint64(rTime.Unix()) //nolint:gosec // G115: year 2026 > 1970
			wantRNsec := uint32(rTime.Nanosecond() & 0x7fff_ffff)
			if rFrame.Msg.Type != dnstapMsgAuthResponse || rFrame.Msg.ResponseTimeSec != wantRSec || rFrame.Msg.ResponseNsec != wantRNsec {
				t.Fatalf("bad AUTH_RESPONSE header/time: %+v", rFrame.Msg)
			}
			if !bytes.Equal(rFrame.Msg.ResponseMessage, rWire) || !bytes.Equal(rFrame.Msg.QueryZone, wantZoneWire) {
				t.Fatalf("bad AUTH_RESPONSE wire/zone: wire=%x zone=%x", rFrame.Msg.ResponseMessage, rFrame.Msg.QueryZone)
			}
		})
	}
}

func TestDNSTAPStalledCollectorNonBlockingAndDrops(t *testing.T) {
	// Listener that accepts the connection but never sends CONTROL_ACCEPT (stalled collector).
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var accepted []net.Conn
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted = append(accepted, c)
			mu.Unlock()
		}
	}()
	defer func() {
		_ = ln.Close()
		wg.Wait()
		mu.Lock()
		for _, c := range accepted {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	logger, err := New(Options{
		Service:        []Destination{DestStdout},
		Query:          []Destination{DestDNSTAP},
		Stdout:         io.Discard,
		OutputCapacity: 4,
		DNSTAP:         DNSTAPOptions{Address: "tcp://" + ln.Addr().String()},
		syslogTimeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Enqueue 50 events while collector is completely stalled; must never block.
	start := time.Now()
	ev := DNSTAPEvent{
		Client:       netip.MustParseAddr("192.0.2.1"),
		Port:         1234,
		Transport:    "udp",
		QueryTime:    time.Now(),
		ResponseTime: time.Now(),
		QueryWire:    []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		ResponseWire: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
	}
	for range 50 {
		logger.LogDNSTAP(ev)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("LogDNSTAP blocked under stalled collector: %v", elapsed)
	}

	// Shutdown with a short deadline must settle cleanly and account for all 50 events.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err = logger.Shutdown(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown err = %v, want DeadlineExceeded", err)
	}
	st := logger.Stats()
	var ds *DestinationStats
	for i := range st.Destinations {
		if st.Destinations[i].Destination == DestDNSTAP {
			ds = &st.Destinations[i]
		}
	}
	if ds == nil {
		t.Fatal("missing dnstap destination stats")
	}
	if ds.Dropped == 0 {
		t.Fatalf("expected dropped DNSTAP events under stalled collector, got %+v", ds)
	}
	if total := ds.Written + ds.Dropped + ds.Failed; total != 50 {
		t.Fatalf("accounting mismatch: written(%d)+dropped(%d)+failed(%d) = %d, want 50",
			ds.Written, ds.Dropped, ds.Failed, total)
	}
}

func TestAudit081DNSTAPShutdownIngressRaceAndSettleAccounting(t *testing.T) {
	// Stalled collector that accepts connection but never reads fstrm handshake so all queued
	// events stay pending when Shutdown settles on a short deadline.
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	defer func() {
		for {
			select {
			case c := <-accepted:
				_ = c.Close()
			default:
				return
			}
		}
	}()

	opts := Options{
		Server:        "ns1",
		Level:         LevelInfo,
		Service:       []Destination{DestStdout},
		Query:         []Destination{DestDNSTAP},
		Stdout:        io.Discard,
		DNSTAP:        DNSTAPOptions{Address: "tcp://" + ln.Addr().String()},
		syslogTimeout: 2 * time.Second,
	}
	logger, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ev := DNSTAPEvent{
		Transport:    "udp",
		Client:       netip.MustParseAddr("192.0.2.10"),
		Port:         53000,
		QueryTime:    time.Now().UTC(),
		ResponseTime: time.Now().UTC(),
		QueryWire:    []byte{0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		ResponseWire: []byte{0, 1, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	}

	const preEvents = 25
	for range preEvents {
		logger.LogDNSTAP(ev)
	}

	// Concurrently fire post-shutdown LogDNSTAP calls while Shutdown closes ingress and settles.
	// Previously post-closed dropped++ corrupted settle()'s (received - counted) calculation
	// and LogDNSTAP could race past l.closed into w.ch after stop/settle.
	const postGoroutines = 8
	const postPerG = 10
	var wg sync.WaitGroup
	startCh := make(chan struct{})
	for range postGoroutines {
		wg.Go(func() {
			<-startCh
			for range postPerG {
				logger.LogDNSTAP(ev)
			}
		})
	}
	close(startCh)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	_ = logger.Shutdown(ctx)
	wg.Wait()

	// Fire additional calls strictly after Shutdown settled.
	const strictPost = 15
	for range strictPost {
		logger.LogDNSTAP(ev)
	}

	st := logger.Stats()
	var ds *DestinationStats
	for i := range st.Destinations {
		if st.Destinations[i].Destination == DestDNSTAP {
			ds = &st.Destinations[i]
		}
	}
	if ds == nil {
		t.Fatal("missing dnstap destination stats")
	}
	wantTotal := uint64(preEvents + postGoroutines*postPerG + strictPost)
	if got := ds.Written + ds.Dropped + ds.Failed; got != wantTotal {
		t.Fatalf("DNSTAP accounting mismatch: written(%d)+dropped(%d)+failed(%d) = %d, want exact %d",
			ds.Written, ds.Dropped, ds.Failed, got, wantTotal)
	}
}

func TestAudit103EncodeDNSZoneWireRFC1035Escapes(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		want   []byte
		wantOK bool
	}{
		{
			name:   "root",
			in:     ".",
			want:   []byte{0},
			wantOK: true,
		},
		{
			name:   "plain uppercase",
			in:     "Example.COM.",
			want:   []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0},
			wantOK: true,
		},
		{
			name:   "escaped dot in label",
			in:     `a\.b.example.`,
			want:   []byte{3, 'a', '.', 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0},
			wantOK: true,
		},
		{
			name:   "escaped decimal space",
			in:     `a\032b.example.`,
			want:   []byte{3, 'a', ' ', 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0},
			wantOK: true,
		},
		{
			name:   "escaped backslash and uppercase",
			in:     `A\\B.Example.`,
			want:   []byte{3, 'a', '\\', 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0},
			wantOK: true,
		},
		{
			name:   "escaped decimal uppercase lowercased",
			in:     `a\065b.example.`,
			want:   []byte{3, 'a', 'a', 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0},
			wantOK: true,
		},
		{
			name:   "escaped trailing dot before root dot",
			in:     `a\..`,
			want:   []byte{2, 'a', '.', 0},
			wantOK: true,
		},
		{
			name:   "escaped binary null and high byte",
			in:     `\000\255.example.`,
			want:   []byte{2, 0x00, 0xff, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0},
			wantOK: true,
		},
		{
			name:   "empty rejected",
			in:     "",
			wantOK: false,
		},
		{
			name:   "empty label rejected",
			in:     "a..example.",
			wantOK: false,
		},
		{
			name:   "decimal out of range rejected",
			in:     `a\256b.example.`,
			wantOK: false,
		},
		{
			name:   "truncated decimal escape rejected",
			in:     `a\03.example.`,
			wantOK: false,
		},
		{
			name:   "dangling backslash rejected",
			in:     `a\`,
			wantOK: false,
		},
		{
			name:   "unescaped space rejected",
			in:     `a b.example.`,
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := encodeDNSZoneWire(tc.in)
			if ok != tc.wantOK {
				t.Fatalf("encodeDNSZoneWire(%q) ok=%v, want %v (got=%x)", tc.in, ok, tc.wantOK, got)
			}
			if ok && !bytes.Equal(got, tc.want) {
				t.Fatalf("encodeDNSZoneWire(%q) = %x, want %x", tc.in, got, tc.want)
			}
		})
	}
}

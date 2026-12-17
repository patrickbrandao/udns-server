package sync

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestTLS13Required(t *testing.T) {
	server := startTestNode(t, nodeConfig{name: "srv", newGroup: true})

	// Attempt connection forcing TLS 1.2 max version: must be refused by TLS handshake.
	dialer := &tls.Dialer{
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // test client dialing ephemeral self-signed sync cert
		},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", server.engine.Addr())
	if err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.2 connection unexpectedly succeeded; TLS 1.3 must be enforced")
	}
}

func TestWrongSecretRejected(t *testing.T) {
	n1 := startTestNode(t, nodeConfig{name: "n1", newGroup: true, secret: testSecretA})
	n1.createZone("secret-check.example.")

	n2 := startTestNode(t, nodeConfig{
		name:   "n2",
		peers:  []string{n1.engine.Addr()},
		secret: testSecretB,
	})

	waitFor(t, 3*time.Second, "auth failure recorded on both nodes", func() bool {
		return n1.engine.Stats().AuthFailures > 0 && n2.engine.Stats().AuthFailures > 0
	})
	if n2.store.FirstCopyDone() {
		t.Fatal("node with wrong secret must never complete first copy")
	}
	if n1.engine.Status().PeersConnected != 0 {
		t.Fatalf("n1 PeersConnected = %d, want 0", n1.engine.Status().PeersConnected)
	}
}

func TestMessageBeforeAuthRejected(t *testing.T) {
	server := startTestNode(t, nodeConfig{name: "srv", newGroup: true})

	conn := dialRawTLS13(t, server.engine.Addr())
	defer func() { _ = conn.Close() }()

	// Read server's auth frame first, then send hello WITHOUT sending auth.
	env, _, err := readFrame(conn)
	if err != nil || env.Type != msgTypeAuth {
		t.Fatalf("expected server auth frame, got (%q, %v)", env.Type, err)
	}
	helloFrame, err := encodeFrame(msgTypeHello, msgHello{
		ProtocolMin: PreviousProtocolVersion,
		ProtocolMax: ProtocolVersion,
		ServerID:    "0123456789abcdef",
		TimeMS:      time.Now().UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAll(conn, helloFrame); err != nil {
		t.Fatal(err)
	}

	reply, _, err := readFrame(conn)
	if err != nil {
		t.Fatalf("expected error frame before close, got err: %v", err)
	}
	if reply.Type != msgTypeError {
		t.Fatalf("got frame type %q, want %q", reply.Type, msgTypeError)
	}
	var em msgError
	if err := json.Unmarshal(reply.Body, &em); err != nil {
		t.Fatal(err)
	}
	if em.Code != errCodeAuthRequired {
		t.Fatalf("error code = %q, want %q", em.Code, errCodeAuthRequired)
	}
	if server.engine.Stats().AuthFailures == 0 {
		t.Fatal("expected AuthFailures > 0")
	}
}

func TestReplayedHMACFromOtherSessionRejected(t *testing.T) {
	server := startTestNode(t, nodeConfig{name: "srv", newGroup: true})

	// Session 1: compute a genuinely valid client auth frame using the real group secret.
	conn1 := dialRawTLS13(t, server.engine.Addr())
	ekm1, err := exportKeyingMaterial(conn1)
	if err != nil {
		t.Fatal(err)
	}
	ring := newSecretRing(testSecretA, nil)
	validAuth1, err := ring.buildAuth(ekm1, roleClient)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn1.Close()

	// Session 2: replay the exact auth MAC from Session 1 onto a fresh TLS 1.3 session.
	conn2 := dialRawTLS13(t, server.engine.Addr())
	defer func() { _ = conn2.Close() }()
	ekm2, err := exportKeyingMaterial(conn2)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ekm1, ekm2) {
		t.Fatal("two TLS 1.3 sessions produced identical ExportKeyingMaterial")
	}

	// Drain server's auth frame.
	if _, _, err := readFrame(conn2); err != nil {
		t.Fatal(err)
	}
	replayFrame, err := encodeFrame(msgTypeAuth, validAuth1)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAll(conn2, replayFrame); err != nil {
		t.Fatal(err)
	}

	reply, _, err := readFrame(conn2)
	if err != nil {
		t.Fatalf("expected error frame, got %v", err)
	}
	var em msgError
	_ = json.Unmarshal(reply.Body, &em)
	if reply.Type != msgTypeError || em.Code != errCodeAuthFailed {
		t.Fatalf("replayed HMAC got (%q, %q), want (error, auth_failed)", reply.Type, em.Code)
	}
}

func TestRoleReflectionRejected(t *testing.T) {
	server := startTestNode(t, nodeConfig{name: "srv", newGroup: true})

	conn := dialRawTLS13(t, server.engine.Addr())
	defer func() { _ = conn.Close() }()

	// Read server's own valid auth frame (computed with role="server") and reflect it back as client!
	env, _, err := readFrame(conn)
	if err != nil || env.Type != msgTypeAuth {
		t.Fatalf("expected auth frame, got (%q, %v)", env.Type, err)
	}
	reflected, err := encodeFrame(msgTypeAuth, env.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAll(conn, reflected); err != nil {
		t.Fatal(err)
	}

	reply, _, err := readFrame(conn)
	if err != nil {
		t.Fatalf("expected error frame, got %v", err)
	}
	var em msgError
	_ = json.Unmarshal(reply.Body, &em)
	if reply.Type != msgTypeError || em.Code != errCodeAuthFailed {
		t.Fatalf("reflected server MAC got (%q, %q), want (error, auth_failed)", reply.Type, em.Code)
	}
}

func TestMITMWithOwnCertRejected(t *testing.T) {
	target := startTestNode(t, nodeConfig{name: "target", newGroup: true})
	target.createZone("mitm-protected.example.")

	// Start a TLS 1.3 MITM proxy with its own self-signed certificate that terminates client TLS
	// and opens a separate TLS 1.3 connection to target, forwarding every byte in both directions.
	mitmCert, err := generateEphemeralCert(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	mitmLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mitmLn.Close() }()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			rawClient, err := mitmLn.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(rc net.Conn) {
				defer wg.Done()
				defer func() { _ = rc.Close() }()
				clientSide := tls.Server(rc, serverTLSConfig(mitmCert))
				if err := clientSide.HandshakeContext(t.Context()); err != nil {
					return
				}
				dialer := &tls.Dialer{Config: clientTLSConfig(mitmCert)}
				serverSide, err := dialer.DialContext(t.Context(), "tcp", target.engine.Addr())
				if err != nil {
					return
				}
				defer func() { _ = serverSide.Close() }()
				done := make(chan struct{}, 2)
				copyDir := func(dst, src net.Conn) {
					buf := make([]byte, 4096)
					for {
						n, rerr := src.Read(buf)
						if n > 0 {
							if _, werr := dst.Write(buf[:n]); werr != nil {
								break
							}
						}
						if rerr != nil {
							break
						}
					}
					done <- struct{}{}
				}
				go copyDir(serverSide, clientSide)
				go copyDir(clientSide, serverSide)
				<-done
			}(rawClient)
		}
	}()

	victim := startTestNode(t, nodeConfig{
		name:   "victim",
		peers:  []string{mitmLn.Addr().String()},
		secret: testSecretA,
	})

	// Both target and victim have the SAME valid group secret, yet MITM forwarding fails
	// because client<->MITM and MITM<->target have different TLS 1.3 exported keying material!
	waitFor(t, 3*time.Second, "both sides reject MITM", func() bool {
		return target.engine.Stats().AuthFailures > 0 && victim.engine.Stats().AuthFailures > 0
	})
	if victim.store.FirstCopyDone() {
		t.Fatal("victim completed first copy through MITM!")
	}
	_ = mitmLn.Close()
	victim.stop()
	target.stop()
	wg.Wait()
}

func TestSecretRotationThreeNodes(t *testing.T) {
	// Start 3 nodes with testSecretA (specs/008:44-50, 153).
	n1 := startTestNode(t, nodeConfig{name: "n1", newGroup: true, secret: testSecretA})
	n2 := startTestNode(t, nodeConfig{name: "n2", peers: []string{n1.engine.Addr()}, secret: testSecretA})
	n3 := startTestNode(t, nodeConfig{name: "n3", peers: []string{n1.engine.Addr()}, secret: testSecretA})
	waitAllSynchronized(t, 5*time.Second, n1, n2, n3)
	n1.createZone("rotate.example.")

	// Track maximum disconnect gap across all 3 nodes during the entire rolling rotation.
	stopMonitor := make(chan struct{})
	var monitorWG sync.WaitGroup
	var maxGapMu sync.Mutex
	var maxGap time.Duration
	monitorWG.Add(1)
	go func() {
		defer monitorWG.Done()
		var disconnectedAt [3]time.Time
		nodes := []*testNode{n1, n2, n3}
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stopMonitor:
				return
			case <-tick.C:
				now := time.Now()
				for i, n := range nodes {
					st := n.engine.Status()
					if st.PeersConnected < 2 {
						if disconnectedAt[i].IsZero() {
							disconnectedAt[i] = now
						} else if gap := now.Sub(disconnectedAt[i]); gap > maxGap {
							maxGapMu.Lock()
							if gap > maxGap {
								maxGap = gap
							}
							maxGapMu.Unlock()
						}
					} else {
						disconnectedAt[i] = time.Time{}
					}
				}
			}
		}
	}()

	// Phase 1: rolling add of NEW secret while keeping OLD as previous.
	if err := n1.engine.SetSecrets(testSecretB, testSecretA); err != nil {
		t.Fatal(err)
	}
	n1.putA("rotate.example.", "step1.rotate.example.", "192.0.2.1")
	waitAllSynchronized(t, 5*time.Second, n1, n2, n3)

	if err := n2.engine.SetSecrets(testSecretB, testSecretA); err != nil {
		t.Fatal(err)
	}
	n2.putA("rotate.example.", "step2.rotate.example.", "192.0.2.2")
	waitAllSynchronized(t, 5*time.Second, n1, n2, n3)

	if err := n3.engine.SetSecrets(testSecretB, testSecretA); err != nil {
		t.Fatal(err)
	}
	n3.putA("rotate.example.", "step3.rotate.example.", "192.0.2.3")
	waitAllSynchronized(t, 5*time.Second, n1, n2, n3)

	// Phase 2: rolling removal of OLD secret (forces seamless re-auth onto NEW).
	if err := n1.engine.SetSecrets(testSecretB, nil); err != nil {
		t.Fatal(err)
	}
	n1.putA("rotate.example.", "step4.rotate.example.", "192.0.2.4")
	waitAllSynchronized(t, 5*time.Second, n1, n2, n3)

	if err := n2.engine.SetSecrets(testSecretB, nil); err != nil {
		t.Fatal(err)
	}
	n2.putA("rotate.example.", "step5.rotate.example.", "192.0.2.5")
	waitAllSynchronized(t, 5*time.Second, n1, n2, n3)

	if err := n3.engine.SetSecrets(testSecretB, nil); err != nil {
		t.Fatal(err)
	}
	n3.putA("rotate.example.", "step6.rotate.example.", "192.0.2.6")
	waitAllSynchronized(t, 5*time.Second, n1, n2, n3)

	close(stopMonitor)
	monitorWG.Wait()

	maxGapMu.Lock()
	gap := maxGap
	maxGapMu.Unlock()
	if gap >= 5*time.Second {
		t.Fatalf("disconnect gap during secret rotation = %s, want < 5s (specs/008:153)", gap)
	}

	// Verify all 6 edits exist on all 3 nodes.
	for _, n := range []*testNode{n1, n2, n3} {
		for _, host := range []string{"step1", "step2", "step3", "step4", "step5", "step6"} {
			if _, ok := n.hasRRset("rotate.example.", host+".rotate.example.", dns.TypeA); !ok {
				t.Errorf("%s missing %s.rotate.example.", n.name, host)
			}
		}
	}

	// Phase 3: a rogue server still holding OLD secret is refused now that OLD is cleared.
	rogue := startTestNode(t, nodeConfig{name: "rogue", peers: []string{n1.engine.Addr()}, secret: testSecretA})
	waitFor(t, 3*time.Second, "rogue with retired secret rejected", func() bool {
		return rogue.engine.Stats().AuthFailures > 0
	})
	if rogue.store.FirstCopyDone() {
		t.Fatal("rogue node with retired secret must not join")
	}
}

func TestSetSecretsRejectsEmptyAndDisconnectsActiveRevokedConn(t *testing.T) {
	srv := startTestNode(t, nodeConfig{name: "srv", newGroup: true, secret: testSecretA})

	// Empty current secret must be rejected without modifying the active secret.
	if err := srv.engine.SetSecrets(nil, testSecretA); !errors.Is(err, errNoSecret) {
		t.Fatalf("SetSecrets(nil, prev) = %v, want errNoSecret", err)
	}
	if err := srv.engine.SetSecrets([]byte{}, nil); !errors.Is(err, errNoSecret) {
		t.Fatalf("SetSecrets([], nil) = %v, want errNoSecret", err)
	}

	// Open an active connection authenticated with testSecretA.
	conn := handshakeRawClient(t, srv, 0x7771)
	defer func() { _ = conn.Close() }()
	waitFor(t, 2*time.Second, "srv sees active raw peer", func() bool {
		return srv.engine.Status().PeersConnected == 1
	})

	// Adding testSecretB while keeping testSecretA as previous MUST keep the active connection open.
	if err := srv.engine.SetSecrets(testSecretB, testSecretA); err != nil {
		t.Fatal(err)
	}
	pingFrame, _ := encodeFrame(msgTypePing, msgPing{TimeMS: time.Now().UnixMilli()})
	if err := writeAll(conn, pingFrame); err != nil {
		t.Fatalf("write ping while previous secret active: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotReply := false
	for !gotReply {
		env, _, err := readFrame(conn)
		if err != nil {
			t.Fatalf("connection closed prematurely while previous secret still active: %v", err)
		}
		if env.Type == msgTypePing {
			gotReply = true
		}
	}

	// Removing testSecretA MUST immediately disconnect the already-active connection authenticated with it!
	if err := srv.engine.SetSecrets(testSecretB, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "active peer authenticated with revoked secret disconnected", func() bool {
		return srv.engine.Status().PeersConnected == 0
	})
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	for {
		_, _, err := readFrame(conn)
		if err != nil {
			break
		}
	}
}

func TestSecretRingUnit(t *testing.T) {
	ring := newSecretRing(nil, nil)
	ekm := bytes.Repeat([]byte{0xab}, authExportLen)
	if _, err := ring.buildAuth(ekm, roleClient); err == nil {
		t.Fatal("buildAuth without secret should fail")
	}
	if _, err := ring.verifyAuth(ekm, roleClient, msgAuth{MAC: make([]byte, 32)}); err == nil {
		t.Fatal("verifyAuth without secret should fail")
	}

	ring.set(testSecretA, testSecretA) // duplicate previous ignored
	msg, err := ring.buildAuth(ekm, roleClient)
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.MACPrev) != 0 {
		t.Fatal("duplicate previous secret should not produce MACPrev")
	}
	if _, err := ring.verifyAuth(ekm, roleClient, msgAuth{MAC: []byte("short")}); err == nil {
		t.Fatal("short MAC must fail")
	}
	if _, err := ring.verifyAuth(ekm, roleClient, msgAuth{MAC: msg.MAC, MACPrev: []byte("short")}); err == nil {
		t.Fatal("short MACPrev must fail")
	}

	// Cross-rotation match: sender has (B, A), verifier has (A, nil).
	sender := newSecretRing(testSecretB, testSecretA)
	authB, err := sender.buildAuth(ekm, roleClient)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ring.verifyAuth(ekm, roleClient, authB); err != nil {
		t.Fatalf("verifier(A) should accept sender(B,A) via MACPrev: %v", err)
	}
	// And verifier(B,A) accepts sender(A).
	authA, err := ring.buildAuth(ekm, roleServer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sender.verifyAuth(ekm, roleServer, authA); err != nil {
		t.Fatalf("verifier(B,A) should accept sender(A): %v", err)
	}
}

func dialRawTLS13(t *testing.T, addr string) *tls.Conn {
	t.Helper()
	cert, err := generateEphemeralCert(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dialer := &tls.Dialer{Config: clientTLSConfig(cert)}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		_ = conn.Close()
		t.Fatal("expected *tls.Conn")
	}
	return tlsConn
}

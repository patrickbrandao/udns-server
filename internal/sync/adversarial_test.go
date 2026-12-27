package sync

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/store"
)

// authenticatedRawClient dials addr over TLS 1.3 and completes mutual auth using testSecretA,
// returning the authenticated *tls.Conn ready to send arbitrary post-auth messages for adversarial testing.
func authenticatedRawClient(t *testing.T, addr string) *tls.Conn {
	t.Helper()
	conn := dialRawTLS13(t, addr)
	ekm, err := exportKeyingMaterial(conn)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	ring := newSecretRing(testSecretA, nil)
	authMsg, err := ring.buildAuth(ekm, roleClient)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	frame, err := encodeFrame(msgTypeAuth, authMsg)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := writeAll(conn, frame); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	// Read server's auth frame.
	env, _, err := readFrame(conn)
	if err != nil || env.Type != msgTypeAuth {
		_ = conn.Close()
		t.Fatalf("expected server auth, got (%q, %v)", env.Type, err)
	}
	return conn
}

// handshakeRawClient completes auth + hello against server and returns the live *tls.Conn ready
// for post-handshake wire messages (have, batch, snapshot, ping, error, unknown).
func handshakeRawClient(t *testing.T, server *testNode, peerID store.ServerID) *tls.Conn {
	t.Helper()
	conn := authenticatedRawClient(t, server.engine.Addr())
	gid, _ := server.store.GroupID()
	helloFrame, err := encodeFrame(msgTypeHello, msgHello{
		ProtocolMin: PreviousProtocolVersion,
		ProtocolMax: ProtocolVersion,
		GroupID:     gid,
		ServerID:    peerID.String(),
		ServerName:  "raw-peer",
		Software:    "0.0.4-test",
		TimeMS:      time.Now().UnixMilli(),
	})
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := writeAll(conn, helloFrame); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	// Read server's hello.
	env, _, err := readFrame(conn)
	if err != nil || env.Type != msgTypeHello {
		_ = conn.Close()
		t.Fatalf("expected server hello, got (%q, %v)", env.Type, err)
	}
	// Drain server's initial have.
	env, _, err = readFrame(conn)
	if err != nil || env.Type != msgTypeHave {
		_ = conn.Close()
		t.Fatalf("expected server initial have, got (%q, %v)", env.Type, err)
	}
	return conn
}

func expectWireError(t *testing.T, conn *tls.Conn, wantCode string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		env, _, err := readFrame(conn)
		if err != nil {
			t.Fatalf("expected error %q, got read err: %v", wantCode, err)
		}
		if env.Type == msgTypePing || env.Type == msgTypeHave || env.Type == msgTypeHello {
			continue
		}
		if env.Type != msgTypeError {
			t.Fatalf("got message type %q, want %q", env.Type, msgTypeError)
		}
		var em msgError
		if err := json.Unmarshal(env.Body, &em); err != nil {
			t.Fatal(err)
		}
		if em.Code != wantCode {
			t.Fatalf("got error code %q (detail %q), want %q", em.Code, em.Detail, wantCode)
		}
		return
	}
}

func TestHandshakeAdversarialCases(t *testing.T) {
	srv := startTestNode(t, nodeConfig{name: "srv", newGroup: true})
	gid, _ := srv.store.GroupID()

	t.Run("malformed_auth_json", func(t *testing.T) {
		conn := dialRawTLS13(t, srv.engine.Addr())
		defer func() { _ = conn.Close() }()
		_, _, _ = readFrame(conn) // server auth
		frame, _ := encodeFrame(msgTypeAuth, json.RawMessage(`"not-an-object"`))
		_ = writeAll(conn, frame)
		expectWireError(t, conn, errCodeAuthFailed)
	})

	t.Run("non_hello_after_auth", func(t *testing.T) {
		conn := authenticatedRawClient(t, srv.engine.Addr())
		defer func() { _ = conn.Close() }()
		frame, _ := encodeFrame(msgTypePing, msgPing{TimeMS: 1})
		_ = writeAll(conn, frame)
		expectWireError(t, conn, errCodeProtocolError)
	})

	t.Run("malformed_hello_json", func(t *testing.T) {
		conn := authenticatedRawClient(t, srv.engine.Addr())
		defer func() { _ = conn.Close() }()
		frame, _ := encodeFrame(msgTypeHello, json.RawMessage(`123`))
		_ = writeAll(conn, frame)
		expectWireError(t, conn, errCodeInvalidHello)
	})

	t.Run("invalid_server_id_in_hello", func(t *testing.T) {
		conn := authenticatedRawClient(t, srv.engine.Addr())
		defer func() { _ = conn.Close() }()
		frame, _ := encodeFrame(msgTypeHello, msgHello{
			ProtocolMin: 1, ProtocolMax: 2, GroupID: gid, ServerID: "not-hex",
		})
		_ = writeAll(conn, frame)
		expectWireError(t, conn, errCodeInvalidHello)
	})

	t.Run("invalid_group_id_length_in_hello", func(t *testing.T) {
		conn := authenticatedRawClient(t, srv.engine.Addr())
		defer func() { _ = conn.Close() }()
		frame, _ := encodeFrame(msgTypeHello, msgHello{
			ProtocolMin: 1, ProtocolMax: 2, GroupID: []byte{1, 2, 3}, ServerID: "0000000000000001",
		})
		_ = writeAll(conn, frame)
		expectWireError(t, conn, errCodeInvalidHello)
	})

	t.Run("missing_group_id_from_non_waiting_peer", func(t *testing.T) {
		conn := authenticatedRawClient(t, srv.engine.Addr())
		defer func() { _ = conn.Close() }()
		frame, _ := encodeFrame(msgTypeHello, msgHello{
			ProtocolMin: 1, ProtocolMax: 2, GroupID: nil, ServerID: "0000000000000002", Waiting: false,
		})
		_ = writeAll(conn, frame)
		expectWireError(t, conn, errCodeWrongGroup)
	})

	t.Run("two_waiting_nodes_without_group_id", func(t *testing.T) {
		w1 := startTestNode(t, nodeConfig{name: "w1", newGroup: false})
		w2 := startTestNode(t, nodeConfig{name: "w2", newGroup: false, peers: []string{w1.engine.Addr()}})
		time.Sleep(200 * time.Millisecond)
		if w1.store.FirstCopyDone() || w2.store.FirstCopyDone() {
			t.Fatal("two waiting nodes without a group ID must remain waiting")
		}
		if w1.engine.Status().State != StateWaiting || w2.engine.Status().State != StateWaiting {
			t.Fatalf("expected waiting state, got w1=%s w2=%s", w1.engine.Status().State, w2.engine.Status().State)
		}
	})

	t.Run("peer_sends_error_during_hello", func(t *testing.T) {
		// Fake listener that completes TLS+auth and then sends msgTypeError instead of hello.
		codes := []string{
			errCodeIncompatibleVersion,
			errCodeDuplicateIdentity,
			errCodeWrongGroup,
			errCodeServerRemoved,
			errCodeDuplicateConnection,
			errCodeProtocolError,
		}
		for _, code := range codes {
			srv.engine.handleHandshakeError("127.0.0.1:9999", msgError{Code: code, Detail: "test " + code})
		}
		// Also exercise actual over-the-wire error during hello.
		var lc net.ListenConfig
		ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		cert, err := generateEphemeralCert(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = raw.Close() }()
			tc := tls.Server(raw, serverTLSConfig(cert))
			if err := tc.HandshakeContext(context.Background()); err != nil {
				return
			}
			ekm, err := exportKeyingMaterial(tc)
			if err != nil {
				return
			}
			ring := newSecretRing(testSecretA, nil)
			authMsg, _ := ring.buildAuth(ekm, roleServer)
			f, _ := encodeFrame(msgTypeAuth, authMsg)
			_ = writeAll(tc, f)
			_, _, _ = readFrame(tc) // client auth
			_, _, _ = readFrame(tc) // client hello
			sendImmediateError(tc, errCodeIncompatibleVersion, "test wire mismatch")
		}()
		rawClient, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := srv.engine.handshake(t.Context(), rawClient, true, ln.Addr().String()); err == nil {
			t.Fatal("expected handshake failure on peer error")
		}
	})

	t.Run("peer_sends_server_removed_during_hello", func(t *testing.T) {
		var lc net.ListenConfig
		ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		cert, err := generateEphemeralCert(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		var acceptCount atomic.Int32
		go func() {
			for {
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				acceptCount.Add(1)
				go func(c net.Conn) {
					defer func() { _ = c.Close() }()
					tc := tls.Server(c, serverTLSConfig(cert))
					if err := tc.HandshakeContext(context.Background()); err != nil {
						return
					}
					ekm, err := exportKeyingMaterial(tc)
					if err != nil {
						return
					}
					ring := newSecretRing(testSecretA, nil)
					authMsg, _ := ring.buildAuth(ekm, roleServer)
					f, _ := encodeFrame(msgTypeAuth, authMsg)
					_ = writeAll(tc, f)
					_, _, _ = readFrame(tc) // client auth
					_, _, _ = readFrame(tc) // client hello
					sendImmediateError(tc, errCodeServerRemoved, "server removed from group")
				}(raw)
			}
		}()

		rawClient, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = srv.engine.handshake(t.Context(), rawClient, true, ln.Addr().String())
		if !errors.Is(err, errServerRemoved) {
			t.Fatalf("outbound handshake on errCodeServerRemoved = %v, want errors.Is(_, errServerRemoved)", err)
		}

		// Verify runDialLoop stops immediately on errServerRemoved instead of redialing forever.
		acceptCount.Store(0)
		dialCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.engine.runDialLoop(dialCtx, make(chan struct{}), func() (string, bool, bool) {
				return ln.Addr().String(), false, false
			})
		}()
		select {
		case <-done:
		case <-dialCtx.Done():
			t.Fatal("runDialLoop did not stop after peer rejected hello with errCodeServerRemoved")
		}
		if got := acceptCount.Load(); got != 1 {
			t.Fatalf("runDialLoop made %d dial attempts after errCodeServerRemoved, want 1", got)
		}
	})
}

func TestPostHandshakeAdversarialMessages(t *testing.T) {
	srv := startTestNode(t, nodeConfig{name: "srv", newGroup: true})

	cases := []struct {
		name     string
		peerID   store.ServerID
		msgType  string
		body     any
		wantCode string
	}{
		{
			name:     "malformed_have_json",
			peerID:   0x101,
			msgType:  msgTypeHave,
			body:     json.RawMessage(`"bad"`),
			wantCode: errCodeProtocolError,
		},
		{
			name:     "invalid_server_id_in_have",
			peerID:   0x102,
			msgType:  msgTypeHave,
			body:     msgHave{Summary: map[string]uint64{"zzzz": 1}},
			wantCode: errCodeProtocolError,
		},
		{
			name:     "invalid_missing_private_version",
			peerID:   0x103,
			msgType:  msgTypeHave,
			body:     msgHave{Summary: map[string]uint64{}, MissingPrivate: []string{"badver"}},
			wantCode: errCodeProtocolError,
		},
		{
			name:     "malformed_batch_wire",
			peerID:   0x104,
			msgType:  msgTypeBatch,
			body:     json.RawMessage(`{"origin":"invalid"}`),
			wantCode: errCodeProtocolError,
		},
		{
			name:     "malformed_snapshot_wire",
			peerID:   0x105,
			msgType:  msgTypeSnapshot,
			body:     json.RawMessage(`{"clock":"invalid"}`),
			wantCode: errCodeProtocolError,
		},
		{
			name:     "snapshot_start_wrong_seq",
			peerID:   0x106,
			msgType:  msgTypeSnapshot,
			body:     json.RawMessage(`{"seq":1,"start":true,"end":true}`),
			wantCode: errCodeProtocolError,
		},
		{
			name:     "snapshot_out_of_order",
			peerID:   0x107,
			msgType:  msgTypeSnapshot,
			body:     json.RawMessage(`{"seq":1,"start":false,"end":true}`),
			wantCode: errCodeProtocolError,
		},
		{
			name:     "malformed_ping_json",
			peerID:   0x108,
			msgType:  msgTypePing,
			body:     json.RawMessage(`"bad"`),
			wantCode: errCodeProtocolError,
		},
		{
			name:     "unknown_message_type",
			peerID:   0x109,
			msgType:  "bogus_type",
			body:     json.RawMessage(`{}`),
			wantCode: errCodeProtocolError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := handshakeRawClient(t, srv, tc.peerID)
			defer func() { _ = conn.Close() }()
			frame, err := encodeFrame(tc.msgType, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			if err := writeAll(conn, frame); err != nil {
				t.Fatal(err)
			}
			expectWireError(t, conn, tc.wantCode)
		})
	}

	// Send msgTypeError from a connected peer with various codes to cover handlePeerError.
	t.Run("peer_sends_error_messages", func(t *testing.T) {
		conn := handshakeRawClient(t, srv, 0x10a)
		defer func() { _ = conn.Close() }()
		frame, _ := encodeFrame(msgTypeError, msgError{Code: errCodeIncompatibleVersion, Detail: "mismatch"})
		_ = writeAll(conn, frame)
		waitFor(t, 2*time.Second, "handlePeerError records incompatible_version", func() bool {
			return hasWarningCode(srv.engine.Status().Warnings, WarningIncompatibleVersion)
		})
		srv.engine.handlePeerError(0x10b, msgError{Code: errCodeDuplicateIdentity, Detail: "dup"})
		srv.engine.handlePeerError(0x10b, msgError{Code: errCodeDuplicateConnection, Detail: "tie"})
		srv.engine.handlePeerError(0x10b, msgError{Code: "other_error", Detail: "misc"})
	})

	// Send an invalid snapshot chunk that passes unmarshal but fails ImportSnapshot!
	t.Run("snapshot_import_error_and_duplicate_identity", func(t *testing.T) {
		conn := handshakeRawClient(t, srv, 0x10c)
		defer func() { _ = conn.Close() }()
		// Invalid item key (kind=zone with non-empty Account) passes wire unmarshal but fails ImportSnapshot!
		badChunk := store.SnapshotChunk{
			Seq:   0,
			Start: true,
			End:   true,
			Items: []store.SnapshotItem{{
				Key:     store.Key{Kind: store.KindZone, Zone: mustName(t, "bad.example."), Account: "nope"},
				Version: store.Version{Time: 1000, Server: 1},
			}},
		}
		raw, err := store.MarshalWireSnapshot(badChunk)
		if err != nil {
			t.Fatal(err)
		}
		frame, _ := encodeFrame(msgTypeSnapshot, raw)
		_ = writeAll(conn, frame)
		expectWireError(t, conn, errCodeProtocolError)

		// Snapshot carrying a conflicting batch with srv's own ServerID triggers duplicate_identity!
		srv.createZone("snapdup.example.")
		srvBatches, err := srv.store.Batches(t.Context(), srv.store.ServerID(), 0, 10)
		if err != nil || len(srvBatches) == 0 {
			t.Fatal(err)
		}
		conflictBatch := srvBatches[0]
		conflictBatch.Version.Time += 9999 // same (Origin=self, Seq=1) with DIFFERENT Version -> ErrDuplicateServerID!
		dupChunk := store.SnapshotChunk{
			Seq:     0,
			Start:   true,
			End:     true,
			Clock:   conflictBatch.Version,
			Batches: []store.Batch{conflictBatch},
		}
		rawDup, err := store.MarshalWireSnapshot(dupChunk)
		if err != nil {
			t.Fatal(err)
		}
		conn2 := handshakeRawClient(t, srv, 0x10d)
		defer func() { _ = conn2.Close() }()
		frame2, _ := encodeFrame(msgTypeSnapshot, rawDup)
		_ = writeAll(conn2, frame2)
		expectWireError(t, conn2, errCodeDuplicateIdentity)
	})
}

func TestEdgePathsAndCoverage(t *testing.T) {
	// 1. Start on upgraded store (FirstCopyDone=true without GroupID) draws a GroupID automatically.
	dir := t.TempDir()
	s, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkFirstCopyDone(t.Context()); err != nil {
		t.Fatal(err)
	}
	eng, err := New(Options{
		Store:        s,
		ServerName:   "upgraded",
		Listen:       "127.0.0.1:0",
		GroupSecret:  testSecretA,
		PingInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if gid, ok := s.GroupID(); !ok || len(gid) != store.GroupIDSize {
		t.Fatalf("upgraded store GroupID = (%x, %v), want 16 bytes", gid, ok)
	}
	// Dialing our own address via a non-matching alias string (e.g. "localhost:<port>" vs "127.0.0.1:<port>")
	// exercises self-connection detection & markSelfAddr!
	_, port, _ := net.SplitHostPort(eng.Addr())
	rawSelf, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.handshake(t.Context(), rawSelf, true, "alias-self:"+port); !errors.Is(err, errSelfConnection) {
		t.Fatalf("self dial err = %v, want errSelfConnection", err)
	}
	_ = eng.Stop(t.Context())
	_ = s.Close()

	// 2. Start failure paths: bad listen address + closed store (covers abortStart).
	s2, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	engBadListen, err := New(Options{Store: s2, GroupSecret: testSecretA, NewGroup: true, Listen: "127.0.0.1:-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := engBadListen.Start(t.Context()); err == nil {
		t.Fatal("Start with invalid listen port should fail")
	}
	_ = s2.Close()

	engClosed, err := New(Options{Store: s2, GroupSecret: testSecretA, Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := engClosed.Start(t.Context()); err == nil {
		t.Fatal("Start with closed store should fail")
	}

	// 3. Test observeApplyResult logging paths, handleApplyError (ErrSequence + generic),
	//    and enqueueSnapshot timeout/slow-drop + drain paths.
	n := startTestNode(t, nodeConfig{name: "edge", newGroup: true, pingInterval: 30 * time.Millisecond, readTimeout: 90 * time.Millisecond, outboundQueue: 2})
	n.engine.observeApplyResult(0x42, store.Batch{BatchInfo: store.BatchInfo{Origin: 0x42, Seq: 1}}, store.Result{
		Ahead:     15 * time.Second,
		Rejected:  []store.ItemError{{Index: 0, Err: errors.New("rejected")}},
		Warnings:  []store.ZoneProblem{{Zone: store.ZoneKey(mustName(t, "e.example."))}},
		Undone:    []store.Undone{{Key: store.ZoneKey(mustName(t, "e.example."))}},
		Crowded:   []store.Key{store.ZoneKey(mustName(t, "e.example."))},
		NotSigned: []store.NotSigned{{Zone: store.ZoneKey(mustName(t, "e.example.")), Err: store.ErrNotSigned}},
	})
	n.engine.logDebug("debug coverage check")

	p1, p2 := net.Pipe()
	defer func() { _ = p2.Close() }()
	pc := newPeerConn(n.engine, p1, tls.Client(p1, clientTLSConfig(n.engine.cert)), true, "", 0x555, ProtocolVersion, secretDigest{}, false)
	pc.handleApplyError(store.Batch{BatchInfo: store.BatchInfo{Origin: 0x555, Seq: 2}}, store.ErrSequence)
	if n.engine.Stats().InvalidBatches == 0 || n.engine.Stats().DuplicateIdentities == 0 {
		t.Fatalf("expected ErrSequence to increment InvalidBatches and DuplicateIdentities: %+v", n.engine.Stats())
	}

	// Fill pc.out and verify enqueueSnapshot drops slow peer after ReadTimeout (90ms).
	frame, _ := encodeFrame(msgTypePing, msgPing{TimeMS: 1})
	pc.out <- outFrame{data: frame}
	pc.out <- outFrame{data: frame}
	if pc.enqueueSnapshot(frame) {
		t.Fatal("enqueueSnapshot on permanently full queue should return false and drop slow peer")
	}
	if n.engine.Stats().SlowPeerDrops == 0 {
		t.Fatal("expected SlowPeerDrops > 0 from enqueueSnapshot timeout")
	}
	pc.close()

	// Transient apply errors (e.g. ErrFull) must close the connection so reconnect retries cleanly (V41b).
	p3, p4 := net.Pipe()
	defer func() { _ = p4.Close() }()
	pcTransient := newPeerConn(n.engine, p3, tls.Client(p3, clientTLSConfig(n.engine.cert)), true, "", 0x556, ProtocolVersion, secretDigest{}, false)
	pcTransient.handleApplyError(store.Batch{BatchInfo: store.BatchInfo{Origin: 0x556, Seq: 3}}, store.ErrFull)
	if pcTransient.ctx.Err() == nil {
		t.Fatal("expected handleApplyError(ErrFull) to close connection for retry")
	}

	// 4. Test compareServedKey & Served edge cases (waiting store, non-standalone with 0 connected peers, missing key).
	if compareServedKey(servedKey{Zone: "a.", Key: "k1"}, servedKey{Zone: "b.", Key: "k1"}) >= 0 {
		t.Fatal("compareServedKey ordering wrong")
	}
	if compareServedKey(servedKey{Zone: "a.", View: "v1", Key: "k1"}, servedKey{Zone: "a.", View: "v2", Key: "k1"}) >= 0 {
		t.Fatal("compareServedKey view ordering wrong")
	}
	if compareServedKey(servedKey{Zone: "a.", Key: "k1"}, servedKey{Zone: "a.", Key: "k2"}) >= 0 {
		t.Fatal("compareServedKey key ordering wrong")
	}

	waitingNode := startTestNode(t, nodeConfig{name: "wait", peers: []string{"127.0.0.1:1"}})
	if waitingNode.engine.Received(time.Hour) {
		t.Fatal("waiting node Received must be false")
	}
	if waitingNode.engine.Served(store.ZoneKey(mustName(t, "a.example.")), "k1") != 0 {
		t.Fatal("waiting node Served must be 0")
	}

	// Non-standalone with FirstCopyDone=true and unresolved seed peer -> Received=false, Served=0.
	isoNode := startTestNode(t, nodeConfig{name: "iso", newGroup: true, peers: []string{"127.0.0.1:1"}})
	if isoNode.engine.Received(time.Hour) {
		t.Fatal("isolated node with unresolved seed peer Received must be false")
	}
	if isoNode.engine.Served(store.ZoneKey(mustName(t, "a.example.")), "k1") != 0 {
		t.Fatal("isolated node with unresolved seed peer Served must be 0")
	}

	// Check ensureSelfRegistered updates KindServer when ServerName changes on restart.
	nDir := n.dir
	n.stop()
	nRenamed := startTestNode(t, nodeConfig{name: "edge-renamed", dir: nDir})
	item, err := nRenamed.store.Item(t.Context(), store.Key{Kind: store.KindServer, ID: nRenamed.store.ServerID().String()})
	if err != nil {
		t.Fatal(err)
	}
	var sd ServerData
	if err := json.Unmarshal(item.Value.Data, &sd); err != nil {
		t.Fatal(err)
	}
	if sd.Name != "edge-renamed" {
		t.Fatalf("updated ServerData.Name = %q, want edge-renamed", sd.Name)
	}

	// Verify exportKeyingMaterial rejects non-handshake tls.Conn.
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	if _, err := exportKeyingMaterial(tls.Client(c1, clientTLSConfig(nRenamed.engine.cert))); !errors.Is(err, errNotTLS13) {
		t.Fatalf("exportKeyingMaterial on unhandshaked conn = %v, want errNotTLS13", err)
	}
	// Verify encodeFrame with nil body and []byte body.
	if f, err := encodeFrame(msgTypePing, nil); err != nil || !bytes.Contains(f, []byte(`"ping"`)) {
		t.Fatalf("encodeFrame nil body = (%q, %v)", f, err)
	}
	if f, err := encodeFrame(msgTypePing, []byte(`{"time_ms":1}`)); err != nil || !bytes.Contains(f, []byte(`"time_ms":1`)) {
		t.Fatalf("encodeFrame []byte body = (%q, %v)", f, err)
	}
}

func TestPushNeededPrematureAndMarshalErrorClosesConn(t *testing.T) {
	srv := startTestNode(t, nodeConfig{name: "srv", newGroup: true})
	srv.createZone("push.example.")
	srv.putA("push.example.", "a.push.example.", "192.0.2.1")

	_, curHash, _, _ := srv.engine.secrets.snapshot()

	// 1. Before initial have arrives (hasPeerHave == false), pushNeeded MUST NOT push batches or snapshot.
	p1, p2 := net.Pipe()
	defer func() { _ = p1.Close(); _ = p2.Close() }()
	pc := newPeerConn(srv.engine, p1, tls.Server(p1, serverTLSConfig(srv.engine.cert)), false, "", 0xabc1, ProtocolVersion, curHash, true)
	defer pc.close()

	if !pc.pushNeeded() {
		t.Fatal("pushNeeded before initial have should return true (wait)")
	}
	if len(pc.out) != 0 {
		t.Fatalf("pushNeeded pushed %d frames before initial have", len(pc.out))
	}
	pc.mu.Lock()
	snapSent := pc.snapshotSent
	pc.mu.Unlock()
	if snapSent {
		t.Fatal("pushNeeded triggered sendSnapshot before initial have")
	}

	// Non-waiting peer without initial have also must not receive batches prematurely.
	pc.mu.Lock()
	pc.peerWaiting = false
	pc.mu.Unlock()
	if !pc.pushNeeded() {
		t.Fatal("pushNeeded before initial have (non-waiting) should return true")
	}
	if len(pc.out) != 0 {
		t.Fatalf("pushNeeded pushed %d batch frames before initial have", len(pc.out))
	}

	// 2. Once initial have arrives, a MarshalWireBatch error MUST close the connection and return false
	//    (never spin in an infinite loop without advancing after!).
	srv.engine.marshalBatchFn = func(store.Batch) ([]byte, error) {
		return nil, errors.New("injected marshal error")
	}
	if !pc.handleHave(msgHave{Summary: map[string]uint64{}}) {
		t.Fatal("handleHave failed")
	}
	if pc.pushNeeded() {
		t.Fatal("pushNeeded on MarshalWireBatch error must return false")
	}
	if pc.ctx.Err() == nil {
		t.Fatal("pushNeeded on MarshalWireBatch error must close connection")
	}

	// 3. Same for encodeFrame error in pushNeeded.
	srv.engine.marshalBatchFn = nil
	srv.engine.encodeFrameFn = func(string, any) ([]byte, error) {
		return nil, errors.New("injected encode error")
	}
	p3, p4 := net.Pipe()
	defer func() { _ = p3.Close(); _ = p4.Close() }()
	pc2 := newPeerConn(srv.engine, p3, tls.Server(p3, serverTLSConfig(srv.engine.cert)), false, "", 0xabc2, ProtocolVersion, curHash, false)
	defer pc2.close()
	if !pc2.handleHave(msgHave{Summary: map[string]uint64{}}) {
		t.Fatal("handleHave failed")
	}
	if pc2.pushNeeded() {
		t.Fatal("pushNeeded on encodeFrame error must return false")
	}
	if pc2.ctx.Err() == nil {
		t.Fatal("pushNeeded on encodeFrame error must close connection")
	}
	srv.engine.encodeFrameFn = nil
}

func TestSendSnapshotErrorClosesConnection(t *testing.T) {
	srv := startTestNode(t, nodeConfig{name: "srv", newGroup: true})
	srv.createZone("snaperr.example.")
	_, curHash, _, _ := srv.engine.secrets.snapshot()

	// 1. MarshalWireSnapshot error must close connection and return false (no zombie connection).
	srv.engine.marshalSnapshotFn = func(store.SnapshotChunk) ([]byte, error) {
		return nil, errors.New("injected snapshot marshal error")
	}
	p1, p2 := net.Pipe()
	defer func() { _ = p1.Close(); _ = p2.Close() }()
	pc := newPeerConn(srv.engine, p1, tls.Server(p1, serverTLSConfig(srv.engine.cert)), false, "", 0xabd1, ProtocolVersion, curHash, true)
	defer pc.close()

	if pc.sendSnapshot() {
		t.Fatal("sendSnapshot on marshal error must return false")
	}
	if pc.ctx.Err() == nil {
		t.Fatal("sendSnapshot on marshal error must close connection")
	}

	// 2. encodeFrame error must also close connection and return false.
	srv.engine.marshalSnapshotFn = nil
	srv.engine.encodeFrameFn = func(string, any) ([]byte, error) {
		return nil, errors.New("injected snapshot encode error")
	}
	p3, p4 := net.Pipe()
	defer func() { _ = p3.Close(); _ = p4.Close() }()
	pc2 := newPeerConn(srv.engine, p3, tls.Server(p3, serverTLSConfig(srv.engine.cert)), false, "", 0xabd2, ProtocolVersion, curHash, true)
	defer pc2.close()

	if pc2.sendSnapshot() {
		t.Fatal("sendSnapshot on encodeFrame error must return false")
	}
	if pc2.ctx.Err() == nil {
		t.Fatal("sendSnapshot on encodeFrame error must close connection")
	}
	srv.engine.encodeFrameFn = nil
}

func TestStopFastDuringStalledHandshakes(t *testing.T) {
	// Configure a long HandshakeTimeout (10s) and verify Engine.Stop unblocks well under 1s
	// even with silent peers stuck in both TLS handshake and post-TLS auth read!
	srv := startTestNode(t, nodeConfig{
		name:             "stop-fast",
		newGroup:         true,
		handshakeTimeout: 10 * time.Second,
	})

	// 1. Silent raw TCP peer stuck in TLS handshake.
	rawSilent, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.engine.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawSilent.Close() }()

	// 2. TLS 1.3 peer stuck waiting after TLS handshake (never sends auth).
	tlsSilent := dialRawTLS13(t, srv.engine.Addr())
	defer func() { _ = tlsSilent.Close() }()
	_, _, _ = readFrame(tlsSilent) // drain server's auth frame so server is blocked in readFrame(auth)

	time.Sleep(50 * time.Millisecond)

	start := time.Now()
	stopCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := srv.engine.Stop(stopCtx); err != nil {
		t.Fatalf("Engine.Stop failed during stalled handshakes: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("Engine.Stop took %s during stalled handshakes, want < 1s", elapsed)
	}
}

func TestPreAuthSlowlorisTimeoutAndConcurrencyCap(t *testing.T) {
	// 1. Slowloris pre-auth HandshakeTimeout closes silent connections promptly.
	srv := startTestNode(t, nodeConfig{
		name:             "slowloris",
		newGroup:         true,
		handshakeTimeout: 150 * time.Millisecond,
	})

	rawSilent, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.engine.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawSilent.Close() }()
	_ = rawSilent.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	var buf [1]byte
	start := time.Now()
	if _, err := rawSilent.Read(buf[:]); err == nil {
		t.Fatal("expected slowloris raw TCP conn to be closed by HandshakeTimeout")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("slowloris raw TCP close took %s, want promptly after 150ms HandshakeTimeout", elapsed)
	}

	// Also verify TLS-completed peer that never sends auth is closed by HandshakeTimeout.
	tlsSilent := dialRawTLS13(t, srv.engine.Addr())
	defer func() { _ = tlsSilent.Close() }()
	_, _, _ = readFrame(tlsSilent) // server's auth frame
	_ = tlsSilent.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, _, err := readFrame(tlsSilent); err == nil {
		t.Fatal("expected slowloris TLS peer to be closed by HandshakeTimeout")
	}

	// 2. Pre-auth concurrency cap rejects excess unauthenticated connections immediately.
	s2, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	eng, err := New(Options{
		Store:            s2,
		ServerName:       "capped",
		Listen:           "127.0.0.1:0",
		NewGroup:         true,
		GroupSecret:      testSecretA,
		HandshakeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng.handshakeGate = newHandshakeGate(2, 2)
	if err := eng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Stop(context.Background()) }()

	// Occupy both pre-auth handshake slots with silent TCP connections.
	c1, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", eng.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1.Close() }()
	c2, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", eng.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()
	waitFor(t, 2*time.Second, "handshake gate full", func() bool {
		total, _ := eng.handshakeGate.counts()
		return total == 2
	})

	// 3rd unauthenticated connection must be rejected immediately by acceptLoop without waiting 5s!
	c3, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", eng.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c3.Close() }()
	_ = c3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := c3.Read(buf[:]); err == nil {
		t.Fatal("expected 3rd connection to be rejected immediately when handshakeGate is full")
	}
}

func TestSnapshotStreamBoundsAndWaitingIgnoresBatch(t *testing.T) {
	srv := startTestNode(t, nodeConfig{name: "bounds", newGroup: true})

	// 1. Unclosed snapshot stream exceeding maxSnapChunks is rejected with protocol_error.
	srv.engine.maxSnapChunks.Store(2)
	conn := handshakeRawClient(t, srv, 0x201)
	defer func() { _ = conn.Close() }()
	for seq := range 3 {
		raw, err := store.MarshalWireSnapshot(store.SnapshotChunk{
			Seq:   seq,
			Start: seq == 0,
			End:   false,
		})
		if err != nil {
			t.Fatal(err)
		}
		frame, _ := encodeFrame(msgTypeSnapshot, raw)
		_ = writeAll(conn, frame)
	}
	expectWireError(t, conn, errCodeProtocolError)
	srv.engine.maxSnapChunks.Store(0)

	// 2. Unclosed snapshot stream exceeding maxSnapBytes is rejected with protocol_error.
	srv.engine.maxSnapBytes.Store(100)
	conn2 := handshakeRawClient(t, srv, 0x202)
	defer func() { _ = conn2.Close() }()
	for seq := range 4 {
		raw, err := store.MarshalWireSnapshot(store.SnapshotChunk{
			Seq:   seq,
			Start: seq == 0,
			End:   false,
		})
		if err != nil {
			t.Fatal(err)
		}
		frame, _ := encodeFrame(msgTypeSnapshot, raw)
		_ = writeAll(conn2, frame)
	}
	expectWireError(t, conn2, errCodeProtocolError)
	srv.engine.maxSnapBytes.Store(0)

	// 3. Waiting node (!FirstCopyDone()) ignores msgTypeBatch without applying it.
	srv.createZone("waitignore.example.")
	batches, err := srv.store.Batches(t.Context(), srv.store.ServerID(), 0, 10)
	if err != nil || len(batches) == 0 {
		t.Fatal(err)
	}
	rawBatch, err := store.MarshalWireBatch(batches[len(batches)-1])
	if err != nil {
		t.Fatal(err)
	}
	waitNode := startTestNode(t, nodeConfig{name: "waiting-node", newGroup: false})
	p1, p2 := net.Pipe()
	defer func() { _ = p1.Close(); _ = p2.Close() }()
	_, wHash, _, _ := waitNode.engine.secrets.snapshot()
	wpc := newPeerConn(waitNode.engine, p1, tls.Server(p1, serverTLSConfig(waitNode.engine.cert)), false, "", srv.store.ServerID(), ProtocolVersion, wHash, false)
	defer wpc.close()

	var snap snapshotRecvState
	defer snap.close()
	if !wpc.handleMessage(&wireEnvelope{Type: msgTypeBatch, Body: rawBatch}, len(rawBatch), &snap) {
		t.Fatal("waiting node handleMessage(msgTypeBatch) should ignore batch and return true")
	}
	if len(wpc.applyCh) != 0 {
		t.Fatalf("waiting node queued %d batches before FirstCopyDone()", len(wpc.applyCh))
	}
	if waitNode.store.FirstCopyDone() {
		t.Fatal("waiting node must still have FirstCopyDone() == false")
	}
}

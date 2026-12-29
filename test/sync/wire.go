package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/store"
	usync "github.com/patrickbrandao/udns-server/internal/sync"
)

const (
	syncExportLabel = "udns-sync-auth-v1"
	syncExportLen   = 32
	wireRoleClient  = "client"
	wireRoleServer  = "server"
)

type wireEnvelope struct {
	Type string          `json:"type"`
	Body json.RawMessage `json:"body,omitempty"`
}

type wireAuth struct {
	MAC     []byte `json:"mac"`
	MACPrev []byte `json:"mac_prev,omitempty"`
}

type wireHello struct {
	ProtocolMin int      `json:"protocol_min"`
	ProtocolMax int      `json:"protocol_max"`
	GroupID     []byte   `json:"group_id,omitempty"`
	ServerID    string   `json:"server_id"`
	InstanceID  []byte   `json:"instance_id,omitempty"`
	ServerName  string   `json:"server_name,omitempty"`
	Addresses   []string `json:"addresses,omitempty"`
	Software    string   `json:"software,omitempty"`
	TimeMS      int64    `json:"time_ms"`
	Waiting     bool     `json:"waiting,omitempty"`
}

type wireHave struct {
	Summary map[string]uint64 `json:"summary"`
	State   string            `json:"state,omitempty"`
	Waiting bool              `json:"waiting,omitempty"`
}

type wireError struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

func computeWireMAC(secret, ekm []byte, role string) []byte {
	m := hmac.New(sha256.New, secret)
	_, _ = m.Write(ekm)
	_, _ = m.Write([]byte{0})
	_, _ = m.Write([]byte(role))
	return m.Sum(nil)
}

func encodeWireFrame(msgType string, body any) ([]byte, error) {
	var raw json.RawMessage
	switch v := body.(type) {
	case nil:
	case json.RawMessage:
		raw = v
	case []byte:
		raw = json.RawMessage(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	payload, err := json.Marshal(wireEnvelope{Type: msgType, Body: raw})
	if err != nil {
		return nil, err
	}
	if len(payload) > store.MaxWireMessageSize {
		return nil, fmt.Errorf("frame too large: %d", len(payload))
	}
	out := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(out[:4], uint32(len(payload))) //nolint:gosec // G115: len(payload) <= 4 MiB
	copy(out[4:], payload)
	return out, nil
}

func readWireFrame(r io.Reader) (wireEnvelope, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return wireEnvelope{}, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > store.MaxWireMessageSize {
		return wireEnvelope{}, fmt.Errorf("invalid wire frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return wireEnvelope{}, err
	}
	if !utf8.Valid(buf) {
		return wireEnvelope{}, errors.New("wire frame is not valid UTF-8")
	}
	var env wireEnvelope
	if err := json.Unmarshal(buf, &env); err != nil {
		return wireEnvelope{}, err
	}
	return env, nil
}

func writeAllBytes(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func generateSelfSignedCert(commonName string, hosts []string) (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der, nil
}

func dialSyncTLS13(ctx context.Context, addr string) (*tls.Conn, []byte, error) {
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	tc := tls.Client(raw, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // G402: D-0012 trust comes from HMAC over EKM
	})
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, nil, err
	}
	state := tc.ConnectionState()
	ekm, err := state.ExportKeyingMaterial(syncExportLabel, nil, syncExportLen)
	if err != nil {
		_ = tc.Close()
		return nil, nil, err
	}
	return tc, ekm, nil
}

// expectWireError reads frames until it receives an error frame (skipping an initial server auth
// frame if present) and verifies that its code matches wantCode.
func expectWireError(r io.Reader, wantCode string) (wireError, error) {
	for range 3 {
		env, err := readWireFrame(r)
		if err != nil {
			return wireError{}, err
		}
		if env.Type == "auth" {
			continue
		}
		if env.Type != "error" {
			return wireError{}, fmt.Errorf("expected error frame, got %q", env.Type)
		}
		var we wireError
		if err := json.Unmarshal(env.Body, &we); err != nil {
			return wireError{}, err
		}
		if wantCode != "" && we.Code != wantCode {
			return we, fmt.Errorf("error code = %q (detail=%q), want %q", we.Code, we.Detail, wantCode)
		}
		return we, nil
	}
	return wireError{}, errors.New("no error frame received after reading 3 frames")
}

// performWireAuth completes mutual D-0012 HMAC authentication on an established TLS 1.3 connection.
func performWireAuth(tc *tls.Conn, ekm, secret []byte) (wireAuth, error) {
	clientAuth := wireAuth{MAC: computeWireMAC(secret, ekm, wireRoleClient)}
	frame, err := encodeWireFrame("auth", clientAuth)
	if err != nil {
		return wireAuth{}, err
	}
	if err := writeAllBytes(tc, frame); err != nil {
		return wireAuth{}, err
	}
	env, err := readWireFrame(tc)
	if err != nil {
		return wireAuth{}, err
	}
	if env.Type == "error" {
		var we wireError
		_ = json.Unmarshal(env.Body, &we)
		return wireAuth{}, fmt.Errorf("server auth error %s: %s", we.Code, we.Detail)
	}
	if env.Type != "auth" {
		return wireAuth{}, fmt.Errorf("expected auth frame, got %q", env.Type)
	}
	var srvAuth wireAuth
	if err := json.Unmarshal(env.Body, &srvAuth); err != nil {
		return wireAuth{}, err
	}
	wantServerMAC := computeWireMAC(secret, ekm, wireRoleServer)
	if !hmac.Equal(srvAuth.MAC, wantServerMAC) {
		return wireAuth{}, errors.New("server auth MAC mismatch")
	}
	return srvAuth, nil
}

// runMITMProof launches an active TLS 1.3 MITM proxy with its own self-signed certificate between
// a legitimate sync client and the real udns-server target. The attacker blindly relays auth frames
// across the two independent TLS 1.3 sessions; both sides must reject with auth_failed.
func runMITMProof(ctx context.Context, targetAddr string, secret []byte) error {
	mitmCert, _, err := generateSelfSignedCert("attacker-mitm", []string{"127.0.0.1", "localhost"})
	if err != nil {
		return fmt.Errorf("generate MITM cert: %w", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen MITM: %w", err)
	}
	defer func() { _ = ln.Close() }()

	type mitmResult struct {
		serverErr wireError
		err       error
	}
	mitmDone := make(chan mitmResult, 1)
	go func() {
		rawClient, err := ln.Accept()
		if err != nil {
			mitmDone <- mitmResult{err: err}
			return
		}
		defer func() { _ = rawClient.Close() }()
		clientTLS := tls.Server(rawClient, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{mitmCert},
		})
		_ = rawClient.SetDeadline(time.Now().Add(5 * time.Second))
		if err := clientTLS.HandshakeContext(ctx); err != nil {
			mitmDone <- mitmResult{err: fmt.Errorf("MITM client TLS handshake: %w", err)}
			return
		}

		// Open a separate TLS 1.3 session to the real server.
		srvTLS, _, err := dialSyncTLS13(ctx, targetAddr)
		if err != nil {
			mitmDone <- mitmResult{err: fmt.Errorf("MITM dial server: %w", err)}
			return
		}
		defer func() { _ = srvTLS.Close() }()

		// Read auth frame from real server and relay verbatim to client;
		// read auth frame from client and relay verbatim to real server.
		srvEnv, err := readWireFrame(srvTLS)
		if err != nil {
			mitmDone <- mitmResult{err: fmt.Errorf("MITM read server auth: %w", err)}
			return
		}
		clientEnv, err := readWireFrame(clientTLS)
		if err != nil {
			mitmDone <- mitmResult{err: fmt.Errorf("MITM read client auth: %w", err)}
			return
		}
		srvFrame, err := encodeWireFrame(srvEnv.Type, srvEnv.Body)
		if err != nil {
			mitmDone <- mitmResult{err: err}
			return
		}
		clientFrame, err := encodeWireFrame(clientEnv.Type, clientEnv.Body)
		if err != nil {
			mitmDone <- mitmResult{err: err}
			return
		}
		_ = writeAllBytes(clientTLS, srvFrame)
		if err := writeAllBytes(srvTLS, clientFrame); err != nil {
			mitmDone <- mitmResult{err: fmt.Errorf("MITM relay to server: %w", err)}
			return
		}

		// Real server must send auth_failed error and close.
		we, err := expectWireError(srvTLS, "auth_failed")
		mitmDone <- mitmResult{serverErr: we, err: err}
	}()

	// Legitimate client connects to MITM address using the real group secret.
	clientCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tc, ekm, err := dialSyncTLS13(clientCtx, ln.Addr().String())
	if err != nil {
		return fmt.Errorf("legitimate client dial MITM: %w", err)
	}
	defer func() { _ = tc.Close() }()

	_, clientAuthErr := performWireAuth(tc, ekm, secret)
	if clientAuthErr == nil {
		return errors.New("D-0012 VIOLATION: legitimate client accepted MITM server auth MAC")
	}

	res := <-mitmDone
	if res.err != nil {
		return fmt.Errorf("D-0012 VIOLATION: real server did not reject MITM with auth_failed: %w", res.err)
	}
	if res.serverErr.Code != "auth_failed" {
		return fmt.Errorf("MITM server error = %q, want auth_failed", res.serverErr.Code)
	}

	// Also prove an active MITM against a real internal/sync.Engine victim client connecting to
	// targetAddr through the attacker's self-signed TLS 1.3 proxy.
	return runRealEngineMITMProof(ctx, targetAddr, secret)
}

// runRealEngineMITMProof launches an active TLS 1.3 MITM proxy with its own self-signed certificate
// between a real internal/sync.Engine victim client and the real udns-server target. The attacker
// relays auth frames verbatim across the two independent TLS 1.3 sessions; both product engines
// must reject with auth_failed, increment auth failures, and establish zero peer sessions.
func runRealEngineMITMProof(ctx context.Context, targetAddr string, secret []byte) error {
	mitmCert, _, err := generateSelfSignedCert("attacker-mitm-engine", []string{"127.0.0.1", "localhost"})
	if err != nil {
		return fmt.Errorf("generate MITM engine cert: %w", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen MITM engine: %w", err)
	}
	defer func() { _ = ln.Close() }()

	mitmCtx, cancelMITM := context.WithTimeout(ctx, 10*time.Second)
	defer cancelMITM()

	type engineMITMResult struct {
		clientErr wireError
		serverErr wireError
		err       error
	}
	mitmDone := make(chan engineMITMResult, 1)
	go func() {
		rawClient, err := ln.Accept()
		if err != nil {
			mitmDone <- engineMITMResult{err: fmt.Errorf("MITM accept victim engine: %w", err)}
			return
		}
		defer func() { _ = rawClient.Close() }()
		clientTLS := tls.Server(rawClient, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{mitmCert},
		})
		_ = rawClient.SetDeadline(time.Now().Add(5 * time.Second))
		if err := clientTLS.HandshakeContext(mitmCtx); err != nil {
			mitmDone <- engineMITMResult{err: fmt.Errorf("MITM victim engine TLS handshake: %w", err)}
			return
		}

		// Open a separate TLS 1.3 session to the real server (distinct EKM).
		srvTLS, _, err := dialSyncTLS13(mitmCtx, targetAddr)
		if err != nil {
			mitmDone <- engineMITMResult{err: fmt.Errorf("MITM dial real server: %w", err)}
			return
		}
		defer func() { _ = srvTLS.Close() }()

		// Both product engines send their auth frame immediately after TLS 1.3 handshake.
		srvEnv, err := readWireFrame(srvTLS)
		if err != nil {
			mitmDone <- engineMITMResult{err: fmt.Errorf("MITM read real server auth: %w", err)}
			return
		}
		if srvEnv.Type != "auth" {
			mitmDone <- engineMITMResult{err: fmt.Errorf("MITM expected auth from server, got %q", srvEnv.Type)}
			return
		}
		clientEnv, err := readWireFrame(clientTLS)
		if err != nil {
			mitmDone <- engineMITMResult{err: fmt.Errorf("MITM read victim engine auth: %w", err)}
			return
		}
		if clientEnv.Type != "auth" {
			mitmDone <- engineMITMResult{err: fmt.Errorf("MITM expected auth from victim engine, got %q", clientEnv.Type)}
			return
		}

		srvFrame, err := encodeWireFrame(srvEnv.Type, srvEnv.Body)
		if err != nil {
			mitmDone <- engineMITMResult{err: err}
			return
		}
		clientFrame, err := encodeWireFrame(clientEnv.Type, clientEnv.Body)
		if err != nil {
			mitmDone <- engineMITMResult{err: err}
			return
		}
		if err := writeAllBytes(clientTLS, srvFrame); err != nil {
			mitmDone <- engineMITMResult{err: fmt.Errorf("MITM relay to victim engine: %w", err)}
			return
		}
		if err := writeAllBytes(srvTLS, clientFrame); err != nil {
			mitmDone <- engineMITMResult{err: fmt.Errorf("MITM relay to real server: %w", err)}
			return
		}

		// Both product engines must independently reject with auth_failed and close.
		cErrFrame, cErr := expectWireError(clientTLS, "auth_failed")
		if cErr != nil {
			mitmDone <- engineMITMResult{clientErr: cErrFrame, err: fmt.Errorf("victim sync.Engine did not reject MITM with auth_failed: %w", cErr)}
			return
		}
		sErrFrame, sErr := expectWireError(srvTLS, "auth_failed")
		if sErr != nil {
			mitmDone <- engineMITMResult{clientErr: cErrFrame, serverErr: sErrFrame, err: fmt.Errorf("real server did not reject MITM with auth_failed: %w", sErr)}
			return
		}
		mitmDone <- engineMITMResult{clientErr: cErrFrame, serverErr: sErrFrame}
	}()

	tmpDir, err := os.MkdirTemp("", "udns-mitm-victim-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	victimStore, err := store.Open(ctx, tmpDir)
	if err != nil {
		return fmt.Errorf("open MITM victim store: %w", err)
	}
	defer func() { _ = victimStore.Close() }()

	victimEngine, err := usync.New(usync.Options{
		Store:            victimStore,
		ServerName:       "mitm-victim.sync.test",
		Software:         "0.0.4-mitm",
		Listen:           "127.0.0.1:0",
		Peers:            []string{ln.Addr().String()},
		GroupSecret:      bytes.Clone(secret),
		HandshakeTimeout: 5 * time.Second,
		ReconnectMin:     5 * time.Second,
		ReconnectMax:     5 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("create MITM victim engine: %w", err)
	}
	if err := victimEngine.Start(ctx); err != nil {
		return fmt.Errorf("start MITM victim engine: %w", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = victimEngine.Stop(shutCtx)
	}()

	var res engineMITMResult
	select {
	case res = <-mitmDone:
	case <-mitmCtx.Done():
		_ = ln.Close()
		<-mitmDone
		return fmt.Errorf("MITM real-engine proof timed out: %w", mitmCtx.Err())
	}
	if res.err != nil {
		return fmt.Errorf("D-0012 VIOLATION (real sync.Engine MITM): %w", res.err)
	}
	if res.clientErr.Code != "auth_failed" {
		return fmt.Errorf("MITM victim engine error = %q, want auth_failed", res.clientErr.Code)
	}
	if res.serverErr.Code != "auth_failed" {
		return fmt.Errorf("MITM server error = %q, want auth_failed", res.serverErr.Code)
	}

	// Confirm victim engine recorded the authentication failure and established zero sessions.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && victimEngine.Stats().AuthFailures == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	stats := victimEngine.Stats()
	status := victimEngine.Status()
	if stats.AuthFailures < 1 {
		return fmt.Errorf("MITM victim engine AuthFailures = %d, want >= 1", stats.AuthFailures)
	}
	if status.PeersConnected != 0 {
		return fmt.Errorf("D-0012 VIOLATION: MITM victim engine PeersConnected = %d, want 0", status.PeersConnected)
	}
	if victimStore.FirstCopyDone() {
		return errors.New("D-0012 VIOLATION: MITM victim engine unexpectedly completed initial copy")
	}
	return nil
}

// connectStalledPeer completes a full valid handshake (TLS 1.3 + auth + hello + have) against
// targetAddr using a fresh temporary ServerID, then stops reading from the TCP socket completely
// so the server's outbound buffer fills and triggers slow-peer drop (specs/008:110-113).
func connectStalledPeer(ctx context.Context, targetAddr string, secret, groupID []byte, serverID string) (*tls.Conn, error) {
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, err
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		// Small receive buffer accelerates TCP backpressure into the server's outbound queue.
		_ = tcp.SetReadBuffer(4096)
	}
	tc := tls.Client(raw, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // G402: D-0012 trust comes from HMAC over EKM
	})
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, err
	}
	state := tc.ConnectionState()
	ekm, err := state.ExportKeyingMaterial(syncExportLabel, nil, syncExportLen)
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	if _, err := performWireAuth(tc, ekm, secret); err != nil {
		_ = tc.Close()
		return nil, err
	}

	inst := make([]byte, 16)
	_, _ = rand.Read(inst)
	hello := wireHello{
		ProtocolMin: usync.PreviousProtocolVersion,
		ProtocolMax: usync.ProtocolVersion,
		GroupID:     bytes.Clone(groupID),
		ServerID:    serverID,
		InstanceID:  inst,
		ServerName:  "stalled-peer.test",
		Software:    "test-stalled",
		TimeMS:      time.Now().UnixMilli(),
		Waiting:     false,
	}
	hf, err := encodeWireFrame("hello", hello)
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	if err := writeAllBytes(tc, hf); err != nil {
		_ = tc.Close()
		return nil, err
	}
	env, err := readWireFrame(tc)
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	if env.Type != "hello" {
		_ = tc.Close()
		return nil, fmt.Errorf("stalled peer expected hello reply, got %q (%s)", env.Type, string(env.Body))
	}
	// Send initial empty have so the server starts pushing all missing batches to us.
	haveFrame, err := encodeWireFrame("have", wireHave{Summary: map[string]uint64{}, State: "delayed"})
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	if err := writeAllBytes(tc, haveFrame); err != nil {
		_ = tc.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	// Intentionally stop reading from tc from here on!
	return tc, nil
}

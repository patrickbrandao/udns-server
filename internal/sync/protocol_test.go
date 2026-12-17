package sync

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestFramingValidation(t *testing.T) {
	// Round-trip valid frame.
	frame, err := encodeFrame(msgTypePing, msgPing{TimeMS: 123456})
	if err != nil {
		t.Fatal(err)
	}
	env, n, err := readFrame(bytes.NewReader(frame))
	if err != nil {
		t.Fatal(err)
	}
	if env.Type != msgTypePing || n != len(frame)-4 {
		t.Fatalf("got (%q, %d), want (%q, %d)", env.Type, n, msgTypePing, len(frame)-4)
	}

	// Zero-length frame refused.
	var zero [4]byte
	if _, _, err := readFrame(bytes.NewReader(zero[:])); !errors.Is(err, errFrameEmpty) {
		t.Fatalf("zero frame err = %v, want errFrameEmpty", err)
	}

	// Oversized frame (> 4 MiB) refused without reading body.
	var tooBig [4]byte
	binary.BigEndian.PutUint32(tooBig[:], store.MaxWireMessageSize+1)
	if _, _, err := readFrame(bytes.NewReader(tooBig[:])); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("oversized frame err = %v, want errFrameTooLarge", err)
	}

	// Encode oversized frame refused.
	huge := bytes.Repeat([]byte("a"), store.MaxWireMessageSize+1)
	if _, err := encodeFrame(msgTypeError, msgError{Code: "x", Detail: string(huge)}); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("encode oversized err = %v, want errFrameTooLarge", err)
	}

	// Envelope headroom and SetEscapeHTML(false): a pre-encoded batch containing '<', '>', '&'
	// must not expand via HTML escaping, must fit right up to MaxWireMessageSize, and fail at +1.
	const batchEnvOverhead = len(`{"type":"batch","body":}`)
	htmlPayload := append([]byte(`"`), bytes.Repeat([]byte("<>&"), (store.MaxWireMessageSize-batchEnvOverhead-2)/3)...)
	for len(htmlPayload)+1+batchEnvOverhead < store.MaxWireMessageSize {
		htmlPayload = append(htmlPayload, 'x')
	}
	htmlPayload = append(htmlPayload, '"')
	exactFrame, err := encodeFrame(msgTypeBatch, htmlPayload)
	if err != nil {
		t.Fatalf("encodeFrame at exact MaxWireMessageSize failed: %v", err)
	}
	if len(exactFrame)-4 != store.MaxWireMessageSize {
		t.Fatalf("exactFrame payload len = %d, want %d", len(exactFrame)-4, store.MaxWireMessageSize)
	}
	if bytes.Contains(exactFrame, []byte(`\u003c`)) {
		t.Fatal("encodeFrame unexpectedly HTML-escaped '<' in pre-encoded JSON body")
	}
	if env, n, err := readFrame(bytes.NewReader(exactFrame)); err != nil || env.Type != msgTypeBatch || n != store.MaxWireMessageSize {
		t.Fatalf("readFrame at exact MaxWireMessageSize = (%q, %d, %v)", env.Type, n, err)
	}
	overOne := append(append([]byte(nil), htmlPayload[:len(htmlPayload)-1]...), 'y', '"')
	if _, err := encodeFrame(msgTypeBatch, overOne); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("encodeFrame at MaxWireMessageSize+1 err = %v, want errFrameTooLarge", err)
	}

	// Invalid UTF-8 refused.
	badUTF8 := make([]byte, 4+3)
	binary.BigEndian.PutUint32(badUTF8[:4], 3)
	copy(badUTF8[4:], []byte{0xff, 0xfe, 0xfd})
	if _, _, err := readFrame(bytes.NewReader(badUTF8)); !errors.Is(err, errFrameNotUTF8) {
		t.Fatalf("invalid UTF-8 err = %v, want errFrameNotUTF8", err)
	}

	// Invalid JSON refused.
	badJSON := make([]byte, 4+5)
	binary.BigEndian.PutUint32(badJSON[:4], 5)
	copy(badJSON[4:], "{bad!")
	if _, _, err := readFrame(bytes.NewReader(badJSON)); err == nil {
		t.Fatal("invalid JSON must fail")
	}

	// Missing type refused.
	noType := make([]byte, 4+2)
	binary.BigEndian.PutUint32(noType[:4], 2)
	copy(noType[4:], "{}")
	if _, _, err := readFrame(bytes.NewReader(noType)); err == nil {
		t.Fatal("missing type must fail")
	}

	// Truncated payload refused.
	trunc := make([]byte, 4+2)
	binary.BigEndian.PutUint32(trunc[:4], 10)
	copy(trunc[4:], "{}")
	if _, _, err := readFrame(bytes.NewReader(trunc)); err == nil {
		t.Fatal("truncated payload must fail")
	}
}

func TestProtocolVersionNegotiation(t *testing.T) {
	// Unit checks on negotiateVersion.
	if v, err := negotiateVersion(1, 2, 1, 2); err != nil || v != 2 {
		t.Fatalf("same range = (%d, %v), want (2, nil)", v, err)
	}
	if v, err := negotiateVersion(1, 2, 1, 1); err != nil || v != 1 {
		t.Fatalf("minor overlap = (%d, %v), want (1, nil)", v, err)
	}
	if _, err := negotiateVersion(1, 2, 3, 4); !errors.Is(err, errWrongVersion) {
		t.Fatalf("disjoint range err = %v, want errWrongVersion", err)
	}
	if _, err := negotiateVersion(1, 2, 0, 1); !errors.Is(err, errWrongVersion) {
		t.Fatalf("zero min err = %v, want errWrongVersion", err)
	}

	// End-to-end: current minor [2, 3] and previous minor [1, 2] sync bidirectionally (specs/008:154).
	cur := startTestNode(t, nodeConfig{
		name:        "cur",
		newGroup:    true,
		protocolMin: 2,
		protocolMax: 3,
	})
	prev := startTestNode(t, nodeConfig{
		name:        "prev",
		peers:       []string{cur.engine.Addr()},
		protocolMin: 1,
		protocolMax: 2,
	})
	waitAllSynchronized(t, 5*time.Second, cur, prev)
	cur.createZone("compat.example.")
	waitAllSynchronized(t, 5*time.Second, cur, prev)
	prev.putA("compat.example.", "from-prev.compat.example.", "192.0.2.11")
	cur.putA("compat.example.", "from-cur.compat.example.", "192.0.2.12")
	waitAllSynchronized(t, 5*time.Second, cur, prev)

	if _, ok := cur.hasRRset("compat.example.", "from-prev.compat.example.", dns.TypeA); !ok {
		t.Fatal("current node did not receive edit from previous-minor node")
	}
	if _, ok := prev.hasRRset("compat.example.", "from-cur.compat.example.", dns.TypeA); !ok {
		t.Fatal("previous-minor node did not receive edit from current node")
	}

	// End-to-end: incompatible protocol versions [1, 2] vs [4, 5] emit incompatible_version on both sides.
	oldNode := startTestNode(t, nodeConfig{
		name:        "old",
		newGroup:    true,
		protocolMin: 1,
		protocolMax: 2,
	})
	futureNode := startTestNode(t, nodeConfig{
		name:        "future",
		peers:       []string{oldNode.engine.Addr()},
		protocolMin: 4,
		protocolMax: 5,
	})
	waitFor(t, 3*time.Second, "both sides record incompatible_version warning", func() bool {
		return hasWarningCode(oldNode.engine.Status().Warnings, WarningIncompatibleVersion) &&
			hasWarningCode(futureNode.engine.Status().Warnings, WarningIncompatibleVersion)
	})
	if oldNode.engine.Status().PeersConnected != 0 || futureNode.engine.Status().PeersConnected != 0 {
		t.Fatal("incompatible nodes must not stay connected")
	}

	// Once futureNode restarts with a compatible protocol version and connects,
	// WarningIncompatibleVersion MUST clear from Status().Warnings on BOTH nodes.
	futureDir := futureNode.dir
	futureNode.stop()
	upgraded := startTestNode(t, nodeConfig{
		name:        "future",
		dir:         futureDir,
		peers:       []string{oldNode.engine.Addr()},
		protocolMin: 1,
		protocolMax: 2,
	})
	waitAllSynchronized(t, 5*time.Second, oldNode, upgraded)
	if hasWarningCode(oldNode.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("oldNode WarningIncompatibleVersion did not clear after compatible reconnect: %+v", oldNode.engine.Status().Warnings)
	}
	if hasWarningCode(upgraded.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("upgraded WarningIncompatibleVersion did not clear after compatible reconnect: %+v", upgraded.engine.Status().Warnings)
	}

	// Seed-alias inbound scenario: when nodeA previously mapped a seed alias (distinct from
	// nodeB's advertised hello.Addresses) to nodeB's ServerID and recorded incompatible_version
	// under that seed alias, a subsequent compatible INBOUND connection from nodeB (pc.dialedAddr=="")
	// MUST still clear the stale seed-alias entry from incompatAddrs and Status().Warnings!
	aliasNodeA := startTestNode(t, nodeConfig{
		name:        "alias-a",
		newGroup:    true,
		protocolMin: 1,
		protocolMax: 2,
	})
	aliasNodeB := startTestNode(t, nodeConfig{
		name:          "alias-b",
		peers:         []string{aliasNodeA.engine.Addr()},
		advertise:     []string{"127.0.0.1:29999"},
		disableListen: true, // forces strictly inbound connection on aliasNodeA (pc.dialedAddr == "")
		noStart:       true,
		protocolMin:   1,
		protocolMax:   2,
	})
	const seedAlias = "198.51.100.77:2054"
	aliasNodeA.engine.mu.Lock()
	aliasNodeA.engine.addrToPeer[seedAlias] = aliasNodeB.store.ServerID()
	aliasNodeA.engine.mu.Unlock()
	aliasNodeA.engine.handleHandshakeError(seedAlias, msgError{
		Code:   errCodeIncompatibleVersion,
		Detail: "incompatible protocol versions via seed alias",
	})
	if !hasWarningCode(aliasNodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatal("expected WarningIncompatibleVersion set for seed alias before inbound reconnect")
	}

	if err := aliasNodeB.engine.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "inbound compatible connection from aliasNodeB clears seed-alias incompatible_version", func() bool {
		return aliasNodeA.engine.Status().PeersConnected == 1 &&
			!hasWarningCode(aliasNodeA.engine.Status().Warnings, WarningIncompatibleVersion)
	})
	aliasNodeA.engine.mu.RLock()
	_, stillIncompat := aliasNodeA.engine.incompatAddrs[seedAlias]
	aliasNodeA.engine.mu.RUnlock()
	if stillIncompat {
		t.Fatalf("seed alias %s remained in incompatAddrs after compatible inbound attach", seedAlias)
	}
}

func TestWrongGroupIDRejected(t *testing.T) {
	// Two separate groups that happen to share the same secret must refuse to sync (specs/008:31).
	g1 := startTestNode(t, nodeConfig{name: "g1", newGroup: true})
	g1.createZone("group1.example.")

	g2 := startTestNode(t, nodeConfig{
		name:     "g2",
		newGroup: true,
		peers:    []string{g1.engine.Addr()},
	})
	g2.createZone("group2.example.")

	// Wait a few reconnect cycles and verify they never connect or mix zones.
	time.Sleep(300 * time.Millisecond)
	if g1.engine.Status().PeersConnected != 0 || g2.engine.Status().PeersConnected != 0 {
		t.Fatalf("different groups connected: g1=%d g2=%d",
			g1.engine.Status().PeersConnected, g2.engine.Status().PeersConnected)
	}
	if _, ok := g1.hasRRset("group2.example.", "group2.example.", dns.TypeSOA); ok {
		t.Fatal("g1 mixed data from g2!")
	}
	if _, ok := g2.hasRRset("group1.example.", "group1.example.", dns.TypeSOA); ok {
		t.Fatal("g2 mixed data from g1!")
	}
}

func TestBackoffDuration(t *testing.T) {
	minD := time.Second
	maxD := 30 * time.Second
	mid := func() float64 { return 0.5 } // jitter factor = 1.0
	want := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
		30 * time.Second,
	}
	for i, w := range want {
		if got := backoffDuration(i, minD, maxD, mid); got != w {
			t.Errorf("attempt %d: got %s, want %s", i, got, w)
		}
	}
	// Verify jitter stays in [0.75*base, min(1.25*base, maxD)].
	low := backoffDuration(2, minD, maxD, func() float64 { return 0.0 })
	high := backoffDuration(2, minD, maxD, func() float64 { return 1.0 })
	if low != 3*time.Second || high != 5*time.Second {
		t.Errorf("jitter bounds for 4s = [%s, %s], want [3s, 5s]", low, high)
	}
	// Also test cryptoRandFloat returns [0, 1).
	for range 32 {
		f := cryptoRandFloat()
		if f < 0 || f >= 1 {
			t.Fatalf("cryptoRandFloat out of [0,1): %v", f)
		}
	}
}

func hasWarningCode(warnings []Warning, code string) bool {
	for _, w := range warnings {
		if w.Code == code {
			return true
		}
	}
	return false
}

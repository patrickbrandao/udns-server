package sync

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/store"
)

func assertAllZero(t *testing.T, label string, b []byte) {
	t.Helper()
	for i, v := range b {
		if v != 0 {
			t.Fatalf("%s: byte %d = %#x, want 0", label, i, v)
		}
	}
}

func TestWave2AE3b1SecretRingZeroingOnRotateAndStop(t *testing.T) {
	sec1 := []byte("group-secret-one-32-bytes-000001")
	sec2 := []byte("group-secret-two-32-bytes-000002")
	sec3 := []byte("group-secret-thr-32-bytes-000003")

	ring := newSecretRing(sec1, nil)
	oldCur := ring.current
	ring.set(sec2, sec1)
	assertAllZero(t, "old current after rotate", oldCur)

	oldCur2 := ring.current
	oldPrev2 := ring.previous
	ring.set(sec3, nil)
	assertAllZero(t, "old current after second rotate", oldCur2)
	assertAllZero(t, "old previous after clear", oldPrev2)

	curBeforeZero := ring.current
	ring.zero()
	assertAllZero(t, "current after zero()", curBeforeZero)

	// Verify buildAuth/verifyAuth succeed before zeroing and fail after zero().
	ring.set(sec1, sec2)
	ekm := bytes.Repeat([]byte{0x5a}, authExportLen)
	msg, err := ring.buildAuth(ekm, roleClient)
	if err != nil {
		t.Fatalf("buildAuth: %v", err)
	}
	if _, err := ring.verifyAuth(ekm, roleClient, msg); err != nil {
		t.Fatalf("verifyAuth: %v", err)
	}
	ring.zero()
	if _, err := ring.buildAuth(ekm, roleClient); !errors.Is(err, errNoSecret) {
		t.Fatalf("buildAuth after zero = %v, want errNoSecret", err)
	}
}

func TestWave2AE3b1ReadFrameMaxAndEngineStopZeroSecrets(t *testing.T) {
	ctx := t.Context()

	// readFrameMax returns intact Body even though internal buf is zeroed via defer clear(buf).
	frame, err := encodeFrame(msgTypePing, msgPing{TimeMS: 123456})
	if err != nil {
		t.Fatalf("encodeFrame: %v", err)
	}
	env, n, err := readFrameMax(bytes.NewReader(frame), store.MaxWireMessageSize)
	if err != nil || n == 0 || env.Type != msgTypePing || !bytes.Contains(env.Body, []byte("123456")) {
		t.Fatalf("readFrameMax = (%+v, %d, %v)", env, n, err)
	}

	// Engine.Stop zeroes secretRing and deferred batches' Private slices cleanly without mutating caller slice.
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	callerSecret := []byte("caller-owned-group-secret-value!")
	eng, err := New(Options{
		Store:       st,
		GroupSecret: callerSecret,
		NewGroup:    true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if eng.opts.GroupSecret != nil || eng.opts.PreviousSecret != nil {
		t.Fatal("Engine retained opts secret slice headers after newSecretRing")
	}

	ringAlias := eng.secrets.current
	priv1 := []byte("deferred-private-secret-1")
	priv2 := []byte("deferred-private-secret-2-replaced")
	peerID := store.ServerID(0x1234)
	b1 := store.Batch{
		BatchInfo: store.BatchInfo{Origin: peerID, Seq: 1},
		Changes:   []store.Change{{Private: store.Private(priv1)}},
	}
	b2 := store.Batch{
		BatchInfo: store.BatchInfo{Origin: peerID, Seq: 1},
		Changes:   []store.Change{{Private: store.Private(priv2)}},
	}
	eng.deferAheadBatch(peerID, b1, store.ErrTooFarAhead)
	// Replacing same (origin, seq) must zero the replaced batch's Private.
	eng.deferAheadBatch(peerID, b2, store.ErrTooFarAhead)
	assertAllZero(t, "replaced deferred batch private", priv1)
	if bytes.Equal(priv2, make([]byte, len(priv2))) {
		t.Fatal("active deferred batch private was prematurely zeroed")
	}

	// When deferred map reaches maxDeferredBatches, an excess batch's Private is zeroed immediately.
	eng.mu.Lock()
	for i := uint64(2); i <= uint64(maxDeferredBatches); i++ {
		eng.deferred[sentBatchKey{origin: peerID, seq: i}] = deferredBatch{
			peerID: peerID,
			batch:  store.Batch{BatchInfo: store.BatchInfo{Origin: peerID, Seq: i}},
		}
	}
	eng.mu.Unlock()
	privOverflow := []byte("deferred-overflow-secret")
	eng.deferAheadBatch(peerID, store.Batch{
		BatchInfo: store.BatchInfo{Origin: peerID, Seq: uint64(maxDeferredBatches) + 10},
		Changes:   []store.Change{{Private: store.Private(privOverflow)}},
	}, store.ErrTooFarAhead)
	assertAllZero(t, "overflow deferred batch private", privOverflow)

	// Engine.Stop zeroes secretRing and remaining deferred batch Private slices, while leaving callerSecret untouched.
	stopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := eng.Stop(stopCtx); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}
	assertAllZero(t, "engine secretRing after Stop", ringAlias)
	assertAllZero(t, "deferred batch private after Stop", priv2)
	if string(callerSecret) != "caller-owned-group-secret-value!" {
		t.Fatalf("Engine.Stop mutated caller-owned secret slice: %q", callerSecret)
	}

	// deferAheadBatch after Stop immediately zeroes Private.
	privAfterStop := []byte("after-stop-secret")
	eng.deferAheadBatch(peerID, store.Batch{
		BatchInfo: store.BatchInfo{Origin: peerID, Seq: 999},
		Changes:   []store.Change{{Private: store.Private(privAfterStop)}},
	}, store.ErrTooFarAhead)
	assertAllZero(t, "post-Stop deferred private", privAfterStop)
}

func TestWave2AE3b1RetryDeferredBatchesZeroing(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	eng, err := New(Options{Store: st, GroupSecret: testSecretA, NewGroup: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Stop(context.Background()) })

	peerID := store.ServerID(0x5678)
	priv := []byte("retry-deferred-secret-material")
	b := store.Batch{
		BatchInfo: store.BatchInfo{Origin: peerID, Seq: 1},
		Changes:   []store.Change{{Private: store.Private(priv)}},
	}
	eng.deferAheadBatch(peerID, b, store.ErrTooFarAhead)

	// While still ErrTooFarAhead, Private must remain intact for future retry.
	eng.applyBatchFn = func(context.Context, store.Batch) (store.Result, error) {
		return store.Result{}, store.ErrTooFarAhead
	}
	eng.retryDeferredBatches(ctx)
	if string(priv) != "retry-deferred-secret-material" {
		t.Fatalf("Private was cleared while still deferred: %q", priv)
	}

	// Once applied cleanly, Private must be zeroed.
	eng.applyBatchFn = func(context.Context, store.Batch) (store.Result, error) {
		return store.Result{}, nil
	}
	eng.retryDeferredBatches(ctx)
	assertAllZero(t, "deferred private after successful apply", priv)
}

func TestAuditFinal1_RetryDeferredBatchConcurrentDeferNoRaceOrCorruption(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	eng, err := New(Options{Store: st, GroupSecret: testSecretA, NewGroup: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Stop(context.Background()) })

	peerID := store.ServerID(0x9001)
	wantSecret := "concurrent-deferred-dnssec-key-material"
	priv1 := []byte(wantSecret)
	eng.deferAheadBatch(peerID, store.Batch{
		BatchInfo: store.BatchInfo{Origin: peerID, Seq: 7},
		Changes:   []store.Change{{Private: store.Private(priv1)}},
	}, store.ErrTooFarAhead)

	entered := make(chan struct{})
	proceed := make(chan struct{})
	var seenPrivate string
	eng.applyBatchFn = func(_ context.Context, b store.Batch) (store.Result, error) {
		close(entered)
		<-proceed
		if len(b.Changes) == 1 {
			seenPrivate = string(b.Changes[0].Private)
		}
		return store.Result{}, nil
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		eng.retryDeferredBatches(ctx)
	}()

	<-entered
	// Concurrently overwrite the same deferred (origin, seq) from another peer while
	// retryDeferredBatches is inside applyDeferredBatch.
	priv2 := []byte("replacement-deferred-secret-material")
	eng.deferAheadBatch(peerID+1, store.Batch{
		BatchInfo: store.BatchInfo{Origin: peerID, Seq: 7},
		Changes:   []store.Change{{Private: store.Private(priv2)}},
	}, store.ErrTooFarAhead)
	assertAllZero(t, "replaced deferred private while retry in flight", priv1)

	close(proceed)
	<-done

	if seenPrivate != wantSecret {
		t.Fatalf("applyDeferredBatch observed corrupted private = %q, want %q", seenPrivate, wantSecret)
	}
	assertAllZero(t, "latest deferred private zeroed after retry removes entry", priv2)
}

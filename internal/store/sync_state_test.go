package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestParseServerID(t *testing.T) {
	id := ServerID(0x0123456789abcdef)
	parsed, err := ParseServerID(id.String())
	if err != nil || parsed != id {
		t.Fatalf("ParseServerID(%q) = (%v, %v), want %v", id.String(), parsed, err, id)
	}
	for _, bad := range []string{"", "1234", "zzzzzzzzzzzzzzzz", "0123456789abcdef00"} {
		if _, err := ParseServerID(bad); err == nil {
			t.Errorf("ParseServerID(%q) succeeded, want error", bad)
		}
	}
}

func TestGroupIDAndFirstCopyDonePersistence(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()

	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if gid, ok := s.GroupID(); ok || gid != nil {
		t.Fatalf("fresh store GroupID = (%x, %v), want (nil, false)", gid, ok)
	}
	if s.FirstCopyDone() {
		t.Fatal("fresh store FirstCopyDone = true, want false")
	}

	// Invalid group ID lengths are refused without changing state.
	for _, bad := range [][]byte{{1, 2, 3}, make([]byte, GroupIDSize+1)} {
		if _, err := s.InitGroup(ctx, bad); !errors.Is(err, ErrHeader) {
			t.Errorf("InitGroup(len %d) = %v, want ErrHeader", len(bad), err)
		}
	}

	// Empty groupID draws 16 random bytes.
	drawn, err := s.InitGroup(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(drawn) != GroupIDSize {
		t.Fatalf("drawn group ID length = %d, want %d", len(drawn), GroupIDSize)
	}
	// Mutating the returned slice must not mutate the stored value.
	orig := bytes.Clone(drawn)
	drawn[0] ^= 0xff
	got, ok := s.GroupID()
	if !ok || !bytes.Equal(got, orig) {
		t.Fatalf("GroupID = (%x, %v), want (%x, true)", got, ok, orig)
	}
	got[1] ^= 0xff
	got2, _ := s.GroupID()
	if !bytes.Equal(got2, orig) {
		t.Fatal("GroupID did not return a defensive copy")
	}

	// Idempotent when called again with nil (sync.new_group left on, specs/008:31-32) or same ID.
	againNil, err := s.InitGroup(ctx, nil)
	if err != nil || !bytes.Equal(againNil, orig) {
		t.Fatalf("InitGroup(nil) again = (%x, %v), want (%x, nil)", againNil, err, orig)
	}
	againSame, err := s.InitGroup(ctx, orig)
	if err != nil || !bytes.Equal(againSame, orig) {
		t.Fatalf("InitGroup(same) = (%x, %v), want (%x, nil)", againSame, err, orig)
	}

	// Different group ID is rejected with ErrWrongGroup.
	other := bytes.Clone(orig)
	other[0] ^= 0x01
	if _, err := s.InitGroup(ctx, other); !errors.Is(err, ErrWrongGroup) {
		t.Fatalf("InitGroup(other) = %v, want ErrWrongGroup", err)
	}

	// Receiving batches during initial copy does not mark first_copy_done; a restart keeps waiting.
	src := newServer(t)
	b1 := src.commit(t, newZone(testZone)...)
	if _, err := s.ApplyBatches(ctx, []Batch{b1}); err != nil {
		t.Fatal(err)
	}
	if s.FirstCopyDone() {
		t.Fatal("FirstCopyDone became true after ApplyBatches before MarkFirstCopyDone")
	}
	closeTest(t, s)

	// Reopen: group_id persists, first_copy_done is still false (interrupted first copy).
	s, err = Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok = s.GroupID()
	if !ok || !bytes.Equal(got, orig) {
		t.Fatalf("after reopen GroupID = (%x, %v), want (%x, true)", got, ok, orig)
	}
	if s.FirstCopyDone() {
		t.Fatal("after reopen before MarkFirstCopyDone, FirstCopyDone = true, want false")
	}
	if _, err := s.InitGroup(ctx, other); !errors.Is(err, ErrWrongGroup) {
		t.Fatalf("after reopen InitGroup(other) = %v, want ErrWrongGroup", err)
	}

	// MarkFirstCopyDone persists across restarts.
	if err := s.MarkFirstCopyDone(ctx); err != nil {
		t.Fatal(err)
	}
	if !s.FirstCopyDone() {
		t.Fatal("FirstCopyDone = false right after MarkFirstCopyDone")
	}
	closeTest(t, s)

	s, err = Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !s.FirstCopyDone() {
		t.Fatal("after reopen FirstCopyDone = false, want true")
	}
	closeTest(t, s)

	// Closed store refuses write calls with ErrClosed.
	if _, err := s.InitGroup(ctx, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("closed InitGroup = %v, want ErrClosed", err)
	}
	if err := s.MarkFirstCopyDone(ctx); !errors.Is(err, ErrClosed) {
		t.Errorf("closed MarkFirstCopyDone = %v, want ErrClosed", err)
	}
}

func TestInitGroupWithExplicitID(t *testing.T) {
	ctx := t.Context()
	s := newServer(t)
	want := bytes.Repeat([]byte{0x42}, GroupIDSize)
	got, err := s.InitGroup(ctx, want)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("InitGroup(explicit) = (%x, %v), want (%x, nil)", got, err, want)
	}
	different := bytes.Repeat([]byte{0x43}, GroupIDSize)
	if _, err := s.InitGroup(ctx, different); !errors.Is(err, ErrWrongGroup) {
		t.Fatalf("InitGroup(different) = %v, want ErrWrongGroup", err)
	}
}

func TestApplyBatchesSemanticsAndRollback(t *testing.T) {
	ctx := t.Context()
	a, b := newServer(t), newServer(t)
	destBulk, destOne := newServer(t), newServer(t)

	// Empty slice is a no-op.
	if res, err := destBulk.ApplyBatches(ctx, nil); err != nil || res != nil {
		t.Fatalf("ApplyBatches(nil) = (%v, %v), want (nil, nil)", res, err)
	}

	// Build a multi-origin sequence with zone creation, RRsets, CNAME conflict, account with secret,
	// missing private filled by a repeat, and a zone deletion + recreation.
	b1 := a.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	b.pull(t, a)
	b2 := a.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.2"), rr(testZone, "c", dns.TypeA, "192.0.2.3"))
	b3 := b.after(2*time.Second).commit(t, rr(testZone, "c", dns.TypeCNAME, "www.example.com."))
	accKey := Key{Kind: KindAccount, Account: "alice"}
	b4 := a.after(3*time.Second).commit(t, data(accKey, `{"role":"admin"}`, "super-secret-hash"))

	// Send b4 first without its private part, then again with its private part in the same ApplyBatches call!
	b4Omitted := b4
	b4Omitted.Changes = append([]Change(nil), b4.Changes...)
	b4Omitted.Changes[0].Private = nil
	b4Omitted.Changes[0].PrivateOmitted = true

	sub := destBulk.Subscribe()
	defer sub.Close()

	seq := []Batch{b1, b2, b3, b4Omitted, b4}
	results, err := destBulk.ApplyBatches(ctx, seq)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != len(seq) {
		t.Fatalf("got %d results, want %d", len(results), len(seq))
	}
	if !results[4].Known || len(results[4].Changed) != 1 || results[4].Changed[0] != accKey {
		t.Errorf("repeat filling private: Known=%v Changed=%v", results[4].Known, results[4].Changed)
	}

	// Subscription received one ready signal covering all changed keys.
	select {
	case <-sub.Ready():
	default:
		t.Fatal("subscription was not notified after ApplyBatches")
	}
	changes := sub.Take()
	if changes.Missed || len(changes.Keys) == 0 {
		t.Errorf("unexpected subscription changes: %+v", changes)
	}

	// Applying the same batches one by one to destOne yields the exact same state.
	for _, batch := range seq {
		if _, err := destOne.Apply(ctx, batch); err != nil {
			t.Fatal(err)
		}
	}
	if diff := difference(destBulk.dumped(t), destOne.dumped(t)); diff != "" {
		t.Fatalf("ApplyBatches diverged from Apply:%s", diff)
	}
	priv, err := destBulk.Private(ctx, accKey)
	if err != nil || string(priv.Reveal()) != "super-secret-hash" {
		t.Fatalf("filled private = (%q, %v), want super-secret-hash", priv.Reveal(), err)
	}

	// Re-applying all already-known batches with no missing private parts is a no-op.
	resKnown, err := destBulk.ApplyBatches(ctx, []Batch{b1, b2, b3, b4})
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range resKnown {
		if !r.Known || len(r.Changed) != 0 {
			t.Errorf("known batch %d: Known=%v Changed=%v", i, r.Known, r.Changed)
		}
	}

	// Signer integration: NotSigned is attributed to the last batch touching the zone.
	signCalls := 0
	if _, err := destBulk.SetSigner(ctx, func(_ context.Context, _ ZoneToSign) (*dns.Zone, error) {
		signCalls++
		return nil, errors.New("signer boom")
	}); err != nil {
		t.Fatal(err)
	}
	keyDNSSEC := Key{Kind: KindDNSSECKey, Zone: name(testZone), ID: "k1"}
	b5 := a.after(time.Second).commit(t, data(keyDNSSEC, `{"algorithm":13}`, "dnssec-priv"))
	b6 := a.after(time.Second).commit(t, rr(testZone, "d", dns.TypeA, "192.0.2.4"))
	signCalls = 0
	resSigned, err := destBulk.ApplyBatches(ctx, []Batch{b5, b6})
	if err != nil {
		t.Fatal(err)
	}
	if signCalls != 1 {
		t.Errorf("signer called %d times for 2 batches on same zone, want 1", signCalls)
	}
	if len(resSigned[0].NotSigned) != 0 || len(resSigned[1].NotSigned) != 1 {
		t.Errorf("NotSigned attribution: batch0=%v batch1=%v", resSigned[0].NotSigned, resSigned[1].NotSigned)
	}

	// Atomic rollback: if batch 2 fails (ErrTooFarAhead or ErrSequence or ErrDuplicateServerID),
	// batch 1 must NOT be persisted.
	b7 := a.after(time.Second).commit(t, rr(testZone, "rollback-check", dns.TypeA, "192.0.2.99"))

	// 1) Too far ahead (> 24h)
	farAhead := a.after(25*time.Hour).commit(t, rr(testZone, "future", dns.TypeA, "192.0.2.100"))
	destBulk.unchanged(t, "rollback on ErrTooFarAhead", func() {
		if _, err := destBulk.ApplyBatches(ctx, []Batch{b7, farAhead}); !errors.Is(err, ErrTooFarAhead) {
			t.Errorf("got %v, want ErrTooFarAhead", err)
		}
	})

	// 2) Duplicate server ID (batch with destBulk's own ServerID and sequence it never created)
	forgedSelf := b7
	forgedSelf.Origin = destBulk.ServerID()
	forgedSelf.Seq = 1
	forgedSelf.Version = Version{Time: b7.Version.Time + 10, Server: destBulk.ServerID()}
	destBulk.unchanged(t, "rollback on ErrDuplicateServerID", func() {
		_, err := destBulk.ApplyBatches(ctx, []Batch{b7, forgedSelf})
		if !errors.Is(err, ErrDuplicateServerID) || !errors.Is(err, ErrIdentity) || errors.Is(err, ErrSequence) {
			t.Errorf("got %v, want ErrDuplicateServerID wrapping ErrIdentity (not ErrSequence)", err)
		}
	})

	// 3) Invalid batch in multi-batch slice
	bad := b7
	bad.Changes = nil
	destBulk.unchanged(t, "rollback on InvalidError", func() {
		_, err := destBulk.ApplyBatches(ctx, []Batch{b7, bad})
		var invalid *InvalidError
		if !errors.As(err, &invalid) || !errors.Is(err, ErrNoItems) {
			t.Errorf("got %v, want *InvalidError wrapping ErrNoItems", err)
		}
	})
}

func TestSyncStateConcurrent(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTest(t, s) })

	// Wave 1: concurrent InitGroup(nil), GroupID(), MarkFirstCopyDone(), and FirstCopyDone().
	const workers = 8
	results := make([][]byte, workers)
	errCh := make(chan error, workers*4)
	var wg sync.WaitGroup

	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id, err := s.InitGroup(ctx, nil)
			if err != nil {
				errCh <- fmt.Errorf("InitGroup(nil) %d: %w", idx, err)
				return
			}
			results[idx] = bytes.Clone(id)
			id[0] ^= 0xff // mutating returned copy must not race or corrupt stored ID
		}(i)
	}
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var observed []byte
			for range 50 {
				if id, ok := s.GroupID(); ok {
					if len(id) != GroupIDSize {
						errCh <- fmt.Errorf("GroupID length %d, want %d", len(id), GroupIDSize)
						return
					}
					if observed == nil {
						observed = bytes.Clone(id)
					} else if !bytes.Equal(observed, id) {
						errCh <- fmt.Errorf("GroupID changed from %x to %x", observed, id)
						return
					}
					id[0] ^= 0xaa
				}
			}
		}()
	}
	for range workers / 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				if err := s.MarkFirstCopyDone(ctx); err != nil {
					errCh <- fmt.Errorf("MarkFirstCopyDone: %w", err)
					return
				}
			}
		}()
	}
	for range workers / 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			seenTrue := false
			for range 50 {
				if s.FirstCopyDone() {
					seenTrue = true
				} else if seenTrue {
					errCh <- errors.New("FirstCopyDone regressed from true to false")
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	chosen, ok := s.GroupID()
	if !ok || len(chosen) != GroupIDSize {
		t.Fatalf("final GroupID = (%x, %v), want %d bytes", chosen, ok, GroupIDSize)
	}
	for i, got := range results {
		if !bytes.Equal(got, chosen) {
			t.Errorf("worker %d got GroupID %x, want %x", i, got, chosen)
		}
	}
	if !s.FirstCopyDone() {
		t.Fatal("FirstCopyDone = false after concurrent MarkFirstCopyDone")
	}

	// Wave 2: concurrent matching InitGroup, wrong-group InitGroup, and GroupID reads.
	wrong := bytes.Clone(chosen)
	wrong[0] ^= 0x01
	errCh2 := make(chan error, workers*3)
	for range workers {
		wg.Add(3)
		go func() {
			defer wg.Done()
			got, err := s.InitGroup(ctx, chosen)
			if err != nil || !bytes.Equal(got, chosen) {
				errCh2 <- fmt.Errorf("InitGroup(chosen) = (%x, %w), want %x", got, err, chosen)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := s.InitGroup(ctx, wrong); !errors.Is(err, ErrWrongGroup) {
				errCh2 <- fmt.Errorf("InitGroup(wrong) = %w, want ErrWrongGroup", err)
			}
		}()
		go func() {
			defer wg.Done()
			if got, ok := s.GroupID(); !ok || !bytes.Equal(got, chosen) {
				errCh2 <- fmt.Errorf("GroupID() = (%x, %v), want (%x, true)", got, ok, chosen)
			}
		}()
	}
	wg.Wait()
	close(errCh2)
	for err := range errCh2 {
		t.Fatal(err)
	}
}

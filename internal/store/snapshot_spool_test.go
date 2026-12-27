package store

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func assertAllZero(t *testing.T, label string, b []byte) {
	t.Helper()
	for i, v := range b {
		if v != 0 {
			t.Fatalf("%s: byte %d = 0x%02x, want 0x00 (plaintext not wiped)", label, i, v)
		}
	}
}

// Regression for task 056 (and shared API for task 057): verifies SnapshotSpool.EachWire
// multi-frame streaming, multi-pass rewind, empty/closed/nil/failed/corrupt error handling,
// and mandatory clear(raw) secret wiping (D-0064) on both success and callback error paths.
func TestSnapshotSpoolEachWire(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	st, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t.Run("multi_frame_multi_pass_and_wipe", func(t *testing.T) {
		sp, err := st.NewSnapshotSpool()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sp.Close() }()

		marker1 := "c2VjcmV0LWRuc3NlYy1rZXktMDE="
		marker2 := "c2VjcmV0LXRzaWcta2V5LTAy"
		frames := [][]byte{
			[]byte(`{"seq":0,"start":true,"private":"` + marker1 + `"}`),
			bytes.Repeat([]byte(`{"seq":1,"pad":"`+marker2+`"}`), 128), // larger than frame 0 -> grows plainBuf
			[]byte(`{"seq":2,"small":"` + marker1 + `"}`),              // smaller than frame 1 -> reuses plainBuf
			[]byte(`{"seq":3,"end":true,"private":"` + marker2 + `"}`),
		}
		var wantBytes int64
		for i, f := range frames {
			if err := sp.WriteWire(f); err != nil {
				t.Fatalf("WriteWire(%d): %v", i, err)
			}
			wantBytes += int64(len(f))
		}
		if sp.Count() != len(frames) || sp.WireBytes() != wantBytes {
			t.Fatalf("spool stats = (%d, %d), want (%d, %d)", sp.Count(), sp.WireBytes(), len(frames), wantBytes)
		}

		// Two full passes must yield identical frames in order and zero every exposed slice after return.
		for pass := range 2 {
			var got [][]byte
			var rawRefs [][]byte
			var prevLarge []byte
			if err := sp.EachWire(func(raw []byte) error {
				idx := len(got)
				if idx == 2 && len(prevLarge) > len(raw) {
					// Frame 1's buffer tail must already be zeroed after frame 1 returned.
					assertAllZero(t, "previous large frame tail during frame 2", prevLarge[len(raw):])
				}
				if idx == 1 {
					prevLarge = raw
				}
				got = append(got, bytes.Clone(raw))
				rawRefs = append(rawRefs, raw)
				return nil
			}); err != nil {
				t.Fatalf("pass %d EachWire: %v", pass, err)
			}
			if len(got) != len(frames) {
				t.Fatalf("pass %d frame count = %d, want %d", pass, len(got), len(frames))
			}
			for i := range frames {
				if !bytes.Equal(got[i], frames[i]) {
					t.Fatalf("pass %d frame %d mismatch: got %d bytes, want %d", pass, i, len(got[i]), len(frames[i]))
				}
				assertAllZero(t, "captured raw buffer after EachWire", rawRefs[i])
			}
		}

		// On-disk staging file must never contain plaintext secrets (D-0035, D-0064).
		spoolPath := filepath.Join(dir, snapshotTmpDir, sp.FileName())
		onDisk, err := os.ReadFile(spoolPath)
		if err != nil {
			t.Fatalf("read staging file: %v", err)
		}
		for _, marker := range []string{marker1, marker2} {
			if bytes.Contains(onDisk, []byte(marker)) {
				t.Fatalf("plaintext marker %q leaked into encrypted staging file", marker)
			}
		}

		// Spool is sealed after EachWire; further WriteWire calls must fail.
		if err := sp.WriteWire([]byte(`{"seq":4}`)); !errors.Is(err, ErrSnapshot) {
			t.Fatalf("WriteWire after EachWire = %v, want ErrSnapshot", err)
		}

		if err := sp.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if _, err := os.Stat(spoolPath); !os.IsNotExist(err) {
			t.Fatalf("staging file still exists after Close: err=%v", err)
		}
	})

	t.Run("callback_error_wipes_raw", func(t *testing.T) {
		sp, err := st.NewSnapshotSpool()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sp.Close() }()

		for i := range 3 {
			if err := sp.WriteWire([]byte(`{"seq":` + string(rune('0'+i)) + `,"secret":"top-secret-value-056"}`)); err != nil {
				t.Fatal(err)
			}
		}
		sentinel := errors.New("abort-wire-stream")
		visited := 0
		var rawRefs [][]byte
		err = sp.EachWire(func(raw []byte) error {
			rawRefs = append(rawRefs, raw)
			visited++
			if visited == 2 {
				return sentinel
			}
			return nil
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("EachWire error = %v, want sentinel", err)
		}
		if visited != 2 {
			t.Fatalf("visited = %d, want 2", visited)
		}
		for i, ref := range rawRefs {
			assertAllZero(t, "raw buffer after callback error", ref)
			if len(ref) == 0 {
				t.Fatalf("captured raw ref %d unexpectedly empty", i)
			}
		}
	})

	t.Run("empty_closed_nil_failed_and_corrupt", func(t *testing.T) {
		// Nil spool and nil callback.
		if err := (*SnapshotSpool)(nil).EachWire(func([]byte) error { return nil }); !errors.Is(err, ErrSnapshot) {
			t.Fatalf("nil spool EachWire = %v, want ErrSnapshot", err)
		}
		emptySpool, err := st.NewSnapshotSpool()
		if err != nil {
			t.Fatal(err)
		}
		if err := emptySpool.EachWire(nil); !errors.Is(err, ErrSnapshot) {
			t.Fatalf("EachWire(nil) = %v, want ErrSnapshot", err)
		}
		if err := emptySpool.Each(nil); !errors.Is(err, ErrSnapshot) {
			t.Fatalf("Each(nil) = %v, want ErrSnapshot", err)
		}

		// Empty spool succeeds with 0 callback invocations and seals against later writes.
		calls := 0
		if err := emptySpool.EachWire(func([]byte) error {
			calls++
			return nil
		}); err != nil {
			t.Fatalf("empty spool EachWire: %v", err)
		}
		if calls != 0 {
			t.Fatalf("empty spool calls = %d, want 0", calls)
		}
		if err := emptySpool.WriteWire([]byte(`{"seq":0}`)); !errors.Is(err, ErrSnapshot) {
			t.Fatalf("WriteWire after empty EachWire = %v, want ErrSnapshot", err)
		}

		// Closed spool refuses EachWire.
		if err := emptySpool.Close(); err != nil {
			t.Fatal(err)
		}
		if err := emptySpool.EachWire(func([]byte) error { return nil }); !errors.Is(err, ErrSnapshot) {
			t.Fatalf("closed spool EachWire = %v, want ErrSnapshot", err)
		}

		// Tampered ciphertext fails AEAD decryption in EachWire.
		tamperSpool, err := st.NewSnapshotSpool()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tamperSpool.Close() }()
		if err := tamperSpool.WriteWire([]byte(`{"seq":0,"start":true,"end":true}`)); err != nil {
			t.Fatal(err)
		}
		if err := tamperSpool.EachWire(func([]byte) error { return nil }); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := tamperSpool.file.ReadAt(b[:], 8); err != nil {
			t.Fatal(err)
		}
		b[0] ^= 0xff
		if _, err := tamperSpool.file.WriteAt(b[:], 8); err != nil {
			t.Fatal(err)
		}
		if err := tamperSpool.EachWire(func([]byte) error { return nil }); !errors.Is(err, ErrSnapshot) {
			t.Fatalf("tampered spool EachWire = %v, want ErrSnapshot", err)
		}

		// Oversized ciphertext header rejected cleanly.
		overSpool, err := st.NewSnapshotSpool()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = overSpool.Close() }()
		if err := overSpool.WriteWire([]byte(`{"seq":0}`)); err != nil {
			t.Fatal(err)
		}
		if err := overSpool.EachWire(func([]byte) error { return nil }); err != nil {
			t.Fatal(err)
		}
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(MaxWireMessageSize+1024))
		if _, err := overSpool.file.WriteAt(hdr[:], 0); err != nil {
			t.Fatal(err)
		}
		if err := overSpool.EachWire(func([]byte) error { return nil }); !errors.Is(err, ErrSnapshot) {
			t.Fatalf("oversized ct header EachWire = %v, want ErrSnapshot", err)
		}
	})

	t.Run("interop_with_each", func(t *testing.T) {
		sp, err := st.NewSnapshotSpool()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sp.Close() }()

		zName := name("spool-interop.example.")
		v := Version{Time: 1000, Server: 1}
		in := SnapshotChunk{
			Seq:      0,
			Start:    true,
			End:      true,
			Clock:    v,
			Received: map[ServerID]uint64{1: 1},
			Items: []SnapshotItem{{
				Key:          ZoneKey(zName),
				Version:      v,
				Value:        Value{Data: []byte(`{}`)},
				Created:      Creations{Zone: v},
				OwnerCreated: v,
			}},
		}
		if err := sp.Append(in); err != nil {
			t.Fatal(err)
		}
		var decodedFromWire SnapshotChunk
		if err := sp.EachWire(func(raw []byte) error {
			var decErr error
			decodedFromWire, decErr = UnmarshalWireSnapshot(raw)
			return decErr
		}); err != nil {
			t.Fatalf("EachWire: %v", err)
		}
		var decodedFromEach SnapshotChunk
		if err := sp.Each(func(c SnapshotChunk) error {
			decodedFromEach = c
			return nil
		}); err != nil {
			t.Fatalf("Each: %v", err)
		}
		if decodedFromWire.Clock != decodedFromEach.Clock || len(decodedFromWire.Items) != 1 || decodedFromWire.Items[0].Key.Zone != zName {
			t.Fatalf("EachWire vs Each mismatch: wire=%+v each=%+v", decodedFromWire, decodedFromEach)
		}
	})

	t.Run("panic_in_callback_wipes_secrets", func(t *testing.T) {
		sp, err := st.NewSnapshotSpool()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sp.Close() }()

		zName := name("panic-wipe.example.")
		v := Version{Time: 2000, Server: 1}
		in := SnapshotChunk{
			Seq:      0,
			Start:    true,
			End:      true,
			Clock:    v,
			Received: map[ServerID]uint64{1: 1},
			Items: []SnapshotItem{{
				Key:     Key{Kind: KindTSIGKey, Zone: zName, Account: "admin", ID: "k-panic"},
				Version: v,
				Value:   Value{Data: []byte(`{"alg":"hmac-sha256"}`)},
				Private: Private("panic-private-bytes-056"),
				Created: Creations{Zone: v, Account: v},
			}},
		}
		if err := sp.Append(in); err != nil {
			t.Fatal(err)
		}

		var wireRef []byte
		func() {
			defer func() { _ = recover() }()
			_ = sp.EachWire(func(raw []byte) error {
				wireRef = raw
				panic("boom-wire")
			})
		}()
		if len(wireRef) == 0 {
			t.Fatal("expected wireRef captured before panic")
		}
		assertAllZero(t, "EachWire raw buffer after panic", wireRef)

		var privRef []byte
		func() {
			defer func() { _ = recover() }()
			_ = sp.Each(func(c SnapshotChunk) error {
				privRef = c.Items[0].Private
				panic("boom-each")
			})
		}()
		if len(privRef) == 0 {
			t.Fatal("expected privRef captured before panic")
		}
		assertAllZero(t, "Each Private buffer after panic", privRef)
	})
}

// Verifies Store.Open removes orphaned snapshot-<32hex>.tmp staging files left in data_dir/tmp
// after a crash while leaving non-matching files and symlinks untouched, and verifies
// Store.WALCheckpoint reports busy=1 while an active reader holds a WAL read-mark and busy=0
// (truncating udns.db-wal to 0 bytes) once the reader finishes.
func TestStoreStartupCleansOrphanSnapshotSpoolsAndWALCheckpoint(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	st, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}

	// Create a zone so writes advance the WAL.
	zName := name("wal056.example.")
	soa, err := dns.ParseRRset(zName, dns.TypeSOA, 3600, []string{"ns1.wal056.example. hostmaster.wal056.example. 1 3600 600 86400 300"}, zName)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := dns.ParseRRset(zName, dns.TypeNS, 3600, []string{"ns1.wal056.example."}, zName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(zName), Value: Value{Data: []byte(`{}`)}},
			{Key: RRsetKey(zName, zName, dns.TypeSOA), Value: Value{RRset: &soa}},
			{Key: RRsetKey(zName, zName, dns.TypeNS), Value: Value{RRset: &ns}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Negative control: while a read transaction is held open across a newer write,
	// WALCheckpoint MUST report busy != 0 because the WAL read-mark blocks truncation.
	startedRead := make(chan struct{})
	releaseRead := make(chan struct{})
	readDone := make(chan error, 1)
	go func() {
		readDone <- st.view(ctx, func(t *txn) error {
			var last Version
			if _, err := t.get("SELECT last FROM clock", nil, &last); err != nil {
				return err
			}
			close(startedRead)
			<-releaseRead
			return nil
		})
	}()
	<-startedRead

	aSet, err := dns.ParseRRset(name("a.wal056.example."), dns.TypeA, 300, []string{"192.0.2.1"}, zName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items:  []EditItem{{Key: RRsetKey(zName, name("a.wal056.example."), dns.TypeA), Value: Value{RRset: &aSet}}},
	}); err != nil {
		t.Fatal(err)
	}

	busy, _, _, err := st.WALCheckpoint(ctx)
	if err != nil {
		t.Fatalf("WALCheckpoint with active reader: %v", err)
	}
	if busy == 0 {
		t.Fatal("WALCheckpoint reported busy=0 despite active WAL read-mark spanning newer commit")
	}

	close(releaseRead)
	if err := <-readDone; err != nil {
		t.Fatalf("reader view: %v", err)
	}

	busy, logFrames, checkpointed, err := st.WALCheckpoint(ctx)
	if err != nil {
		t.Fatalf("WALCheckpoint after reader closed: %v", err)
	}
	if busy != 0 || checkpointed != logFrames {
		t.Fatalf("WALCheckpoint after reader closed = (busy=%d, log=%d, checkpointed=%d), want busy=0 and checkpointed==log",
			busy, logFrames, checkpointed)
	}
	if info, err := os.Stat(filepath.Join(dir, walFile)); err == nil && info.Size() != 0 {
		t.Fatalf("udns.db-wal size = %d after TRUNCATE checkpoint, want 0", info.Size())
	}

	// Canceled context fails connection acquisition cleanly.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, _, err := st.WALCheckpoint(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("WALCheckpoint with canceled ctx = %v, want context.Canceled", err)
	}

	// Refused once writes are stopped (ErrWritesStopped) so a WAL holding a commit of unknown
	// result is never truncated.
	stoppedErr := fmt.Errorf("%w: injected unknown commit", ErrWritesStopped)
	st.stopped.Store(&stoppedErr)
	if _, _, _, err := st.WALCheckpoint(ctx); !errors.Is(err, ErrWritesStopped) {
		t.Fatalf("WALCheckpoint when writes stopped = %v, want ErrWritesStopped", err)
	}
	st.stopped.Store(nil)

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// WALCheckpoint on closed store returns ErrClosed.
	if _, _, _, err := st.WALCheckpoint(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("WALCheckpoint on closed store = %v, want ErrClosed", err)
	}

	// Stage orphan snapshot-*.tmp files, unrelated files, and a symlink in data_dir/tmp.
	tmpDir := filepath.Join(dir, snapshotTmpDir)
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	orphan1 := filepath.Join(tmpDir, "snapshot-0123456789abcdef0123456789abcdef.tmp")
	orphan2 := filepath.Join(tmpDir, "snapshot-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.tmp")
	keepOther := filepath.Join(tmpDir, "upload-keep.part")
	keepShort := filepath.Join(tmpDir, "snapshot-short.tmp")
	for _, p := range []string{orphan1, orphan2, keepOther, keepShort} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	outsideTarget := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outsideTarget, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkOrphan := filepath.Join(tmpDir, "snapshot-fedcba9876543210fedcba9876543210.tmp")
	if err := os.Symlink(outsideTarget, symlinkOrphan); err != nil {
		t.Fatal(err)
	}

	// Reopening the store must remove only regular files matching snapshot-<32hex>.tmp.
	st2, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = st2.Close() }()

	for _, gone := range []string{orphan1, orphan2} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("orphan spool %s should have been removed on startup (err=%v)", gone, err)
		}
	}
	for _, kept := range []string{keepOther, keepShort, symlinkOrphan, outsideTarget} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("non-orphan entry %s should have been preserved on startup: %v", kept, err)
		}
	}
}

// Regression for task 057: verifies Store.ImportBackupSnapshotSpool streams chunks from
// an encrypted SnapshotSpool with newGroup=true, rejects nil spool, and wipes decrypted
// Private bytes when ExportSnapshot aborts early.
func TestImportBackupSnapshotSpool(t *testing.T) {
	ctx := t.Context()
	srcDir := t.TempDir()
	src, err := Open(ctx, srcDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()

	zName := name("spool-bak.example.")
	soa, err := dns.ParseRRset(zName, dns.TypeSOA, 3600, []string{"ns1.spool-bak.example. hostmaster.spool-bak.example. 1 3600 600 86400 300"}, zName)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := dns.ParseRRset(zName, dns.TypeNS, 3600, []string{"ns1.spool-bak.example."}, zName)
	if err != nil {
		t.Fatal(err)
	}
	www, err := dns.ParseRRset(name("www.spool-bak.example."), dns.TypeA, 300, []string{"192.0.2.42"}, zName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Commit(ctx, Edit{
		Author: "alice",
		Source: SourceCLI,
		Items: []EditItem{
			{Key: ZoneKey(zName), Value: Value{Data: []byte(`{}`)}},
			{Key: RRsetKey(zName, zName, dns.TypeSOA), Value: Value{RRset: &soa}},
			{Key: RRsetKey(zName, zName, dns.TypeNS), Value: Value{RRset: &ns}},
			{Key: RRsetKey(zName, name("www.spool-bak.example."), dns.TypeA), Value: Value{RRset: &www}},
			{Key: Key{Kind: KindAccount, Account: "alice"}, Value: Value{Data: []byte(`{"role":"admin"}`)}, Private: Private("spool-backup-account-secret")},
			{Key: Key{Kind: KindTSIGKey, Zone: zName, Account: "alice", ID: "k1"}, Value: Value{Data: []byte(`{"alg":"hmac-sha256"}`)}, Private: Private("spool-backup-tsig-secret")},
			{Key: Key{Kind: KindServer, ID: src.ServerID().String()}, Value: Value{Data: []byte(`{"name":"ns1"}`)}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := src.RecordAccess(ctx, AccessEntry{IP: "192.0.2.1", Method: "GET", Route: "/health", Status: 200}); err != nil {
		t.Fatal(err)
	}

	// Nil spool must return ErrSnapshot.
	if err := src.ImportBackupSnapshotSpool(ctx, nil, true); !errors.Is(err, ErrSnapshot) {
		t.Fatalf("ImportBackupSnapshotSpool(nil) = %v, want ErrSnapshot", err)
	}

	// Stage full snapshot in target's spool and import with newGroup=true.
	dst, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dst.Close() }()

	spool, err := dst.NewSnapshotSpool()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = spool.Close() }()

	src.snapshotBudget = 512 // force multi-chunk export
	if err := src.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		defer ClearSnapshotChunk(&c)
		return spool.Append(c)
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	if spool.Count() < 2 {
		t.Fatalf("expected multi-chunk spool, got %d chunks", spool.Count())
	}

	if err := dst.ImportBackupSnapshotSpool(ctx, spool, true); err != nil {
		t.Fatalf("ImportBackupSnapshotSpool(newGroup=true): %v", err)
	}
	if dst.ServerID() == src.ServerID() {
		t.Fatalf("restored ServerID collided with source %s", src.ServerID())
	}
	if gid, ok := dst.GroupID(); ok || gid != nil {
		t.Fatalf("expected unset GroupID, got (%x, %v)", gid, ok)
	}
	if !dst.FirstCopyDone() {
		t.Fatal("expected FirstCopyDone=true")
	}
	if _, err := dst.Item(ctx, RRsetKey(zName, name("www.spool-bak.example."), dns.TypeA)); err != nil {
		t.Fatalf("restored www A missing: %v", err)
	}
	if p, err := dst.Private(ctx, Key{Kind: KindAccount, Account: "alice"}); err != nil || string(p.Reveal()) != "spool-backup-account-secret" {
		t.Fatalf("restored account private = (%q, %v)", string(p.Reveal()), err)
	}
	if p, err := dst.Private(ctx, Key{Kind: KindTSIGKey, Zone: zName, Account: "alice", ID: "k1"}); err != nil || string(p.Reveal()) != "spool-backup-tsig-secret" {
		t.Fatalf("restored TSIG private = (%q, %v)", string(p.Reveal()), err)
	}
	if srvs, err := dst.Items(ctx, Query{Kind: KindServer}); err != nil || len(srvs) != 0 {
		t.Fatalf("expected 0 KindServer after newGroup=true, got (%d, %v)", len(srvs), err)
	}
	if acc, err := dst.ListAccess(ctx, AccessFilter{}); err != nil || len(acc.Items) != 0 {
		t.Fatalf("expected 0 access_log after newGroup=true, got (%d, %v)", len(acc.Items), err)
	}

	// Verify ExportSnapshot aborts cleanly and zeroes pending chunk Private bytes on emit error.
	abortErr := errors.New("abort-export-early")
	var capturedPriv []byte
	emitted := 0
	err = src.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		emitted++
		for _, it := range c.Items {
			if len(it.Private) > 0 {
				capturedPriv = it.Private
				return abortErr
			}
		}
		return nil
	})
	if !errors.Is(err, abortErr) {
		t.Fatalf("ExportSnapshot abort err = %v, want abortErr", err)
	}
	if len(capturedPriv) == 0 {
		t.Fatal("expected to capture Private slice before abort")
	}
	assertAllZero(t, "aborted ExportSnapshot pending Private", capturedPriv)
	if emitted >= spool.Count() {
		t.Fatalf("expected early abort before all %d chunks, emitted %d", spool.Count(), emitted)
	}
}

package backup

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
)

func TestAudit099B03ScheduledLocalFailurePreservesPendingS3(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, dataDir, _ := newPopulatedStore(t)
	mock := newMockS3(t, "bkt", "us-east-1", "ak", "sk")
	mock.failPut = 2 // Fail Day 1 initial PUT and Day 1 retry #1.

	keyHex := hex.EncodeToString(testKey(t, 0x99))
	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 27, 2, 55, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	waitCh := make(chan time.Duration, 16)
	fireCh := make(chan time.Time, 16)
	sched, err := NewScheduler(Options{
		Store:      st,
		DataDir:    dataDir,
		ServerName: "ns1",
		Config: config.Backup{
			Key:      config.NewSecret(keyHex),
			Schedule: config.ClockTime{Hour: 3, Minute: 0},
			Local:    config.BackupLocal{Keep: 7},
			S3:       s3ConfigFor(mock, "backups", 30*24*time.Hour),
		},
		Now:       nowFn,
		MaxJitter: 1 * time.Minute,
		RetryBase: 10 * time.Hour,
		RetryMax:  20 * time.Hour,
		JitterFn:  func(time.Duration) time.Duration { return 0 },
		After: func(d time.Duration) <-chan time.Time {
			waitCh <- d
			return fireCh
		},
	})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		sched.Run(ctx)
	}()

	step := func(want time.Duration) {
		t.Helper()
		select {
		case d := <-waitCh:
			if d != want {
				t.Fatalf("delay = %v, want %v", d, want)
			}
			clockMu.Lock()
			curTime = curTime.Add(d)
			ts := curTime
			clockMu.Unlock()
			fireCh <- ts
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for scheduler timer")
		}
	}

	pendingPath := filepath.Join(dataDir, BackupsDirName, s3PendingFilename)
	readPersisted := func() []persistedS3Pending {
		t.Helper()
		raw, err := os.ReadFile(pendingPath)
		if err != nil {
			t.Fatalf("read %s: %v", pendingPath, err)
		}
		var entries []persistedS3Pending
		if err := json.Unmarshal(raw, &entries); err != nil {
			t.Fatalf("unmarshal %s: %v", pendingPath, err)
		}
		return entries
	}

	// 1. Day 1 03:00: local backup succeeds, S3 PUT #1 fails -> next retry in 10h (13:00).
	step(5 * time.Minute)
	// 2. Day 1 13:00: S3 retry #1 fails -> next retry in 20h (Day 2 09:00), after Day 2 scheduled 03:00.
	step(10 * time.Hour)

	// Wait for the Day 2 03:00 timer (14h) so Day 1 retry #1 has finished persisting Attempts=2.
	select {
	case d := <-waitCh:
		if d != 14*time.Hour {
			t.Fatalf("delay before Day 2 scheduled run = %v, want 14h", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Day 2 scheduled timer")
	}

	day1Pending := readPersisted()
	if len(day1Pending) != 1 || day1Pending[0].Attempts != 2 {
		t.Fatalf("day1 persisted pending = %+v, want 1 entry with attempts=2", day1Pending)
	}
	day1File := day1Pending[0].Filename
	day1S3Key := day1Pending[0].S3Key

	// 3. Force Day 2 scheduled run to fail locally in CreateBytes (> maxBackupDecompressedSize) while S3 is now healthy.
	origDecompMax := maxBackupDecompressedSize
	maxBackupDecompressedSize = 64
	t.Cleanup(func() { maxBackupDecompressedSize = origDecompMax })

	// Fire Day 2 03:00 scheduled run -> CreateBytes fails locally!
	clockMu.Lock()
	curTime = curTime.Add(14 * time.Hour)
	day2TS := curTime
	clockMu.Unlock()
	fireCh <- day2TS

	// Next timer MUST be the preserved Day 1 S3 retry at Day 2 09:00 (6h away), NOT Day 3 (24h away)!
	select {
	case d := <-waitCh:
		if d != 6*time.Hour {
			t.Fatalf("delay after failed scheduled backup = %v, want 6h (preserved Day 1 S3 retry)", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for post-failure timer")
	}

	// Both in-memory pending queue and .s3-pending.json MUST still hold Day 1's backup!
	sched.mu.RLock()
	memCount := len(sched.pending)
	memFile := ""
	if memCount == 1 {
		memFile = sched.pending[0].filename
	}
	sched.mu.RUnlock()
	if memCount != 1 || memFile != day1File {
		t.Fatalf("in-memory pending after local failure = (len=%d, file=%q), want (1, %q)", memCount, memFile, day1File)
	}
	stillPersisted := readPersisted()
	if len(stillPersisted) != 1 || stillPersisted[0].Filename != day1File || stillPersisted[0].S3Key != day1S3Key {
		t.Fatalf(".s3-pending.json after local failure = %+v, want Day 1 %q", stillPersisted, day1File)
	}

	// 4. Fire the preserved Day 1 S3 retry at Day 2 09:00 -> Day 1 backup uploads to S3!
	clockMu.Lock()
	curTime = curTime.Add(6 * time.Hour)
	ts := curTime
	clockMu.Unlock()
	fireCh <- ts

	// Wait for Day 3 schedule to be armed (18h from Day 2 09:00 -> Day 3 03:00).
	select {
	case d := <-waitCh:
		if d != 18*time.Hour {
			t.Fatalf("post-retry delay = %v, want 18h", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Day 3 timer")
	}

	s3Objs, err := sched.S3Client().ListBackups(ctx)
	if err != nil || len(s3Objs) != 1 || s3Objs[0].Key != day1S3Key {
		t.Fatalf("S3 backups after preserved retry = (%+v, %v), want [%q]", s3Objs, err, day1S3Key)
	}
	if _, err := os.Lstat(pendingPath); !os.IsNotExist(err) {
		t.Fatalf(".s3-pending.json should be removed after retry succeeds (err=%v)", err)
	}

	cancel()
	<-done

	// 5. Part 2: Verify WriteLocal failure also preserves pending S3 queue, and a subsequent
	// successful scheduled WriteLocal DOES supersede the old pending S3 entry.
	maxBackupDecompressedSize = origDecompMax
	mock2 := newMockS3(t, "bkt", "us-east-1", "ak", "sk")
	mock2.failPut = 10
	dataDir2 := t.TempDir()
	now2 := time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC)
	sched2, err := NewScheduler(Options{
		Store:      st,
		DataDir:    dataDir2,
		ServerName: "ns1",
		Config: config.Backup{
			Key:      config.NewSecret(keyHex),
			Schedule: config.ClockTime{Hour: 3, Minute: 0},
			Local:    config.BackupLocal{Keep: 7},
			S3:       s3ConfigFor(mock2, "backups", 30*24*time.Hour),
		},
		Now: func() time.Time { return now2 },
	})
	if err != nil {
		t.Fatalf("NewScheduler(part2): %v", err)
	}
	defer sched2.Close()

	res1, err := sched2.Create(context.Background())
	if err != nil || res1.S3Error == "" {
		t.Fatalf("initial Create = (%+v, %v), want local success + S3 failure", res1, err)
	}
	pendingPath2 := filepath.Join(dataDir2, BackupsDirName, s3PendingFilename)

	// Plant a symlink at the next scheduled backup's exact target filename so WriteLocal fails with ErrSymlink.
	now2 = now2.Add(2 * time.Hour)
	blockedName := formatBackupFilename(now2, "ns1")
	blockedPath := filepath.Join(dataDir2, BackupsDirName, blockedName)
	if err := os.Symlink(filepath.Join(t.TempDir(), "nonexistent"), blockedPath); err != nil {
		t.Fatal(err)
	}

	sched2.runMu.Lock()
	_, werr := sched2.runOnceLocked(context.Background(), true)
	sched2.runMu.Unlock()
	if !errors.Is(werr, ErrSymlink) {
		t.Fatalf("scheduled runOnceLocked on symlink target err = %v, want ErrSymlink", werr)
	}

	// Previous pending entry MUST still exist in memory and on disk!
	sched2.mu.RLock()
	if len(sched2.pending) != 1 || sched2.pending[0].filename != res1.Filename {
		sched2.mu.RUnlock()
		t.Fatalf("in-memory pending after WriteLocal failure = %+v, want [%q]", sched2.pending, res1.Filename)
	}
	sched2.mu.RUnlock()
	raw2, err := os.ReadFile(pendingPath2)
	if err != nil {
		t.Fatalf("expected %s preserved after WriteLocal failure: %v", pendingPath2, err)
	}
	var saved2 []persistedS3Pending
	if err := json.Unmarshal(raw2, &saved2); err != nil || len(saved2) != 1 || saved2[0].Filename != res1.Filename {
		t.Fatalf(".s3-pending.json after WriteLocal failure = (%+v, %v), want [%q]", saved2, err, res1.Filename)
	}

	// Once WriteLocal succeeds on a scheduled run (even if S3 still fails), the old pending entry IS superseded!
	if err := os.Remove(blockedPath); err != nil {
		t.Fatal(err)
	}
	now2 = now2.Add(time.Second)
	sched2.runMu.Lock()
	res2, err := sched2.runOnceLocked(context.Background(), true)
	sched2.runMu.Unlock()
	if err != nil || res2 == nil || res2.S3Error == "" {
		t.Fatalf("scheduled runOnceLocked after unblock = (%+v, %v), want local success + S3 failure", res2, err)
	}
	sched2.mu.RLock()
	if len(sched2.pending) != 1 || sched2.pending[0].filename != res2.Filename {
		sched2.mu.RUnlock()
		t.Fatalf("in-memory pending after successful scheduled WriteLocal = %+v, want only [%q]", sched2.pending, res2.Filename)
	}
	sched2.mu.RUnlock()
	raw3, err := os.ReadFile(pendingPath2)
	if err != nil {
		t.Fatalf("read %s after supersede: %v", pendingPath2, err)
	}
	var saved3 []persistedS3Pending
	if err := json.Unmarshal(raw3, &saved3); err != nil || len(saved3) != 1 || saved3[0].Filename != res2.Filename {
		t.Fatalf(".s3-pending.json after supersede = (%+v, %v), want only [%q]", saved3, err, res2.Filename)
	}
}

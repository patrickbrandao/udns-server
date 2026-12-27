package backup

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/log"
)

func TestWave2AE3b7PendingS3QueuePersistenceAndRecovery(t *testing.T) {
	ctx := context.Background()
	st, dataDir, _ := newPopulatedStore(t)
	mock := newMockS3(t, "bkt", "us-east-1", "my-access-key-id", "my-super-secret-s3-key")
	mock.failPut = 1 // Fail initial upload so it gets persisted to .s3-pending.json

	keyHex := hex.EncodeToString(testKey(t, 0x77))
	curTime := time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}

	mkOpts := func(logger *log.Logger) Options {
		return Options{
			Store:      st,
			DataDir:    dataDir,
			ServerName: "ns1",
			Config: config.Backup{
				Key:      config.NewSecret(keyHex),
				Schedule: config.ClockTime{Hour: 3, Minute: 0},
				Local:    config.BackupLocal{Keep: 7},
				S3:       s3ConfigFor(mock, "backups", 30*24*time.Hour),
			},
			Logger:    logger,
			Now:       nowFn,
			RetryBase: 1 * time.Minute,
			RetryMax:  10 * time.Minute,
			JitterFn:  func(time.Duration) time.Duration { return 0 },
		}
	}

	// 1. Create backup while S3 fails -> .s3-pending.json written atomically with mode 0600 and zero secrets.
	sched1, err := NewScheduler(mkOpts(nil))
	if err != nil {
		t.Fatalf("NewScheduler(1): %v", err)
	}
	res, err := sched1.Create(ctx)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if res.S3Uploaded || res.S3Error == "" {
		t.Fatalf("expected S3 failure on first Create, got %+v", res)
	}
	sched1.Close()

	pendingPath := filepath.Join(dataDir, BackupsDirName, s3PendingFilename)
	fi, err := os.Lstat(pendingPath)
	if err != nil {
		t.Fatalf("expected %s to exist: %v", pendingPath, err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf(".s3-pending.json mode = %#o, want 0600", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(pendingPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"my-access-key-id", "my-super-secret-s3-key", keyHex} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf(".s3-pending.json leaked secret %q: %s", secret, raw)
		}
	}
	var saved []persistedS3Pending
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatalf("unmarshal .s3-pending.json: %v", err)
	}
	if len(saved) != 1 || saved[0].Filename != res.Filename || saved[0].S3Key != res.S3Key || saved[0].Attempts != 1 || saved[0].CreatedAt.IsZero() {
		t.Fatalf("unexpected persisted pending queue: %+v", saved)
	}

	// 2. Restart Scheduler (new instance on same dataDir) -> reloads pending entry and uploads to S3 on retry!
	sched2, err := NewScheduler(mkOpts(nil))
	if err != nil {
		t.Fatalf("NewScheduler(2): %v", err)
	}
	defer sched2.Close()

	sched2.retryPendingS3(ctx)
	if _, err := os.Lstat(pendingPath); !os.IsNotExist(err) {
		t.Fatalf(".s3-pending.json should be removed after retry succeeds (err=%v)", err)
	}
	s3List, err := sched2.S3Client().ListBackups(ctx)
	if err != nil || len(s3List) != 1 || s3List[0].Key != res.S3Key {
		t.Fatalf("expected retried backup uploaded to S3, got (%+v, %v)", s3List, err)
	}

	// 3. Corrupt .s3-pending.json logs warning and recovers gracefully.
	var logBuf bytes.Buffer
	logger, err := log.New(log.Options{
		Server:  "ns1",
		Level:   log.LevelInfo,
		Service: []log.Destination{log.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pendingPath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	sched3, err := NewScheduler(mkOpts(logger))
	if err != nil {
		t.Fatalf("NewScheduler(corrupt): %v", err)
	}
	sched3.Close()
	_ = logger.Shutdown(ctx)
	if !strings.Contains(logBuf.String(), "corrupt pending S3 queue file") {
		t.Fatalf("expected corrupt pending warning log, got %q", logBuf.String())
	}
	if _, err := os.Lstat(pendingPath); !os.IsNotExist(err) {
		t.Fatalf("corrupt .s3-pending.json should have been discarded (err=%v)", err)
	}

	// 4. Reload skips entries whose local backup file no longer exists while keeping surviving entries.
	mixed := []persistedS3Pending{
		{Filename: "udns-backup-20261226T000000.000Z-missing.udnsbak", S3Key: "backups/missing.udnsbak", Attempts: 2, CreatedAt: curTime},
		{Filename: "../escape.udnsbak", S3Key: "backups/escape.udnsbak", Attempts: 1, CreatedAt: curTime},
		{Filename: res.Filename, S3Key: res.S3Key, Attempts: 3, CreatedAt: curTime},
	}
	mixedBytes, err := json.Marshal(mixed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pendingPath, mixedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	sched4, err := NewScheduler(mkOpts(nil))
	if err != nil {
		t.Fatalf("NewScheduler(mixed): %v", err)
	}
	defer sched4.Close()
	sched4.mu.RLock()
	gotPending := len(sched4.pending)
	gotFile := ""
	gotAttempts := 0
	if gotPending == 1 {
		gotFile = sched4.pending[0].filename
		gotAttempts = sched4.pending[0].attempts
	}
	sched4.mu.RUnlock()
	if gotPending != 1 || gotFile != res.Filename || gotAttempts != 3 {
		t.Fatalf("reloaded pending = (len=%d, file=%q, attempts=%d), want (1, %q, 3)", gotPending, gotFile, gotAttempts, res.Filename)
	}

	// 5. Symlinked .s3-pending.json is ignored and external target is untouched.
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte(`[{"filename":"x.udnsbak","s3_key":"k","attempts":1}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(pendingPath)
	if err := os.Symlink(outside, pendingPath); err != nil {
		t.Fatal(err)
	}
	sched5, err := NewScheduler(mkOpts(nil))
	if err != nil {
		t.Fatalf("NewScheduler(symlink): %v", err)
	}
	defer sched5.Close()
	sched5.mu.RLock()
	symPending := len(sched5.pending)
	sched5.mu.RUnlock()
	if symPending != 0 {
		t.Fatalf("symlinked .s3-pending.json loaded %d entries, want 0", symPending)
	}
	sched5.persistPendingS3(nil)
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("symlink target was modified/removed: %v", err)
	}
}

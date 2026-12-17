package backup

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestSchedulerWithoutKeyWarnsAndDoesNotRun(t *testing.T) {
	st, dataDir, _ := newPopulatedStore(t)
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

	sched, err := NewScheduler(Options{
		Store:      st,
		DataDir:    dataDir,
		ServerName: "ns1",
		Config:     config.Backup{Schedule: config.ClockTime{Hour: 3, Minute: 0}, Local: config.BackupLocal{Keep: 7}},
		Logger:     logger,
	})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	if sched.Enabled() {
		t.Fatal("Enabled() = true without backup.key")
	}
	if _, err := sched.Create(context.Background()); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("Create without key err = %v, want ErrKeyMissing", err)
	}

	status := sched.Status()
	if status.Enabled || len(status.Warnings) == 0 || status.Warnings[0].Code != "backup_disabled" {
		t.Fatalf("unexpected disabled status: %+v", status)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		sched.Run(ctx)
	}()
	// Wait briefly then cancel.
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	_ = logger.Shutdown(context.Background())

	if !strings.Contains(logBuf.String(), "backup.key is not set") {
		t.Fatalf("expected warning in log, got %q", logBuf.String())
	}
	entries, err := ListLocal(dataDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected 0 local backups, got (%d, %v)", len(entries), err)
	}
}

func TestSchedulerDailyJitterRetryMetricsAndRace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, dataDir, _ := newPopulatedStore(t)
	mock := newMockS3(t, "bkt", "us-east-1", "ak", "sk")
	// Fail the first 2 S3 PUTs so we exercise exponential retry and eventual recovery!
	mock.failPut = 2

	keyHex := hex.EncodeToString(testKey(t, 0x42))

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 17, 2, 50, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	// Deterministic channel-driven timer for simulated-clock testing.
	var delaysMu sync.Mutex
	var recordedDelays []time.Duration
	waitCh := make(chan time.Duration, 16)
	fireCh := make(chan time.Time, 16)
	afterFn := func(d time.Duration) <-chan time.Time {
		delaysMu.Lock()
		recordedDelays = append(recordedDelays, d)
		delaysMu.Unlock()
		waitCh <- d
		return fireCh
	}

	sched, err := NewScheduler(Options{
		Store:      st,
		DataDir:    dataDir,
		ServerName: "ns1",
		Config: config.Backup{
			Key:      config.NewSecret(keyHex),
			Schedule: config.ClockTime{Hour: 3, Minute: 0},
			Local:    config.BackupLocal{Keep: 2},
			S3:       s3ConfigFor(mock, "backups", 30*24*time.Hour),
		},
		Now:       nowFn,
		MaxJitter: 30 * time.Minute,
		RetryBase: 1 * time.Minute,
		RetryMax:  10 * time.Minute,
		JitterFn:  func(time.Duration) time.Duration { return 12 * time.Minute }, // deterministic 03:12 UTC
		After:     afterFn,
	})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}

	// Check real cryptoRandomJitter bounds across 50 samples.
	for range 50 {
		j := cryptoRandomJitter(DefaultMaxJitter)
		if j < 0 || j > DefaultMaxJitter {
			t.Fatalf("cryptoRandomJitter out of bounds: %v", j)
		}
	}

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		sched.Run(ctx)
	}()

	advanceAndFire := func(expectedDelay time.Duration) {
		t.Helper()
		select {
		case d := <-waitCh:
			if d != expectedDelay {
				t.Fatalf("scheduler waited %v, want %v", d, expectedDelay)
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

	// 1. First wait: from 02:50 to 03:12 (22m). Day 1 backup runs: local succeeds, S3 PUT #1 fails!
	advanceAndFire(22 * time.Minute)

	// 2. First retry wait: 1m (retryBase). S3 PUT #2 fails -> backoff doubles to 2m!
	advanceAndFire(1 * time.Minute)
	statusFail := sched.Status()
	if statusFail.S3 == nil || statusFail.S3.Failures < 1 || statusFail.S3.LastError == "" {
		t.Fatalf("expected S3 failure recorded in status: %+v", statusFail)
	}
	foundS3Warn := false
	for _, w := range statusFail.Warnings {
		if w.Code == "backup_failed" && strings.Contains(w.Detail, "S3") {
			foundS3Warn = true
		}
	}
	if !foundS3Warn {
		t.Fatalf("expected backup_failed warning with S3 detail, got %+v", statusFail.Warnings)
	}

	// 3. Second retry wait: 2m (exponential backoff!). S3 PUT #3 succeeds!
	advanceAndFire(2 * time.Minute)

	// 4. Next wait must be for Day 2 at 03:12 UTC (23h 57m from 03:15 UTC).
	advanceAndFire(23*time.Hour + 57*time.Minute)

	// 5. Wait for Day 3 schedule to be armed so Day 2 has finished completely.
	select {
	case d := <-waitCh:
		if d != 24*time.Hour {
			t.Fatalf("Day 3 wait = %v, want 24h", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Day 3 timer")
	}

	// Verify status recovered cleanly and metrics render properly!
	statusOK := sched.Status()
	if statusOK.Local.LastSuccess.IsZero() || statusOK.Local.Failures != 0 {
		t.Fatalf("unexpected local status: %+v", statusOK.Local)
	}
	if statusOK.S3 == nil || statusOK.S3.LastSuccess.IsZero() || statusOK.S3.Failures != 2 || statusOK.S3.LastError != "" {
		t.Fatalf("unexpected S3 status after recovery: %+v", statusOK.S3)
	}
	if len(statusOK.Warnings) != 0 {
		t.Fatalf("expected 0 warnings after recovery, got %+v", statusOK.Warnings)
	}

	// Verify Prometheus metrics output via metrics.BackupCollector.
	reg := metrics.NewRegistry()
	reg.Register(metrics.BackupCollector(sched.Stats))
	var metricBuf bytes.Buffer
	if err := reg.Gather(&metricBuf); err != nil {
		t.Fatalf("Gather metrics: %v", err)
	}
	out := metricBuf.String()
	for _, want := range []string{
		`udns_backup_last_success_timestamp_seconds{destination="local"}`,
		`udns_backup_last_success_timestamp_seconds{destination="s3"}`,
		`udns_backup_last_size_bytes{destination="local"}`,
		`udns_backup_last_size_bytes{destination="s3"}`,
		`udns_backup_failures_total{destination="local"} 0`,
		`udns_backup_failures_total{destination="s3"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics output missing %q:\n%s", want, out)
		}
	}

	// Concurrent manual Create + List + Stats + Status + DNS zone reads under -race.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = sched.Stats()
			_ = sched.Status()
			_, _ = sched.List(ctx)
			_ = st.Zones()
		}()
	}
	if _, err := sched.Create(ctx); err != nil {
		t.Fatalf("manual Create: %v", err)
	}
	wg.Wait()

	// Local keep=2 rotated away Day 1 (we created Day 1, Day 2, and manual Create = 3 total -> 2 remain).
	locals, err := ListLocal(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(locals) != 2 {
		t.Fatalf("local backups after keep=2 rotation = %d, want 2", len(locals))
	}

	cancel()
	<-runDone
}

func TestSchedulerStopsRetryingAtNextScheduledBackup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, dataDir, _ := newPopulatedStore(t)
	mock := newMockS3(t, "bkt", "us-east-1", "ak", "sk")
	mock.failPut = 100 // keep failing

	keyHex := hex.EncodeToString(testKey(t, 0x43))
	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 17, 2, 55, 0, 0, time.UTC)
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
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		sched.Run(ctx)
	}()

	step := func(want time.Duration) {
		t.Helper()
		d := <-waitCh
		if d != want {
			t.Fatalf("delay = %v, want %v", d, want)
		}
		clockMu.Lock()
		curTime = curTime.Add(d)
		ts := curTime
		clockMu.Unlock()
		fireCh <- ts
	}

	// 02:55 -> 03:00 (5m): Day 1 backup runs, S3 fails -> schedules retry in 10h (13:00).
	step(5 * time.Minute)
	// 03:00 -> 13:00 (10h): retry #1 fails -> next retry would be +20h (09:00 next day) > nextScheduled (03:00 next day)!
	step(10 * time.Hour)
	// Therefore scheduler MUST wait 14h (until 03:00 next day, NOT 20h) and run Day 2 backup!
	mock.mu.Lock()
	mock.failPut = 0 // S3 recovers for Day 2
	mock.mu.Unlock()
	step(14 * time.Hour)

	// Wait for Day 3 timer to be armed.
	if d := <-waitCh; d != 24*time.Hour {
		t.Fatalf("Day 3 delay = %v, want 24h", d)
	}
	if st := sched.Status(); st.S3 == nil || st.S3.LastSuccess.IsZero() || len(st.Warnings) != 0 {
		t.Fatalf("expected Day 2 S3 recovery, got %+v", st)
	}

	cancel()
	<-done
}

func TestSchedulerErrorsLocalFailureAndRealTimer(t *testing.T) {
	st, dataDir, _ := newPopulatedStore(t)
	keyHex := hex.EncodeToString(testKey(t, 0x44))

	// Invalid NewScheduler options.
	if _, err := NewScheduler(Options{}); err == nil {
		t.Fatal("NewScheduler(nil store) succeeded")
	}
	if _, err := NewScheduler(Options{Store: st}); err == nil {
		t.Fatal("NewScheduler(empty dataDir) succeeded")
	}
	if _, err := NewScheduler(Options{
		Store:   st,
		DataDir: dataDir,
		Config: config.Backup{
			Key: config.NewSecret(keyHex),
			S3:  config.BackupS3{Endpoint: "http://127.0.0.1:9000"}, // missing bucket/creds
		},
	}); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("invalid S3 config err = %v", err)
	}

	// Local backup failure (closed store) records failure + warning in Status().
	closedDir := t.TempDir()
	closedSt, err := store.Open(context.Background(), closedDir)
	if err != nil {
		t.Fatal(err)
	}
	_ = closedSt.Close()

	schedFail, err := NewScheduler(Options{
		Store:      closedSt,
		DataDir:    closedDir,
		ServerName: "ns1",
		Config:     config.Backup{Key: config.NewSecret(keyHex), Schedule: config.ClockTime{Hour: 3, Minute: 0}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if schedFail.S3Client() != nil {
		t.Fatal("expected nil S3Client")
	}
	if _, err := schedFail.Create(context.Background()); err == nil {
		t.Fatal("Create on closed store succeeded")
	}
	status := schedFail.Status()
	if status.Local.Failures != 1 || len(status.Warnings) != 1 || status.Warnings[0].Code != "backup_failed" || !strings.Contains(status.Warnings[0].Detail, "local") {
		t.Fatalf("unexpected local-fail status: %+v", status)
	}
	if entries, err := schedFail.List(context.Background()); err != nil || len(entries) != 0 {
		t.Fatalf("List local-only empty = (%d, %v)", len(entries), err)
	}

	// Exercise retryPendingS3 abort when local file disappears before retry.
	mock := newMockS3(t, "bkt", "us-east-1", "ak", "sk")
	mock.failPut = 1
	schedAbort, err := NewScheduler(Options{
		Store:      st,
		DataDir:    dataDir,
		ServerName: "ns1",
		Config: config.Backup{
			Key:      config.NewSecret(keyHex),
			Schedule: config.ClockTime{Hour: 3, Minute: 0},
			S3:       s3ConfigFor(mock, "backups", 30*24*time.Hour),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if schedAbort.S3Client() == nil {
		t.Fatal("expected non-nil S3Client")
	}
	res, err := schedAbort.Create(context.Background())
	if err != nil || res.S3Uploaded || res.S3Error == "" {
		t.Fatalf("expected S3 failure on Create, got (%+v, %v)", res, err)
	}
	// Delete the local file before retryPendingS3 runs.
	if err := os.Remove(res.Path); err != nil {
		t.Fatal(err)
	}
	schedAbort.retryPendingS3(context.Background())
	if stAbort := schedAbort.Status(); stAbort.S3.Failures != 2 {
		t.Fatalf("expected S3 failures=2 after aborted retry, got %+v", stAbort.S3)
	}

	// Exercise real time.NewTimer path in Run() + immediate wake + context cancellation.
	rctx, rcancel := context.WithCancel(context.Background())
	rdone := make(chan struct{})
	go func() {
		defer close(rdone)
		schedAbort.Run(rctx)
	}()
	time.Sleep(15 * time.Millisecond)
	rcancel()
	<-rdone

	// Schedule calculation when now is AFTER today's schedule time.
	afterSched := time.Date(2026, 12, 17, 4, 0, 0, 0, time.UTC)
	next := schedAbort.nextScheduledTime(afterSched)
	if next.Day() != 18 || next.Hour() != 3 {
		t.Fatalf("nextScheduledTime(04:00) = %v, want Dec 18 03:xx UTC", next)
	}
}

func TestSchedulerMidnightRollover(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, dataDir, _ := newPopulatedStore(t)
	keyHex := hex.EncodeToString(testKey(t, 0x45))

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 17, 23, 40, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	// Fixed +20m jitter on 23:50 UTC pushes each run across midnight to 00:10 UTC the next day.
	waitCh := make(chan time.Duration, 16)
	fireCh := make(chan time.Time, 16)
	sched, err := NewScheduler(Options{
		Store:      st,
		DataDir:    dataDir,
		ServerName: "ns1",
		Config: config.Backup{
			Key:      config.NewSecret(keyHex),
			Schedule: config.ClockTime{Hour: 23, Minute: 50},
			Local:    config.BackupLocal{Keep: 7},
		},
		Now:       nowFn,
		MaxJitter: 30 * time.Minute,
		JitterFn:  func(time.Duration) time.Duration { return 20 * time.Minute },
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

	advanceAndFire := func(wantDelay time.Duration, wantNextRun time.Time) {
		t.Helper()
		select {
		case d := <-waitCh:
			if d != wantDelay {
				t.Fatalf("scheduler waited %v, want %v", d, wantDelay)
			}
			if gotNext := sched.Status().NextRun; !gotNext.Equal(wantNextRun) {
				t.Fatalf("NextRun = %v, want %v", gotNext, wantNextRun)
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

	// Day 1 nominal slot: 2026-12-17 23:50 UTC + 20m = 2026-12-18 00:10 UTC (30m from 23:40).
	advanceAndFire(30*time.Minute, time.Date(2026, 12, 18, 0, 10, 0, 0, time.UTC))

	// Day 2 nominal slot: 2026-12-18 23:50 UTC + 20m = 2026-12-19 00:10 UTC (24h later, NOT 48h / Dec 20!).
	advanceAndFire(24*time.Hour, time.Date(2026, 12, 19, 0, 10, 0, 0, time.UTC))

	// Day 3 nominal slot: 2026-12-19 23:50 UTC + 20m = 2026-12-20 00:10 UTC (24h later).
	select {
	case d := <-waitCh:
		if d != 24*time.Hour {
			t.Fatalf("Day 3 wait = %v, want 24h", d)
		}
		wantDay3 := time.Date(2026, 12, 20, 0, 10, 0, 0, time.UTC)
		if gotNext := sched.Status().NextRun; !gotNext.Equal(wantDay3) {
			t.Fatalf("Day 3 NextRun = %v, want %v", gotNext, wantDay3)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Day 3 timer")
	}

	cancel()
	<-done

	// Also verify direct slot helper when day 2 has 0m jitter (runs 23h40m later on Dec 18 23:50 UTC,
	// and day 3 advances cleanly to Dec 19 23:50 UTC without firing twice on Dec 18).
	sched.jitterFn = func(time.Duration) time.Duration { return 0 }
	day1Base := time.Date(2026, 12, 17, 23, 50, 0, 0, time.UTC)
	day1Run := time.Date(2026, 12, 18, 0, 10, 0, 0, time.UTC)
	day2Run, day2Base := sched.nextScheduledSlotAfter(day1Run, day1Base)
	wantDay2 := time.Date(2026, 12, 18, 23, 50, 0, 0, time.UTC)
	if !day2Run.Equal(wantDay2) || !day2Base.Equal(wantDay2) {
		t.Fatalf("zero-jitter day2 = (%v, %v), want (%v, %v)", day2Run, day2Base, wantDay2, wantDay2)
	}
	day3Run, day3Base := sched.nextScheduledSlotAfter(day2Run, day2Base)
	wantDay3 := time.Date(2026, 12, 19, 23, 50, 0, 0, time.UTC)
	if !day3Run.Equal(wantDay3) || !day3Base.Equal(wantDay3) {
		t.Fatalf("zero-jitter day3 = (%v, %v), want (%v, %v)", day3Run, day3Base, wantDay3, wantDay3)
	}
}

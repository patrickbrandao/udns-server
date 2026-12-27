package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// DefaultMaxJitter is the maximum random start delay added to backup.schedule (specs/015:31).
	DefaultMaxJitter = 30 * time.Minute
	// DefaultRetryBase is the initial backoff when retrying a failed S3 upload.
	DefaultRetryBase = 1 * time.Minute
	// DefaultRetryMax caps exponential backoff between S3 upload retries.
	DefaultRetryMax = 1 * time.Hour

	s3PendingFilename    = ".s3-pending.json"
	maxS3PendingEntries  = 16
	maxS3PendingFileSize = 64 << 10
)

// Warning represents an operational backup warning for logs and /status.
type Warning struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// DestinationStatus reports the health of one backup destination ("local" or "s3").
type DestinationStatus struct {
	LastSuccess   time.Time `json:"last_success,omitempty"`
	LastSizeBytes int64     `json:"last_size_bytes,omitempty"`
	Failures      uint64    `json:"failures"`
	LastError     string    `json:"last_error,omitempty"`
}

// Status reports the overall backup scheduler and destination health.
type Status struct {
	Enabled   bool               `json:"enabled"`
	S3Enabled bool               `json:"s3_enabled"`
	Schedule  string             `json:"schedule"`
	NextRun   time.Time          `json:"next_run,omitempty"`
	Local     DestinationStatus  `json:"local"`
	S3        *DestinationStatus `json:"s3,omitempty"`
	Warnings  []Warning          `json:"warnings,omitempty"`
}

// CreateResult summarizes a single backup run (local + optional S3).
type CreateResult struct {
	Filename     string    `json:"filename"`
	Path         string    `json:"path"`
	SizeBytes    int64     `json:"size_bytes"`
	CreatedAt    time.Time `json:"created_at"`
	LocalDeleted int       `json:"local_deleted"`
	S3Key        string    `json:"s3_key,omitempty"`
	S3Uploaded   bool      `json:"s3_uploaded"`
	S3Deleted    int       `json:"s3_deleted"`
	S3Error      string    `json:"s3_error,omitempty"`
}

// Options configures a backup Scheduler.
type Options struct {
	Store      *store.Store
	DataDir    string
	ServerName string
	Config     config.Backup
	Logger     *log.Logger

	// Optional overrides (primarily for testing).
	Now        func() time.Time
	HTTPClient *http.Client
	MaxJitter  time.Duration
	RetryBase  time.Duration
	RetryMax   time.Duration
	JitterFn   func(maxDelay time.Duration) time.Duration
	// After overrides time.After in the scheduler loop for deterministic simulated-clock tests.
	After func(d time.Duration) <-chan time.Time
}

type pendingS3Upload struct {
	filename  string
	localPath string
	s3Key     string
	attempts  int
	createdAt time.Time
	nextRetry time.Time
}

// persistedS3Pending stores strictly non-secret retry metadata on disk in
// <data_dir>/backups/.s3-pending.json so pending S3 uploads survive restarts.
type persistedS3Pending struct {
	Filename  string    `json:"filename"`
	S3Key     string    `json:"s3_key"`
	Attempts  int       `json:"attempts"`
	CreatedAt time.Time `json:"created_at"`
}

// Scheduler manages local and S3 backups, daily scheduling with jitter, exponential S3
// retry until the next scheduled backup, metrics, and status warnings (specs/015).
//
// Lock ordering: always acquire runMu before mu.
type Scheduler struct {
	store      *store.Store
	dataDir    string
	serverName string
	cfg        config.Backup
	s3         *S3Client
	logger     *log.Logger
	now        func() time.Time
	maxJitter  time.Duration
	retryBase  time.Duration
	retryMax   time.Duration
	jitterFn   func(time.Duration) time.Duration
	after      func(time.Duration) <-chan time.Time

	runMu sync.Mutex // serializes backup executions, S3 retries, and Close; guards key
	key   []byte
	wake  chan struct{}

	mu        sync.RWMutex // guards hasKey, localStat, s3Stat, nextRun, pending
	hasKey    bool
	localStat DestinationStatus
	s3Stat    DestinationStatus
	nextRun   time.Time
	pending   []pendingS3Upload
}

// NewScheduler creates a backup Scheduler from Options.
// If backup.key is absent, the scheduler is created in disabled mode and reports a warning.
func NewScheduler(opts Options) (*Scheduler, error) {
	if opts.Store == nil {
		return nil, errors.New("backup: store is required")
	}
	if opts.DataDir == "" {
		return nil, errors.New("backup: data_dir is required")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	maxJitter := opts.MaxJitter
	if maxJitter <= 0 {
		maxJitter = DefaultMaxJitter
	}
	retryBase := opts.RetryBase
	if retryBase <= 0 {
		retryBase = DefaultRetryBase
	}
	retryMax := opts.RetryMax
	if retryMax <= 0 {
		retryMax = DefaultRetryMax
	}
	if retryMax < retryBase {
		retryMax = retryBase
	}
	jitterFn := opts.JitterFn
	if jitterFn == nil {
		jitterFn = cryptoRandomJitter
	}

	key, hasKey := opts.Config.KeyBytes()
	var s3Client *S3Client
	if opts.Config.S3.Enabled() {
		var err error
		s3Client, err = NewS3Client(opts.Config.S3, opts.ServerName, opts.HTTPClient, now)
		if err != nil {
			clear(key)
			return nil, err
		}
	}

	sched := &Scheduler{
		store:      opts.Store,
		dataDir:    opts.DataDir,
		serverName: opts.ServerName,
		cfg:        opts.Config,
		key:        key,
		hasKey:     hasKey,
		s3:         s3Client,
		logger:     opts.Logger,
		now:        now,
		maxJitter:  maxJitter,
		retryBase:  retryBase,
		retryMax:   retryMax,
		jitterFn:   jitterFn,
		after:      opts.After,
		wake:       make(chan struct{}, 1),
	}
	if sched.s3 != nil {
		sched.loadPendingS3()
	}
	return sched, nil
}

// S3Client returns the configured S3 client, or nil when S3 is not configured.
func (s *Scheduler) S3Client() *S3Client { return s.s3 }

// Enabled reports whether backup.key is configured and automatic backups are active.
func (s *Scheduler) Enabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hasKey
}

// Create executes a backup immediately: writes the encrypted backup locally, rotates local
// copies, and uploads + rotates on S3 if configured. An S3 upload failure is recorded,
// queued for exponential retry, and surfaced in CreateResult.S3Error while preserving the
// local backup.
func (s *Scheduler) Create(ctx context.Context) (*CreateResult, error) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	return s.runOnceLocked(ctx, false)
}

func (s *Scheduler) runOnceLocked(ctx context.Context, scheduled bool) (*CreateResult, error) {
	if len(s.key) == 0 {
		return nil, ErrKeyMissing
	}
	started := s.now().UTC()
	data, hdr, err := CreateBytes(ctx, s.store, s.serverName, s.key, started)
	if err != nil {
		s.recordLocalFailure(err)
		s.logger.Error("local backup failed", log.Err(err))
		return nil, err
	}

	filename := formatBackupFilename(hdr.CreatedAt, s.serverName)
	localPath, err := WriteLocal(s.dataDir, filename, data)
	if err != nil {
		s.recordLocalFailure(err)
		s.logger.Error("local backup write failed", log.Err(err))
		return nil, err
	}
	if scheduled {
		// Scheduled daily run supersedes any older pending S3 retry only after the new
		// local backup has been durably written (specs/015:33).
		s.mu.Lock()
		s.pending = nil
		s.mu.Unlock()
		s.persistPendingS3(nil)
	}
	// Actual filename may have been disambiguated on collision.
	actualFilename := filename
	if idx := len(localPath) - len(filename); idx >= 0 {
		base := localPath
		if slash := lastSlash(base); slash >= 0 {
			actualFilename = base[slash+1:]
		}
	}

	keep := s.cfg.Local.Keep
	if keep <= 0 {
		keep = DefaultLocalKeep
	}
	deletedLocal, rotErr := RotateLocal(s.dataDir, keep)
	if rotErr != nil {
		s.logger.Warn("local backup rotation failed", log.Err(rotErr))
	}

	completedAt := s.now().UTC()
	s.recordLocalSuccess(completedAt, int64(len(data)))
	s.logger.Info("local backup created",
		log.String("file", actualFilename),
		log.Int64("size_bytes", int64(len(data))),
		log.Int("local_deleted", deletedLocal),
		log.Bool("scheduled", scheduled),
	)

	res := &CreateResult{
		Filename:     actualFilename,
		Path:         localPath,
		SizeBytes:    int64(len(data)),
		CreatedAt:    hdr.CreatedAt,
		LocalDeleted: deletedLocal,
	}

	if s.s3 == nil {
		return res, nil
	}

	s3Key := s.s3.ObjectKey(actualFilename)
	res.S3Key = s3Key
	if err := s.s3.PutObject(ctx, s3Key, data); err != nil {
		s.recordS3Failure(err, actualFilename, localPath, s3Key, 1, hdr.CreatedAt)
		res.S3Error = err.Error()
		s.logger.Warn("s3 backup upload failed; will retry",
			log.String("key", s3Key),
			log.Err(err),
		)
		return res, nil
	}

	maxAge := s.cfg.S3.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultS3MaxAge
	}
	deletedS3, rotS3Err := s.s3.RotateS3(ctx, maxAge)
	if rotS3Err != nil {
		s.logger.Warn("s3 backup rotation failed", log.Err(rotS3Err))
	}

	s.recordS3Success(s.now().UTC(), int64(len(data)), actualFilename, true)
	res.S3Uploaded = true
	res.S3Deleted = deletedS3
	s.logger.Info("s3 backup uploaded",
		log.String("key", s3Key),
		log.Int64("size_bytes", int64(len(data))),
		log.Int("s3_deleted", deletedS3),
	)
	return res, nil
}

// retryPendingS3 attempts to re-upload the next pending S3 backup file.
func (s *Scheduler) retryPendingS3(ctx context.Context) {
	s.runMu.Lock()
	defer s.runMu.Unlock()

	s.mu.RLock()
	var hasPending bool
	var p pendingS3Upload
	if len(s.pending) > 0 {
		p = s.pending[0]
		hasPending = true
	}
	s.mu.RUnlock()
	if !hasPending || s.s3 == nil {
		return
	}

	data, err := readBackupFile(p.localPath)
	if err != nil {
		// Local file disappeared (e.g. rotated away or removed); drop it from the queue.
		s.mu.Lock()
		s.s3Stat.Failures++
		s.s3Stat.LastError = err.Error()
		s.removePendingLocked(p.filename)
		snap := s.snapshotPendingLocked()
		s.mu.Unlock()
		s.persistPendingS3(snap)
		s.logger.Warn("s3 backup retry aborted: local file unavailable",
			log.String("file", p.filename),
			log.Err(err),
		)
		return
	}

	if err := s.s3.PutObject(ctx, p.s3Key, data); err != nil {
		s.recordS3Failure(err, p.filename, p.localPath, p.s3Key, p.attempts+1, p.createdAt)
		s.logger.Warn("s3 backup retry failed",
			log.String("key", p.s3Key),
			log.Int("attempt", p.attempts+1),
			log.Err(err),
		)
		return
	}

	maxAge := s.cfg.S3.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultS3MaxAge
	}
	deletedS3, rotErr := s.s3.RotateS3(ctx, maxAge)
	if rotErr != nil {
		s.logger.Warn("s3 backup rotation failed", log.Err(rotErr))
	}
	s.recordS3Success(s.now().UTC(), int64(len(data)), p.filename, false)
	s.logger.Info("s3 backup retry succeeded",
		log.String("key", p.s3Key),
		log.Int64("size_bytes", int64(len(data))),
		log.Int("s3_deleted", deletedS3),
	)
}

func (s *Scheduler) recordLocalSuccess(at time.Time, size int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localStat.LastSuccess = at
	s.localStat.LastSizeBytes = size
	s.localStat.LastError = ""
}

func (s *Scheduler) recordLocalFailure(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localStat.Failures++
	s.localStat.LastError = err.Error()
}

func (s *Scheduler) recordS3Success(at time.Time, size int64, filename string, clearAll bool) {
	s.mu.Lock()
	s.s3Stat.LastSuccess = at
	s.s3Stat.LastSizeBytes = size
	s.s3Stat.LastError = ""
	if clearAll {
		s.pending = nil
	} else {
		s.removePendingLocked(filename)
	}
	snap := s.snapshotPendingLocked()
	more := len(s.pending) > 0
	s.mu.Unlock()
	s.persistPendingS3(snap)
	if more {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
}

func (s *Scheduler) recordS3Failure(err error, filename, localPath, s3Key string, attempts int, createdAt time.Time) {
	backoff := s.retryDelay(attempts)
	now := s.now().UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	entry := pendingS3Upload{
		filename:  filename,
		localPath: localPath,
		s3Key:     s3Key,
		attempts:  attempts,
		createdAt: createdAt.UTC(),
		nextRetry: now.Add(backoff),
	}

	s.mu.Lock()
	s.s3Stat.Failures++
	s.s3Stat.LastError = err.Error()
	updated := false
	for i := range s.pending {
		if s.pending[i].filename == filename {
			s.pending[i] = entry
			updated = true
			break
		}
	}
	if !updated {
		s.pending = append(s.pending, entry)
		if len(s.pending) > maxS3PendingEntries {
			s.pending = s.pending[len(s.pending)-maxS3PendingEntries:]
		}
	}
	snap := s.snapshotPendingLocked()
	s.mu.Unlock()
	s.persistPendingS3(snap)
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Scheduler) removePendingLocked(filename string) {
	for i := range s.pending {
		if s.pending[i].filename == filename {
			s.pending = append(s.pending[:i], s.pending[i+1:]...)
			break
		}
	}
	if len(s.pending) == 0 {
		s.pending = nil
	}
}

func (s *Scheduler) snapshotPendingLocked() []persistedS3Pending {
	if len(s.pending) == 0 {
		return nil
	}
	out := make([]persistedS3Pending, len(s.pending))
	for i, p := range s.pending {
		out[i] = persistedS3Pending{
			Filename:  p.filename,
			S3Key:     p.s3Key,
			Attempts:  p.attempts,
			CreatedAt: p.createdAt.UTC(),
		}
	}
	return out
}

func isSafePendingFilename(name string) bool {
	return name != "" && name != "." && name != ".." &&
		!strings.HasPrefix(name, ".") &&
		!strings.ContainsAny(name, "/\\") &&
		filepath.Base(name) == name
}

// persistPendingS3 atomically writes pending S3 upload metadata (0600, temp+sync+rename)
// to <data_dir>/backups/.s3-pending.json, or removes the file when the queue is empty.
// Caller must hold runMu (and must not hold mu).
func (s *Scheduler) persistPendingS3(entries []persistedS3Pending) {
	backupsDir := localBackupsDir(s.dataDir)
	target := filepath.Join(backupsDir, s3PendingFilename)
	if len(entries) == 0 {
		info, err := os.Lstat(target)
		if err != nil {
			return
		}
		if info.Mode()&os.ModeSymlink != 0 {
			s.logger.Warn("refusing to remove symlinked pending S3 queue file", log.String("file", s3PendingFilename))
			return
		}
		if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.logger.Warn("failed to remove pending S3 queue file", log.Err(err))
			return
		}
		if df, err := os.OpenFile(backupsDir, os.O_RDONLY|syscall.O_NOFOLLOW, 0); err == nil { //nolint:gosec // G304: backupsDir is under data_dir
			_ = df.Sync()
			_ = df.Close()
		}
		return
	}

	dir, err := ensureBackupsDir(s.dataDir)
	if err != nil {
		s.logger.Warn("failed to prepare backups directory for pending S3 queue", log.Err(err))
		return
	}
	data, err := json.Marshal(entries)
	if err != nil {
		s.logger.Warn("failed to encode pending S3 queue", log.Err(err))
		return
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		s.logger.Warn("failed to generate temp name for pending S3 queue", log.Err(err))
		return
	}
	tmpPath := filepath.Join(dir, "."+s3PendingFilename+".tmp."+hex.EncodeToString(rnd[:]))
	//nolint:gosec // G304: tmpPath is inside validated backups directory with O_EXCL|O_NOFOLLOW
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, backupFilePerm)
	if err != nil {
		s.logger.Warn("failed to create temp file for pending S3 queue", log.Err(err))
		return
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(backupFilePerm); err != nil {
		_ = f.Close()
		s.logger.Warn("failed to chmod pending S3 queue temp file", log.Err(err))
		return
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		s.logger.Warn("failed to write pending S3 queue temp file", log.Err(err))
		return
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		s.logger.Warn("failed to sync pending S3 queue temp file", log.Err(err))
		return
	}
	if err := f.Close(); err != nil {
		s.logger.Warn("failed to close pending S3 queue temp file", log.Err(err))
		return
	}
	target = filepath.Join(dir, s3PendingFilename)
	if info, err := os.Lstat(target); err == nil && info.Mode()&os.ModeSymlink != 0 {
		s.logger.Warn("refusing to overwrite symlinked pending S3 queue file", log.String("file", s3PendingFilename))
		return
	}
	if err := os.Rename(tmpPath, target); err != nil {
		s.logger.Warn("failed to rename pending S3 queue file", log.Err(err))
		return
	}
	cleanup = false
	if df, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW, 0); err == nil { //nolint:gosec // G304: dir is validated backups dir
		_ = df.Sync()
		_ = df.Close()
	}
}

// loadPendingS3 reloads persisted pending S3 upload metadata on Scheduler creation/start,
// ignoring missing files, recovering gracefully on corrupt files, and skipping entries
// whose local backup file no longer exists or is not a regular file.
func (s *Scheduler) loadPendingS3() {
	backupsDir := localBackupsDir(s.dataDir)
	dirInfo, err := os.Lstat(backupsDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.logger.Warn("failed to inspect backups directory for pending S3 queue", log.Err(err))
		}
		return
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		s.logger.Warn("backups path is not a regular directory; skipping pending S3 queue reload")
		return
	}

	target := filepath.Join(backupsDir, s3PendingFilename)
	info, err := os.Lstat(target)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.logger.Warn("failed to inspect pending S3 queue file", log.Err(err))
		}
		return
	}
	if !info.Mode().IsRegular() {
		s.logger.Warn("pending S3 queue file is not a regular file; ignoring", log.String("file", s3PendingFilename))
		return
	}
	if info.Size() > maxS3PendingFileSize {
		s.logger.Warn("pending S3 queue file exceeds size limit; discarding", log.Int64("size_bytes", info.Size()))
		s.persistPendingS3(nil)
		return
	}

	//nolint:gosec // G304: target is inside validated backupsDir with O_NOFOLLOW
	f, err := os.OpenFile(target, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		s.logger.Warn("failed to open pending S3 queue file", log.Err(err))
		return
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxS3PendingFileSize+1))
	_ = f.Close()
	if readErr != nil || int64(len(raw)) > maxS3PendingFileSize {
		s.logger.Warn("failed to read pending S3 queue file; discarding", log.Err(readErr))
		s.persistPendingS3(nil)
		return
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		s.persistPendingS3(nil)
		return
	}
	var entries []persistedS3Pending
	if trimmed[0] == '{' {
		var single persistedS3Pending
		if err := json.Unmarshal(trimmed, &single); err != nil {
			s.logger.Warn("corrupt pending S3 queue file; discarding", log.Err(err))
			s.persistPendingS3(nil)
			return
		}
		entries = []persistedS3Pending{single}
	} else if err := json.Unmarshal(trimmed, &entries); err != nil {
		s.logger.Warn("corrupt pending S3 queue file; discarding", log.Err(err))
		s.persistPendingS3(nil)
		return
	}

	now := s.now().UTC()
	var loaded []pendingS3Upload
	seen := make(map[string]bool, len(entries))
	changed := false
	for _, e := range entries {
		if !isSafePendingFilename(e.Filename) || strings.TrimSpace(e.S3Key) == "" || seen[e.Filename] {
			changed = true
			continue
		}
		localPath := filepath.Join(backupsDir, e.Filename)
		fi, serr := os.Lstat(localPath)
		if serr != nil || !fi.Mode().IsRegular() {
			s.logger.Warn("skipping pending S3 upload: local backup file missing",
				log.String("file", e.Filename),
			)
			changed = true
			continue
		}
		seen[e.Filename] = true
		attempts := max(e.Attempts, 1)
		createdAt := e.CreatedAt.UTC()
		if createdAt.IsZero() {
			createdAt = fi.ModTime().UTC()
		}
		loaded = append(loaded, pendingS3Upload{
			filename:  e.Filename,
			localPath: localPath,
			s3Key:     e.S3Key,
			attempts:  attempts,
			createdAt: createdAt,
			nextRetry: now.Add(s.retryDelay(attempts)),
		})
		if len(loaded) >= maxS3PendingEntries {
			if len(entries) > len(loaded) {
				changed = true
			}
			break
		}
	}

	s.mu.Lock()
	s.pending = loaded
	snap := s.snapshotPendingLocked()
	s.mu.Unlock()
	if changed {
		s.persistPendingS3(snap)
	}
}

func (s *Scheduler) retryDelay(attempts int) time.Duration {
	if attempts <= 1 {
		return s.retryBase
	}
	d := s.retryBase
	for range attempts - 1 {
		if d >= s.retryMax/2 {
			return s.retryMax
		}
		d *= 2
	}
	return min(d, s.retryMax)
}

// Close zeroes the in-memory backup encryption key copy once the scheduler is no longer used (F17, D-0064).
func (s *Scheduler) Close() {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	clear(s.key)
	s.key = nil
	s.mu.Lock()
	s.hasKey = false
	s.mu.Unlock()
}

// Run starts the daily backup schedule loop and blocks until ctx is canceled.
// Without backup.key, it logs a warning and waits for ctx cancellation without running backups.
func (s *Scheduler) Run(ctx context.Context) {
	defer s.Close()
	if !s.Enabled() {
		s.logger.Warn("automatic backups are disabled: backup.key is not set")
		<-ctx.Done()
		return
	}

	nextScheduled, nextSlotBase := s.nextScheduledSlot(s.now().UTC())
	s.setNextRun(nextScheduled)
	s.logger.Info("backup scheduler started",
		log.String("schedule_utc", s.cfg.Schedule.String()),
		log.Time("next_run", nextScheduled),
		log.Bool("s3_enabled", s.s3 != nil),
	)

	for {
		now := s.now().UTC()
		waitTarget := nextScheduled
		isRetry := false

		s.mu.RLock()
		var hasPending bool
		var nextRetry time.Time
		if len(s.pending) > 0 {
			hasPending = true
			nextRetry = s.pending[0].nextRetry
		}
		s.mu.RUnlock()
		if hasPending && nextRetry.Before(nextScheduled) {
			waitTarget = nextRetry
			isRetry = true
		}

		delay := max(waitTarget.Sub(now), 0)
		var ch <-chan time.Time
		var timer *time.Timer
		if s.after != nil {
			ch = s.after(delay)
		} else {
			timer = time.NewTimer(delay)
			ch = timer.C
		}

		woken := false
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-s.wake:
			if timer != nil {
				timer.Stop()
			}
			woken = true
		case <-ch:
		}
		if woken {
			continue
		}

		if ctx.Err() != nil {
			return
		}

		if isRetry {
			s.retryPendingS3(ctx)
			s.drainWake()
			continue
		}

		// Scheduled daily run supersedes any older pending S3 retry once WriteLocal succeeds (specs/015:33).
		s.runMu.Lock()
		_, _ = s.runOnceLocked(ctx, true)
		s.runMu.Unlock()
		s.drainWake()

		// Advance to the next day's scheduled slot after max(now, nextScheduled),
		// anchored on the pre-jitter nominal slot so midnight rollovers stay ~24h apart.
		afterRun := s.now().UTC()
		if afterRun.Before(nextScheduled) {
			afterRun = nextScheduled
		}
		nextScheduled, nextSlotBase = s.nextScheduledSlotAfter(afterRun, nextSlotBase)
		s.setNextRun(nextScheduled)
	}
}

func (s *Scheduler) setNextRun(t time.Time) {
	s.mu.Lock()
	s.nextRun = t
	s.mu.Unlock()
}

func (s *Scheduler) drainWake() {
	select {
	case <-s.wake:
	default:
	}
}

// nextScheduledTime computes the next daily UTC run strictly after now, adding random jitter <= maxJitter.
func (s *Scheduler) nextScheduledTime(now time.Time) time.Time {
	run, _ := s.nextScheduledSlot(now)
	return run
}

// nextScheduledSlot computes the next daily UTC run strictly after now together with its
// pre-jitter nominal slot base.
func (s *Scheduler) nextScheduledSlot(now time.Time) (run, slotBase time.Time) {
	now = now.UTC()
	base := time.Date(now.Year(), now.Month(), now.Day(), s.cfg.Schedule.Hour, s.cfg.Schedule.Minute, 0, 0, time.UTC)
	if !base.After(now) {
		base = base.AddDate(0, 0, 1)
	}
	return base.Add(s.jitterFn(s.maxJitter)), base
}

// nextScheduledSlotAfter ensures the next daily run lands on a strictly later nominal calendar day
// than prevSlotBase (pre-jitter) so midnight rollovers keep a ~24h cadence instead of skipping a day.
func (s *Scheduler) nextScheduledSlotAfter(now, prevSlotBase time.Time) (run, slotBase time.Time) {
	now = now.UTC()
	prevDay := time.Date(prevSlotBase.UTC().Year(), prevSlotBase.UTC().Month(), prevSlotBase.UTC().Day(), s.cfg.Schedule.Hour, s.cfg.Schedule.Minute, 0, 0, time.UTC)
	base := time.Date(now.Year(), now.Month(), now.Day(), s.cfg.Schedule.Hour, s.cfg.Schedule.Minute, 0, 0, time.UTC)
	if !base.After(now) || !base.After(prevDay) {
		if prevDay.After(base) {
			base = prevDay
		}
		base = base.AddDate(0, 0, 1)
	}
	return base.Add(s.jitterFn(s.maxJitter)), base
}

// List returns both local backups and (if S3 is configured) S3 backups, sorted newest-first.
func (s *Scheduler) List(ctx context.Context) ([]BackupEntry, error) {
	localEntries, err := ListLocal(s.dataDir)
	if err != nil {
		return nil, err
	}
	if s.s3 == nil {
		return localEntries, nil
	}
	s3Entries, err := s.s3.ListBackups(ctx)
	if err != nil {
		return localEntries, err
	}
	all := make([]BackupEntry, 0, len(localEntries)+len(s3Entries))
	all = append(all, localEntries...)
	all = append(all, s3Entries...)
	sortEntriesNewestFirst(all)
	return all, nil
}

// Stats returns Prometheus metrics compatible with metrics.BackupCollector (udns_backup_*).
func (s *Scheduler) Stats() metrics.BackupStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	dests := []metrics.BackupDestinationStats{
		{
			Destination:   "local",
			LastSuccess:   s.localStat.LastSuccess,
			LastSizeBytes: s.localStat.LastSizeBytes,
			Failures:      s.localStat.Failures,
		},
	}
	if s.s3 != nil {
		dests = append(dests, metrics.BackupDestinationStats{
			Destination:   "s3",
			LastSuccess:   s.s3Stat.LastSuccess,
			LastSizeBytes: s.s3Stat.LastSizeBytes,
			Failures:      s.s3Stat.Failures,
		})
	}
	return metrics.BackupStats{Destinations: dests}
}

// Status returns the current backup status and active warnings for /status and CLI status.
func (s *Scheduler) Status() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()

	st := Status{
		Enabled:   s.hasKey,
		S3Enabled: s.s3 != nil,
		Schedule:  s.cfg.Schedule.String(),
		NextRun:   s.nextRun,
		Local:     s.localStat,
	}
	if s.s3 != nil {
		s3Copy := s.s3Stat
		st.S3 = &s3Copy
	}
	if !s.hasKey {
		st.Warnings = append(st.Warnings, Warning{
			Code:   "backup_disabled",
			Detail: "backup.key is not set; automatic backups are disabled.",
		})
	}
	if s.localStat.LastError != "" {
		st.Warnings = append(st.Warnings, Warning{
			Code:   "backup_failed",
			Detail: fmt.Sprintf("Last local backup failed: %s", s.localStat.LastError),
		})
	}
	if s.s3 != nil && s.s3Stat.LastError != "" {
		st.Warnings = append(st.Warnings, Warning{
			Code:   "backup_failed",
			Detail: fmt.Sprintf("Last S3 backup upload failed (retrying until next scheduled backup): %s", s.s3Stat.LastError),
		})
	}
	return st
}

// cryptoRandomJitter draws a uniform random duration in [0, maxDelay] using crypto/rand.
func cryptoRandomJitter(maxDelay time.Duration) time.Duration {
	if maxDelay <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxDelay)+1))
	if err != nil {
		return 0
	}
	return time.Duration(n.Int64())
}

func lastSlash(p string) int {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return i
		}
	}
	return -1
}

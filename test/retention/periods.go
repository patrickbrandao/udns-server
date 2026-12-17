package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/backup"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type s3RetentionConfig struct {
	Endpoint  string
	Bucket    string
	Prefix    string
	Region    string
	AccessKey string
	SecretKey string
}

// runRetentionPeriods verifies every server-enforced retention period of specs/004:
//   - zone history (90d) and dropped_rrset of deleted zones (90d after deletion)
//   - _acme-challenge history (7d)
//   - audit_log (1 year / 365d) and access_log (1 year / 365d)
//   - sync_min (7d): resend batches, tombstones, and reserves (preserved while unconfirmed, purged once confirmed)
//   - local backups (keep = 7)
//   - S3 backups (max_age = 30d)
//   - diagnostic profiles (profiles/, 7d)
//   - temporary files (tmp/, 24h)
//   - log file rotation by age (7d) and size
func runRetentionPeriods(ctx context.Context, baseDir string, s3Cfg *s3RetentionConfig, out io.Writer) error {
	now := time.Now().UTC().Truncate(time.Second)

	// --- 1. Database & local file retention (history 90d, acme 7d, audit 1y, access 1y, sync_min 7d, profiles 7d, tmp 24h) ---
	storeDir := filepath.Join(baseDir, "store")
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(ctx, storeDir)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = st.Close() }()

	originPeer := store.ServerID(0x00000000000000aa)
	watcherPeer := store.ServerID(0x00000000000000bb)
	otherPeer := store.ServerID(0x00000000000000cc)
	for originPeer == st.ServerID() {
		originPeer++
	}
	for watcherPeer == st.ServerID() || watcherPeer == originPeer {
		watcherPeer++
	}
	for otherPeer == st.ServerID() || otherPeer == originPeer || otherPeer == watcherPeer {
		otherPeer++
	}

	mustName := func(s string) dns.Name {
		n, perr := dns.ParseName(s)
		if perr != nil {
			panic(perr)
		}
		return n
	}
	mustData := func(typ dns.Type, val string, origin dns.Name) []byte {
		d, perr := dns.ParseData(typ, val, origin)
		if perr != nil {
			panic(perr)
		}
		return d
	}

	seqs := map[store.ServerID]uint64{}
	applyFrom := func(peer store.ServerID, at time.Time, changes ...store.Change) (store.Version, error) {
		seqs[peer]++
		ver := store.Version{Time: uint64(at.UnixMilli()), Server: peer}
		b := store.Batch{
			Version: ver,
			Origin:  peer,
			Seq:     seqs[peer],
			Author:  "ret-test",
			Source:  store.SourceAPI,
			Time:    at,
			Changes: changes,
		}
		_, aerr := st.Apply(ctx, b)
		return ver, aerr
	}
	applyAt := func(at time.Time, changes ...store.Change) (store.Version, error) {
		return applyFrom(originPeer, at, changes...)
	}

	// All batches from originPeer are applied in strictly ascending timestamp order.
	// 1. Register watcherPeer as an active server in KindServer (-120d) so sync_min checks peer confirmation.
	peerKey := store.Key{Kind: store.KindServer, ID: watcherPeer.String()}
	if _, err := applyAt(now.Add(-120*24*time.Hour), store.Change{
		Key:   peerKey,
		Op:    store.OpPut,
		Value: store.Value{Data: []byte(`{"name":"watcher.ret.test","addresses":["watcher:2054"]}`)},
	}); err != nil {
		return fmt.Errorf("register active peer: %w", err)
	}

	// 2. Deleted zone older than 90d (-100d created, -93d deleted) -> populates dropped_rrset that expires after 90d.
	zDrop := mustName("dropped.ret.test.")
	zkDrop := store.ZoneKey(zDrop)
	tDropCreate := now.Add(-100 * 24 * time.Hour)
	vDropCr := store.Version{Time: uint64(tDropCreate.UnixMilli()), Server: originPeer}
	vDropCreate, err := applyAt(tDropCreate,
		store.Change{Key: zkDrop, Op: store.OpCreate, Value: store.Value{Data: []byte(`{}`)}, Created: store.Creations{Zone: vDropCr}},
		store.Change{Key: store.RRsetKey(zDrop, zDrop, dns.TypeSOA), Op: store.OpPut, Value: store.Value{Raw: &store.RawRRset{TTL: 300, Data: [][]byte{mustData(dns.TypeSOA, "ns1.ret.test. hostmaster.ret.test. 1 3600 600 86400 300", zDrop)}}}, Created: store.Creations{Zone: vDropCr}},
		store.Change{Key: store.RRsetKey(zDrop, zDrop, dns.TypeNS), Op: store.OpPut, Value: store.Value{Raw: &store.RawRRset{TTL: 300, Data: [][]byte{mustData(dns.TypeNS, "ns1.ret.test.", zDrop)}}}, Created: store.Creations{Zone: vDropCr}},
		store.Change{Key: store.RRsetKey(zDrop, mustName("www.dropped.ret.test."), dns.TypeA), Op: store.OpPut, Value: store.Value{Raw: &store.RawRRset{TTL: 300, Data: [][]byte{mustData(dns.TypeA, "192.0.2.99", zDrop)}}}, Created: store.Creations{Zone: vDropCr}},
	)
	if err != nil {
		return fmt.Errorf("create dropped zone: %w", err)
	}

	// 3. Active zone created -95d ago.
	zActive := mustName("active.ret.test.")
	zkActive := store.ZoneKey(zActive)
	soaData := mustData(dns.TypeSOA, "ns1.ret.test. hostmaster.ret.test. 1 3600 600 86400 300", zActive)
	nsData := mustData(dns.TypeNS, "ns1.ret.test.", zActive)
	tCreateActive := now.Add(-95 * 24 * time.Hour)
	vActiveCr := store.Version{Time: uint64(tCreateActive.UnixMilli()), Server: originPeer}
	vCreateActive, err := applyAt(tCreateActive,
		store.Change{Key: zkActive, Op: store.OpCreate, Value: store.Value{Data: []byte(`{}`)}, Created: store.Creations{Zone: vActiveCr}},
		store.Change{Key: store.RRsetKey(zActive, zActive, dns.TypeSOA), Op: store.OpPut, Value: store.Value{Raw: &store.RawRRset{TTL: 300, Data: [][]byte{soaData}}}, Created: store.Creations{Zone: vActiveCr}},
		store.Change{Key: store.RRsetKey(zActive, zActive, dns.TypeNS), Op: store.OpPut, Value: store.Value{Raw: &store.RawRRset{TTL: 300, Data: [][]byte{nsData}}}, Created: store.Creations{Zone: vActiveCr}},
	)
	if err != nil {
		return fmt.Errorf("create active zone: %w", err)
	}
	crActive := store.Creations{Zone: vCreateActive}

	// 4. Delete dropped zone (-93d) & old normal history edit (-92d -> expires 90d).
	if _, err := applyAt(now.Add(-93*24*time.Hour), store.Change{
		Key:     zkDrop,
		Op:      store.OpDelete,
		Created: store.Creations{Zone: vDropCreate},
		Seen:    vDropCreate,
	}); err != nil {
		return fmt.Errorf("delete dropped zone: %w", err)
	}
	if _, err := applyAt(now.Add(-92*24*time.Hour), store.Change{
		Key:     store.RRsetKey(zActive, mustName("old.active.ret.test."), dns.TypeA),
		Op:      store.OpPut,
		Value:   store.Value{Raw: &store.RawRRset{TTL: 300, Data: [][]byte{mustData(dns.TypeA, "192.0.2.1", zActive)}}},
		Created: crActive,
	}); err != nil {
		return fmt.Errorf("apply old history: %w", err)
	}

	// 5. Tombstone older than 7d: create (-12d) and delete (-11d).
	tombKey := store.RRsetKey(zActive, mustName("tomb.active.ret.test."), dns.TypeA)
	if _, err := applyAt(now.Add(-12*24*time.Hour), store.Change{
		Key:     tombKey,
		Op:      store.OpPut,
		Value:   store.Value{Raw: &store.RawRRset{TTL: 300, Data: [][]byte{mustData(dns.TypeA, "192.0.2.40", zActive)}}},
		Created: crActive,
	}); err != nil {
		return fmt.Errorf("apply tombstone seed: %w", err)
	}
	if _, err := applyAt(now.Add(-11*24*time.Hour), store.Change{
		Key:     tombKey,
		Op:      store.OpDelete,
		Created: crActive,
	}); err != nil {
		return fmt.Errorf("apply tombstone delete: %w", err)
	}

	// 6. Recent normal history edit (-10d -> within 90d).
	if _, err := applyAt(now.Add(-10*24*time.Hour), store.Change{
		Key:     store.RRsetKey(zActive, mustName("recent.active.ret.test."), dns.TypeA),
		Op:      store.OpPut,
		Value:   store.Value{Raw: &store.RawRRset{TTL: 300, Data: [][]byte{mustData(dns.TypeA, "192.0.2.2", zActive)}}},
		Created: crActive,
	}); err != nil {
		return fmt.Errorf("apply recent history: %w", err)
	}

	// 7. Old _acme-challenge edit (-9d -> exceeds 7d).
	if _, err := applyAt(now.Add(-9*24*time.Hour), store.Change{
		Key:     store.RRsetKey(zActive, mustName("_acme-challenge.old.active.ret.test."), dns.TypeTXT),
		Op:      store.OpPut,
		Value:   store.Value{Raw: &store.RawRRset{TTL: 60, Data: [][]byte{mustData(dns.TypeTXT, `"old-acme"`, zActive)}}},
		Created: crActive,
	}); err != nil {
		return fmt.Errorf("apply old acme: %w", err)
	}

	// 8. Reserve entry older than 7d: originPeer sets res under C1 at V_win (-8d), while otherPeer
	// sets res under a newer zone creation C2 > C1 at V_res < V_win (-9d), placing V_res in reserve
	// until peers confirm and sync_min (7d) passes (specs/004:48).
	tResWin := now.Add(-8 * 24 * time.Hour)
	tResLose := now.Add(-9 * 24 * time.Hour)
	vOtherCreate := store.Version{Time: uint64(tResLose.Add(-time.Hour).UnixMilli()), Server: otherPeer}
	resKey := store.RRsetKey(zActive, mustName("res.active.ret.test."), dns.TypeA)
	if _, err := applyAt(tResWin, store.Change{
		Key:     resKey,
		Op:      store.OpPut,
		Value:   store.Value{Raw: &store.RawRRset{TTL: 300, Data: [][]byte{mustData(dns.TypeA, "192.0.2.30", zActive)}}},
		Created: crActive,
	}); err != nil {
		return fmt.Errorf("apply reserve winner: %w", err)
	}
	if _, err := applyFrom(otherPeer, tResLose, store.Change{
		Key:     resKey,
		Op:      store.OpPut,
		Value:   store.Value{Raw: &store.RawRRset{TTL: 300, Data: [][]byte{mustData(dns.TypeA, "192.0.2.31", zActive)}}},
		Created: store.Creations{Zone: vOtherCreate},
	}); err != nil {
		return fmt.Errorf("apply reserve entry: %w", err)
	}

	// 9. Recent _acme-challenge edit (-2d -> within 7d).
	if _, err := applyAt(now.Add(-2*24*time.Hour), store.Change{
		Key:     store.RRsetKey(zActive, mustName("_acme-challenge.new.active.ret.test."), dns.TypeTXT),
		Op:      store.OpPut,
		Value:   store.Value{Raw: &store.RawRRset{TTL: 60, Data: [][]byte{mustData(dns.TypeTXT, `"new-acme"`, zActive)}}},
		Created: crActive,
	}); err != nil {
		return fmt.Errorf("apply recent acme: %w", err)
	}

	// Audit entries (1 old: 366d, 1 recent: 10d) and Access entries (1 old: 366d, 1 recent: 10d).
	if _, err := st.RecordAudit(ctx, store.AuditEntry{Time: now.Add(-366 * 24 * time.Hour), Account: "admin", IP: "127.0.0.1", Origin: "api", Action: "old_audit", Target: "x"}); err != nil {
		return err
	}
	if _, err := st.RecordAudit(ctx, store.AuditEntry{Time: now.Add(-10 * 24 * time.Hour), Account: "admin", IP: "127.0.0.1", Origin: "api", Action: "recent_audit", Target: "y"}); err != nil {
		return err
	}
	if _, err := st.RecordAccess(ctx, store.AccessEntry{Time: now.Add(-366 * 24 * time.Hour), Account: "admin", IP: "127.0.0.1", Method: "GET", Route: "/old", Status: 200}); err != nil {
		return err
	}
	if _, err := st.RecordAccess(ctx, store.AccessEntry{Time: now.Add(-10 * 24 * time.Hour), Account: "admin", IP: "127.0.0.1", Method: "GET", Route: "/recent", Status: 200}); err != nil {
		return err
	}

	// Profiles (old: 8d -> expires 7d, recent: 2d -> kept) & temp files (old: 25h -> expires 24h, recent: 2h -> kept).
	profDir := filepath.Join(storeDir, "profiles")
	tmpDir := filepath.Join(storeDir, "tmp")
	if err := os.MkdirAll(profDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return err
	}
	writeDated := func(p string, age time.Duration) error {
		if err := os.WriteFile(p, []byte("payload"), 0o600); err != nil {
			return err
		}
		ts := now.Add(-age)
		return os.Chtimes(p, ts, ts)
	}
	if err := writeDated(filepath.Join(profDir, "old.pprof"), 8*24*time.Hour); err != nil {
		return err
	}
	if err := writeDated(filepath.Join(profDir, "recent.pprof"), 2*24*time.Hour); err != nil {
		return err
	}
	if err := writeDated(filepath.Join(tmpDir, "old.tmp"), 25*time.Hour); err != nil {
		return err
	}
	if err := writeDated(filepath.Join(tmpDir, "recent.tmp"), 2*time.Hour); err != nil {
		return err
	}

	receivedBefore, err := st.Received(ctx)
	if err != nil {
		return err
	}

	// Pass 1: Purge WITHOUT peer confirmation -> sync-bound batches/tombstones/reserves MUST be preserved,
	// while local-only audit (1y), access (1y), dropped_rrset (90d), profiles (7d), and temp files (24h) purge.
	rep1, err := st.Purge(ctx, store.RetentionOptions{})
	if err != nil {
		return fmt.Errorf("purge unconfirmed: %w", err)
	}
	if rep1.AuditEntries != 1 || rep1.AccessEntries != 1 || rep1.DroppedRRsets == 0 || rep1.Profiles != 1 || rep1.TempFiles != 1 {
		return fmt.Errorf("pass 1 (unconfirmed) unexpected purge counts: %+v", rep1)
	}
	if rep1.SyncBatches != 0 || rep1.Tombstones != 0 || rep1.Reserves != 0 {
		return fmt.Errorf("pass 1 purged sync-bound items before peer confirmation: %+v", rep1)
	}

	// Confirm recent audit/access/profile/tmp survived.
	audits, err := st.ListAudit(ctx, store.AuditFilter{Limit: 10})
	if err != nil || len(audits.Items) != 1 || audits.Items[0].Action != "recent_audit" {
		return fmt.Errorf("expected 1 recent audit after purge, got %+v err=%w", audits, err)
	}
	accesses, err := st.ListAccess(ctx, store.AccessFilter{Limit: 10})
	if err != nil || len(accesses.Items) != 1 || accesses.Items[0].Route != "/recent" {
		return fmt.Errorf("expected 1 recent access after purge, got %+v err=%w", accesses, err)
	}
	if _, err := os.Stat(filepath.Join(profDir, "recent.pprof")); err != nil {
		return fmt.Errorf("recent.pprof was wrongly removed: %w", err)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "recent.tmp")); err != nil {
		return fmt.Errorf("recent.tmp was wrongly removed: %w", err)
	}

	// Pass 2: Purge WITH watcherPeer confirming all batches -> old history (>90d), old _acme-challenge (>7d),
	// tombstones (>7d), and reserves (>7d) MUST now be purged!
	rep2, err := st.Purge(ctx, store.RetentionOptions{
		PeerConfirmed: map[store.ServerID]map[store.ServerID]uint64{
			watcherPeer: {originPeer: seqs[originPeer], otherPeer: seqs[otherPeer]},
		},
	})
	if err != nil {
		return fmt.Errorf("purge confirmed: %w", err)
	}
	if rep2.HistoryBatches == 0 || rep2.ACMEHistoryChanges == 0 || rep2.Tombstones == 0 || rep2.Reserves == 0 {
		return fmt.Errorf("pass 2 (confirmed) expected history, acme, tombstones & reserves purged, got: %+v", rep2)
	}

	// Verify recent history (10d) and recent _acme-challenge (2d) survived, and Purge did not propagate batches.
	histAfter, err := st.History(ctx, store.HistoryQuery{Kinds: []store.Kind{store.KindZone, store.KindRRset}, Zone: zActive, Limit: 50})
	if err != nil {
		return err
	}
	foundRecentA, foundRecentACME, foundOldACME := false, false, false
	for _, hb := range histAfter {
		for _, ch := range hb.Changes {
			n := ch.Key.Name.Lower().String()
			if n == "recent.active.ret.test." {
				foundRecentA = true
			}
			if n == "_acme-challenge.new.active.ret.test." {
				foundRecentACME = true
			}
			if n == "_acme-challenge.old.active.ret.test." {
				foundOldACME = true
			}
		}
	}
	if !foundRecentA || !foundRecentACME || foundOldACME {
		return fmt.Errorf("unexpected history after 90d/7d purge: recentA=%t recentACME=%t oldACME=%t", foundRecentA, foundRecentACME, foundOldACME)
	}
	receivedAfter, err := st.Received(ctx)
	if err != nil {
		return err
	}
	if receivedAfter[originPeer] != receivedBefore[originPeer] || receivedAfter[st.ServerID()] != receivedBefore[st.ServerID()] {
		return fmt.Errorf("purge altered sync Received state: before=%v after=%v", receivedBefore, receivedAfter)
	}

	// --- 2. Local backup rotation (keep = 7 copies, specs/004:63) ---
	bkpDir := filepath.Join(baseDir, "local-backups")
	if err := os.MkdirAll(filepath.Join(bkpDir, "backups"), 0o700); err != nil {
		return err
	}
	for i := range 9 {
		ts := now.Add(-time.Duration(9-i) * 24 * time.Hour)
		fname := fmt.Sprintf("udns-backup-%s-ret1.udnsbak", ts.Format("20060102T150405.000Z"))
		if err := os.WriteFile(filepath.Join(bkpDir, "backups", fname), []byte("encrypted"), 0o600); err != nil {
			return err
		}
	}
	removedLocal, err := backup.RotateLocal(bkpDir, 7)
	if err != nil || removedLocal != 2 {
		return fmt.Errorf("backup.RotateLocal(keep=7): removed=%d err=%w (want 2)", removedLocal, err)
	}
	keptLocal, err := backup.ListLocal(bkpDir)
	if err != nil || len(keptLocal) != 7 {
		return fmt.Errorf("backup.ListLocal after rotate: len=%d err=%w (want 7)", len(keptLocal), err)
	}

	// --- 3. S3 backup rotation (max_age = 30d, specs/004:64) ---
	if s3Cfg != nil && s3Cfg.Endpoint != "" {
		s3c, err := backup.NewS3Client(config.BackupS3{
			Endpoint:  s3Cfg.Endpoint,
			Bucket:    s3Cfg.Bucket,
			Prefix:    s3Cfg.Prefix,
			Region:    s3Cfg.Region,
			AccessKey: config.NewSecret(s3Cfg.AccessKey),
			SecretKey: config.NewSecret(s3Cfg.SecretKey),
			MaxAge:    30 * 24 * time.Hour,
		}, "ret-s3.test", nil, func() time.Time { return now })
		if err != nil {
			return fmt.Errorf("NewS3Client: %w", err)
		}
		oldKey := s3c.ObjectKey(fmt.Sprintf("udns-backup-%s-ret-s3.test.udnsbak", now.Add(-31*24*time.Hour).Format("20060102T150405.000Z")))
		newKey := s3c.ObjectKey(fmt.Sprintf("udns-backup-%s-ret-s3.test.udnsbak", now.Add(-1*24*time.Hour).Format("20060102T150405.000Z")))
		if err := s3c.PutObject(ctx, oldKey, []byte("old-backup-bytes")); err != nil {
			return fmt.Errorf("S3 PutObject old: %w", err)
		}
		if err := s3c.PutObject(ctx, newKey, []byte("new-backup-bytes")); err != nil {
			return fmt.Errorf("S3 PutObject new: %w", err)
		}
		deletedS3, err := s3c.RotateS3(ctx, 30*24*time.Hour)
		if err != nil || deletedS3 != 1 {
			return fmt.Errorf("S3 RotateS3(30d): deleted=%d err=%w (want 1)", deletedS3, err)
		}
		remS3, err := s3c.ListBackups(ctx)
		if err != nil || len(remS3) != 1 || remS3[0].Key != newKey {
			return fmt.Errorf("S3 ListBackups after RotateS3: got %+v err=%w", remS3, err)
		}
	}

	// --- 4. Log file rotation by size and age (7d, specs/004:41) ---
	logDir := filepath.Join(baseDir, "logrot")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return err
	}
	var clk atomic.Int64
	clk.Store(now.Add(-10 * 24 * time.Hour).UnixNano())
	logger, err := ulog.New(ulog.Options{
		Server:  "ret-log.test",
		Service: []ulog.Destination{ulog.DestFile},
		File: ulog.FileOptions{
			Dir:     logDir,
			MaxSize: 2048,
			MaxAge:  7 * 24 * time.Hour,
		},
		Now: func() time.Time { return time.Unix(0, clk.Load()).UTC() },
	})
	if err != nil {
		return fmt.Errorf("ulog.New for rotation: %w", err)
	}
	payload := strings.Repeat("a", 300)
	for i := range 20 {
		logger.Info("old-log-entry", ulog.Int("i", i), ulog.String("pad", payload))
	}
	clk.Store(now.UnixNano())
	for i := range 20 {
		logger.Info("new-log-entry", ulog.Int("i", i), ulog.String("pad", payload))
	}
	if err := logger.Shutdown(ctx); err != nil {
		return fmt.Errorf("ulog shutdown: %w", err)
	}
	logEntries, err := os.ReadDir(logDir)
	if err != nil || len(logEntries) == 0 {
		return fmt.Errorf("log rotation dir empty: err=%w", err)
	}
	var (
		totalBytes int64
		foundNew   bool
	)
	for _, e := range logEntries {
		info, ierr := e.Info()
		if ierr != nil {
			return ierr
		}
		totalBytes += info.Size()
		raw, rerr := os.ReadFile(filepath.Join(logDir, e.Name())) //nolint:gosec // G304: test log dir
		if rerr != nil {
			return rerr
		}
		if bytes.Contains(raw, []byte("old-log-entry")) {
			return fmt.Errorf("log file %s still contains expired old-log-entry (>7d)", e.Name())
		}
		if bytes.Contains(raw, []byte("new-log-entry")) {
			foundNew = true
		}
	}
	if totalBytes == 0 || totalBytes > 2048 {
		return fmt.Errorf("log rotation totalBytes=%d, want 1..2048 (max_size violated)", totalBytes)
	}
	if !foundNew {
		return fmt.Errorf("log rotation did not preserve any new-log-entry records")
	}

	_, _ = fmt.Fprintf(out, "retention: all specs/004 periods verified (history 90d=%d, dropped=%d, acme 7d=%d, audit 1y=%d, access 1y=%d, tombstones=%d, reserves=%d, profiles 7d=%d, tmp 24h=%d, local backups keep=7, S3 30d, log rotation)\n",
		rep2.HistoryBatches, rep1.DroppedRRsets, rep2.ACMEHistoryChanges, rep1.AuditEntries, rep1.AccessEntries, rep2.Tombstones, rep2.Reserves, rep1.Profiles, rep1.TempFiles)
	return nil
}

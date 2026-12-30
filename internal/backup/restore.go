package backup

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// Batch size safety budgets for RestoreZone commits (below store.MaxBatchItems=1000 and MaxBatchSize=1 MiB).
	maxRestoreBatchItems = 500
	maxRestoreBatchBytes = 512 << 10
)

// Test-overridable batch size budget; defaults to maxRestoreBatchBytes.
var restoreBatchBytesLimit = maxRestoreBatchBytes

// RestoreResult summarizes a completed --new-group restoration.
type RestoreResult struct {
	NewServerID store.ServerID `json:"new_server_id"`
	Header      Header         `json:"-"`
	Info        VerifyResult   `json:"backup"`
}

// RestoreZoneResult summarizes a completed --zone restoration into a live store.
type RestoreZoneResult struct {
	Zone                  string          `json:"zone"`
	Created               bool            `json:"created"`
	RRsetsRestored        int             `json:"rrsets_restored"`
	GenerateRulesRestored int             `json:"generate_rules_restored,omitempty"`
	ChangesApplied        int             `json:"changes_applied"`
	Batches               []store.Version `json:"batches,omitempty"`
}

// RestoreNewGroup validates backupPath completely before touching targetDataDir, refuses
// existing data unless force is true, and builds a clean database with a fresh master.key,
// fresh ServerID, and unset group_id using store.ImportBackupSnapshotSpool (specs/015).
// All zones, RRsets, DNSSEC keys (preserving the exact DS), accounts, permissions, tokens,
// TSIG keys, and history are restored in streaming mode without sessions or access logs.
func RestoreNewGroup(ctx context.Context, backupPath string, key []byte, targetDataDir string, force bool) (*RestoreResult, error) {
	if targetDataDir == "" {
		return nil, errors.New("backup: target data directory is empty")
	}
	if err := validateKey(key); err != nil {
		return nil, err
	}

	// 1. Read, decrypt in-place, and validate the entire backup BEFORE touching targetDataDir (specs/015:60).
	data, err := readBackupFile(backupPath)
	if err != nil {
		return nil, err
	}
	defer func() {
		clear(data)
		data = nil
	}()
	totalSize := int64(len(data))
	hdr, compressed, err := decryptBackupBytes(data, key, currentSchemaVersion(), true)
	if err != nil {
		return nil, err
	}
	summary, err := decodeCompressedStream(compressed, hdr, totalSize, true, nil)
	if err != nil {
		return nil, err
	}

	targetAbs, err := filepath.Abs(targetDataDir)
	if err != nil {
		return nil, fmt.Errorf("backup: resolve target directory: %w", err)
	}

	// 2. Check for existing database files before creating or modifying anything (specs/015:46).
	hasData, err := targetHasStoreData(targetAbs)
	if err != nil {
		return nil, err
	}
	if hasData && !force {
		return nil, ErrTargetNotEmpty
	}

	// 3. Ensure targetDataDir exists and lock it exclusively so we never race a running server.
	if err := os.MkdirAll(targetAbs, 0o750); err != nil {
		return nil, fmt.Errorf("backup: create target data directory: %w", err)
	}
	lockFile, err := lockDirectory(targetAbs)
	if err != nil {
		return nil, err
	}
	defer func() { _ = lockFile.Close() }()

	// Re-check for existing database files under the exclusive directory lock when !force
	// so a concurrent restore/server startup cannot slip through the pre-lock window.
	if !force {
		hasData, err := targetHasStoreData(targetAbs)
		if err != nil {
			return nil, err
		}
		if hasData {
			return nil, ErrTargetNotEmpty
		}
	}

	// Reject symlinks at critical database paths and stale schema sidecars before writing.
	for _, name := range []string{"udns.db", "udns.db-wal", "udns.db-shm", "master.key"} {
		if info, lerr := os.Lstat(filepath.Join(targetAbs, name)); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("backup: target %s: %w", name, ErrSymlink)
		}
	}
	if err := checkOldStoreSidecars(targetAbs); err != nil {
		return nil, err
	}

	// 4. Stage the restored database in a private temporary folder inside targetAbs so any
	// import failure leaves existing files untouched.
	stageDir, err := os.MkdirTemp(targetAbs, ".udns-restore-*")
	if err != nil {
		return nil, fmt.Errorf("backup: create staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()
	if err := os.Chmod(stageDir, 0o700); err != nil { //nolint:gosec // G302: private staging directory needs 0700
		return nil, fmt.Errorf("backup: chmod staging directory: %w", err)
	}

	st, err := store.Open(ctx, stageDir)
	if err != nil {
		return nil, fmt.Errorf("backup: initialize staged store: %w", err)
	}
	spool, err := st.NewSnapshotSpool()
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("backup: create restore spool: %w", err)
	}
	defer func() { _ = spool.Close() }()
	spoolErr := streamCompressedFramesToSpool(compressed, spool)
	// Wipe and release the decrypted archive buffer before SQLite import starts so the
	// compressed archive and the live import transaction never coexist in memory.
	clear(data)
	data = nil
	if spoolErr != nil {
		_ = spool.Close()
		_ = st.Close()
		return nil, spoolErr
	}
	importErr := st.ImportBackupSnapshotSpool(ctx, spool, true)
	closeSpoolErr := spool.Close()
	if importErr != nil {
		_ = st.Close()
		return nil, fmt.Errorf("backup: import snapshot: %w", importErr)
	}
	if closeSpoolErr != nil {
		_ = st.Close()
		return nil, fmt.Errorf("backup: close restore spool: %w", closeSpoolErr)
	}
	newID := st.ServerID()
	if err := st.Close(); err != nil {
		return nil, fmt.Errorf("backup: close staged store: %w", err)
	}

	// 5. Preserve a temporary copy of the existing master.key (if any) inside stageDir
	// before replacing master.key and udns.db so a failed udns.db rename can roll back
	// master.key without leaving the old database unreadable or destroying its WAL sidecars.
	stageMaster := filepath.Join(stageDir, "master.key")
	dstMaster := filepath.Join(targetAbs, "master.key")
	oldMasterBak := filepath.Join(stageDir, "master.key.prev")
	hadOldMaster, err := copyExistingFile(dstMaster, oldMasterBak)
	if err != nil {
		return nil, fmt.Errorf("backup: preserve existing master.key: %w", err)
	}

	if err := os.Rename(stageMaster, dstMaster); err != nil {
		return nil, fmt.Errorf("backup: install master.key: %w", err)
	}

	stageDB := filepath.Join(stageDir, "udns.db")
	dstDB := filepath.Join(targetAbs, "udns.db")
	if err := os.Rename(stageDB, dstDB); err != nil {
		if hadOldMaster {
			if rerr := os.Rename(oldMasterBak, dstMaster); rerr != nil {
				return nil, fmt.Errorf("backup: install udns.db: %w (rollback master.key: %w)", err, rerr)
			}
		} else {
			_ = os.Remove(dstMaster)
		}
		return nil, fmt.Errorf("backup: install udns.db: %w", err)
	}

	// Remove stale database sidecar files only after udns.db is atomically in place.
	if err := cleanOldStoreSidecars(targetAbs); err != nil {
		return nil, err
	}
	// If WAL remained in staging (unexpected after Close, but handled safely), move it too.
	for _, side := range []string{"udns.db-wal", "udns.db-shm"} {
		src := filepath.Join(stageDir, side)
		if _, statErr := os.Lstat(src); statErr == nil {
			if err := os.Rename(src, filepath.Join(targetAbs, side)); err != nil {
				return nil, fmt.Errorf("backup: install %s: %w", side, err)
			}
		}
	}

	// Fsync target directory so renames are durable.
	if df, derr := os.OpenFile(targetAbs, os.O_RDONLY, 0); derr == nil { //nolint:gosec // G304: targetAbs is the validated restore directory
		_ = df.Sync()
		_ = df.Close()
	}

	return &RestoreResult{
		NewServerID: newID,
		Header:      hdr,
		Info:        summary,
	}, nil
}

func targetHasStoreData(dir string) (bool, error) {
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("backup: stat target data directory: %w", err)
	}
	if !info.IsDir() {
		return false, errors.New("backup: target data path is not a directory")
	}
	for _, name := range []string{"udns.db", "udns.db-wal", "udns.db-shm", "master.key"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("backup: stat %s: %w", name, err)
		}
	}
	return false, nil
}

func lockDirectory(dir string) (*os.File, error) {
	//nolint:gosec // G304: dir is the validated target data directory
	f, err := os.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("backup: open target directory: %w", err)
	}
	raw, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("backup: lock target directory: %w", err)
	}
	var lockErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		for {
			lockErr = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB)
			if !errors.Is(lockErr, syscall.EINTR) {
				return
			}
		}
	})
	if err := errors.Join(ctrlErr, lockErr); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("backup: target directory is locked by a running server: %w", store.ErrInUse)
		}
		return nil, fmt.Errorf("backup: lock target directory: %w", err)
	}
	return f, nil
}

// copyExistingFile copies src to dst with 0o600 permissions if src exists, rejecting symlinks.
// It returns (false, nil) when src does not exist.
func copyExistingFile(src, dst string) (bool, error) {
	//nolint:gosec // G304: src is the validated target master.key path; O_NOFOLLOW rejects symlinks
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if info, lerr := os.Lstat(src); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return false, ErrSymlink
		}
		return false, err
	}
	defer func() { _ = in.Close() }()

	info, err := in.Stat()
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", filepath.Base(src))
	}
	const maxCopyExistingFileSize = 1 << 20
	data, err := io.ReadAll(io.LimitReader(in, maxCopyExistingFileSize+1))
	if err != nil {
		return false, err
	}
	defer clear(data)
	if len(data) > maxCopyExistingFileSize {
		return false, fmt.Errorf("%w: %s exceeds %d bytes", ErrPayloadTooLarge, filepath.Base(src), maxCopyExistingFileSize)
	}

	//nolint:gosec // G304: dst is inside the private 0700 staging directory
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	if _, err := out.Write(data); err != nil {
		_ = out.Close()
		return false, err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return false, err
	}
	if err := out.Close(); err != nil {
		return false, err
	}
	return true, nil
}

func checkOldStoreSidecars(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("backup: read target directory: %w", err)
	}
	for _, e := range entries {
		name := e.Name()
		if name == "udns.db-wal" || name == "udns.db-shm" || strings.HasPrefix(name, "udns.db.schema-") {
			full := filepath.Join(dir, name)
			if fi, lerr := os.Lstat(full); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("backup: target %s: %w", name, ErrSymlink)
			}
		}
	}
	return nil
}

func cleanOldStoreSidecars(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("backup: read target directory: %w", err)
	}
	for _, e := range entries {
		name := e.Name()
		if name == "udns.db-wal" || name == "udns.db-shm" || strings.HasPrefix(name, "udns.db.schema-") {
			full := filepath.Join(dir, name)
			if fi, lerr := os.Lstat(full); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("backup: remove %s: %w", name, ErrSymlink)
			}
			if err := os.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("backup: remove stale %s: %w", name, err)
			}
		}
	}
	return nil
}

// RestoreZone validates backupPath, extracts the requested zone (default zone metadata,
// named views, and active RRsets for both default and named views), and applies it as a
// new edit (store.SourceCLI) in liveStore so it propagates across the synchronization
// group like any other edit (specs/015:42).
func RestoreZone(ctx context.Context, backupPath string, key []byte, liveStore *store.Store, zoneName string, author string) (*RestoreZoneResult, error) {
	if liveStore == nil {
		return nil, errors.New("backup: live store is nil")
	}
	zname, err := dns.ParseName(strings.TrimSpace(zoneName))
	if err != nil || zname.IsRoot() {
		return nil, fmt.Errorf("%w: invalid zone name %q", ErrZoneNotFound, zoneName)
	}
	zname = zname.Lower()
	if author == "" {
		author = "cli"
	}

	// 1. Stream-validate the entire backup file before reading or writing liveStore,
	// retaining only metadata and editable RRsets belonging to zk while discarding all
	// other zones, secrets, and history chunks as they pass.
	zk := store.ZoneKey(zname)
	ext := newZoneExtractor(zk)
	if _, _, err := streamBackupFile(backupPath, key, currentSchemaVersion(), func(chunk store.SnapshotChunk) error {
		ext.addChunk(chunk)
		return nil
	}); err != nil {
		return nil, err
	}

	// 2. Finalize the default zone, named views, and active RRsets for zk.
	ez, err := ext.finish()
	if err != nil {
		return nil, err
	}

	// 3. Inspect current live state for zk.
	curZone, err := liveStore.Item(ctx, zk)
	zoneExists := true
	if errors.Is(err, store.ErrNotFound) {
		zoneExists = false
	} else if err != nil {
		return nil, fmt.Errorf("backup: inspect live zone %s: %w", zname, err)
	}

	totalRRsets := len(ez.rrsets)
	totalGenerate := len(ez.generateRules)
	for _, v := range ez.views {
		totalRRsets += len(v.rrsets)
		totalGenerate += len(v.generateRules)
	}
	res := &RestoreZoneResult{
		Zone:                  zname.String(),
		Created:               !zoneExists,
		RRsetsRestored:        totalRRsets,
		GenerateRulesRestored: totalGenerate,
	}

	if !zoneExists {
		batches, applied, err := commitNewZone(ctx, liveStore, zk, ez, author)
		if err != nil {
			return nil, err
		}
		res.ChangesApplied = applied
		res.Batches = batches
		return res, nil
	}

	// Zone already exists: diff default zone, named views, RRsets, and $GENERATE rules
	// across all views, grouping RRsets per owner name so CNAME swaps stay atomic.
	curSets, err := liveStore.Items(ctx, store.Query{Kind: store.KindRRset, Zone: &zk.Zone, View: zk.View})
	if err != nil {
		return nil, fmt.Errorf("backup: list live rrsets of %s: %w", zname, err)
	}
	curGenRules, err := liveStore.Items(ctx, store.Query{Kind: store.KindGenerateRule, Zone: &zk.Zone, View: zk.View})
	if err != nil {
		return nil, fmt.Errorf("backup: list live generate rules of %s: %w", zname, err)
	}
	allZones, err := liveStore.Items(ctx, store.Query{Kind: store.KindZone})
	if err != nil {
		return nil, fmt.Errorf("backup: list live views of %s: %w", zname, err)
	}
	curViews := make(map[string]store.Item)
	for _, it := range allZones {
		if it.Key.Zone.Equal(zk.Zone) && it.Key.View != "" {
			curViews[it.Key.View] = it
		}
	}
	curViewSets := make(map[string][]store.Item, len(ez.views))
	curViewGenRules := make(map[string][]store.Item, len(ez.views))
	for _, v := range ez.views {
		vName := v.item.Key.View
		if _, exists := curViews[vName]; !exists {
			continue
		}
		vSets, err := liveStore.Items(ctx, store.Query{Kind: store.KindRRset, Zone: &zk.Zone, View: vName})
		if err != nil {
			return nil, fmt.Errorf("backup: list live rrsets of %s view %s: %w", zname, vName, err)
		}
		curViewSets[vName] = vSets
		vGen, err := liveStore.Items(ctx, store.Query{Kind: store.KindGenerateRule, Zone: &zk.Zone, View: vName})
		if err != nil {
			return nil, fmt.Errorf("backup: list live generate rules of %s view %s: %w", zname, vName, err)
		}
		curViewGenRules[vName] = vGen
	}

	batches, applied, err := commitExistingZoneDiff(ctx, liveStore, zk, curZone, curSets, curGenRules, curViews, curViewSets, curViewGenRules, ez, author)
	if err != nil {
		return nil, err
	}
	res.ChangesApplied = applied
	res.Batches = batches
	return res, nil
}

type extractedView struct {
	item          store.SnapshotItem
	rrsets        []store.SnapshotRRset
	generateRules []store.SnapshotItem
}

type extractedZone struct {
	zone          store.SnapshotItem
	rrsets        []store.SnapshotRRset
	generateRules []store.SnapshotItem
	views         []extractedView // sorted by item.Key.View
}

type zoneExtractor struct {
	zk                 store.Key
	zoneItem           store.SnapshotItem
	foundZone          bool
	rawViews           map[string]store.SnapshotItem
	rawDefaultSets     []store.SnapshotRRset
	rawViewSets        map[string][]store.SnapshotRRset
	rawDefaultGenRules []store.SnapshotItem
	rawViewGenRules    map[string][]store.SnapshotItem
}

func newZoneExtractor(zk store.Key) *zoneExtractor {
	return &zoneExtractor{
		zk:              zk,
		rawViews:        make(map[string]store.SnapshotItem),
		rawViewSets:     make(map[string][]store.SnapshotRRset),
		rawViewGenRules: make(map[string][]store.SnapshotItem),
	}
}

// addChunk filters a single streamed snapshot chunk, retaining only KindZone items,
// KindGenerateRule items, and live editable KindRRset entries belonging to e.zk.Zone.
func (e *zoneExtractor) addChunk(chunk store.SnapshotChunk) {
	for _, it := range chunk.Items {
		if !it.Key.Zone.Equal(e.zk.Zone) {
			continue
		}
		switch it.Key.Kind {
		case store.KindZone:
			it.Private = nil
			if it.Key.View == "" {
				e.zoneItem = it
				e.foundZone = true
			} else {
				e.rawViews[it.Key.View] = it
			}
		case store.KindGenerateRule:
			if it.Value.IsZero() {
				continue
			}
			it.Private = nil
			if it.Key.View == "" {
				e.rawDefaultGenRules = append(e.rawDefaultGenRules, it)
			} else {
				e.rawViewGenRules[it.Key.View] = append(e.rawViewGenRules[it.Key.View], it)
			}
		}
	}
	for _, rr := range chunk.RRsets {
		if rr.Key.Kind != store.KindRRset || !rr.Key.Zone.Equal(e.zk.Zone) {
			continue
		}
		if rr.Value.IsZero() || !rr.Key.Type.Editable() {
			continue
		}
		if rr.Key.View == "" {
			e.rawDefaultSets = append(e.rawDefaultSets, rr)
		} else if rr.Key.Type != dns.TypeSOA {
			e.rawViewSets[rr.Key.View] = append(e.rawViewSets[rr.Key.View], rr)
		}
	}
}

// finish settles the default KindZone metadata, all active named views, active RRsets,
// and active KindGenerateRule items for both default and named views of e.zk.
func (e *zoneExtractor) finish() (extractedZone, error) {
	zoneItem := e.zoneItem
	if !e.foundZone || zoneItem.Value.IsZero() {
		return extractedZone{}, fmt.Errorf("%w: %s", ErrZoneNotFound, e.zk.Zone)
	}

	defaultFloor := zoneItem.Floor
	defaultSets := filterAndSettleBackupRRsets(e.rawDefaultSets, defaultFloor, false)
	defaultGenRules := filterBackupGenerateRules(e.rawDefaultGenRules, defaultFloor)

	// Migrate legacy pre-0008 ZoneData.RRsetMeta entries onto the restored RRsets and
	// strip rrset_meta from KindZone so restored zones use per-RRset metadata (D-0008).
	if hasLegacyRRsetMeta(zoneItem.Value.Data) {
		if legacyMeta := store.ParseZoneData(zoneItem.Value.Data).RRsetMeta; len(legacyMeta) > 0 {
			for i := range defaultSets {
				rr := &defaultSets[i]
				if rr.Value.Meta != nil || (rr.Value.Raw != nil && len(rr.Value.Raw.Meta) > 0) {
					continue
				}
				if lm, ok := legacyMeta[store.RRsetMetaKey(rr.Key.Name, rr.Key.Type)]; ok && !lm.IsZero() {
					cp := lm
					rr.Value.Meta = &cp
					if rr.Value.Raw != nil {
						rawCopy := *rr.Value.Raw
						rawCopy.Meta = store.EncodeRRsetMeta(cp)
						rr.Value.Raw = &rawCopy
					}
				}
			}
		}
		obj := map[string]json.RawMessage{}
		if err := json.Unmarshal(zoneItem.Value.Data, &obj); err == nil {
			delete(obj, "rrset_meta")
			if len(obj) == 0 {
				zoneItem.Value.Data = json.RawMessage(`{}`)
			} else if b, merr := json.Marshal(obj); merr == nil {
				zoneItem.Value.Data = json.RawMessage(b)
			}
		}
	}

	var views []extractedView
	for vName, vItem := range e.rawViews {
		if vItem.Value.IsZero() {
			continue
		}
		if !defaultFloor.IsZero() {
			if (!vItem.OwnerCreated.IsZero() && vItem.OwnerCreated.Less(defaultFloor)) ||
				(!vItem.Created.Zone.IsZero() && vItem.Created.Zone.Less(defaultFloor)) {
				continue
			}
		}
		vItem.Key.Zone = vItem.Key.Zone.Lower()
		viewFloor := vItem.Floor
		if viewFloor.Less(defaultFloor) {
			viewFloor = defaultFloor
		}
		views = append(views, extractedView{
			item:          vItem,
			rrsets:        filterAndSettleBackupRRsets(e.rawViewSets[vName], viewFloor, true),
			generateRules: filterBackupGenerateRules(e.rawViewGenRules[vName], viewFloor),
		})
	}
	slices.SortFunc(views, func(a, b extractedView) int {
		return cmp.Compare(a.item.Key.View, b.item.Key.View)
	})

	return extractedZone{
		zone:          zoneItem,
		rrsets:        defaultSets,
		generateRules: defaultGenRules,
		views:         views,
	}, nil
}

// filterBackupGenerateRules keeps live KindGenerateRule items created at or above floor,
// sorted canonically by ID.
func filterBackupGenerateRules(raw []store.SnapshotItem, floor store.Version) []store.SnapshotItem {
	var out []store.SnapshotItem
	for _, it := range raw {
		if it.Value.IsZero() {
			continue
		}
		if !floor.IsZero() && it.Created.Zone.Less(floor) {
			continue
		}
		it.Key.Zone = it.Key.Zone.Lower()
		out = append(out, it)
	}
	slices.SortFunc(out, func(a, b store.SnapshotItem) int {
		return cmp.Compare(a.Key.ID, b.Key.ID)
	})
	return out
}

// filterAndSettleBackupRRsets keeps only live editable RRsets belonging to the current
// creation (at or above floor) and resolves CNAME vs non-CNAME conflicts per owner name
// using the store's newest-version-wins rule (D-0017).
func filterAndSettleBackupRRsets(rawSets []store.SnapshotRRset, floor store.Version, isView bool) []store.SnapshotRRset {
	byName := make(map[dns.Name][]store.SnapshotRRset)
	for _, rr := range rawSets {
		if rr.Value.IsZero() || rr.Created.Less(floor) || !rr.Key.Type.Editable() {
			continue
		}
		if isView && rr.Key.Type == dns.TypeSOA {
			continue
		}
		rr.Key.Zone = rr.Key.Zone.Lower()
		rr.Key.Name = rr.Key.Name.Lower()
		byName[rr.Key.Name] = append(byName[rr.Key.Name], rr)
	}

	var active []store.SnapshotRRset
	for _, sets := range byName {
		active = append(active, settleActiveBackupRRsets(sets)...)
	}
	slices.SortFunc(active, func(a, b store.SnapshotRRset) int {
		return cmp.Or(a.Key.Name.Compare(b.Key.Name), cmp.Compare(a.Key.Type, b.Key.Type))
	})
	return active
}

// settleActiveBackupRRsets resolves CNAME vs non-CNAME conflicts at one owner name
// identically to store (the newest version wins, D-0017).
func settleActiveBackupRRsets(sets []store.SnapshotRRset) []store.SnapshotRRset {
	var cname *store.SnapshotRRset
	var newestOther store.Version
	hasOther := false
	for i := range sets {
		if sets[i].Key.Type == dns.TypeCNAME {
			cname = &sets[i]
		} else {
			hasOther = true
			if newestOther.Less(sets[i].Version) {
				newestOther = sets[i].Version
			}
		}
	}
	if cname == nil || !hasOther {
		return sets
	}
	if newestOther.Less(cname.Version) {
		return []store.SnapshotRRset{*cname}
	}
	out := make([]store.SnapshotRRset, 0, len(sets)-1)
	for _, s := range sets {
		if s.Key.Type != dns.TypeCNAME {
			out = append(out, s)
		}
	}
	return out
}

func editItemForBackupRRset(rr store.SnapshotRRset, base store.Version) store.EditItem {
	val := rr.Value
	if val.RRset != nil {
		v := store.Value{RRset: val.RRset, Meta: val.Meta}
		if val.Raw != nil && len(val.Raw.Meta) > 0 {
			v.Raw = &store.RawRRset{TTL: val.Raw.TTL, Data: val.Raw.Data, Meta: val.Raw.Meta}
		}
		val = v
	} else if val.Raw != nil {
		val = store.Value{Raw: val.Raw, Meta: val.Meta}
	}
	return store.EditItem{
		Key:   rr.Key,
		Base:  base,
		Value: val,
	}
}

func estimateValueSize(v store.Value) int {
	n := len(v.Data)
	if v.Raw != nil {
		n += 4 + len(v.Raw.Meta)
		for _, d := range v.Raw.Data {
			n += len(d) + 8
		}
	} else if v.RRset != nil {
		n += 4
		for r := range v.RRset.Records() {
			n += len(r.Data) + 8
		}
		if v.Meta != nil && !v.Meta.IsZero() {
			n += len(store.EncodeRRsetMeta(*v.Meta))
		}
	}
	return n
}

func estimateEditItemSize(it store.EditItem, prev store.Value) int {
	return 128 + it.Key.Zone.Len() + len(it.Key.View) + it.Key.Name.Len() + len(it.Key.Account) + len(it.Key.ID) +
		estimateValueSize(it.Value) + len(it.Private) + estimateValueSize(prev)
}

func commitNewZone(ctx context.Context, liveStore *store.Store, zk store.Key, ez extractedZone, author string) ([]store.Version, int, error) {
	// Put default KindZone, apex SOA, and apex NS first so the initial batch satisfies ErrZoneNeeds.
	first := []store.EditItem{{Key: zk, Value: ez.zone.Value}}
	var rest []store.EditItem
	for _, rr := range ez.rrsets {
		ei := editItemForBackupRRset(rr, store.Version{})
		if rr.Key.Name.Equal(zk.Zone) && (rr.Key.Type == dns.TypeSOA || rr.Key.Type == dns.TypeNS) {
			first = append(first, ei)
		} else {
			rest = append(rest, ei)
		}
	}
	for _, gr := range ez.generateRules {
		rest = append(rest, store.EditItem{Key: gr.Key, Value: gr.Value})
	}
	// Follow with each named view (KindZone before its overridden RRsets and $GENERATE rules
	// so every view exists before or within the same batch as its items).
	for _, v := range ez.views {
		rest = append(rest, store.EditItem{Key: v.item.Key, Value: v.item.Value})
		for _, rr := range v.rrsets {
			rest = append(rest, editItemForBackupRRset(rr, store.Version{}))
		}
		for _, gr := range v.generateRules {
			rest = append(rest, store.EditItem{Key: gr.Key, Value: gr.Value})
		}
	}

	var batches []store.Version
	cur := first
	curSize := 0
	for _, it := range cur {
		curSize += estimateEditItemSize(it, store.Value{})
	}
	applied := 0
	for _, it := range rest {
		sz := estimateEditItemSize(it, store.Value{})
		if len(cur) > 0 && (len(cur) >= maxRestoreBatchItems || curSize+sz > restoreBatchBytesLimit) {
			res, err := liveStore.Commit(ctx, store.Edit{Author: author, Source: store.SourceCLI, Items: cur})
			if err != nil {
				return nil, applied, fmt.Errorf("backup: commit restored zone %s: %w", zk.Zone, err)
			}
			batches = append(batches, res.Version)
			applied += len(cur)
			cur = nil
			curSize = 0
		}
		cur = append(cur, it)
		curSize += sz
	}
	if len(cur) > 0 {
		res, err := liveStore.Commit(ctx, store.Edit{Author: author, Source: store.SourceCLI, Items: cur})
		if err != nil {
			return nil, applied, fmt.Errorf("backup: commit restored zone %s: %w", zk.Zone, err)
		}
		batches = append(batches, res.Version)
		applied += len(cur)
	}
	return batches, applied, nil
}

func commitExistingZoneDiff(
	ctx context.Context,
	liveStore *store.Store,
	zk store.Key,
	curZone store.Item,
	curSets []store.Item,
	curGenRules []store.Item,
	curViews map[string]store.Item,
	curViewSets map[string][]store.Item,
	curViewGenRules map[string][]store.Item,
	ez extractedZone,
	author string,
) ([]store.Version, int, error) {
	backupViews := make(map[string]extractedView, len(ez.views))
	for _, v := range ez.views {
		backupViews[v.item.Key.View] = v
	}

	type editGroup struct {
		items []store.EditItem
		size  int
	}
	var groups []editGroup

	// 1. Delete extra live named views that do not exist in the backup first so view swaps
	// cannot transiently exceed store.MaxViewsPerZone. Deleting a view also voids its RRsets.
	var extraViewNames []string
	for vName := range curViews {
		if _, keep := backupViews[vName]; !keep {
			extraViewNames = append(extraViewNames, vName)
		}
	}
	slices.Sort(extraViewNames)
	for _, vName := range extraViewNames {
		curV := curViews[vName]
		ei := store.EditItem{Key: curV.Key, Base: curV.Version}
		groups = append(groups, editGroup{items: []store.EditItem{ei}, size: estimateEditItemSize(ei, curV.Value)})
	}

	// 2. Update default zone metadata if changed.
	strippingLegacyMeta := hasLegacyRRsetMeta(curZone.Value.Data) && !hasLegacyRRsetMeta(ez.zone.Value.Data)
	var deferredZoneGroup *editGroup
	if !equalJSON(curZone.Value.Data, ez.zone.Value.Data) {
		ei := store.EditItem{Key: zk, Base: curZone.Version, Value: ez.zone.Value}
		grp := editGroup{items: []store.EditItem{ei}, size: estimateEditItemSize(ei, curZone.Value)}
		if strippingLegacyMeta && sameZoneStructuralConfig(curZone.Value.Data, ez.zone.Value.Data) {
			// Strip legacy KindZone.rrset_meta after RRset backfill groups so multi-batch
			// restores never transiently expose disabled RRsets.
			deferredZoneGroup = &grp
		} else {
			groups = append(groups, grp)
		}
	}

	// 3. Create missing named views and update changed named views BEFORE any view RRset edits.
	for _, v := range ez.views {
		vName := v.item.Key.View
		if curV, exists := curViews[vName]; exists {
			if !equalJSON(curV.Value.Data, v.item.Value.Data) {
				ei := store.EditItem{Key: v.item.Key, Base: curV.Version, Value: v.item.Value}
				groups = append(groups, editGroup{items: []store.EditItem{ei}, size: estimateEditItemSize(ei, curV.Value)})
			}
		} else {
			ei := store.EditItem{Key: v.item.Key, Value: v.item.Value}
			groups = append(groups, editGroup{items: []store.EditItem{ei}, size: estimateEditItemSize(ei, store.Value{})})
		}
	}

	// 4. Index live and backup RRsets by (view, ownerName). CNAME exclusivity applies per
	// (view, ownerName) and named views inherit default-view records, so each (view, ownerName)
	// is grouped independently unless a CNAME transition spans multiple views on the same name
	// (in which case deletes run before puts, atomically when small or chunked when oversized).
	type viewOwnerKey struct {
		view string
		name dns.Name
	}
	type sizedEdit struct {
		item store.EditItem
		size int
	}

	curByKey := make(map[store.Key]store.Item, len(curSets))
	curByOwner := make(map[viewOwnerKey][]store.Item)
	backupByKey := make(map[store.Key]store.SnapshotRRset, len(ez.rrsets))
	backupByOwner := make(map[viewOwnerKey][]store.SnapshotRRset)
	viewsByName := make(map[dns.Name]map[string]struct{})

	recordOwner := func(name dns.Name, view string) {
		vs := viewsByName[name]
		if vs == nil {
			vs = make(map[string]struct{})
			viewsByName[name] = vs
		}
		vs[view] = struct{}{}
	}
	indexLive := func(sets []store.Item) {
		for _, it := range sets {
			vo := viewOwnerKey{view: it.Key.View, name: it.Key.Name}
			curByKey[it.Key] = it
			curByOwner[vo] = append(curByOwner[vo], it)
			recordOwner(it.Key.Name, it.Key.View)
		}
	}
	indexBackup := func(sets []store.SnapshotRRset) {
		for _, rr := range sets {
			vo := viewOwnerKey{view: rr.Key.View, name: rr.Key.Name}
			backupByKey[rr.Key] = rr
			backupByOwner[vo] = append(backupByOwner[vo], rr)
			recordOwner(rr.Key.Name, rr.Key.View)
		}
	}

	indexLive(curSets)
	indexBackup(ez.rrsets)
	for _, v := range ez.views {
		vName := v.item.Key.View
		indexLive(curViewSets[vName])
		indexBackup(v.rrsets)
	}

	names := make([]dns.Name, 0, len(viewsByName))
	for n := range viewsByName {
		names = append(names, n)
	}
	slices.SortFunc(names, func(a, b dns.Name) int { return a.Compare(b) })

	batchBytesLimit := restoreBatchBytesLimit
	appendChunked := func(edits []sizedEdit) {
		var cur editGroup
		for _, se := range edits {
			if len(cur.items) > 0 && (len(cur.items) >= maxRestoreBatchItems || cur.size+se.size > batchBytesLimit) {
				groups = append(groups, cur)
				cur = editGroup{}
			}
			cur.items = append(cur.items, se.item)
			cur.size += se.size
		}
		if len(cur.items) > 0 {
			groups = append(groups, cur)
		}
	}
	appendDeletesThenPuts := func(deletes, puts []sizedEdit, totalSize int) {
		totalItems := len(deletes) + len(puts)
		if totalItems == 0 {
			return
		}
		if totalItems <= maxRestoreBatchItems && totalSize <= batchBytesLimit {
			grp := editGroup{
				items: make([]store.EditItem, 0, totalItems),
				size:  totalSize,
			}
			for _, se := range deletes {
				grp.items = append(grp.items, se.item)
			}
			for _, se := range puts {
				grp.items = append(grp.items, se.item)
			}
			groups = append(groups, grp)
			return
		}
		// Oversized group: commit deletes before puts in safe chunks so CNAME transitions
		// drop conflicting types first and never exceed store.MaxBatchSize.
		appendChunked(deletes)
		appendChunked(puts)
	}

	type viewDiff struct {
		deletes []sizedEdit
		puts    []sizedEdit
		size    int
	}

	for _, ownerName := range names {
		vs := make([]string, 0, len(viewsByName[ownerName]))
		for v := range viewsByName[ownerName] {
			vs = append(vs, v)
		}
		slices.Sort(vs)

		var perView []viewDiff
		hasCNAMEChange := false
		for _, v := range vs {
			vo := viewOwnerKey{view: v, name: ownerName}
			var vd viewDiff

			// Collect deletes for this (view, ownerName).
			for _, cur := range curByOwner[vo] {
				if _, keep := backupByKey[cur.Key]; keep {
					continue
				}
				if cur.Key.Type == dns.TypeCNAME {
					hasCNAMEChange = true
				}
				ei := store.EditItem{Key: cur.Key, Base: cur.Version}
				sz := estimateEditItemSize(ei, cur.Value)
				vd.deletes = append(vd.deletes, sizedEdit{item: ei, size: sz})
				vd.size += sz
			}
			// Collect puts/updates for this (view, ownerName).
			for _, rr := range backupByOwner[vo] {
				cur, exists := curByKey[rr.Key]
				needsLegacyBackfill := strippingLegacyMeta && v == "" &&
					rr.Value.Meta != nil && !rr.Value.Meta.IsZero() &&
					(cur.Value.Raw == nil || len(cur.Value.Raw.Meta) == 0)
				if exists && cur.Active && !needsLegacyBackfill && equalRRsetValue(rr.Key.Type, cur.Value, rr.Value) {
					continue
				}
				if rr.Key.Type == dns.TypeCNAME {
					hasCNAMEChange = true
				}
				var base store.Version
				var prev store.Value
				if exists {
					base = cur.Version
					prev = cur.Value
				}
				ei := editItemForBackupRRset(rr, base)
				sz := estimateEditItemSize(ei, prev)
				vd.puts = append(vd.puts, sizedEdit{item: ei, size: sz})
				vd.size += sz
			}
			if len(vd.deletes)+len(vd.puts) > 0 {
				perView = append(perView, vd)
			}
		}
		if len(perView) == 0 {
			continue
		}
		if hasCNAMEChange && len(perView) > 1 {
			// A CNAME transition spans multiple views on this ownerName (e.g. default vs named
			// view inheritance): apply deletes across all views before puts across all views.
			var allDeletes, allPuts []sizedEdit
			totalSize := 0
			for _, vd := range perView {
				allDeletes = append(allDeletes, vd.deletes...)
				allPuts = append(allPuts, vd.puts...)
				totalSize += vd.size
			}
			appendDeletesThenPuts(allDeletes, allPuts, totalSize)
			continue
		}
		for _, vd := range perView {
			appendDeletesThenPuts(vd.deletes, vd.puts, vd.size)
		}
	}

	// 5. Diff KindGenerateRule items across default view and restored named views:
	// emit deletes before puts so full 128-rule swaps never transiently exceed MaxGenerateRulesPerZone.
	diffGenRules := func(live []store.Item, want []store.SnapshotItem) {
		curByID := make(map[string]store.Item, len(live))
		for _, it := range live {
			curByID[it.Key.ID] = it
		}
		wantByID := make(map[string]store.SnapshotItem, len(want))
		for _, it := range want {
			wantByID[it.Key.ID] = it
		}
		var dels, puts []sizedEdit
		for _, it := range live {
			if _, keep := wantByID[it.Key.ID]; !keep {
				ei := store.EditItem{Key: it.Key, Base: it.Version}
				dels = append(dels, sizedEdit{item: ei, size: estimateEditItemSize(ei, it.Value)})
			}
		}
		for _, it := range want {
			cur, exists := curByID[it.Key.ID]
			if exists && equalJSON(cur.Value.Data, it.Value.Data) {
				continue
			}
			var base store.Version
			var prev store.Value
			if exists {
				base = cur.Version
				prev = cur.Value
			}
			ei := store.EditItem{Key: it.Key, Base: base, Value: it.Value}
			puts = append(puts, sizedEdit{item: ei, size: estimateEditItemSize(ei, prev)})
		}
		appendChunked(dels)
		appendChunked(puts)
	}
	diffGenRules(curGenRules, ez.generateRules)
	for _, v := range ez.views {
		diffGenRules(curViewGenRules[v.item.Key.View], v.generateRules)
	}

	if deferredZoneGroup != nil {
		groups = append(groups, *deferredZoneGroup)
	}

	if len(groups) == 0 {
		return nil, 0, nil
	}

	var batches []store.Version
	var curBatch []store.EditItem
	curSize := 0
	applied := 0

	flush := func() error {
		if len(curBatch) == 0 {
			return nil
		}
		res, err := liveStore.Commit(ctx, store.Edit{Author: author, Source: store.SourceCLI, Items: curBatch})
		if err != nil {
			return fmt.Errorf("backup: commit zone %s restore: %w", zk.Zone, err)
		}
		batches = append(batches, res.Version)
		applied += len(curBatch)
		curBatch = nil
		curSize = 0
		return nil
	}

	for _, g := range groups {
		if len(curBatch) > 0 && (len(curBatch)+len(g.items) > maxRestoreBatchItems || curSize+g.size > batchBytesLimit) {
			if err := flush(); err != nil {
				return nil, applied, err
			}
		}
		curBatch = append(curBatch, g.items...)
		curSize += g.size
	}
	if err := flush(); err != nil {
		return nil, applied, err
	}
	return batches, applied, nil
}

func hasLegacyRRsetMeta(data json.RawMessage) bool {
	if len(data) == 0 || !bytes.Contains(data, []byte(`"rrset_meta"`)) {
		return false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return false
	}
	_, ok := obj["rrset_meta"]
	return ok
}

func sameZoneStructuralConfig(a, b json.RawMessage) bool {
	za := store.ParseZoneData(a)
	zb := store.ParseZoneData(b)
	return store.NormalizeZoneKind(za.Kind) == store.NormalizeZoneKind(zb.Kind) &&
		za.AliasOf == zb.AliasOf &&
		za.Template == zb.Template
}

func equalJSON(a, b json.RawMessage) bool {
	var ba, bb bytes.Buffer
	if len(a) > 0 {
		_ = json.Compact(&ba, a)
	}
	if len(b) > 0 {
		_ = json.Compact(&bb, b)
	}
	return bytes.Equal(ba.Bytes(), bb.Bytes())
}

func equalRRsetValue(t dns.Type, a, b store.Value) bool {
	if !store.EqualRRsetMeta(a.Meta, b.Meta) {
		return false
	}
	ra := a.Raw
	rb := b.Raw
	if ra == nil || rb == nil {
		return false
	}
	if ra.TTL != rb.TTL || len(ra.Data) != len(rb.Data) {
		return false
	}
	for i := range ra.Data {
		da, db := ra.Data[i], rb.Data[i]
		if t == dns.TypeSOA {
			sa, ea := dns.ReadSOA(da)
			sb, eb := dns.ReadSOA(db)
			if ea == nil && eb == nil {
				sa.Serial = 0
				sb.Serial = 0
				da = sa.AppendData(nil)
				db = sb.AppendData(nil)
			}
		}
		if !bytes.Equal(da, db) {
			return false
		}
	}
	return true
}

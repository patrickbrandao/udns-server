package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Default retention periods from specs/004.
const (
	DefaultRetentionHistory      = 90 * 24 * time.Hour
	DefaultRetentionACMEHistory  = 7 * 24 * time.Hour
	DefaultRetentionAudit        = 365 * 24 * time.Hour
	DefaultRetentionAccess       = 365 * 24 * time.Hour
	DefaultRetentionSyncMin      = 7 * 24 * time.Hour
	DefaultRetentionProfiles     = 7 * 24 * time.Hour
	DefaultRetentionTempFiles    = 24 * time.Hour
	DefaultRetentionIXFRMin      = 24 * time.Hour
	DefaultRetentionCertificates = 5 * 365 * 24 * time.Hour  // 5y (specs/004, specs/025 §7)
	MinRetentionCertificates     = 90 * 24 * time.Hour       // 90d (specs/025 §7)
	MaxRetentionCertificates     = 30 * 365 * 24 * time.Hour // 30y (specs/025 §7)

	// PendingCSRMaxAge is the fixed retention period for unconcluded pending TLS CSR
	// private keys and metadata in <data_dir>/tls/ (specs/004, specs/020).
	PendingCSRMaxAge = 30 * 24 * time.Hour

	defaultRetentionInterval = 24 * time.Hour

	// defaultAccessLogMaxRows enforces a FIFO safety cap on access_log rows without
	// shortening the 1-year default time-based retention (D-0039).
	defaultAccessLogMaxRows = 1_000_000
	// purgeChunkSize caps the number of rows deleted in a single write transaction so
	// Purge never holds the SQLite writer lock for extended periods.
	purgeChunkSize = 5000
	// incrementalVacuumPages bounds how many freelist pages are reclaimed per Purge run.
	incrementalVacuumPages = 200

	restoreStagePrefix = ".udns-restore-"
)

// RetentionOptions configures one execution of Store.Purge.
// Zero durations use the defaults defined in specs/004.
// Negative durations are rejected with ErrInvalidInput.
type RetentionOptions struct {
	History      time.Duration
	ACMEHistory  time.Duration
	Audit        time.Duration
	Access       time.Duration
	SyncMin      time.Duration
	Profiles     time.Duration
	TempFiles    time.Duration
	IXFRMin      time.Duration
	Certificates time.Duration

	// PeerConfirmed maps each active peer ServerID (listed in KindServer, excluding this server)
	// to the highest batch sequence that peer has confirmed per origin ServerID
	// (peerID -> originID -> confirmedSeq).
	//
	// Any active peer present in KindServer and absent from PeerConfirmed is treated as having
	// confirmed sequence 0 for every origin, preserving sync-bound batches, tombstones and
	// reserves until that peer confirms or is removed from KindServer (specs/004).
	PeerConfirmed map[ServerID]map[ServerID]uint64

	// ProtectedBatches lists batch versions currently requested by peers in MissingPrivate
	// (or otherwise pinned). These batches and their changes are never removed.
	ProtectedBatches map[Version]struct{}

	// AccessMaxRows enforces a FIFO row safety cap on access_log in addition to time-based
	// Access retention (D-0039). Zero defaults to 1,000,000; negative values return ErrInvalidInput.
	AccessMaxRows int64
}

func (o RetentionOptions) withDefaults() (RetentionOptions, error) {
	checks := []struct {
		name string
		ptr  *time.Duration
		def  time.Duration
	}{
		{"history", &o.History, DefaultRetentionHistory},
		{"acme_history", &o.ACMEHistory, DefaultRetentionACMEHistory},
		{"audit", &o.Audit, DefaultRetentionAudit},
		{"access", &o.Access, DefaultRetentionAccess},
		{"sync_min", &o.SyncMin, DefaultRetentionSyncMin},
		{"profiles", &o.Profiles, DefaultRetentionProfiles},
		{"temp_files", &o.TempFiles, DefaultRetentionTempFiles},
		{"ixfr_min", &o.IXFRMin, DefaultRetentionIXFRMin},
		{"certificates", &o.Certificates, DefaultRetentionCertificates},
	}
	for _, c := range checks {
		if *c.ptr < 0 {
			return RetentionOptions{}, fmt.Errorf("retention.%s must not be negative: %w", c.name, ErrInvalidInput)
		}
		if *c.ptr == 0 {
			*c.ptr = c.def
		}
	}
	if o.Certificates < MinRetentionCertificates || o.Certificates > MaxRetentionCertificates {
		return RetentionOptions{}, fmt.Errorf("retention.certificates must be between 90d and 30y: %w", ErrInvalidInput)
	}
	if o.AccessMaxRows < 0 {
		return RetentionOptions{}, fmt.Errorf("retention.access_max_rows must not be negative: %w", ErrInvalidInput)
	}
	if o.AccessMaxRows == 0 {
		o.AccessMaxRows = defaultAccessLogMaxRows
	}
	return o, nil
}

// RetentionReport summarizes everything deleted by one local execution of Store.Purge (specs/004).
type RetentionReport struct {
	RanAt               time.Time
	Duration            time.Duration
	HistoryBatches      int64
	DroppedRRsets       int64
	ACMEHistoryChanges  int64
	AuditEntries        int64
	AccessEntries       int64
	SyncBatches         int64
	Tombstones          int64
	Reserves            int64
	IXFRDiffs           int64
	CertificateVersions int64
	ManagedKeyVersions  int64
	Profiles            int64
	TempFiles           int64
	PendingCSRFiles     int64
}

// Total returns the total number of database rows and files deleted by the purge.
func (r RetentionReport) Total() int64 {
	return r.HistoryBatches + r.DroppedRRsets + r.ACMEHistoryChanges +
		r.AuditEntries + r.AccessEntries + r.SyncBatches +
		r.Tombstones + r.Reserves + r.IXFRDiffs +
		r.CertificateVersions + r.ManagedKeyVersions +
		r.Profiles + r.TempFiles + r.PendingCSRFiles
}

type batchMeta struct {
	version Version
	origin  ServerID
	seq     uint64
	timeMS  int64
}

// Purge applies all local retention rules from specs/004 using the store clock.
// It strictly modifies only local state and never creates synchronization batches or
// propagates deletions to other servers.
func (s *Store) Purge(ctx context.Context, opts RetentionOptions) (RetentionReport, error) {
	cfg, err := opts.withDefaults()
	if err != nil {
		return RetentionReport{}, err
	}
	started := s.now().UTC()
	report := RetentionReport{RanAt: started}

	if err := s.purgeDatabase(ctx, started, cfg, &report); err != nil {
		return RetentionReport{}, err
	}

	done, err := s.operation()
	if err != nil {
		return RetentionReport{}, err
	}
	defer done()

	if err := s.purgeFiles(ctx, started, cfg, &report); err != nil {
		return RetentionReport{}, err
	}
	report.Duration = max(s.now().UTC().Sub(started), 0)
	return report, nil
}

type syncPurgeState struct {
	selfID         ServerID
	cfg            RetentionOptions
	activePeers    []ServerID
	hasUnknownPeer bool
	localHighest   map[ServerID]uint64
	batches        map[Version]batchMeta
	originBatches  map[ServerID][]batchMeta
	batchOrder     []batchMeta
	protected      map[Version]struct{}
}

func (st *syncPurgeState) refreshPeersAndProtected(t *txn) error {
	var activePeers []ServerID
	hasUnknownPeer := false
	if err := t.each("SELECT id FROM item WHERE kind = 'server' AND value IS NOT NULL", nil, func(scan func(...any) error) error {
		var rawID string
		if err := scan(&rawID); err != nil {
			return err
		}
		if id, parseErr := ParseServerID(rawID); parseErr != nil {
			hasUnknownPeer = true
		} else if id != st.selfID {
			activePeers = append(activePeers, id)
		}
		return nil
	}); err != nil {
		return err
	}
	localMissing, err := missingPrivate(t, Version{}, 0)
	if err != nil {
		return err
	}
	st.activePeers = activePeers
	st.hasUnknownPeer = hasUnknownPeer
	for _, v := range localMissing {
		st.protected[v] = struct{}{}
	}
	return nil
}

func (st *syncPurgeState) confirmedAll(origin ServerID, seq uint64) bool {
	if st.hasUnknownPeer {
		return false
	}
	if len(st.activePeers) == 0 {
		return true
	}
	for _, peer := range st.activePeers {
		peerMap, ok := st.cfg.PeerConfirmed[peer]
		if !ok || peerMap[origin] < seq {
			return false
		}
	}
	return true
}

func (st *syncPurgeState) versionConfirmedAll(v Version) bool {
	if v.IsZero() {
		return true
	}
	if st.hasUnknownPeer {
		return false
	}
	if len(st.activePeers) == 0 {
		return true
	}
	if bm, ok := st.batches[v]; ok {
		return st.confirmedAll(bm.origin, bm.seq)
	}
	// v is absent from batch (already purged or imported via snapshot). Because batch
	// versions strictly increase with seq per origin, the first remaining batch newer
	// than v tightly bounds v's sequence by next.seq-1. If v is newer than every
	// remaining batch for its origin (e.g. a non-zone-history batch purged after 7d
	// while older zone-history batches remain for 90d), require confirmation up to the
	// highest known sequence for v.Server instead of assuming oldestSeq-1.
	if ob := st.originBatches[v.Server]; len(ob) > 0 {
		idx, _ := slices.BinarySearchFunc(ob, v, func(bm batchMeta, target Version) int {
			if bm.version.Less(target) {
				return -1
			}
			if target.Less(bm.version) {
				return 1
			}
			return 0
		})
		if idx < len(ob) && ob[idx].seq > 1 {
			return st.confirmedAll(v.Server, ob[idx].seq-1)
		}
	}
	return st.confirmedAll(v.Server, st.localHighest[v.Server])
}

func (st *syncPurgeState) isProtected(v Version) bool {
	if v.IsZero() {
		return false
	}
	_, ok := st.protected[v]
	return ok
}

type rrTombstoneCandidate struct {
	zone, name []byte
	view       string
	typ        int64
	version    Version
}

type groupRRTombstoneCandidate struct {
	id      string
	name    []byte
	typ     int64
	version Version
}

type itemTombstoneCandidate struct {
	kind    Kind
	zone    []byte
	view    string
	account string
	id      string
	version Version
	floor   Version
	newest  Version
}

type reserveCandidate struct {
	zone, name []byte
	view       string
	typ        int64
	kind       Kind
	account    string
	id         string
	version    Version
}

func (s *Store) purgeChunked(ctx context.Context, query string, args ...any) (int64, error) {
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		var deleted int64
		err := s.update(ctx, func(t *txn) error {
			n, err := execRowsAffected(t, query, args...)
			deleted = n
			return err
		})
		if err != nil {
			return total, err
		}
		total += deleted
		if deleted < purgeChunkSize {
			return total, nil
		}
	}
}

func (s *Store) purgeAccessLogCap(ctx context.Context, maxRows int64) (int64, error) {
	var count int64
	if err := s.view(ctx, func(t *txn) error {
		_, err := t.get("SELECT count(*) FROM access_log", nil, &count)
		return err
	}); err != nil {
		return 0, err
	}
	if count <= maxRows {
		return 0, nil
	}
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		var deleted int64
		err := s.update(ctx, func(t *txn) error {
			var cur int64
			if _, err := t.get("SELECT count(*) FROM access_log", nil, &cur); err != nil {
				return err
			}
			excess := cur - maxRows
			if excess <= 0 {
				return nil
			}
			limit := min(excess, int64(purgeChunkSize))
			n, err := execRowsAffected(t,
				"DELETE FROM access_log WHERE id IN (SELECT id FROM access_log ORDER BY id ASC LIMIT ?)",
				limit,
			)
			deleted = n
			return err
		})
		if err != nil {
			return total, err
		}
		total += deleted
		if deleted < purgeChunkSize {
			return total, nil
		}
	}
}

func (s *Store) purgeDatabase(ctx context.Context, now time.Time, cfg RetentionOptions, report *RetentionReport) error {
	auditCutoffNS := now.Add(-cfg.Audit).UnixNano()
	accessCutoffNS := now.Add(-cfg.Access).UnixNano()
	historyCutoffMS := now.Add(-cfg.History).UnixMilli()
	historyCutoffVer := VersionAt(now.Add(-cfg.History))
	acmeCutoffMS := now.Add(-cfg.ACMEHistory).UnixMilli()
	syncCutoffMS := now.Add(-cfg.SyncMin).UnixMilli()
	syncCutoffVer := VersionAt(now.Add(-cfg.SyncMin))

	// 1. Local audit_log (default 365 d) and access_log (default 365 d + FIFO safety cap) in short chunks.
	if n, err := s.purgeChunked(ctx,
		"DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE time <= ? LIMIT ?)",
		auditCutoffNS, purgeChunkSize,
	); err != nil {
		return err
	} else {
		report.AuditEntries = n
	}
	if n, err := s.purgeChunked(ctx,
		"DELETE FROM access_log WHERE id IN (SELECT id FROM access_log WHERE time <= ? LIMIT ?)",
		accessCutoffNS, purgeChunkSize,
	); err != nil {
		return err
	} else {
		report.AccessEntries = n
	}
	if n, err := s.purgeAccessLogCap(ctx, cfg.AccessMaxRows); err != nil {
		return err
	} else {
		report.AccessEntries += n
	}

	// 2. Dropped RRsets from deleted zones and deleted record groups (default 90 d after deletion) in short chunks.
	if n, err := s.purgeChunked(ctx,
		`DELETE FROM dropped_rrset WHERE (zone, view, name, type, version) IN (
			SELECT zone, view, name, type, version FROM dropped_rrset WHERE dropped <= ? LIMIT ?
		)`,
		historyCutoffVer.bytes(), purgeChunkSize,
	); err != nil {
		return err
	} else {
		report.DroppedRRsets = n
	}
	if s.hasRecordGroups {
		if n, err := s.purgeChunked(ctx,
			`DELETE FROM dropped_group_rrset WHERE (id, name, type, version) IN (
				SELECT id, name, type, version FROM dropped_group_rrset WHERE dropped <= ? LIMIT ?
			)`,
			historyCutoffVer.bytes(), purgeChunkSize,
		); err != nil {
			return err
		} else {
			report.DroppedRRsets += n
		}
	}

	// 3. Snapshot sync-bound metadata and candidate tombstones/reserves/batches in a read transaction
	// so scanning never holds the writer lock, then apply deletions in short chunked write transactions.
	st := &syncPurgeState{
		selfID:        s.ServerID(),
		cfg:           cfg,
		localHighest:  map[ServerID]uint64{},
		batches:       map[Version]batchMeta{},
		originBatches: map[ServerID][]batchMeta{},
		protected:     map[Version]struct{}{},
	}
	for v := range cfg.ProtectedBatches {
		st.protected[v] = struct{}{}
	}

	var rrCandidates []rrTombstoneCandidate
	var groupRRCandidates []groupRRTombstoneCandidate
	var nonOwnerCandidates []itemTombstoneCandidate
	var ownerCandidates []itemTombstoneCandidate
	var reserveCandidates []reserveCandidate

	if err := s.view(ctx, func(t *txn) error {
		if err := st.refreshPeersAndProtected(t); err != nil {
			return err
		}
		if err := t.each("SELECT server, highest FROM origin", nil, func(scan func(...any) error) error {
			var id ServerID
			var highest uint64
			if err := scan(&id, &highest); err != nil {
				return err
			}
			st.localHighest[id] = highest
			return nil
		}); err != nil {
			return err
		}
		if err := t.each("SELECT version, origin, seq, time FROM batch ORDER BY version", nil, func(scan func(...any) error) error {
			var bm batchMeta
			if err := scan(&bm.version, &bm.origin, &bm.seq, &bm.timeMS); err != nil {
				return err
			}
			st.batches[bm.version] = bm
			st.batchOrder = append(st.batchOrder, bm)
			st.originBatches[bm.origin] = append(st.originBatches[bm.origin], bm)
			return nil
		}); err != nil {
			return err
		}

		if err := t.each("SELECT zone, view, name, type, version FROM rrset WHERE value IS NULL AND version <= ?",
			[]any{syncCutoffVer.bytes()}, func(scan func(...any) error) error {
				var r rrTombstoneCandidate
				if err := scan(&r.zone, &r.view, &r.name, &r.typ, &r.version); err != nil {
					return err
				}
				if st.isProtected(r.version) || !st.versionConfirmedAll(r.version) {
					return nil
				}
				r.zone = cloneBlob(r.zone)
				r.name = cloneBlob(r.name)
				rrCandidates = append(rrCandidates, r)
				return nil
			}); err != nil {
			return err
		}

		if s.hasRecordGroups {
			if err := t.each("SELECT id, name, type, version FROM group_rrset WHERE value IS NULL AND version <= ?",
				[]any{syncCutoffVer.bytes()}, func(scan func(...any) error) error {
					var r groupRRTombstoneCandidate
					if err := scan(&r.id, &r.name, &r.typ, &r.version); err != nil {
						return err
					}
					if st.isProtected(r.version) || !st.versionConfirmedAll(r.version) {
						return nil
					}
					r.name = cloneBlob(r.name)
					groupRRCandidates = append(groupRRCandidates, r)
					return nil
				}); err != nil {
				return err
			}
		}

		var viewOwners, defaultAndAccountOwners []itemTombstoneCandidate
		if err := t.each(`SELECT kind, zone, view, account, id, version, floor, newest FROM item
			WHERE value IS NULL AND private_missing = 0 AND (kind NOT IN ('zone', 'account', 'record-group') OR created = zeroblob(16))`,
			nil, func(scan func(...any) error) error {
				var it itemTombstoneCandidate
				if err := scan(&it.kind, &it.zone, &it.view, &it.account, &it.id, &it.version, &it.floor, &it.newest); err != nil {
					return err
				}
				switch {
				case it.kind == KindZone && it.view != "":
					marker := newer(newer(it.version, it.floor), it.newest)
					if marker.IsZero() || syncCutoffVer.Less(marker) ||
						st.isProtected(it.version) || st.isProtected(it.floor) || st.isProtected(it.newest) ||
						!st.versionConfirmedAll(it.version) || !st.versionConfirmedAll(it.floor) || !st.versionConfirmedAll(it.newest) {
						return nil
					}
					it.zone = cloneBlob(it.zone)
					viewOwners = append(viewOwners, it)
				case it.kind == KindZone || it.kind == KindAccount || it.kind == KindRecordGroup:
					marker := newer(newer(it.version, it.floor), it.newest)
					if marker.IsZero() || syncCutoffVer.Less(marker) ||
						st.isProtected(it.version) || st.isProtected(it.floor) || st.isProtected(it.newest) ||
						!st.versionConfirmedAll(it.version) || !st.versionConfirmedAll(it.floor) || !st.versionConfirmedAll(it.newest) {
						return nil
					}
					it.zone = cloneBlob(it.zone)
					defaultAndAccountOwners = append(defaultAndAccountOwners, it)
				default:
					if syncCutoffVer.Less(it.version) || st.isProtected(it.version) || !st.versionConfirmedAll(it.version) {
						return nil
					}
					it.zone = cloneBlob(it.zone)
					nonOwnerCandidates = append(nonOwnerCandidates, it)
				}
				return nil
			}); err != nil {
			return err
		}
		ownerCandidates = make([]itemTombstoneCandidate, 0, len(viewOwners)+len(defaultAndAccountOwners))
		ownerCandidates = append(ownerCandidates, viewOwners...)
		ownerCandidates = append(ownerCandidates, defaultAndAccountOwners...)

		if err := t.each(`SELECT zone, view, name, type, kind, account, id, version FROM reserve
			WHERE private_missing = 0 AND version <= ?`, []any{syncCutoffVer.bytes()}, func(scan func(...any) error) error {
			var r reserveCandidate
			if err := scan(&r.zone, &r.view, &r.name, &r.typ, &r.kind, &r.account, &r.id, &r.version); err != nil {
				return err
			}
			if st.isProtected(r.version) || !st.versionConfirmedAll(r.version) {
				return nil
			}
			r.zone = cloneBlob(r.zone)
			r.name = cloneBlob(r.name)
			reserveCandidates = append(reserveCandidates, r)
			return nil
		}); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return err
	}

	// 4. Tombstones in rrset, group_rrset, and item (sync_min + confirmed by all active peers) in short chunks.
	if err := s.purgeRRsetTombstonesChunked(ctx, st, rrCandidates, report); err != nil {
		return err
	}
	if err := s.purgeGroupRRsetTombstonesChunked(ctx, st, groupRRCandidates, report); err != nil {
		return err
	}
	if err := s.purgeItemTombstonesChunked(ctx, st, syncCutoffVer, nonOwnerCandidates, ownerCandidates, report); err != nil {
		return err
	}

	// 5. Reserves (sync_min + confirmed through winning batch) in short chunks.
	if err := s.purgeReservesChunked(ctx, st, syncCutoffVer, reserveCandidates, report); err != nil {
		return err
	}

	// 6. Batches and history changes (_acme-challenge 7 d, zone history 90 d, sync batches sync_min) in short chunks.
	if err := s.purgeBatchesChunked(ctx, st, syncCutoffMS, acmeCutoffMS, historyCutoffMS, report); err != nil {
		return err
	}

	// 7. Local IXFR diff history retention (specs/004, specs/019) in short chunks:
	// keep each diff for max(SOA.Refresh + SOA.Retry + 300s, retention.ixfr_min).
	ixfrMinMS := cfg.IXFRMin.Milliseconds()
	nowMS := now.UnixMilli()
	if n, err := s.purgeChunked(ctx, `
		DELETE FROM local_ixfr_diff WHERE id IN (
			SELECT id FROM local_ixfr_diff
			WHERE (? - created_ms) > CASE
				WHEN ((refresh_sec + retry_sec + 300) * 1000) > ? THEN ((refresh_sec + retry_sec + 300) * 1000)
				ELSE ?
			END
			LIMIT ?
		)
	`, nowMS, ixfrMinMS, ixfrMinMS, purgeChunkSize); err != nil {
		return err
	} else {
		report.IXFRDiffs = n
	}

	// 7b. Local retention of historical zone certificate versions and managed key versions (specs/004, specs/025 §7).
	// Strictly local: never generates sync batches, never deletes active official current_version,
	// staged versions, or any managed key version still referenced by any remaining certificate version.
	if err := s.purgeCertificateHistory(ctx, now, cfg, st, report); err != nil {
		return err
	}

	// 8. Reclaim bounded freelist pages when incremental auto-vacuum is enabled (harmless no-op on auto_vacuum=NONE).
	return s.incrementalVacuum(ctx, incrementalVacuumPages)
}

type certParentKey struct {
	zone string
	id   string
}

type managedKeyVerRef struct {
	zone    string
	keyID   string
	version uint64
}

type certVersionPurgeCandidate struct {
	zone    []byte
	id      string
	certID  string
	certVer uint64
	version Version
}

type keyVersionPurgeCandidate struct {
	zone    []byte
	id      string
	keyID   string
	keyVer  uint64
	version Version
}

func resolveCertKeyZoneBytes(certZone []byte, keyIsGlobal bool, keyZone string) (string, error) {
	if keyIsGlobal {
		return "", nil
	}
	if keyZone != "" {
		n, err := dns.ParseName(keyZone)
		if err != nil || n.IsRoot() {
			return "", fmt.Errorf("invalid key_zone %q: %w", keyZone, ErrData)
		}
		return string(nameKey(n)), nil
	}
	return string(certZone), nil
}

func certVersionCutoffRef(data ZoneCertificateVersionData, rowVer Version, superseded, orphan bool, now time.Time) (time.Time, bool) {
	if data.ReplacedAt != nil && !data.ReplacedAt.IsZero() {
		return data.ReplacedAt.UTC(), true
	}
	if data.RevokedAt != nil && !data.RevokedAt.IsZero() {
		return data.RevokedAt.UTC(), true
	}
	if data.NotAfter != nil && !data.NotAfter.IsZero() {
		na := data.NotAfter.UTC()
		if !na.After(now) {
			return na, true
		}
		return time.Time{}, false
	}
	if (superseded || orphan) && !rowVer.IsZero() {
		return time.UnixMilli(int64(rowVer.Time)).UTC(), true //nolint:gosec // G115: Version.Time <= maxVersionTime (48-bit)
	}
	return time.Time{}, false
}

func keyVersionCutoffRef(data ManagedKeyVersionData, rowVer Version, superseded, orphan bool) (time.Time, bool) {
	if data.ReplacedAt != nil && !data.ReplacedAt.IsZero() {
		return data.ReplacedAt.UTC(), true
	}
	if data.CompromisedAt != nil && !data.CompromisedAt.IsZero() {
		return data.CompromisedAt.UTC(), true
	}
	if (data.Status == ManagedKeyStatusRetired || data.Status == ManagedKeyStatusCompromised || superseded || orphan) && !rowVer.IsZero() {
		return time.UnixMilli(int64(rowVer.Time)).UTC(), true //nolint:gosec // G115: Version.Time <= maxVersionTime (48-bit)
	}
	return time.Time{}, false
}

func loadCertCurrentVersions(t *txn) (map[certParentKey]uint64, error) {
	out := map[certParentKey]uint64{}
	err := t.each(
		"SELECT zone, id, value FROM item WHERE kind = ? AND view = '' AND account = '' AND value IS NOT NULL",
		[]any{string(KindZoneCertificate)},
		func(scan func(...any) error) error {
			var zone, raw []byte
			var id string
			if err := scan(&zone, &id, &raw); err != nil {
				return dbError("scan zone-cert for retention", err)
			}
			data, perr := ParseZoneCertificateData(raw)
			if perr != nil {
				return fmt.Errorf("retention: zone-cert %q: %w", id, perr)
			}
			out[certParentKey{zone: string(zone), id: id}] = data.CurrentVersion
			return nil
		},
	)
	return out, err
}

func loadManagedKeyCurrentVersions(t *txn) (map[certParentKey]uint64, error) {
	out := map[certParentKey]uint64{}
	err := t.each(
		"SELECT zone, id, value FROM item WHERE kind = ? AND view = '' AND account = '' AND value IS NOT NULL",
		[]any{string(KindManagedKey)},
		func(scan func(...any) error) error {
			var zone, raw []byte
			var id string
			if err := scan(&zone, &id, &raw); err != nil {
				return dbError("scan managed-key for retention", err)
			}
			data, perr := ParseManagedKeyData(raw)
			if perr != nil {
				return fmt.Errorf("retention: managed-key %q: %w", id, perr)
			}
			out[certParentKey{zone: string(zone), id: id}] = data.CurrentVersion
			return nil
		},
	)
	return out, err
}

func loadReferencedManagedKeyVersions(t *txn) (map[managedKeyVerRef]struct{}, error) {
	refs := map[managedKeyVerRef]struct{}{}
	if err := t.each(
		"SELECT zone, id, value FROM item WHERE kind = ? AND view = '' AND account = '' AND value IS NOT NULL",
		[]any{string(KindZoneCertificateVersion)},
		func(scan func(...any) error) error {
			var zone, raw []byte
			var id string
			if err := scan(&zone, &id, &raw); err != nil {
				return dbError("scan zone-cert-version refs for retention", err)
			}
			data, perr := ParseZoneCertificateVersionData(raw)
			if perr != nil {
				return fmt.Errorf("retention: zone-cert-version %q: %w", id, perr)
			}
			if data.KeyID != "" && data.KeyVersion > 0 {
				keyZone, zerr := resolveCertKeyZoneBytes(zone, data.KeyIsGlobal, data.KeyZone)
				if zerr != nil {
					return fmt.Errorf("retention: zone-cert-version %q: %w", id, zerr)
				}
				refs[managedKeyVerRef{zone: keyZone, keyID: data.KeyID, version: data.KeyVersion}] = struct{}{}
			}
			return nil
		},
	); err != nil {
		return nil, err
	}
	if err := t.each(
		"SELECT zone, id, value FROM item WHERE kind = ? AND view = '' AND account = '' AND value IS NOT NULL",
		[]any{string(KindZoneCertificate)},
		func(scan func(...any) error) error {
			var zone, raw []byte
			var id string
			if err := scan(&zone, &id, &raw); err != nil {
				return dbError("scan zone-cert refs for retention", err)
			}
			data, perr := ParseZoneCertificateData(raw)
			if perr != nil {
				return fmt.Errorf("retention: zone-cert %q: %w", id, perr)
			}
			if data.KeyID != "" && (data.KeyVersion > 0 || data.PendingKeyVersion > 0) {
				keyZone, zerr := resolveCertKeyZoneBytes(zone, data.KeyIsGlobal, data.KeyZone)
				if zerr != nil {
					return fmt.Errorf("retention: zone-cert %q: %w", id, zerr)
				}
				if data.KeyVersion > 0 {
					refs[managedKeyVerRef{zone: keyZone, keyID: data.KeyID, version: data.KeyVersion}] = struct{}{}
				}
				if data.PendingKeyVersion > 0 {
					refs[managedKeyVerRef{zone: keyZone, keyID: data.KeyID, version: data.PendingKeyVersion}] = struct{}{}
				}
			}
			return nil
		},
	); err != nil {
		return nil, err
	}
	return refs, nil
}

func (s *Store) purgeCertificateHistory(
	ctx context.Context,
	now time.Time,
	cfg RetentionOptions,
	st *syncPurgeState,
	report *RetentionReport,
) error {
	certCutoff := now.Add(-cfg.Certificates)

	// Phase 1: Purge expired/retired non-official KindZoneCertificateVersion rows locally.
	var certCandidates []certVersionPurgeCandidate
	if err := s.view(ctx, func(t *txn) error {
		certCurrent, err := loadCertCurrentVersions(t)
		if err != nil {
			return err
		}
		return t.each(
			"SELECT zone, id, version, value FROM item WHERE kind = ? AND view = '' AND account = '' AND value IS NOT NULL",
			[]any{string(KindZoneCertificateVersion)},
			func(scan func(...any) error) error {
				var zone, raw []byte
				var id string
				var ver Version
				if err := scan(&zone, &id, &ver, &raw); err != nil {
					return dbError("scan zone-cert-version for retention", err)
				}
				if st.isProtected(ver) {
					return nil
				}
				certID, certVer, ok := ParseVersionedID(id, ValidZoneCertID)
				if !ok {
					return nil
				}
				cur, hasCert := certCurrent[certParentKey{zone: string(zone), id: certID}]
				// Never purge the official active version or any higher staged/pending version.
				if hasCert && certVer >= cur {
					return nil
				}
				data, perr := ParseZoneCertificateVersionData(raw)
				if perr != nil {
					return fmt.Errorf("retention: zone-cert-version %q: %w", id, perr)
				}
				refTime, eligible := certVersionCutoffRef(data, ver, hasCert && certVer < cur, !hasCert, now)
				if !eligible || refTime.After(certCutoff) {
					return nil
				}
				certCandidates = append(certCandidates, certVersionPurgeCandidate{
					zone:    cloneBlob(zone),
					id:      id,
					certID:  certID,
					certVer: certVer,
					version: ver,
				})
				return nil
			},
		)
	}); err != nil {
		return err
	}

	for start := 0; start < len(certCandidates); start += purgeChunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := certCandidates[start:min(start+purgeChunkSize, len(certCandidates))]
		var chunkDeleted int64
		if err := s.update(ctx, func(t *txn) error {
			if err := st.refreshPeersAndProtected(t); err != nil {
				return err
			}
			certCurrent, err := loadCertCurrentVersions(t)
			if err != nil {
				return err
			}
			for _, c := range chunk {
				if st.isProtected(c.version) {
					continue
				}
				if cur, hasCert := certCurrent[certParentKey{zone: string(c.zone), id: c.certID}]; hasCert && c.certVer >= cur {
					continue
				}
				n, err := execRowsAffected(t,
					"DELETE FROM item WHERE kind = ? AND zone = ? AND view = '' AND account = '' AND id = ? AND value IS NOT NULL AND version = ?",
					string(KindZoneCertificateVersion), c.zone, c.id, c.version.bytes(),
				)
				if err != nil {
					return err
				}
				chunkDeleted += n
			}
			return nil
		}); err != nil {
			return err
		}
		report.CertificateVersions += chunkDeleted
	}

	// Phase 2: Purge retired/compromised non-official KindManagedKeyVersion rows locally
	// ONLY when older than retention.certificates AND no remaining certificate (active or historical)
	// references that (zone, key_id, key_version).
	var keyCandidates []keyVersionPurgeCandidate
	if err := s.view(ctx, func(t *txn) error {
		keyCurrent, err := loadManagedKeyCurrentVersions(t)
		if err != nil {
			return err
		}
		refs, err := loadReferencedManagedKeyVersions(t)
		if err != nil {
			return err
		}
		return t.each(
			"SELECT zone, id, version, value FROM item WHERE kind = ? AND view = '' AND account = '' AND value IS NOT NULL AND private_missing = 0",
			[]any{string(KindManagedKeyVersion)},
			func(scan func(...any) error) error {
				var zone, raw []byte
				var id string
				var ver Version
				if err := scan(&zone, &id, &ver, &raw); err != nil {
					return dbError("scan managed-key-version for retention", err)
				}
				if st.isProtected(ver) {
					return nil
				}
				keyID, keyVer, ok := ParseVersionedID(id, ValidManagedKeyID)
				if !ok {
					return nil
				}
				zoneStr := string(zone)
				cur, hasKey := keyCurrent[certParentKey{zone: zoneStr, id: keyID}]
				// Never purge the official active version or any higher staged version.
				if hasKey && keyVer >= cur {
					return nil
				}
				if _, used := refs[managedKeyVerRef{zone: zoneStr, keyID: keyID, version: keyVer}]; used {
					return nil
				}
				data, perr := ParseManagedKeyVersionData(raw)
				if perr != nil {
					return fmt.Errorf("retention: managed-key-version %q: %w", id, perr)
				}
				if data.Status == ManagedKeyStatusStaged || data.Status == ManagedKeyStatusActive {
					return nil
				}
				refTime, eligible := keyVersionCutoffRef(data, ver, hasKey && keyVer < cur, !hasKey)
				if !eligible || refTime.After(certCutoff) {
					return nil
				}
				keyCandidates = append(keyCandidates, keyVersionPurgeCandidate{
					zone:    cloneBlob(zone),
					id:      id,
					keyID:   keyID,
					keyVer:  keyVer,
					version: ver,
				})
				return nil
			},
		)
	}); err != nil {
		return err
	}

	for start := 0; start < len(keyCandidates); start += purgeChunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := keyCandidates[start:min(start+purgeChunkSize, len(keyCandidates))]
		var chunkDeleted int64
		if err := s.update(ctx, func(t *txn) error {
			if err := st.refreshPeersAndProtected(t); err != nil {
				return err
			}
			keyCurrent, err := loadManagedKeyCurrentVersions(t)
			if err != nil {
				return err
			}
			refs, err := loadReferencedManagedKeyVersions(t)
			if err != nil {
				return err
			}
			for _, c := range chunk {
				if st.isProtected(c.version) {
					continue
				}
				zoneStr := string(c.zone)
				if cur, hasKey := keyCurrent[certParentKey{zone: zoneStr, id: c.keyID}]; hasKey && c.keyVer >= cur {
					continue
				}
				if _, used := refs[managedKeyVerRef{zone: zoneStr, keyID: c.keyID, version: c.keyVer}]; used {
					continue
				}
				n, err := execRowsAffected(t,
					"DELETE FROM item WHERE kind = ? AND zone = ? AND view = '' AND account = '' AND id = ? AND value IS NOT NULL AND private_missing = 0 AND version = ?",
					string(KindManagedKeyVersion), c.zone, c.id, c.version.bytes(),
				)
				if err != nil {
					return err
				}
				chunkDeleted += n
			}
			return nil
		}); err != nil {
			return err
		}
		report.ManagedKeyVersions += chunkDeleted
	}
	return nil
}

func (s *Store) purgeRRsetTombstonesChunked(
	ctx context.Context,
	st *syncPurgeState,
	candidates []rrTombstoneCandidate,
	report *RetentionReport,
) error {
	for start := 0; start < len(candidates); start += purgeChunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := candidates[start:min(start+purgeChunkSize, len(candidates))]
		var chunkDeleted int64
		if err := s.update(ctx, func(t *txn) error {
			if err := st.refreshPeersAndProtected(t); err != nil {
				return err
			}
			for _, r := range chunk {
				if st.isProtected(r.version) || !st.versionConfirmedAll(r.version) {
					continue
				}
				n, err := execRowsAffected(t,
					"DELETE FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ? AND value IS NULL AND version = ?",
					r.zone, r.view, r.name, r.typ, r.version.bytes(),
				)
				if err != nil {
					return err
				}
				chunkDeleted += n
			}
			return nil
		}); err != nil {
			return err
		}
		report.Tombstones += chunkDeleted
	}
	return nil
}

func (s *Store) purgeGroupRRsetTombstonesChunked(
	ctx context.Context,
	st *syncPurgeState,
	candidates []groupRRTombstoneCandidate,
	report *RetentionReport,
) error {
	for start := 0; start < len(candidates); start += purgeChunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := candidates[start:min(start+purgeChunkSize, len(candidates))]
		var chunkDeleted int64
		if err := s.update(ctx, func(t *txn) error {
			if err := st.refreshPeersAndProtected(t); err != nil {
				return err
			}
			for _, r := range chunk {
				if st.isProtected(r.version) || !st.versionConfirmedAll(r.version) {
					continue
				}
				n, err := execRowsAffected(t,
					"DELETE FROM group_rrset WHERE id = ? AND name = ? AND type = ? AND value IS NULL AND version = ?",
					r.id, r.name, r.typ, r.version.bytes(),
				)
				if err != nil {
					return err
				}
				chunkDeleted += n
			}
			return nil
		}); err != nil {
			return err
		}
		report.Tombstones += chunkDeleted
	}
	return nil
}

func (s *Store) purgeItemTombstonesChunked(
	ctx context.Context,
	st *syncPurgeState,
	cutoff Version,
	nonOwners []itemTombstoneCandidate,
	owners []itemTombstoneCandidate,
	report *RetentionReport,
) error {
	for start := 0; start < len(nonOwners); start += purgeChunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := nonOwners[start:min(start+purgeChunkSize, len(nonOwners))]
		var chunkDeleted int64
		if err := s.update(ctx, func(t *txn) error {
			if err := st.refreshPeersAndProtected(t); err != nil {
				return err
			}
			for _, it := range chunk {
				if st.isProtected(it.version) || !st.versionConfirmedAll(it.version) {
					continue
				}
				n, err := execRowsAffected(t,
					"DELETE FROM item WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ? AND value IS NULL AND private_missing = 0 AND version = ?",
					string(it.kind), it.zone, it.view, it.account, it.id, it.version.bytes(),
				)
				if err != nil {
					return err
				}
				chunkDeleted += n
			}
			return nil
		}); err != nil {
			return err
		}
		report.Tombstones += chunkDeleted
	}

	for idx := 0; idx < len(owners); {
		if err := ctx.Err(); err != nil {
			return err
		}
		var chunkTombstones, chunkReserves int64
		if err := s.update(ctx, func(t *txn) error {
			if err := st.refreshPeersAndProtected(t); err != nil {
				return err
			}
			var ops int64
			for idx < len(owners) && ops < purgeChunkSize {
				it := owners[idx]
				idx++
				if st.isProtected(it.version) || st.isProtected(it.floor) || st.isProtected(it.newest) ||
					!st.versionConfirmedAll(it.version) || !st.versionConfirmedAll(it.floor) || !st.versionConfirmedAll(it.newest) {
					continue
				}
				stillTombstoned, err := t.get(`SELECT 1 FROM item
					WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?
					AND value IS NULL AND private_missing = 0 AND created = zeroblob(16)
					AND version = ? AND floor = ? AND newest = ?`,
					[]any{string(it.kind), it.zone, it.view, it.account, it.id,
						it.version.bytes(), it.floor.bytes(), it.newest.bytes()},
					new(int),
				)
				if err != nil {
					return err
				}
				if !stillTombstoned {
					continue
				}
				hasFuture, err := s.hasFutureOwnerData(t, it.kind, it.zone, it.view, it.account, it.id, it.floor)
				if err != nil {
					return err
				}
				if hasFuture {
					continue
				}
				if it.kind == KindZone && it.view == "" {
					var subReport RetentionReport
					canPurge, err := purgeOrphanZoneViews(t, it.zone, cutoff, st.versionConfirmedAll, st.isProtected, &subReport)
					if err != nil {
						return err
					}
					if !canPurge {
						continue
					}
					chunkTombstones += subReport.Tombstones
					ops += subReport.Tombstones
				}
				n, err := execRowsAffected(t, `DELETE FROM item
					WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?
					AND value IS NULL AND private_missing = 0 AND created = zeroblob(16)
					AND version = ? AND floor = ? AND newest = ?`,
					string(it.kind), it.zone, it.view, it.account, it.id,
					it.version.bytes(), it.floor.bytes(), it.newest.bytes(),
				)
				if err != nil {
					return err
				}
				if n == 0 {
					continue
				}
				chunkTombstones += n
				ops += n
				// Reserves are never kept beyond the deletion marker of their zone, account, or record group (specs/004),
				// but reserves belonging to a newer recreation (created >= floor) must never be deleted.
				rn, err := deleteOwnerPreFloorReserves(t, it.kind, it.zone, it.view, it.account, it.id, it.floor)
				if err != nil {
					return err
				}
				chunkReserves += rn
				ops += rn
			}
			return nil
		}); err != nil {
			return err
		}
		report.Tombstones += chunkTombstones
		report.Reserves += chunkReserves
	}
	return nil
}

// deleteOwnerPreFloorReserves deletes reserves strictly older than floor for a purged zone,
// account, or record group owner, preserving any reserves belonging to a newer recreation (created >= floor).
func deleteOwnerPreFloorReserves(t *txn, kind Kind, zone []byte, view, account, id string, floor Version) (int64, error) {
	switch kind {
	case KindZone:
		if view == "" {
			return execRowsAffected(t, "DELETE FROM reserve WHERE zone = ? AND zone_created < ?", zone, floor.bytes())
		}
		return execRowsAffected(t, "DELETE FROM reserve WHERE zone = ? AND view = ? AND zone_created < ?", zone, view, floor.bytes())
	case KindRecordGroup:
		return execRowsAffected(t, "DELETE FROM reserve WHERE id = ? AND kind IN ('record-group', 'group-rrset', 'group-permission') AND group_created < ?", id, floor.bytes())
	default:
		return execRowsAffected(t, "DELETE FROM reserve WHERE account = ? AND account_created < ?", account, floor.bytes())
	}
}

func (s *Store) purgeReservesChunked(
	ctx context.Context,
	st *syncPurgeState,
	cutoff Version,
	candidates []reserveCandidate,
	report *RetentionReport,
) error {
	for start := 0; start < len(candidates); start += purgeChunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := candidates[start:min(start+purgeChunkSize, len(candidates))]
		var chunkDeleted int64
		if err := s.update(ctx, func(t *txn) error {
			if err := st.refreshPeersAndProtected(t); err != nil {
				return err
			}
			for _, r := range chunk {
				if st.isProtected(r.version) || !st.versionConfirmedAll(r.version) {
					continue
				}
				var winner Version
				var found bool
				var err error
				switch r.kind {
				case KindRRset:
					found, err = t.get("SELECT version FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ?",
						[]any{r.zone, r.view, r.name, r.typ}, &winner)
				case KindGroupRRset:
					if s.hasRecordGroups {
						found, err = t.get("SELECT version FROM group_rrset WHERE id = ? AND name = ? AND type = ?",
							[]any{r.id, r.name, r.typ}, &winner)
					}
				default:
					found, err = t.get("SELECT version FROM item WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?",
						[]any{string(r.kind), r.zone, r.view, r.account, r.id}, &winner)
				}
				if err != nil {
					return err
				}
				// Keep reserves that do not yet have a newer winning version (e.g. waiting for owner creation).
				if !found || !r.version.Less(winner) {
					continue
				}
				if cutoff.Less(winner) || st.isProtected(winner) || !st.versionConfirmedAll(winner) {
					continue
				}
				n, err := execRowsAffected(t, `DELETE FROM reserve
					WHERE zone = ? AND view = ? AND name = ? AND type = ? AND kind = ? AND account = ? AND id = ? AND version = ?
					AND private_missing = 0`,
					r.zone, r.view, r.name, r.typ, string(r.kind), r.account, r.id, r.version.bytes(),
				)
				if err != nil {
					return err
				}
				chunkDeleted += n
			}
			return nil
		}); err != nil {
			return err
		}
		report.Reserves += chunkDeleted
	}
	return nil
}

func (s *Store) purgeBatchesChunked(
	ctx context.Context,
	st *syncPurgeState,
	syncCutoffMS, acmeCutoffMS, historyCutoffMS int64,
	report *RetentionReport,
) error {
	var eligible []batchMeta
	for _, bm := range st.batchOrder {
		if st.isProtected(bm.version) {
			continue
		}
		// Floor batch age with its HLC timestamp so an origin with a lagging wall clock
		// cannot cause premature batch or history purging below retention windows.
		effectiveMS := max(bm.timeMS, int64(bm.version.Time)) //nolint:gosec // G115: Version.Time <= maxVersionTime (48-bit)
		if !st.confirmedAll(bm.origin, bm.seq) || effectiveMS > syncCutoffMS {
			continue
		}
		eligible = append(eligible, bm)
	}

	for idx := 0; idx < len(eligible); {
		if err := ctx.Err(); err != nil {
			return err
		}
		var chunkACME, chunkSync, chunkHistory int64
		if err := s.update(ctx, func(t *txn) error {
			if err := st.refreshPeersAndProtected(t); err != nil {
				return err
			}
			var ops int64
			for idx < len(eligible) && ops < purgeChunkSize {
				bm := eligible[idx]
				idx++
				if st.isProtected(bm.version) || !st.confirmedAll(bm.origin, bm.seq) {
					continue
				}
				effectiveMS := max(bm.timeMS, int64(bm.version.Time)) //nolint:gosec // G115: Version.Time <= maxVersionTime (48-bit)
				if effectiveMS <= acmeCutoffMS {
					removed, err := purgeACMEChangesInBatch(t, bm.version)
					if err != nil {
						return err
					}
					chunkACME += removed
					ops += removed
				}
				remaining, hasZoneHistory, err := inspectBatchChanges(t, bm.version)
				if err != nil {
					return err
				}
				switch {
				case remaining == 0:
					n, err := execRowsAffected(t, "DELETE FROM batch WHERE version = ?", bm.version.bytes())
					if err != nil {
						return err
					}
					chunkSync += n
					ops += n
				case effectiveMS <= historyCutoffMS:
					n, err := execRowsAffected(t, "DELETE FROM batch WHERE version = ?", bm.version.bytes())
					if err != nil {
						return err
					}
					if n > 0 {
						if hasZoneHistory {
							chunkHistory += n
						} else {
							chunkSync += n
						}
						ops += n + int64(remaining)
					}
				case !hasZoneHistory:
					n, err := execRowsAffected(t, "DELETE FROM batch WHERE version = ?", bm.version.bytes())
					if err != nil {
						return err
					}
					if n > 0 {
						chunkSync += n
						ops += n + int64(remaining)
					}
				}
			}
			return nil
		}); err != nil {
			return err
		}
		report.ACMEHistoryChanges += chunkACME
		report.SyncBatches += chunkSync
		report.HistoryBatches += chunkHistory
	}
	return nil
}

func execRowsAffected(t *txn, query string, args ...any) (int64, error) {
	res, err := t.exec(query, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, dbError("count deleted rows", err)
	}
	return n, nil
}

func cloneBlob(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// hasFutureOwnerData reports whether any rrset, group_rrset, child item, or reserve row exists
// for a future generation (created >= floor) of the deleted owner. While such out-of-order rows
// exist, the owner tombstone must not be removed and its future reserves must remain untouched.
func (s *Store) hasFutureOwnerData(t *txn, kind Kind, zone []byte, view, account, id string, floor Version) (bool, error) {
	floorBytes := floor.bytes()
	switch {
	case kind == KindZone && view == "":
		if found, err := t.get(
			`SELECT 1 FROM rrset WHERE zone = ? AND zone_created >= ? AND zone_created <> zeroblob(16) LIMIT 1`,
			[]any{zone, floorBytes}, new(int),
		); err != nil || found {
			return found, err
		}
		if found, err := t.get(
			`SELECT 1 FROM item WHERE zone = ? AND NOT (kind = 'zone' AND view = '' AND account = '' AND id = '')
			AND ((zone_created >= ? AND zone_created <> zeroblob(16)) OR (kind = 'zone' AND view <> '' AND created >= ? AND created <> zeroblob(16)))
			LIMIT 1`,
			[]any{zone, floorBytes, floorBytes}, new(int),
		); err != nil || found {
			return found, err
		}
		return t.get(
			`SELECT 1 FROM reserve WHERE zone = ? AND zone_created >= ? AND zone_created <> zeroblob(16) LIMIT 1`,
			[]any{zone, floorBytes}, new(int),
		)

	case kind == KindZone && view != "":
		if found, err := t.get(
			`SELECT 1 FROM rrset WHERE zone = ? AND view = ? AND zone_created >= ? AND zone_created <> zeroblob(16) LIMIT 1`,
			[]any{zone, view, floorBytes}, new(int),
		); err != nil || found {
			return found, err
		}
		if found, err := t.get(
			`SELECT 1 FROM item WHERE zone = ? AND view = ? AND NOT (kind = 'zone' AND account = '' AND id = '')
			AND zone_created >= ? AND zone_created <> zeroblob(16) LIMIT 1`,
			[]any{zone, view, floorBytes}, new(int),
		); err != nil || found {
			return found, err
		}
		return t.get(
			`SELECT 1 FROM reserve WHERE zone = ? AND view = ? AND zone_created >= ? AND zone_created <> zeroblob(16) LIMIT 1`,
			[]any{zone, view, floorBytes}, new(int),
		)

	case kind == KindAccount:
		if found, err := t.get(
			`SELECT 1 FROM item WHERE account = ? AND kind <> 'account' AND account_created >= ? AND account_created <> zeroblob(16) LIMIT 1`,
			[]any{account, floorBytes}, new(int),
		); err != nil || found {
			return found, err
		}
		return t.get(
			`SELECT 1 FROM reserve WHERE account = ? AND account_created >= ? AND account_created <> zeroblob(16) LIMIT 1`,
			[]any{account, floorBytes}, new(int),
		)

	case kind == KindRecordGroup:
		if !s.hasRecordGroups {
			return false, nil
		}
		if found, err := t.get(
			`SELECT 1 FROM group_rrset WHERE id = ? AND group_created >= ? AND group_created <> zeroblob(16) LIMIT 1`,
			[]any{id, floorBytes}, new(int),
		); err != nil || found {
			return found, err
		}
		// KindGroupPermission stores its group_created lineage in item.zone_created.
		if found, err := t.get(
			`SELECT 1 FROM item WHERE kind = 'group-permission' AND id = ? AND zone_created >= ? AND zone_created <> zeroblob(16) LIMIT 1`,
			[]any{id, floorBytes}, new(int),
		); err != nil || found {
			return found, err
		}
		return t.get(
			`SELECT 1 FROM reserve WHERE id = ? AND kind IN ('record-group', 'group-rrset', 'group-permission') AND group_created >= ? AND group_created <> zeroblob(16) LIMIT 1`,
			[]any{id, floorBytes}, new(int),
		)
	}
	return false, nil
}

// purgeOrphanZoneViews checks every remaining named-view item, RRset, and reserve under a deleted
// default zone. It returns false (blocking default-zone tombstone removal) if any orphan row is
// still newer than cutoff, unconfirmed by peers, protected, or missing a private part; otherwise it
// deletes all remaining orphan view rows so a future OpCreate of the default zone can never
// resurrect them.
func purgeOrphanZoneViews(
	t *txn,
	zone []byte,
	cutoff Version,
	confirmed func(Version) bool,
	protected func(Version) bool,
	report *RetentionReport,
) (bool, error) {
	canPurge := true
	hasOrphanItems := false
	if err := t.each(`SELECT version, floor, created, newest, private_missing FROM item WHERE zone = ? AND view <> ''`,
		[]any{zone}, func(scan func(...any) error) error {
			hasOrphanItems = true
			var version, floor, created, newest Version
			var missing bool
			if err := scan(&version, &floor, &created, &newest, &missing); err != nil {
				return err
			}
			marker := newer(newer(version, floor), newer(created, newest))
			if missing || cutoff.Less(marker) ||
				protected(version) || protected(floor) || protected(created) || protected(newest) ||
				!confirmed(version) || !confirmed(floor) || !confirmed(created) || !confirmed(newest) {
				canPurge = false
			}
			return nil
		}); err != nil {
		return false, err
	}
	if !canPurge {
		return false, nil
	}

	hasOrphanRRsets := false
	if err := t.each(`SELECT version FROM rrset WHERE zone = ? AND view <> ''`,
		[]any{zone}, func(scan func(...any) error) error {
			hasOrphanRRsets = true
			var version Version
			if err := scan(&version); err != nil {
				return err
			}
			if cutoff.Less(version) || protected(version) || !confirmed(version) {
				canPurge = false
			}
			return nil
		}); err != nil {
		return false, err
	}
	if !canPurge {
		return false, nil
	}

	if err := t.each(`SELECT version, private_missing FROM reserve WHERE zone = ? AND view <> ''`,
		[]any{zone}, func(scan func(...any) error) error {
			var version Version
			var missing bool
			if err := scan(&version, &missing); err != nil {
				return err
			}
			if missing || cutoff.Less(version) || protected(version) || !confirmed(version) {
				canPurge = false
			}
			return nil
		}); err != nil {
		return false, err
	}
	if !canPurge {
		return false, nil
	}

	if hasOrphanRRsets {
		n, err := execRowsAffected(t, "DELETE FROM rrset WHERE zone = ? AND view <> ''", zone)
		if err != nil {
			return false, err
		}
		report.Tombstones += n
	}
	if hasOrphanItems {
		n, err := execRowsAffected(t, "DELETE FROM item WHERE zone = ? AND view <> ''", zone)
		if err != nil {
			return false, err
		}
		report.Tombstones += n
	}
	return true, nil
}

func purgeACMEChangesInBatch(t *txn, version Version) (int64, error) {
	var positions []int
	if err := t.each("SELECT position, name FROM change WHERE version = ? AND kind = 'rrset' AND type = ?",
		[]any{version.bytes(), int64(dns.TypeTXT)}, func(scan func(...any) error) error {
			var pos int
			var nameBytes []byte
			if err := scan(&pos, &nameBytes); err != nil {
				return err
			}
			if n, decodeErr := nameOf(nameBytes); decodeErr == nil && (SetID{Name: n, Type: dns.TypeTXT}).IsChallenge() {
				positions = append(positions, pos)
			}
			return nil
		}); err != nil {
		return 0, err
	}
	var deleted int64
	for _, pos := range positions {
		n, err := execRowsAffected(t, "DELETE FROM change WHERE version = ? AND position = ?", version.bytes(), pos)
		if err != nil {
			return deleted, err
		}
		deleted += n
	}
	return deleted, nil
}

func inspectBatchChanges(t *txn, version Version) (remaining int, hasZoneHistory bool, err error) {
	err = t.each("SELECT kind FROM change WHERE version = ?", []any{version.bytes()}, func(scan func(...any) error) error {
		var kind Kind
		if err := scan(&kind); err != nil {
			return err
		}
		remaining++
		if kinds[kind].content || kinds[kind].groupContent {
			hasZoneHistory = true
		}
		return nil
	})
	return remaining, hasZoneHistory, err
}

// isTempFileName reports whether name matches an orphan temporary file pattern
// created by atomic writes (*.tmp or .*.tmp.*) per specs/004.
func isTempFileName(name string) bool {
	return strings.HasSuffix(name, tmpSuffix) || (strings.HasPrefix(name, ".") && strings.Contains(name, ".tmp."))
}

// isRestoreStageDir reports whether name matches an orphan backup restore staging directory (.udns-restore-*).
func isRestoreStageDir(name string) bool {
	return strings.HasPrefix(name, restoreStagePrefix) && len(name) > len(restoreStagePrefix)
}

func (s *Store) purgeFiles(ctx context.Context, now time.Time, cfg RetentionOptions, report *RetentionReport) error {
	profilesDeleted, err := purgeDirRegularFiles(s.dir.root, "profiles", now.Add(-cfg.Profiles), nil)
	if err != nil {
		return err
	}
	report.Profiles = profilesDeleted

	tmpCutoff := now.Add(-cfg.TempFiles)
	tmpSubDeleted, err := purgeDirRegularFiles(s.dir.root, "tmp", tmpCutoff, nil)
	if err != nil {
		return err
	}
	report.TempFiles += tmpSubDeleted

	// Clean stale orphan temporary files (*.tmp and .*.tmp.*) in acme/, backups/, profiles/, and tls/
	// without following symlinks or touching real account, certificate, key, backup, or profile files.
	for _, subdir := range []string{"acme", "backups", "profiles", "tls"} {
		deleted, err := purgeDirRegularFiles(s.dir.root, subdir, tmpCutoff, isTempFileName)
		if err != nil {
			return err
		}
		report.TempFiles += deleted
	}

	// Purge unconcluded pending TLS CSR files (<data_dir>/tls/pending-csr.key.enc and
	// <data_dir>/tls/pending-csr.json) older than PendingCSRMaxAge (30 days, specs/004, specs/020)
	// without following symbolic links.
	pendingCSRDeleted, err := purgePendingCSRFiles(s.dir.root, now)
	if err != nil {
		return err
	}
	report.PendingCSRFiles = pendingCSRDeleted

	// Also clean stale temporary regular files and orphan .udns-restore-* staging directories
	// directly in data_dir without following symlinks.
	entries, err := s.dir.list()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if isRestoreStageDir(name) {
			info, err := s.dir.root.Lstat(name)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return fileError("inspect restore staging directory", err)
			}
			if info.IsDir() && info.Mode()&os.ModeSymlink == 0 && !info.ModTime().After(tmpCutoff) {
				if err := s.dir.root.RemoveAll(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
					return fileError("remove restore staging directory", err)
				}
				report.TempFiles++
			}
			continue
		}
		if !isTempFileName(name) {
			continue
		}
		info, err := s.dir.root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fileError("inspect temporary file", err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if !info.ModTime().After(tmpCutoff) {
			if name == masterKeyFile+tmpSuffix {
				removed, err := s.purgeStaleMasterKeyTmp(ctx, tmpCutoff)
				if err != nil {
					return err
				}
				if removed {
					report.TempFiles++
				}
				continue
			}
			if err := s.dir.root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fileError("remove temporary file", err)
			}
			report.TempFiles++
		}
	}
	return nil
}

// purgeStaleMasterKeyTmp removes master.key.tmp only when it is a pre-commit leftover older than
// tmpCutoff. It preserves master.key.tmp whenever writes are stopped or when the file's key
// matches the active keyring or server.key_check in SQLite (failing closed on read errors).
func (s *Store) purgeStaleMasterKeyTmp(ctx context.Context, tmpCutoff time.Time) (bool, error) {
	const name = masterKeyFile + tmpSuffix
	if s.WritesStopped() != nil {
		return false, nil
	}
	var dbCheck []byte
	if err := s.view(ctx, func(t *txn) error {
		_, err := t.get("SELECT key_check FROM server WHERE one = 1", nil, &dbCheck)
		return err
	}); err != nil {
		return false, nil
	}
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	if s.WritesStopped() != nil {
		return false, nil
	}
	if s.keys != nil && s.dir.masterKeyFileMatchesCheck(name, s.keys.check[:]) {
		return false, nil
	}
	if s.dir.masterKeyFileMatchesCheck(name, dbCheck) {
		return false, nil
	}
	info, err := s.dir.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fileError("inspect temporary file", err)
	}
	if !info.Mode().IsRegular() || info.ModTime().After(tmpCutoff) {
		return false, nil
	}
	if err := s.dir.root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fileError("remove temporary file", err)
	}
	return true, nil
}

// openSubRoot opens a non-symlink child directory inside root, returning (nil, nil) if absent or not a real directory.
func openSubRoot(root *os.Root, subdir string) (*os.Root, error) {
	info, err := root.Lstat(subdir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fileError("inspect "+subdir, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, nil
	}
	sub, err := root.OpenRoot(subdir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fileError("open "+subdir, err)
	}
	return sub, nil
}

// purgeDirRegularFiles removes regular files older than or equal to cutoff inside subdir of root.
// If match is non-nil, only entries where match(name) is true are considered.
// Neither subdir nor any entry inside it is ever followed if it is a symbolic link.
func purgeDirRegularFiles(root *os.Root, subdir string, cutoff time.Time, match func(string) bool) (int64, error) {
	sub, err := openSubRoot(root, subdir)
	if err != nil || sub == nil {
		return 0, err
	}
	defer func() { _ = sub.Close() }()

	entries, err := fs.ReadDir(sub.FS(), ".")
	if err != nil {
		return 0, fileError("list "+subdir, err)
	}
	var removed int64
	for _, entry := range entries {
		name := entry.Name()
		if match != nil && !match(name) {
			continue
		}
		einfo, err := sub.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return removed, fileError("inspect "+subdir+"/"+name, err)
		}
		if !einfo.Mode().IsRegular() {
			continue
		}
		if !einfo.ModTime().After(cutoff) {
			if err := sub.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return removed, fileError("remove "+subdir+"/"+name, err)
			}
			removed++
		}
	}
	return removed, nil
}

// purgePendingCSRFiles removes <data_dir>/tls/pending-csr.key.enc and
// <data_dir>/tls/pending-csr.json when their modification time exceeds PendingCSRMaxAge (30d).
// Neither tls/ nor the files inside it are ever followed if they are symbolic links.
func purgePendingCSRFiles(root *os.Root, now time.Time) (int64, error) {
	sub, err := openSubRoot(root, "tls")
	if err != nil || sub == nil {
		return 0, err
	}
	defer func() { _ = sub.Close() }()

	var removed int64
	for _, name := range []string{"pending-csr.key.enc", "pending-csr.json"} {
		einfo, err := sub.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return removed, fileError("inspect tls/"+name, err)
		}
		if !einfo.Mode().IsRegular() {
			continue
		}
		if now.Sub(einfo.ModTime()) > PendingCSRMaxAge {
			if err := sub.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return removed, fileError("remove tls/"+name, err)
			}
			removed++
		}
	}
	return removed, nil
}

// RetentionSchedulerConfig configures the daily local retention scheduler (specs/004:11).
type RetentionSchedulerConfig struct {
	// Interval between runs. Zero defaults to 24 hours.
	Interval time.Duration
	// InitialDelay overrides the randomly drawn startup offset (used by tests).
	// When <= 0, an offset in [0, Interval) is drawn with crypto/rand at startup.
	InitialDelay time.Duration
	// Options is called before each run to supply current retention durations and peer confirmations.
	// When nil, default RetentionOptions are used.
	Options func(context.Context) RetentionOptions
	// OnReport is called after each purge run with its summary report and error, if any.
	OnReport func(RetentionReport, error)
}

// RetentionScheduler runs Store.Purge once per day at a randomly drawn time of day (specs/004:11).
type RetentionScheduler struct {
	store    *Store
	interval time.Duration
	delay    time.Duration
	options  func(context.Context) RetentionOptions
	onReport func(RetentionReport, error)

	mu      sync.Mutex
	started bool
	nextRun time.Time
	cancel  context.CancelFunc
	done    chan struct{}
}

// NewRetentionScheduler creates a scheduler with a startup-drawn daily time offset.
func NewRetentionScheduler(s *Store, cfg RetentionSchedulerConfig) *RetentionScheduler {
	interval := cfg.Interval
	if interval <= 0 {
		interval = defaultRetentionInterval
	}
	delay := cfg.InitialDelay
	if delay <= 0 {
		delay = randomDuration(interval)
	}
	return &RetentionScheduler{
		store:    s,
		interval: interval,
		delay:    delay,
		options:  cfg.Options,
		onReport: cfg.OnReport,
	}
}

func randomDuration(limit time.Duration) time.Duration {
	if limit <= 1 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(limit)))
	if err != nil {
		return limit / 2
	}
	return time.Duration(n.Int64())
}

// InitialDelay returns the startup offset drawn for this scheduler.
func (rs *RetentionScheduler) InitialDelay() time.Duration { return rs.delay }

// NextRun returns the next scheduled purge time, or the zero Time if not running.
func (rs *RetentionScheduler) NextRun() time.Time {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.nextRun
}

// Start begins the background retention loop. Calling Start more than once is a no-op.
func (rs *RetentionScheduler) Start(ctx context.Context) {
	rs.mu.Lock()
	if rs.started {
		rs.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	rs.started = true
	rs.cancel = cancel
	rs.done = make(chan struct{})
	rs.nextRun = rs.store.now().UTC().Add(rs.delay)
	rs.mu.Unlock()

	go rs.loop(runCtx)
}

func (rs *RetentionScheduler) loop(ctx context.Context) {
	defer close(rs.done)
	timer := time.NewTimer(rs.delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			var opts RetentionOptions
			if rs.options != nil {
				opts = rs.options(ctx)
			}
			rep, err := rs.store.Purge(ctx, opts)
			if rs.onReport != nil {
				rs.onReport(rep, err)
			}
			rs.mu.Lock()
			rs.nextRun = rs.store.now().UTC().Add(rs.interval)
			rs.mu.Unlock()
			timer.Reset(rs.interval)
		}
	}
}

// Stop cancels the scheduler and waits for any in-flight purge to complete.
func (rs *RetentionScheduler) Stop() {
	rs.mu.Lock()
	cancel := rs.cancel
	done := rs.done
	rs.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

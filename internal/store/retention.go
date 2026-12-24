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
	DefaultRetentionHistory     = 90 * 24 * time.Hour
	DefaultRetentionACMEHistory = 7 * 24 * time.Hour
	DefaultRetentionAudit       = 365 * 24 * time.Hour
	DefaultRetentionAccess      = 365 * 24 * time.Hour
	DefaultRetentionSyncMin     = 7 * 24 * time.Hour
	DefaultRetentionProfiles    = 7 * 24 * time.Hour
	DefaultRetentionTempFiles   = 24 * time.Hour
	DefaultRetentionIXFRMin     = 24 * time.Hour

	defaultRetentionInterval = 24 * time.Hour
)

// RetentionOptions configures one execution of Store.Purge.
// Zero durations use the defaults defined in specs/004.
// Negative durations are rejected with ErrInvalidInput.
type RetentionOptions struct {
	History     time.Duration
	ACMEHistory time.Duration
	Audit       time.Duration
	Access      time.Duration
	SyncMin     time.Duration
	Profiles    time.Duration
	TempFiles   time.Duration
	IXFRMin     time.Duration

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
	}
	for _, c := range checks {
		if *c.ptr < 0 {
			return RetentionOptions{}, fmt.Errorf("retention.%s must not be negative: %w", c.name, ErrInvalidInput)
		}
		if *c.ptr == 0 {
			*c.ptr = c.def
		}
	}
	return o, nil
}

// RetentionReport summarizes everything deleted by one local execution of Store.Purge (specs/004).
type RetentionReport struct {
	RanAt              time.Time
	Duration           time.Duration
	HistoryBatches     int64
	DroppedRRsets      int64
	ACMEHistoryChanges int64
	AuditEntries       int64
	AccessEntries      int64
	SyncBatches        int64
	Tombstones         int64
	Reserves           int64
	IXFRDiffs          int64
	Profiles           int64
	TempFiles          int64
}

// Total returns the total number of database rows and files deleted by the purge.
func (r RetentionReport) Total() int64 {
	return r.HistoryBatches + r.DroppedRRsets + r.ACMEHistoryChanges +
		r.AuditEntries + r.AccessEntries + r.SyncBatches +
		r.Tombstones + r.Reserves + r.IXFRDiffs + r.Profiles + r.TempFiles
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

	if err := s.purgeFiles(started, cfg, &report); err != nil {
		return RetentionReport{}, err
	}
	report.Duration = max(s.now().UTC().Sub(started), 0)
	return report, nil
}

func (s *Store) purgeDatabase(ctx context.Context, now time.Time, cfg RetentionOptions, report *RetentionReport) error {
	auditCutoffNS := now.Add(-cfg.Audit).UnixNano()
	accessCutoffNS := now.Add(-cfg.Access).UnixNano()
	historyCutoffMS := now.Add(-cfg.History).UnixMilli()
	historyCutoffVer := VersionAt(now.Add(-cfg.History))
	acmeCutoffMS := now.Add(-cfg.ACMEHistory).UnixMilli()
	syncCutoffMS := now.Add(-cfg.SyncMin).UnixMilli()
	syncCutoffVer := VersionAt(now.Add(-cfg.SyncMin))

	return s.update(ctx, func(t *txn) error {
		// 1. Local audit_log (default 365 d) and access_log (default 365 d).
		if n, err := execRowsAffected(t, "DELETE FROM audit_log WHERE time <= ?", auditCutoffNS); err != nil {
			return err
		} else {
			report.AuditEntries = n
		}
		if n, err := execRowsAffected(t, "DELETE FROM access_log WHERE time <= ?", accessCutoffNS); err != nil {
			return err
		} else {
			report.AccessEntries = n
		}

		// 2. Dropped RRsets from deleted zones (default 90 d after deletion).
		if n, err := execRowsAffected(t, "DELETE FROM dropped_rrset WHERE dropped <= ?", historyCutoffVer.bytes()); err != nil {
			return err
		} else {
			report.DroppedRRsets = n
		}

		// 3. Gather active peers from KindServer, batch metadata, origin summaries, and protected MissingPrivate batches.
		selfID := s.ServerID()
		var activePeers []ServerID
		hasUnknownPeer := false
		if err := t.each("SELECT id FROM item WHERE kind = 'server' AND value IS NOT NULL", nil, func(scan func(...any) error) error {
			var rawID string
			if err := scan(&rawID); err != nil {
				return err
			}
			if id, parseErr := ParseServerID(rawID); parseErr != nil {
				hasUnknownPeer = true
			} else if id != selfID {
				activePeers = append(activePeers, id)
			}
			return nil
		}); err != nil {
			return err
		}

		localHighest := map[ServerID]uint64{}
		if err := t.each("SELECT server, highest FROM origin", nil, func(scan func(...any) error) error {
			var id ServerID
			var highest uint64
			if err := scan(&id, &highest); err != nil {
				return err
			}
			localHighest[id] = highest
			return nil
		}); err != nil {
			return err
		}

		batches := map[Version]batchMeta{}
		originBatches := map[ServerID][]batchMeta{}
		var batchOrder []batchMeta
		if err := t.each("SELECT version, origin, seq, time FROM batch ORDER BY version", nil, func(scan func(...any) error) error {
			var bm batchMeta
			if err := scan(&bm.version, &bm.origin, &bm.seq, &bm.timeMS); err != nil {
				return err
			}
			batches[bm.version] = bm
			batchOrder = append(batchOrder, bm)
			originBatches[bm.origin] = append(originBatches[bm.origin], bm)
			return nil
		}); err != nil {
			return err
		}

		protected := map[Version]struct{}{}
		for v := range cfg.ProtectedBatches {
			protected[v] = struct{}{}
		}
		localMissing, err := missingPrivate(t, Version{}, 0)
		if err != nil {
			return err
		}
		for _, v := range localMissing {
			protected[v] = struct{}{}
		}

		confirmedAll := func(origin ServerID, seq uint64) bool {
			if hasUnknownPeer {
				return false
			}
			if len(activePeers) == 0 {
				return true
			}
			for _, peer := range activePeers {
				peerMap, ok := cfg.PeerConfirmed[peer]
				if !ok || peerMap[origin] < seq {
					return false
				}
			}
			return true
		}

		versionConfirmedAll := func(v Version) bool {
			if v.IsZero() {
				return true
			}
			if hasUnknownPeer {
				return false
			}
			if len(activePeers) == 0 {
				return true
			}
			if bm, ok := batches[v]; ok {
				return confirmedAll(bm.origin, bm.seq)
			}
			// v is absent from batch (already purged or imported via snapshot). Because batch
			// versions strictly increase with seq per origin, the first remaining batch newer
			// than v tightly bounds v's sequence by next.seq-1. If v is newer than every
			// remaining batch for its origin (e.g. a non-zone-history batch purged after 7d
			// while older zone-history batches remain for 90d), require confirmation up to the
			// highest known sequence for v.Server instead of assuming oldestSeq-1.
			if ob := originBatches[v.Server]; len(ob) > 0 {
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
					return confirmedAll(v.Server, ob[idx].seq-1)
				}
			}
			return confirmedAll(v.Server, localHighest[v.Server])
		}

		isProtected := func(v Version) bool {
			if v.IsZero() {
				return false
			}
			_, ok := protected[v]
			return ok
		}

		// 4. Tombstones in rrset and item (sync_min + confirmed by all active peers).
		if err := purgeRRsetTombstones(t, syncCutoffVer, versionConfirmedAll, isProtected, report); err != nil {
			return err
		}
		purgedZones, purgedAccounts, err := purgeItemTombstones(t, syncCutoffVer, versionConfirmedAll, isProtected, report)
		if err != nil {
			return err
		}

		// 5. Reserves (sync_min + confirmed through winning batch; never kept past owner tombstone).
		if err := purgeReserves(t, syncCutoffVer, purgedZones, purgedAccounts, versionConfirmedAll, isProtected, report); err != nil {
			return err
		}

		// 6. Batches and history changes (_acme-challenge 7 d, zone history 90 d, sync batches sync_min).
		for _, bm := range batchOrder {
			if isProtected(bm.version) {
				continue
			}
			// Floor batch age with its HLC timestamp so an origin with a lagging wall clock
			// cannot cause premature batch or history purging below retention windows.
			effectiveMS := max(bm.timeMS, int64(bm.version.Time)) //nolint:gosec // G115: Version.Time <= maxVersionTime (48-bit)
			if !confirmedAll(bm.origin, bm.seq) || effectiveMS > syncCutoffMS {
				continue
			}
			if effectiveMS <= acmeCutoffMS {
				removed, err := purgeACMEChangesInBatch(t, bm.version)
				if err != nil {
					return err
				}
				report.ACMEHistoryChanges += removed
			}
			remaining, hasZoneHistory, err := inspectBatchChanges(t, bm.version)
			if err != nil {
				return err
			}
			switch {
			case remaining == 0:
				if _, err := t.exec("DELETE FROM batch WHERE version = ?", bm.version.bytes()); err != nil {
					return err
				}
				report.SyncBatches++
			case effectiveMS <= historyCutoffMS:
				if _, err := t.exec("DELETE FROM batch WHERE version = ?", bm.version.bytes()); err != nil {
					return err
				}
				if hasZoneHistory {
					report.HistoryBatches++
				} else {
					report.SyncBatches++
				}
			case !hasZoneHistory:
				if _, err := t.exec("DELETE FROM batch WHERE version = ?", bm.version.bytes()); err != nil {
					return err
				}
				report.SyncBatches++
			}
		}

		// Local IXFR diff history retention (specs/004, specs/019):
		// keep each diff for max(SOA.Refresh + SOA.Retry + 300s, retention.ixfr_min).
		ixfrMinMS := cfg.IXFRMin.Milliseconds()
		nowMS := now.UnixMilli()
		if n, err := execRowsAffected(t, `
			DELETE FROM local_ixfr_diff
			WHERE (? - created_ms) > CASE
				WHEN ((refresh_sec + retry_sec + 300) * 1000) > ? THEN ((refresh_sec + retry_sec + 300) * 1000)
				ELSE ?
			END
		`, nowMS, ixfrMinMS, ixfrMinMS); err != nil {
			return err
		} else {
			report.IXFRDiffs = n
		}
		return nil
	})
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

func purgeRRsetTombstones(
	t *txn,
	cutoff Version,
	confirmed func(Version) bool,
	protected func(Version) bool,
	report *RetentionReport,
) error {
	type rrTombstone struct {
		zone, name []byte
		view       string
		typ        int64
		version    Version
	}
	var candidates []rrTombstone
	if err := t.each("SELECT zone, view, name, type, version FROM rrset WHERE value IS NULL AND version <= ?",
		[]any{cutoff.bytes()}, func(scan func(...any) error) error {
			var r rrTombstone
			if err := scan(&r.zone, &r.view, &r.name, &r.typ, &r.version); err != nil {
				return err
			}
			r.zone = cloneBlob(r.zone)
			r.name = cloneBlob(r.name)
			candidates = append(candidates, r)
			return nil
		}); err != nil {
		return err
	}
	for _, r := range candidates {
		if protected(r.version) || !confirmed(r.version) {
			continue
		}
		n, err := execRowsAffected(t, "DELETE FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ?",
			r.zone, r.view, r.name, r.typ)
		if err != nil {
			return err
		}
		report.Tombstones += n
	}
	return nil
}

type purgedZoneKey struct {
	zone  []byte
	view  string
	floor Version
}

type purgedAccountKey struct {
	account string
	floor   Version
}

func purgeItemTombstones(
	t *txn,
	cutoff Version,
	confirmed func(Version) bool,
	protected func(Version) bool,
	report *RetentionReport,
) ([]purgedZoneKey, []purgedAccountKey, error) {
	type itemTombstone struct {
		kind    Kind
		zone    []byte
		view    string
		account string
		id      string
		version Version
		floor   Version
		newest  Version
	}
	var nonOwners, viewOwners, defaultAndAccountOwners []itemTombstone
	if err := t.each(`SELECT kind, zone, view, account, id, version, floor, newest FROM item
		WHERE value IS NULL AND private_missing = 0 AND (kind NOT IN ('zone', 'account') OR created = zeroblob(16))`,
		nil, func(scan func(...any) error) error {
			var it itemTombstone
			if err := scan(&it.kind, &it.zone, &it.view, &it.account, &it.id, &it.version, &it.floor, &it.newest); err != nil {
				return err
			}
			it.zone = cloneBlob(it.zone)
			switch {
			case it.kind == KindZone && it.view != "":
				viewOwners = append(viewOwners, it)
			case it.kind == KindZone || it.kind == KindAccount:
				defaultAndAccountOwners = append(defaultAndAccountOwners, it)
			default:
				nonOwners = append(nonOwners, it)
			}
			return nil
		}); err != nil {
		return nil, nil, err
	}
	owners := make([]itemTombstone, 0, len(viewOwners)+len(defaultAndAccountOwners))
	owners = append(owners, viewOwners...)
	owners = append(owners, defaultAndAccountOwners...)

	for _, it := range nonOwners {
		if cutoff.Less(it.version) || protected(it.version) || !confirmed(it.version) {
			continue
		}
		n, err := execRowsAffected(t, "DELETE FROM item WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?",
			string(it.kind), it.zone, it.view, it.account, it.id)
		if err != nil {
			return nil, nil, err
		}
		report.Tombstones += n
	}

	var purgedZones []purgedZoneKey
	var purgedAccounts []purgedAccountKey
	for _, it := range owners {
		marker := newer(newer(it.version, it.floor), it.newest)
		if marker.IsZero() || cutoff.Less(marker) {
			continue
		}
		if protected(it.version) || protected(it.floor) || protected(it.newest) ||
			!confirmed(it.version) || !confirmed(it.floor) || !confirmed(it.newest) {
			continue
		}
		hasFuture, err := hasFutureOwnerData(t, it.kind, it.zone, it.view, it.account, it.floor)
		if err != nil {
			return nil, nil, err
		}
		if hasFuture {
			continue
		}
		if it.kind == KindZone && it.view == "" {
			canPurge, err := purgeOrphanZoneViews(t, it.zone, cutoff, confirmed, protected, report)
			if err != nil {
				return nil, nil, err
			}
			if !canPurge {
				continue
			}
		}
		n, err := execRowsAffected(t, "DELETE FROM item WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?",
			string(it.kind), it.zone, it.view, it.account, it.id)
		if err != nil {
			return nil, nil, err
		}
		report.Tombstones += n
		if it.kind == KindZone {
			purgedZones = append(purgedZones, purgedZoneKey{zone: it.zone, view: it.view, floor: it.floor})
		} else {
			purgedAccounts = append(purgedAccounts, purgedAccountKey{account: it.account, floor: it.floor})
		}
	}
	return purgedZones, purgedAccounts, nil
}

// hasFutureOwnerData reports whether any rrset, child item, or reserve row exists for a future
// generation (created >= floor) of the deleted owner. While such out-of-order rows exist, the
// owner tombstone must not be removed and its future reserves must remain untouched.
func hasFutureOwnerData(t *txn, kind Kind, zone []byte, view, account string, floor Version) (bool, error) {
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

func purgeReserves(
	t *txn,
	cutoff Version,
	purgedZones []purgedZoneKey,
	purgedAccounts []purgedAccountKey,
	confirmed func(Version) bool,
	protected func(Version) bool,
	report *RetentionReport,
) error {
	// Reserves are never kept beyond the deletion marker of their zone or account (specs/004),
	// but reserves belonging to a newer recreation (created >= floor) must never be deleted.
	for _, z := range purgedZones {
		var n int64
		var err error
		if z.view == "" {
			n, err = execRowsAffected(t, "DELETE FROM reserve WHERE zone = ? AND zone_created < ?", z.zone, z.floor.bytes())
		} else {
			n, err = execRowsAffected(t, "DELETE FROM reserve WHERE zone = ? AND view = ? AND zone_created < ?", z.zone, z.view, z.floor.bytes())
		}
		if err != nil {
			return err
		}
		report.Reserves += n
	}
	for _, acc := range purgedAccounts {
		n, err := execRowsAffected(t, "DELETE FROM reserve WHERE account = ? AND account_created < ?", acc.account, acc.floor.bytes())
		if err != nil {
			return err
		}
		report.Reserves += n
	}

	type reserveRow struct {
		zone, name []byte
		view       string
		typ        int64
		kind       Kind
		account    string
		id         string
		version    Version
	}
	var candidates []reserveRow
	if err := t.each(`SELECT zone, view, name, type, kind, account, id, version FROM reserve
		WHERE private_missing = 0 AND version <= ?`, []any{cutoff.bytes()}, func(scan func(...any) error) error {
		var r reserveRow
		if err := scan(&r.zone, &r.view, &r.name, &r.typ, &r.kind, &r.account, &r.id, &r.version); err != nil {
			return err
		}
		r.zone = cloneBlob(r.zone)
		r.name = cloneBlob(r.name)
		candidates = append(candidates, r)
		return nil
	}); err != nil {
		return err
	}

	for _, r := range candidates {
		if protected(r.version) || !confirmed(r.version) {
			continue
		}
		var winner Version
		var found bool
		var err error
		if r.kind == KindRRset {
			found, err = t.get("SELECT version FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ?",
				[]any{r.zone, r.view, r.name, r.typ}, &winner)
		} else {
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
		if cutoff.Less(winner) || protected(winner) || !confirmed(winner) {
			continue
		}
		n, err := execRowsAffected(t, `DELETE FROM reserve
			WHERE zone = ? AND view = ? AND name = ? AND type = ? AND kind = ? AND account = ? AND id = ? AND version = ?`,
			r.zone, r.view, r.name, r.typ, string(r.kind), r.account, r.id, r.version.bytes())
		if err != nil {
			return err
		}
		report.Reserves += n
	}
	return nil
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
		if kinds[kind].content {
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

func (s *Store) purgeFiles(now time.Time, cfg RetentionOptions, report *RetentionReport) error {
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

	// Clean stale orphan temporary files (*.tmp and .*.tmp.*) in acme/, backups/, and profiles/
	// without following symlinks or touching real account, certificate, backup, or profile files.
	for _, subdir := range []string{"acme", "backups", "profiles"} {
		deleted, err := purgeDirRegularFiles(s.dir.root, subdir, tmpCutoff, isTempFileName)
		if err != nil {
			return err
		}
		report.TempFiles += deleted
	}

	// Also clean stale temporary regular files directly in data_dir without following symlinks.
	entries, err := s.dir.list()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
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
			if err := s.dir.root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fileError("remove temporary file", err)
			}
			report.TempFiles++
		}
	}
	return nil
}

// purgeDirRegularFiles removes regular files older than or equal to cutoff inside subdir of root.
// If match is non-nil, only entries where match(name) is true are considered.
// Neither subdir nor any entry inside it is ever followed if it is a symbolic link.
func purgeDirRegularFiles(root *os.Root, subdir string, cutoff time.Time, match func(string) bool) (int64, error) {
	info, err := root.Lstat(subdir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fileError("inspect "+subdir, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return 0, nil
	}
	sub, err := root.OpenRoot(subdir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, fileError("open "+subdir, err)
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

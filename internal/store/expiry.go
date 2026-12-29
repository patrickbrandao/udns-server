package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// RRsetMetaKey returns the canonical map key used in legacy ZoneData.RRsetMeta ("<owner>/<TYPE>").
func RRsetMetaKey(name dns.Name, typ dns.Type) string {
	return name.Lower().String() + "/" + typ.String()
}

// parseRRsetMetaKey parses a legacy ZoneData.RRsetMeta key ("<owner>/<TYPE>"), splitting on the
// last '/' so owner names containing '/' (such as RFC 2317 classless reverse delegations like
// "0/25.2.0.192.in-addr.arpa.") are parsed accurately.
func parseRRsetMetaKey(mk string) (dns.Name, dns.Type, bool) {
	idx := strings.LastIndexByte(mk, '/')
	if idx <= 0 || idx >= len(mk)-1 {
		return dns.Name{}, 0, false
	}
	owner, err1 := dns.ParseName(mk[:idx])
	typ, err2 := dns.ParseType(mk[idx+1:])
	if err1 != nil || err2 != nil {
		return dns.Name{}, 0, false
	}
	return owner.Lower(), typ, true
}

const (
	// purgeChunkMaxItems leaves headroom below MaxBatchItems (1000) for auto_hints sibling updates.
	purgeChunkMaxItems = 256
	// purgeChunkMaxBytes leaves headroom below MaxBatchSize (1 MiB) before CommitRRsets encoding.
	purgeChunkMaxBytes = MaxBatchSize / 2
)

func isBatchLimitError(err error) bool {
	if errors.Is(err, ErrTooManyItems) || errors.Is(err, ErrBatchSize) {
		return true
	}
	if inv, ok := errors.AsType[*InvalidError](err); ok {
		for _, item := range inv.Items {
			if errors.Is(item.Err, ErrTooManyItems) || errors.Is(item.Err, ErrBatchSize) {
				return true
			}
		}
	}
	return false
}

// commitExpiredRange commits edits in [lo, hi) via commitFn, bisecting on batch-limit or conflict
// errors so a single oversized/conflicting item never blocks other expired items in the same batch.
func commitExpiredRange(ctx context.Context, lo, hi int, commitFn func(lo, hi int) error, onOK func(lo, hi int)) error {
	var firstErr error
	var runSlice func(lo, hi int) error
	runSlice = func(lo, hi int) error {
		if lo >= hi {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		cerr := commitFn(lo, hi)
		if cerr == nil {
			onOK(lo, hi)
			return nil
		}
		if (isBatchLimitError(cerr) || errors.As(cerr, new(*ConflictError))) && hi-lo > 1 {
			mid := lo + (hi-lo)/2
			if err1 := runSlice(lo, mid); err1 != nil {
				return err1
			}
			return runSlice(mid, hi)
		}
		if _, ok := errors.AsType[*ConflictError](cerr); ok {
			return nil // concurrent edit on single item; retry on next tick
		}
		if errors.Is(cerr, context.Canceled) || errors.Is(cerr, context.DeadlineExceeded) || errors.Is(cerr, ErrClosed) {
			return cerr
		}
		firstErr = errors.Join(firstErr, cerr)
		return nil
	}
	if fatal := runSlice(lo, hi); fatal != nil {
		return fatal
	}
	return firstErr
}

// commitExpiredChunked commits expired-RRset edits in bounded chunks with adaptive bisection
// whenever auto_hints expansions or large RDATA push a chunk past MaxBatchItems or MaxBatchSize.
// Returns the number of actually deleted RRsets (excluding apex expires_at strips), the keys
// whose edits succeeded, and any non-conflict error encountered.
func (s *Store) commitExpiredChunked(ctx context.Context, edits []RRsetEdit, isDelete []bool) (deleted int, committed []bool, err error) {
	committed = make([]bool, len(edits))
	var firstErr error
	commitFn := func(lo, hi int) error {
		_, cerr := s.CommitRRsets(ctx, "", SourceServer, false, edits[lo:hi], nil, nil)
		return cerr
	}
	onOK := func(lo, hi int) {
		for i := lo; i < hi; i++ {
			committed[i] = true
			if isDelete[i] {
				deleted++
			}
		}
	}

	// Partition into initial size-bounded chunks before invoking CommitRRsets.
	for start := 0; start < len(edits); {
		end := start
		estBytes := 0
		for end < len(edits) && end-start < purgeChunkMaxItems {
			itemEst := 256 + estimateValueBytes(edits[end].Value)
			if end > start && estBytes+itemEst > purgeChunkMaxBytes {
				break
			}
			estBytes += itemEst
			end++
		}
		if cerr := commitExpiredRange(ctx, start, end, commitFn, onOK); cerr != nil {
			if errors.Is(cerr, context.Canceled) || errors.Is(cerr, context.DeadlineExceeded) || errors.Is(cerr, ErrClosed) {
				return deleted, committed, cerr
			}
			firstErr = errors.Join(firstErr, cerr)
		}
		start = end
	}
	return deleted, committed, firstErr
}

// PurgeExpiredRRsets scans all primary zones for RRsets whose RRsetMeta.ExpiresAt is at or
// before now, and removes them via normal synchronized CommitRRsets batches (recording them in
// history so they remain restorable, per D-0008, D-0057 and specs/004). Returns the number of
// expired RRsets removed.
//
// Reads per-RRset metadata directly from the rrset.meta partial index without touching KindZone,
// and also handles legacy ZoneData.RRsetMeta entries carried by pre-0008 peers (D-0034).
func (s *Store) PurgeExpiredRRsets(ctx context.Context, now time.Time) (int, error) {
	removed := 0
	var zoneErrors error

	// 1. Native per-RRset metadata path (indexed via partial index rrset_meta).
	type expiredRow struct {
		zone    dns.Name
		name    dns.Name
		typ     dns.Type
		version Version
		apex    bool
	}
	var nativeByZone map[dns.Name][]expiredRow
	var zoneOrder []dns.Name
	err := s.view(ctx, func(t *txn) error {
		return t.each(
			`SELECT zone, name, type, version, meta FROM rrset
			 WHERE view = '' AND meta <> '' AND value IS NOT NULL
			 ORDER BY zone, name, type`,
			nil,
			func(scan func(...any) error) error {
				var z, n dns.Name
				var typ dns.Type
				var ver Version
				var metaStr string
				if err := scan(nameColumn{&z}, nameColumn{&n}, &typ, &ver, &metaStr); err != nil {
					return err
				}
				if !strings.Contains(metaStr, `"expires_at"`) {
					return nil
				}
				meta := ParseRRsetMeta([]byte(metaStr))
				if meta.ExpiresAt == nil || now.Before(*meta.ExpiresAt) {
					return nil
				}
				zl := z.Lower()
				zi, ok := s.ZoneInfo(ZoneKey(zl))
				if !ok || NormalizeZoneKind(zi.Kind) != ZoneKindPrimary {
					return nil
				}
				if nativeByZone == nil {
					nativeByZone = make(map[dns.Name][]expiredRow)
				}
				if _, seen := nativeByZone[zl]; !seen {
					zoneOrder = append(zoneOrder, zl)
				}
				nativeByZone[zl] = append(nativeByZone[zl], expiredRow{
					zone:    zl,
					name:    n.Lower(),
					typ:     typ,
					version: ver,
					apex:    isApexProtected(zl, n, typ),
				})
				return nil
			},
		)
	})
	if err != nil {
		return removed, err
	}

	for _, z := range zoneOrder {
		if ctx.Err() != nil {
			return removed, ctx.Err()
		}
		rows := nativeByZone[z]
		var rrEdits []RRsetEdit
		var isDel []bool
		for _, r := range rows {
			rrKey := RRsetKey(r.zone, r.name, r.typ)
			if r.apex {
				// Apex SOA/NS must never be deleted: strip expires_at while preserving other metadata.
				rrItem, ierr := s.Item(ctx, rrKey)
				if ierr != nil {
					if errors.Is(ierr, ErrNotFound) {
						continue
					}
					if errors.Is(ierr, context.Canceled) || errors.Is(ierr, context.DeadlineExceeded) || errors.Is(ierr, ErrClosed) {
						return removed, ierr
					}
					zoneErrors = errors.Join(zoneErrors, ierr)
					continue
				}
				if rrItem.Value.RRset == nil {
					continue
				}
				rrEdits = append(rrEdits, RRsetEdit{
					EditItem: EditItem{Key: rrKey, Base: rrItem.Version, Value: Value{RRset: rrItem.Value.RRset}},
					Meta:     &RRsetMetaPatch{SetExpiresAt: true, ExpiresAt: nil},
				})
				isDel = append(isDel, false)
				continue
			}
			rrEdits = append(rrEdits, RRsetEdit{
				EditItem: EditItem{Key: rrKey, Base: r.version},
			})
			isDel = append(isDel, true)
		}
		if len(rrEdits) > 0 {
			// CommitRRsets deletes expired RRsets, refreshes sibling SVCB/HTTPS auto_hints,
			// and never modifies KindZone (D-0008). Chunked + adaptive bisection prevents
			// ErrTooManyItems/ErrBatchSize stalls and isolates errors to the affected zone.
			delCount, _, cerr := s.commitExpiredChunked(ctx, rrEdits, isDel)
			removed += delCount
			if cerr != nil {
				if errors.Is(cerr, context.Canceled) || errors.Is(cerr, context.DeadlineExceeded) || errors.Is(cerr, ErrClosed) {
					return removed, cerr
				}
				zoneErrors = errors.Join(zoneErrors, cerr)
			}
		}
	}

	// 2. Legacy ZoneData.RRsetMeta fallback (only for zones carrying pre-0008 rrset_meta).
	for _, zi := range s.ZoneInfos() {
		if ctx.Err() != nil {
			return removed, ctx.Err()
		}
		if NormalizeZoneKind(zi.Kind) != ZoneKindPrimary || zi.copy == nil || !strings.Contains(zi.copy.head.rawValue, `"rrset_meta"`) {
			continue
		}
		zoneItem, err := s.Item(ctx, ZoneKey(zi.Zone))
		if err != nil || zoneItem.Value.IsZero() {
			continue
		}
		zd := ParseZoneData(zoneItem.Value.Data)
		if len(zd.RRsetMeta) == 0 {
			continue
		}
		var expiredKeys []string
		for k, meta := range zd.RRsetMeta {
			if meta.ExpiresAt != nil && !now.Before(*meta.ExpiresAt) {
				expiredKeys = append(expiredKeys, k)
			}
		}
		if len(expiredKeys) == 0 {
			continue
		}
		var rrEdits []RRsetEdit
		var editKeys []string
		var isDel []bool
		var cleanupKeys []string
		for _, mk := range expiredKeys {
			owner, typ, ok := parseRRsetMetaKey(mk)
			if !ok || isApexProtected(zi.Zone, owner, typ) {
				cleanupKeys = append(cleanupKeys, mk)
				continue
			}
			rrKey := RRsetKey(zi.Zone, owner, typ)
			rrItem, err := s.Item(ctx, rrKey)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					cleanupKeys = append(cleanupKeys, mk)
					continue
				}
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrClosed) {
					return removed, err
				}
				zoneErrors = errors.Join(zoneErrors, err)
				continue
			}
			// Only purge via legacy map when the RRset has no native meta overriding it.
			if rrItem.Value.Raw != nil && len(rrItem.Value.Raw.Meta) > 0 {
				cleanupKeys = append(cleanupKeys, mk)
				continue
			}
			rrEdits = append(rrEdits, RRsetEdit{
				EditItem: EditItem{Key: rrKey, Base: rrItem.Version},
			})
			editKeys = append(editKeys, mk)
			isDel = append(isDel, true)
		}
		if len(rrEdits) > 0 {
			delCount, committed, cerr := s.commitExpiredChunked(ctx, rrEdits, isDel)
			removed += delCount
			for i, ok := range committed {
				if ok {
					cleanupKeys = append(cleanupKeys, editKeys[i])
				}
			}
			if cerr != nil {
				if errors.Is(cerr, context.Canceled) || errors.Is(cerr, context.DeadlineExceeded) || errors.Is(cerr, ErrClosed) {
					return removed, cerr
				}
				zoneErrors = errors.Join(zoneErrors, cerr)
			}
		}
		if len(cleanupKeys) > 0 {
			curZone, err := s.Item(ctx, ZoneKey(zi.Zone))
			if err != nil || curZone.Value.IsZero() {
				continue
			}
			curZD := ParseZoneData(curZone.Value.Data)
			for _, mk := range cleanupKeys {
				m, exists := curZD.RRsetMeta[mk]
				if !exists || m.ExpiresAt == nil || now.Before(*m.ExpiresAt) {
					continue
				}
				if owner, typ, ok := parseRRsetMetaKey(mk); ok && isApexProtected(zi.Zone, owner, typ) {
					m.ExpiresAt = nil
					if isZeroMeta(m) {
						delete(curZD.RRsetMeta, mk)
					} else {
						curZD.RRsetMeta[mk] = m
					}
					continue
				}
				delete(curZD.RRsetMeta, mk)
			}
			mergedData, err := mergeZoneDataRRsetMeta(curZone.Value.Data, curZD.RRsetMeta)
			if err != nil {
				zoneErrors = errors.Join(zoneErrors, err)
				continue
			}
			if _, err := s.Commit(ctx, Edit{
				Source: SourceServer,
				Items: []EditItem{{
					Key:   ZoneKey(zi.Zone),
					Base:  curZone.Version,
					Value: Value{Data: mergedData},
				}},
			}); err != nil {
				if _, ok := errors.AsType[*ConflictError](err); ok {
					continue
				}
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrClosed) {
					return removed, err
				}
				zoneErrors = errors.Join(zoneErrors, err)
			}
		}
	}
	// 3. Record Group RRsets with expires_at <= now (specs/021, specs/004).
	if s.hasRecordGroups {
		if ctx.Err() != nil {
			return removed, ctx.Err()
		}
		type expiredGroupRow struct {
			group   string
			relName dns.Name
			typ     dns.Type
			version Version
		}
		var byGroup map[string][]expiredGroupRow
		var groupOrder []string
		err := s.view(ctx, func(t *txn) error {
			return t.each(
				`SELECT g.id, g.name, g.type, g.version, g.value
				 FROM group_rrset AS g
				 JOIN item AS o ON o.kind = 'record-group' AND o.zone = x'' AND o.view = '' AND o.account = '' AND o.id = g.id AND o.created <> zeroblob(16)
				 WHERE g.value IS NOT NULL AND instr(CAST(g.value AS TEXT), '"expires_at"') > 0
				 ORDER BY g.id, g.name, g.type`,
				nil,
				func(scan func(...any) error) error {
					var id string
					var relName dns.Name
					var typ dns.Type
					var ver Version
					var val []byte
					if err := scan(&id, nameColumn{&relName}, &typ, &ver, &val); err != nil {
						return err
					}
					gd, derr := ParseGroupRRsetData(val)
					if derr == nil && gd.Meta != nil && gd.Meta.ExpiresAt != nil && !now.Before(*gd.Meta.ExpiresAt) {
						if byGroup == nil {
							byGroup = make(map[string][]expiredGroupRow)
						}
						if _, seen := byGroup[id]; !seen {
							groupOrder = append(groupOrder, id)
						}
						byGroup[id] = append(byGroup[id], expiredGroupRow{
							group:   id,
							relName: relName.Lower(),
							typ:     typ,
							version: ver,
						})
					}
					return nil
				},
			)
		})
		if err != nil {
			return removed, err
		}
		for _, gName := range groupOrder {
			if ctx.Err() != nil {
				return removed, ctx.Err()
			}
			rows := byGroup[gName]
			edits := make([]EditItem, len(rows))
			for i, r := range rows {
				edits[i] = EditItem{Key: GroupRRsetKey(r.group, r.relName, r.typ), Base: r.version}
			}
			delCount, cerr := s.commitExpiredGroupChunked(ctx, edits)
			removed += delCount
			if cerr != nil {
				if errors.Is(cerr, context.Canceled) || errors.Is(cerr, context.DeadlineExceeded) || errors.Is(cerr, ErrClosed) {
					return removed, cerr
				}
				zoneErrors = errors.Join(zoneErrors, cerr)
			}
		}
	}

	return removed, zoneErrors
}

func (s *Store) commitExpiredGroupChunked(ctx context.Context, edits []EditItem) (int, error) {
	deleted := 0
	var firstErr error
	commitFn := func(lo, hi int) error {
		_, cerr := s.Commit(ctx, Edit{Source: SourceServer, Items: edits[lo:hi]})
		return cerr
	}
	onOK := func(lo, hi int) { deleted += hi - lo }
	for start := 0; start < len(edits); start += purgeChunkMaxItems {
		end := min(start+purgeChunkMaxItems, len(edits))
		if cerr := commitExpiredRange(ctx, start, end, commitFn, onOK); cerr != nil {
			if errors.Is(cerr, context.Canceled) || errors.Is(cerr, context.DeadlineExceeded) || errors.Is(cerr, ErrClosed) {
				return deleted, cerr
			}
			firstErr = errors.Join(firstErr, cerr)
		}
	}
	return deleted, firstErr
}

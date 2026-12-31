package store

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	maxCertificateExtraSANs   = 100
	maxCertificateExtraSANLen = 255
)

// ErrSkipPTR signals from a checkPTR callback that the reverse zone is outside the caller's
// visibility and must be silently skipped as if not hosted, avoiding cross-tenant oracles.
var ErrSkipPTR = errors.New("skip reverse ptr sync")

// RRsetMetaPatch specifies optional F10/F11/F18/F23 metadata updates applied atomically with an RRset edit.
type RRsetMetaPatch struct {
	SetDisabled             bool
	Disabled                bool
	SetComment              bool
	Comment                 string
	SetExpiresAt            bool
	ExpiresAt               *time.Time
	SetAutoHints            bool
	AutoHints               bool
	SetWeights              bool
	Weights                 []uint32
	SetOverrideGroups       bool
	OverrideGroups          bool
	SetAutoCertificate      bool
	AutoCertificate         bool
	SetCertificateKeyID     bool
	CertificateKeyID        string
	SetCertificateProfile   bool
	CertificateProfile      string
	SetCertificateExtraSANs bool
	CertificateExtraSANs    []string
	SyncPTR                 bool
}

// RRsetEdit pairs a standard RRset EditItem with optional F10/F11 metadata updates.
type RRsetEdit struct {
	EditItem
	Meta *RRsetMetaPatch
}

// RRsetCommitOptions carries optional authorization or validation hooks for CommitRRsets.
type RRsetCommitOptions struct {
	// CheckAutoHintTarget, when non-nil, is invoked for every effective target name of an
	// edited SVCB/HTTPS RRset whose resulting auto_hints flag is true, before any zone or
	// previewZone lookup occurs (in both dry_run=true and dry_run=false). Returning a
	// non-nil error aborts the commit/preview with that error.
	CheckAutoHintTarget func(target dns.Name) error
}

// isZeroMeta reports whether m carries no persisted F10/F11 metadata.
func isZeroMeta(m RRsetMeta) bool {
	return m.IsZero()
}

// isApexProtected reports whether (name, typ) is the apex SOA or NS of zone.
func isApexProtected(zone, name dns.Name, typ dns.Type) bool {
	return name.Equal(zone) && (typ == dns.TypeSOA || typ == dns.TypeNS)
}

// compileWeightedPoolOne compiles a single WeightedPool for an enabled A/AAAA RRset.
func compileWeightedPoolOne(set dns.RRset, weights []uint32) *dns.WeightedPool {
	if (set.Type != dns.TypeA && set.Type != dns.TypeAAAA) || len(weights) == 0 || set.Len() != len(weights) {
		return nil
	}
	cands := make([]dns.WeightedCandidate, 0, set.Len())
	idx := 0
	for rec := range set.Records() {
		w := weights[idx]
		idx++
		if w == 0 {
			return nil
		}
		single, err := dns.NewRRset(set.Name, set.Type, set.TTL, [][]byte{rec.Data})
		if err != nil {
			return nil
		}
		cands = append(cands, dns.WeightedCandidate{Weight: w, RRset: single})
	}
	if len(cands) == 0 {
		return nil
	}
	pool, err := dns.NewWeightedPool(cands)
	if err != nil {
		return nil
	}
	return pool
}

// compileWeightedPools builds pre-compiled WeightedPools for all enabled A/AAAA RRsets
// in z that have valid positive Weights matching their record count in meta.
func compileWeightedPools(z *dns.Zone, meta map[SetID]RRsetMeta) map[SetID]*dns.WeightedPool {
	if z == nil || len(meta) == 0 {
		return nil
	}
	var out map[SetID]*dns.WeightedPool
	for id, m := range meta {
		if m.Disabled || len(m.Weights) == 0 {
			continue
		}
		if id.Type != dns.TypeA && id.Type != dns.TypeAAAA {
			continue
		}
		set, found := z.FindSet(id.Name, id.Type)
		if !found {
			continue
		}
		pool := compileWeightedPoolOne(set, m.Weights)
		if pool == nil {
			continue
		}
		if out == nil {
			out = make(map[SetID]*dns.WeightedPool)
		}
		out[SetID{Name: id.Name.Lower(), Type: id.Type}] = pool
	}
	return out
}

// compileWeightedPoolsFromComposed builds pre-compiled WeightedPools from the
// EffectiveWeights map returned by dns.ComposeZoneLayers (specs/021 §4).
func compileWeightedPoolsFromComposed(z *dns.Zone, effWeights map[dns.ComposedSetKey][]uint32) map[SetID]*dns.WeightedPool {
	if z == nil || len(effWeights) == 0 {
		return nil
	}
	var out map[SetID]*dns.WeightedPool
	for key, weights := range effWeights {
		if len(weights) == 0 || (key.Type != dns.TypeA && key.Type != dns.TypeAAAA) {
			continue
		}
		set, found := z.FindSet(key.Owner, key.Type)
		if !found {
			continue
		}
		pool := compileWeightedPoolOne(set, weights)
		if pool == nil {
			continue
		}
		if out == nil {
			out = make(map[SetID]*dns.WeightedPool)
		}
		out[SetID{Name: key.Owner.Lower(), Type: key.Type}] = pool
	}
	return out
}

// applyComposedAutoHints refreshes ipv4hint/ipv6hint on SVCB/HTTPS RRsets marked with
// auto_hints in effAutoHints against the composed zone z (specs/021 §4).
func applyComposedAutoHints(z *dns.Zone, effAutoHints map[dns.ComposedSetKey]bool) *dns.Zone {
	if z == nil || len(effAutoHints) == 0 {
		return z
	}
	keys := make([]dns.ComposedSetKey, 0, len(effAutoHints))
	for k, on := range effAutoHints {
		if on && (k.Type == dns.TypeSVCB || k.Type == dns.TypeHTTPS) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return z
	}
	slices.SortFunc(keys, func(a, b dns.ComposedSetKey) int {
		if c := a.Owner.Compare(b.Owner); c != 0 {
			return c
		}
		return cmp.Compare(a.Type, b.Type)
	})
	var patches []dns.RRset
	for _, k := range keys {
		set, found := z.FindSet(k.Owner, k.Type)
		if !found {
			continue
		}
		if updated, changed, err := dns.UpdateSVCBHints(set, z); err == nil && changed {
			patches = append(patches, updated)
		}
	}
	if len(patches) == 0 {
		return z
	}
	if patched, _ := z.Patch(patches); patched != nil {
		return patched
	}
	return z
}

// orderedWeightedPools returns the pools of m sorted in canonical SetID order.
func orderedWeightedPools(m map[SetID]*dns.WeightedPool) []*dns.WeightedPool {
	if len(m) == 0 {
		return nil
	}
	keys := make([]SetID, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b SetID) int { return a.compare(b) })
	out := make([]*dns.WeightedPool, len(keys))
	for i, k := range keys {
		out[i] = m[k]
	}
	return out
}

// zoneSetsOf extracts all RRsets from z.
func zoneSetsOf(z *dns.Zone) []dns.RRset {
	if z == nil {
		return nil
	}
	out := make([]dns.RRset, 0, z.NumSets())
	for i := range z.NumNames() {
		n := z.NameAt(i)
		for j := range n.NumSets() {
			out = append(out, n.Set(j))
		}
	}
	return out
}

// applyAliasOrTemplate materializes Zone Alias or Zone Template defaults against allZones
// (without creating cycles or overriding the zone's own SOA/NS/ZONEMD).
func applyAliasOrTemplate(zoneName dns.Name, zd ZoneData, ownSets []dns.RRset, allZones map[Key]*zoneCopy, serial uint32) []dns.RRset {
	if len(allZones) == 0 {
		return ownSets
	}
	if zd.AliasOf != "" {
		targetName, err := dns.ParseName(zd.AliasOf)
		if err != nil || targetName.IsRoot() || targetName.Equal(zoneName) {
			return ownSets
		}
		targetCopy := allZones[ZoneKey(targetName)]
		if targetCopy == nil || NormalizeZoneKind(targetCopy.head.kind) != ZoneKindPrimary || targetCopy.head.disabled || targetCopy.zone == nil {
			return ownSets
		}
		if hasZoneDepCycle(zoneName, targetName, allZones) {
			return ownSets
		}
		// Rewrite target's records excluding target's apex SOA/NS/ZONEMD/DNSSEC sets;
		// preserve alias zone's own apex SOA, NS, and ZONEMD if present.
		var targetSets []dns.RRset
		for _, s := range zoneSetsOf(targetCopy.zone) {
			if s.Name.Equal(targetName) && (s.Type == dns.TypeSOA || s.Type == dns.TypeNS || s.Type == dns.TypeZONEMD) {
				continue
			}
			if !s.Type.Editable() {
				continue
			}
			targetSets = append(targetSets, s)
		}
		rewritten, err := dns.RewriteZoneAlias(zoneName, targetName, targetSets)
		if err != nil {
			return ownSets
		}
		var out []dns.RRset
		hasOwnSOA, hasOwnNS := false, false
		for _, s := range ownSets {
			if s.Name.Equal(zoneName) && (s.Type == dns.TypeSOA || s.Type == dns.TypeNS || s.Type == dns.TypeZONEMD) {
				out = append(out, s)
				if s.Type == dns.TypeSOA {
					hasOwnSOA = true
				}
				if s.Type == dns.TypeNS {
					hasOwnNS = true
				}
			}
		}
		// Fallback to rewritten target SOA/NS only if alias zone itself lacks them.
		if !hasOwnSOA {
			if s, ok := targetCopy.zone.FindSet(targetName, dns.TypeSOA); ok {
				if r, rerr := dns.RewriteZoneAlias(zoneName, targetName, []dns.RRset{s}); rerr == nil {
					for i := range r {
						if r[i].Type == dns.TypeSOA {
							r[i] = withSOASerial(r[i], serial)
						}
					}
					out = append(out, r...)
				}
			}
		}
		if !hasOwnNS {
			if s, ok := targetCopy.zone.FindSet(targetName, dns.TypeNS); ok {
				if r, rerr := dns.RewriteZoneAlias(zoneName, targetName, []dns.RRset{s}); rerr == nil {
					out = append(out, r...)
				}
			}
		}
		out = append(out, rewritten...)
		return out
	}
	if zd.Template != "" {
		tplName, err := dns.ParseName(zd.Template)
		if err != nil || tplName.IsRoot() || tplName.Equal(zoneName) {
			return ownSets
		}
		tplCopy := allZones[ZoneKey(tplName)]
		if tplCopy == nil || NormalizeZoneKind(tplCopy.head.kind) != ZoneKindPrimary || tplCopy.head.disabled || tplCopy.zone == nil {
			return ownSets
		}
		if hasZoneDepCycle(zoneName, tplName, allZones) {
			return ownSets
		}
		var tplSets []dns.RRset
		for _, s := range zoneSetsOf(tplCopy.zone) {
			if s.Type == dns.TypeSOA || s.Type == dns.TypeZONEMD || !s.Type.Editable() {
				continue
			}
			tplSets = append(tplSets, s)
		}
		merged, err := dns.ApplyZoneTemplate(zoneName, ownSets, tplName, tplSets)
		if err != nil {
			return ownSets
		}
		return merged
	}
	return ownSets
}

// hasZoneDepCycle reports whether following AliasOf/Template links starting from target reaches origin.
func hasZoneDepCycle(origin, target dns.Name, allZones map[Key]*zoneCopy) bool {
	visited := map[dns.Name]bool{origin.Lower(): true}
	cur := target.Lower()
	for len(visited) <= len(allZones)+2 {
		if visited[cur] {
			return true
		}
		visited[cur] = true
		c := allZones[ZoneKey(cur)]
		if c == nil {
			return false
		}
		zd := ParseZoneData([]byte(c.head.rawValue))
		nextStr := zd.AliasOf
		if nextStr == "" {
			nextStr = zd.Template
		}
		if nextStr == "" {
			return false
		}
		next, err := dns.ParseName(nextStr)
		if err != nil || next.IsRoot() {
			return false
		}
		cur = next.Lower()
	}
	return true
}

func compileAutoPTR(zoneName dns.Name, cfg *AutoPTRConfig) *dns.AutoPTR {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	ap, err := dns.NewAutoPTR(zoneName, cfg.Prefix, cfg.Suffix, cfg.Separator, cfg.TTL)
	if err != nil {
		return nil
	}
	return ap
}

func parseOptionalZoneRef(raw string) dns.Name {
	if raw == "" {
		return dns.Name{}
	}
	n, err := dns.ParseName(raw)
	if err != nil || n.IsRoot() {
		return dns.Name{}
	}
	return n.Lower()
}

func splitDisabledSets(zoneName dns.Name, sets []dns.RRset, meta map[SetID]RRsetMeta) (enabled []dns.RRset, disabled []SetID) {
	if len(meta) == 0 {
		return sets, nil
	}
	enabled = make([]dns.RRset, 0, len(sets))
	for _, s := range sets {
		if !isApexProtected(zoneName, s.Name, s.Type) {
			if m, ok := meta[SetID{Name: s.Name.Lower(), Type: s.Type}]; ok && m.Disabled {
				disabled = append(disabled, SetID{Name: s.Name.Lower(), Type: s.Type})
				continue
			}
		}
		enabled = append(enabled, s)
	}
	slices.SortFunc(disabled, func(a, b SetID) int { return a.compare(b) })
	return enabled, disabled
}

func recomputeUnsignedZONEMD(z *dns.Zone) *dns.Zone {
	if z == nil {
		return nil
	}
	if updated, changed, err := dns.RecomputeZONEMD(z); err == nil && changed {
		return updated
	}
	return z
}

// CommitRRsets atomically commits (or previews when dry=true) RRset edits together with optional
// F10/F11 metadata updates (disabled, comment, expires_at, auto_hints, weights) stored directly
// on each KindRRset (D-0008), automatic SVCB/HTTPS ipv4hint/ipv6hint updates (UpdateSVCBHints),
// and optional reverse PTR synchronization (ReversePTRName). KindZone is never modified.
func (s *Store) CommitRRsets(
	ctx context.Context,
	author string,
	source Source,
	dry bool,
	edits []RRsetEdit,
	allowed func(context.Context) error,
	checkPTR func(ctx context.Context, revZone, ptrName dns.Name) error,
	opts ...RRsetCommitOptions,
) (Result, error) {
	if len(edits) == 0 {
		return Result{}, invalidBatch(ErrNoItems)
	}
	var checkAutoHintTargets []func(dns.Name) error
	for _, opt := range opts {
		if opt.CheckAutoHintTarget != nil {
			checkAutoHintTargets = append(checkAutoHintTargets, opt.CheckAutoHintTarget)
		}
	}
	return s.edit(ctx, author, source, dry, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, allowed); err != nil {
			return nil, err
		}
		out := make([]EditItem, 0, len(edits))
		for _, e := range edits {
			out = append(out, e.EditItem)
		}

		// Group default-view edits by zone to apply RRsetMeta, AutoHints, and SyncPTR cleanly.
		type zoneGroup struct {
			zone    dns.Name
			indices []int
		}
		var groups []zoneGroup
		groupIdx := map[dns.Name]int{}
		var viewIndices []int
		checkedKind := map[dns.Name]bool{}
		for i, e := range edits {
			k := e.Key.normalized()
			if k.Kind != KindRRset {
				continue
			}
			if !checkedKind[k.Zone] {
				checkedKind[k.Zone] = true
				zKey := ZoneKey(k.Zone)
				zRow, err := ed.load(zKey)
				if err != nil {
					return nil, err
				}
				if zRow.exists(zKey) {
					if kind := NormalizeZoneKind(ParseZoneData(zRow.value).Kind); kind != ZoneKindPrimary {
						return nil, fmt.Errorf("%s (%s): %w", zKey, kind, ErrZoneReadOnly)
					}
				}
			}
			if k.View != "" {
				viewIndices = append(viewIndices, i)
				continue
			}
			gi, ok := groupIdx[k.Zone]
			if !ok {
				gi = len(groups)
				groupIdx[k.Zone] = gi
				groups = append(groups, zoneGroup{zone: k.Zone})
			}
			groups[gi].indices = append(groups[gi].indices, i)
		}

		var extraEdits []EditItem
		var errs itemErrors
		copies := s.copies.Load()

		// Apply and preserve RRsetMeta on named-view RRsets (including override_groups, disabled,
		// comment, expires_at, weights cleanup on record-count change, and D-0034 unknown fields).
		for _, idx := range viewIndices {
			e := edits[idx]
			if e.Value.IsZero() {
				continue
			}
			k := e.Key.normalized()
			if _, err := applyRRsetEditMeta(ed, idx, k, e, nil, &out[idx], &errs); err != nil {
				return nil, err
			}
		}
		if len(errs) > 0 {
			return nil, errs.err()
		}

		for _, g := range groups {
			zKey := ZoneKey(g.zone)
			zRow, err := ed.load(zKey)
			if err != nil {
				return nil, err
			}
			if !zRow.exists(zKey) {
				continue // standard editor.run reports ErrNoOwner
			}
			legacyMeta := legacyZoneRRsetMeta(zRow.value)
			editedMeta := make(map[SetID]RRsetMeta, len(g.indices))

			touchedAddr := false
			autoHintEdited := map[SetID]int{} // SetID -> index in out
			for _, idx := range g.indices {
				e := edits[idx]
				k := e.Key.normalized()
				id := SetID{Name: k.Name, Type: k.Type}
				isDelete := e.Value.IsZero()
				if k.Type == dns.TypeA || k.Type == dns.TypeAAAA {
					touchedAddr = true
				}
				if isDelete {
					editedMeta[id] = RRsetMeta{}
					continue
				}
				cur, err := applyRRsetEditMeta(ed, idx, k, e, legacyMeta, &out[idx], &errs)
				if err != nil {
					return nil, err
				}
				if len(errs) > 0 {
					continue
				}
				editedMeta[id] = cur
				if (k.Type == dns.TypeSVCB || k.Type == dns.TypeHTTPS) && cur.AutoHints && out[idx].Value.RRset != nil {
					if len(checkAutoHintTargets) > 0 {
						for _, target := range dns.SVCBHintTargets(*out[idx].Value.RRset) {
							for _, checkTarget := range checkAutoHintTargets {
								if err := s.permitted(ctx, func(context.Context) error { return checkTarget(target) }); err != nil {
									return nil, err
								}
							}
						}
					}
					autoHintEdited[id] = idx
				}
			}
			if len(errs) > 0 {
				return nil, errs.err()
			}

			// Refresh SVCB/HTTPS ipv4hint/ipv6hint when auto_hints is active on edited SVCB/HTTPS
			// or when A/AAAA records changed in a zone that has active, enabled auto_hints SVCB/HTTPS sets (D-0057).
			var otherAutoHints []SetID
			seenAuto := map[SetID]bool{}
			if touchedAddr {
				if err := ed.t.each(
					`SELECT name, type, meta FROM rrset
					 WHERE zone = ? AND view = '' AND type IN (?, ?) AND active = 1 AND meta <> '' AND value IS NOT NULL`,
					[]any{nameKey(g.zone), int64(dns.TypeSVCB), int64(dns.TypeHTTPS)},
					func(scan func(...any) error) error {
						var n dns.Name
						var typ dns.Type
						var metaStr string
						if err := scan(nameColumn{&n}, &typ, &metaStr); err != nil {
							return err
						}
						id := SetID{Name: n.Lower(), Type: typ}
						if _, already := editedMeta[id]; already || seenAuto[id] {
							return nil
						}
						if strings.Contains(metaStr, `"auto_hints"`) {
							m := ParseRRsetMeta([]byte(metaStr))
							if m.AutoHints && !m.Disabled {
								seenAuto[id] = true
								otherAutoHints = append(otherAutoHints, id)
							}
						}
						return nil
					},
				); err != nil {
					return nil, err
				}
				for mk, mv := range legacyMeta {
					if !mv.AutoHints || mv.Disabled {
						continue
					}
					owner, typ, ok := parseRRsetMetaKey(mk)
					if !ok || (typ != dns.TypeSVCB && typ != dns.TypeHTTPS) {
						continue
					}
					id := SetID{Name: owner, Type: typ}
					if _, already := editedMeta[id]; already || seenAuto[id] {
						continue
					}
					seenAuto[id] = true
					otherAutoHints = append(otherAutoHints, id)
				}
				slices.SortFunc(otherAutoHints, func(a, b SetID) int { return a.compare(b) })
			}
			if len(autoHintEdited) > 0 || len(otherAutoHints) > 0 {
				var previewZone *dns.Zone
				if zc := copies.zones[zKey]; zc != nil && zc.zone != nil {
					var patches []dns.RRset
					for _, idx := range g.indices {
						e := out[idx]
						k := e.Key.normalized()
						if e.Value.IsZero() || editedMeta[SetID{Name: k.Name, Type: k.Type}].Disabled {
							patches = append(patches, dns.RRset{Name: k.Name, Type: k.Type})
						} else if e.Value.RRset != nil {
							patches = append(patches, *e.Value.RRset)
						}
					}
					previewZone, _ = zc.zone.Patch(patches)
				}
				if previewZone != nil {
					for _, idx := range autoHintEdited {
						if out[idx].Value.RRset == nil {
							continue
						}
						if updated, changed, herr := dns.UpdateSVCBHints(*out[idx].Value.RRset, previewZone); herr == nil && changed {
							cp := updated
							out[idx].Value.RRset = &cp
						}
					}
					for _, id := range otherAutoHints {
						rk := RRsetKey(g.zone, id.Name, id.Type)
						var active bool
						found, aerr := ed.t.get(
							"SELECT active FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ? AND value IS NOT NULL",
							rk.rrsetArgs(), &active,
						)
						if aerr != nil {
							return nil, aerr
						}
						if !found || !active {
							continue
						}
						rrRow, lerr := ed.load(rk)
						if lerr != nil {
							return nil, lerr
						}
						if !rrRow.exists(rk) {
							continue
						}
						val, derr := s.decodeWithMeta(rk, rrRow.value, rrRow.meta)
						if derr != nil || val.RRset == nil {
							continue
						}
						applyLegacyRRsetMeta(&val, rk, rrRow.meta, legacyMeta)
						if val.Meta == nil || !val.Meta.AutoHints || val.Meta.Disabled {
							continue
						}
						if updated, changed, herr := dns.UpdateSVCBHints(*val.RRset, previewZone); herr == nil && changed {
							cp := updated
							newVal := Value{RRset: &cp}
							if val.Meta != nil && !val.Meta.IsZero() {
								m := cloneRRsetMeta(*val.Meta)
								newVal.Meta = &m
							}
							if rrRow.meta != "" && rrRow.meta != "{}" {
								rawCopy := rawOf(&cp)
								rawCopy.Meta = json.RawMessage(rrRow.meta)
								newVal.Raw = rawCopy
							}
							extraEdits = append(extraEdits, EditItem{
								Key:   rk,
								Base:  rrRow.version,
								Value: newVal,
							})
						}
					}
				}
			}

			// Synchronize reverse PTR records when sync_ptr is requested on A/AAAA edits (D-0057).
			ptrOps, perr := s.buildSyncPTREdits(ctx, ed, copies, g.zone, edits, g.indices, editedMeta, checkPTR)
			if perr != nil {
				return nil, perr
			}
			extraEdits = append(extraEdits, ptrOps...)
		}

		// Deduplicate extraEdits by key (keep last) and avoid colliding with user edits.
		userKeys := make(map[Key]bool, len(out))
		for _, item := range out {
			userKeys[item.Key.normalized()] = true
		}
		seenExtra := map[Key]int{}
		for _, item := range extraEdits {
			k := item.Key.normalized()
			if userKeys[k] {
				continue
			}
			if pos, dup := seenExtra[k]; dup {
				out[pos] = item
				continue
			}
			seenExtra[k] = len(out)
			out = append(out, item)
		}
		if len(out) > MaxBatchItems {
			return nil, invalidBatch(ErrTooManyItems)
		}
		return out, nil
	})
}

func applyRRsetMetaPatch(idx int, k Key, e RRsetEdit, cur *RRsetMeta, errs *itemErrors) error {
	if e.Meta.SetDisabled {
		if e.Meta.Disabled && isApexProtected(k.Zone, k.Name, k.Type) {
			errs.add(preparedChange{index: idx, Change: Change{Key: k}}, "disabled", ErrDisableApex)
			return nil
		}
		cur.Disabled = e.Meta.Disabled
	}
	if e.Meta.SetComment {
		cur.Comment = e.Meta.Comment
	}
	if e.Meta.SetExpiresAt {
		if e.Meta.ExpiresAt == nil {
			cur.ExpiresAt = nil
		} else {
			t := e.Meta.ExpiresAt.UTC()
			cur.ExpiresAt = &t
		}
	}
	if e.Meta.SetAutoHints {
		if e.Meta.AutoHints && k.Type != dns.TypeSVCB && k.Type != dns.TypeHTTPS {
			errs.add(preparedChange{index: idx, Change: Change{Key: k}}, "auto_hints",
				fmt.Errorf("auto_hints is only supported on SVCB and HTTPS records: %w", ErrInvalidInput))
			return nil
		}
		cur.AutoHints = e.Meta.AutoHints
	}
	if e.Meta.SetWeights {
		if len(e.Meta.Weights) == 0 {
			cur.Weights = nil
		} else {
			if k.Type != dns.TypeA && k.Type != dns.TypeAAAA {
				errs.add(preparedChange{index: idx, Change: Change{Key: k}}, "weights", dns.ErrWeightedType)
				return nil
			}
			if e.Value.RRset == nil || len(e.Meta.Weights) != e.Value.RRset.Len() {
				errs.add(preparedChange{index: idx, Change: Change{Key: k}}, "weights",
					fmt.Errorf("weights count must match records count: %w", dns.ErrWeightedWeight))
				return nil
			}
			for _, w := range e.Meta.Weights {
				if w == 0 {
					errs.add(preparedChange{index: idx, Change: Change{Key: k}}, "weights", dns.ErrWeightedWeight)
					return nil
				}
			}
			cur.Weights = slices.Clone(e.Meta.Weights)
		}
	}
	if e.Meta.SetOverrideGroups {
		cur.OverrideGroups = e.Meta.OverrideGroups
	}
	if e.Meta.SetAutoCertificate {
		cur.AutoCertificate = e.Meta.AutoCertificate
	}
	if e.Meta.SetCertificateKeyID {
		if e.Meta.CertificateKeyID != "" && !ValidManagedKeyID(e.Meta.CertificateKeyID) {
			errs.add(preparedChange{index: idx, Change: Change{Key: k}}, "certificate_key_id",
				fmt.Errorf("invalid certificate_key_id %q: %w", e.Meta.CertificateKeyID, ErrInvalidInput))
			return nil
		}
		cur.CertificateKeyID = e.Meta.CertificateKeyID
	}
	if e.Meta.SetCertificateProfile {
		if e.Meta.CertificateProfile != "" && !ValidZoneCertProfileName(e.Meta.CertificateProfile) {
			errs.add(preparedChange{index: idx, Change: Change{Key: k}}, "certificate_profile",
				fmt.Errorf("invalid certificate_profile %q: %w", e.Meta.CertificateProfile, ErrInvalidInput))
			return nil
		}
		cur.CertificateProfile = e.Meta.CertificateProfile
	}
	if e.Meta.SetCertificateExtraSANs {
		if len(e.Meta.CertificateExtraSANs) == 0 {
			cur.CertificateExtraSANs = nil
		} else {
			if err := validateCertificateExtraSANs(e.Meta.CertificateExtraSANs); err != nil {
				errs.add(preparedChange{index: idx, Change: Change{Key: k}}, "certificate_extra_sans", err)
				return nil
			}
			cur.CertificateExtraSANs = slices.Clone(e.Meta.CertificateExtraSANs)
		}
	}
	return nil
}

func validateCertificateExtraSANs(sans []string) error {
	if len(sans) > maxCertificateExtraSANs {
		return fmt.Errorf("certificate_extra_sans exceeds maximum of %d entries: %w", maxCertificateExtraSANs, ErrInvalidInput)
	}
	for _, san := range sans {
		if san == "" {
			return fmt.Errorf("certificate_extra_sans must not contain empty entries: %w", ErrInvalidInput)
		}
		if len(san) > maxCertificateExtraSANLen {
			return fmt.Errorf("certificate_extra_sans entry exceeds %d bytes: %w", maxCertificateExtraSANLen, ErrInvalidInput)
		}
		if !utf8.ValidString(san) {
			return fmt.Errorf("certificate_extra_sans entry must be valid UTF-8: %w", ErrInvalidInput)
		}
		for _, r := range san {
			if unicode.IsControl(r) || unicode.IsSpace(r) {
				return fmt.Errorf("certificate_extra_sans entry must not contain control or whitespace characters: %w", ErrInvalidInput)
			}
		}
	}
	return nil
}

func applyRRsetEditMeta(ed *editor, idx int, k Key, e RRsetEdit, legacyMeta map[string]RRsetMeta, out *EditItem, errs *itemErrors) (RRsetMeta, error) {
	rrRow, err := ed.load(k)
	if err != nil {
		return RRsetMeta{}, err
	}
	var cur RRsetMeta
	var existingMetaJSON string
	if rrRow.exists(k) {
		existingMetaJSON = rrRow.meta
		if rrRow.meta != "" {
			cur = ParseRRsetMeta([]byte(rrRow.meta))
		} else if len(legacyMeta) > 0 {
			if lm, ok := legacyMeta[RRsetMetaKey(k.Name, k.Type)]; ok {
				cur = cloneRRsetMeta(lm)
			}
		}
	} else if e.Value.Meta != nil {
		cur = cloneRRsetMeta(*e.Value.Meta)
	}
	if e.Meta != nil {
		if err := applyRRsetMetaPatch(idx, k, e, &cur, errs); err != nil {
			return RRsetMeta{}, err
		}
		if len(*errs) > 0 {
			return cur, nil
		}
	}
	if (e.Meta == nil || !e.Meta.SetWeights) && len(cur.Weights) > 0 && e.Value.RRset != nil && len(cur.Weights) != e.Value.RRset.Len() {
		// Record count changed without specifying new weights: clear stale weights.
		cur.Weights = nil
	}
	mergedJSON, merr := mergeRRsetMetaJSON(existingMetaJSON, cur)
	if merr != nil {
		return RRsetMeta{}, merr
	}
	if len(mergedJSON) == 0 {
		out.Value.Meta = nil
		return cur, nil
	}
	if !cur.IsZero() {
		cp := cloneRRsetMeta(cur)
		out.Value.Meta = &cp
	} else {
		out.Value.Meta = nil
	}
	if existingMetaJSON != "" && existingMetaJSON != "{}" && !bytes.Equal(mergedJSON, EncodeRRsetMeta(cur)) {
		// Preserve unknown fields from newer versions (D-0034).
		if out.Value.Raw == nil && out.Value.RRset != nil {
			out.Value.Raw = rawOf(out.Value.RRset)
		}
		if out.Value.Raw != nil {
			out.Value.Raw.Meta = mergedJSON
		}
	}
	return cur, nil
}

func mergeZoneDataRRsetMeta(raw []byte, meta map[string]RRsetMeta) (json.RawMessage, error) {
	obj := map[string]json.RawMessage{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, fmt.Errorf("decode zone metadata: %w", ErrCorrupt)
		}
	}
	if len(meta) == 0 {
		delete(obj, "rrset_meta")
	} else {
		b, err := json.Marshal(meta)
		if err != nil {
			return nil, err
		}
		obj["rrset_meta"] = b
	}
	if len(obj) == 0 {
		return json.RawMessage(`{}`), nil
	}
	data, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(data), nil
}

func (s *Store) buildSyncPTREdits(
	ctx context.Context,
	ed *editor,
	copies *zoneCopies,
	zone dns.Name,
	edits []RRsetEdit,
	indices []int,
	editedMeta map[SetID]RRsetMeta,
	checkPTR func(ctx context.Context, revZone, ptrName dns.Name) error,
) ([]EditItem, error) {
	var out []EditItem
	for _, idx := range indices {
		e := edits[idx]
		if e.Meta == nil || !e.Meta.SyncPTR {
			continue
		}
		k := e.Key.normalized()
		if k.Type != dns.TypeA && k.Type != dns.TypeAAAA {
			continue
		}
		// Collect old IPs (for cleanup on delete, IP removal, or disabling) and new active IPs.
		oldIPs := map[netip.Addr]bool{}
		if prevRow, err := ed.load(k); err == nil && prevRow.exists(k) {
			if prevVal, derr := s.decodeWithMeta(k, prevRow.value, prevRow.meta); derr == nil && prevVal.RRset != nil {
				for _, ip := range rrsetAddrs(prevVal.RRset) {
					oldIPs[ip] = true
				}
			}
		}
		newIPs := map[netip.Addr]bool{}
		var newTTL uint32
		if !e.Value.IsZero() && e.Value.RRset != nil && !editedMeta[SetID{Name: k.Name, Type: k.Type}].Disabled {
			newTTL = e.Value.RRset.TTL
			for _, ip := range rrsetAddrs(e.Value.RRset) {
				newIPs[ip] = true
			}
		}
		// Upsert PTRs for new IPs.
		newIPList := make([]netip.Addr, 0, len(newIPs))
		for ip := range newIPs {
			newIPList = append(newIPList, ip)
		}
		slices.SortFunc(newIPList, func(a, b netip.Addr) int { return a.Compare(b) })
		for _, ip := range newIPList {
			ptrName, err := dns.ReversePTRName(ip)
			if err != nil {
				continue
			}
			revZone, ok := findHostedReverseZone(copies, ptrName)
			if !ok {
				continue
			}
			if checkPTR != nil {
				if err := s.permitted(ctx, func(c context.Context) error { return checkPTR(c, revZone, ptrName) }); err != nil {
					if errors.Is(err, ErrSkipPTR) {
						continue
					}
					return nil, err
				}
			}
			ptrKey := RRsetKey(revZone, ptrName, dns.TypePTR)
			ptrRow, err := ed.load(ptrKey)
			if err != nil {
				return nil, err
			}
			var base Version
			var ptrMeta *RRsetMeta
			var ptrRawMeta json.RawMessage
			if ptrRow.exists(ptrKey) {
				base = ptrRow.version
				if ptrRow.meta != "" {
					if m := ParseRRsetMeta([]byte(ptrRow.meta)); !m.IsZero() {
						ptrMeta = &m
					}
					if ptrRow.meta != "{}" {
						ptrRawMeta = json.RawMessage(ptrRow.meta)
					}
				} else {
					revZRow, err := ed.load(ZoneKey(revZone))
					if err != nil {
						return nil, err
					}
					if revZRow.exists(ZoneKey(revZone)) {
						if lm, ok := legacyZoneRRsetMeta(revZRow.value)[RRsetMetaKey(ptrName, dns.TypePTR)]; ok && !lm.IsZero() {
							cp := cloneRRsetMeta(lm)
							ptrMeta = &cp
						}
					}
				}
			}
			ptrRR, err := dns.ParseRRset(ptrName, dns.TypePTR, newTTL, []string{k.Name.Lower().String()}, revZone)
			if err != nil {
				return nil, err
			}
			ptrVal := Value{RRset: &ptrRR, Meta: ptrMeta}
			if len(ptrRawMeta) > 0 {
				rawCopy := rawOf(&ptrRR)
				rawCopy.Meta = ptrRawMeta
				ptrVal.Raw = rawCopy
			}
			out = append(out, EditItem{
				Key:   ptrKey,
				Base:  base,
				Value: ptrVal,
			})
		}
		// Remove PTRs for removed IPs if they point exclusively to this owner name.
		oldIPList := make([]netip.Addr, 0, len(oldIPs))
		for ip := range oldIPs {
			if !newIPs[ip] {
				oldIPList = append(oldIPList, ip)
			}
		}
		slices.SortFunc(oldIPList, func(a, b netip.Addr) int { return a.Compare(b) })
		for _, ip := range oldIPList {
			ptrName, err := dns.ReversePTRName(ip)
			if err != nil {
				continue
			}
			revZone, ok := findHostedReverseZone(copies, ptrName)
			if !ok {
				continue
			}
			if checkPTR != nil {
				if err := s.permitted(ctx, func(c context.Context) error { return checkPTR(c, revZone, ptrName) }); err != nil {
					if errors.Is(err, ErrSkipPTR) {
						continue
					}
					return nil, err
				}
			}
			ptrKey := RRsetKey(revZone, ptrName, dns.TypePTR)
			ptrRow, err := ed.load(ptrKey)
			if err != nil {
				return nil, err
			}
			if !ptrRow.exists(ptrKey) {
				continue
			}
			ptrVal, derr := s.decodeWithMeta(ptrKey, ptrRow.value, ptrRow.meta)
			if derr != nil || ptrVal.RRset == nil || ptrVal.RRset.Len() != 1 {
				continue
			}
			onlyTarget := ""
			for rec := range ptrVal.RRset.Records() {
				onlyTarget = strings.ToLower(string(dns.AppendData(nil, dns.TypePTR, rec.Data)))
			}
			if onlyTarget != k.Name.Lower().String() {
				continue
			}
			out = append(out, EditItem{
				Key:  ptrKey,
				Base: ptrRow.version,
			})
		}
	}
	_ = zone
	return out, nil
}

func rrsetAddrs(rr *dns.RRset) []netip.Addr {
	if rr == nil {
		return nil
	}
	var out []netip.Addr
	for rec := range rr.Records() {
		switch rec.Type {
		case dns.TypeA:
			if len(rec.Data) == 4 {
				out = append(out, netip.AddrFrom4([4]byte(rec.Data)))
			}
		case dns.TypeAAAA:
			if len(rec.Data) == 16 {
				out = append(out, netip.AddrFrom16([16]byte(rec.Data)))
			}
		}
	}
	return out
}

func findHostedReverseZone(copies *zoneCopies, ptrName dns.Name) (dns.Name, bool) {
	if copies == nil {
		return dns.Name{}, false
	}
	cur := ptrName.Lower()
	for !cur.IsRoot() {
		cur = cur.Parent()
		if cur.IsRoot() {
			break
		}
		if zc := copies.zones[ZoneKey(cur)]; zc != nil {
			if NormalizeZoneKind(zc.head.kind) != ZoneKindPrimary || zc.head.disabled || !zc.aliasOf.IsRoot() {
				return dns.Name{}, false
			}
			return cur, true
		}
	}
	return dns.Name{}, false
}

// validateZoneOptionRefs checks alias_of / template mutual-exclusion, cycle, target-state,
// and transitive target-permission constraints.
// When settingRef is true (the caller is actively setting a non-empty alias_of or template),
// every hop along the reference chain (target -> next -> ...) is checked with checkTarget
// BEFORE inspecting existence, kind, disabled state, or cycles, and the direct target must
// exist in copies and be an active (non-disabled) primary zone.
func validateZoneOptionRefs(zone dns.Name, aliasOf, template string, copies *zoneCopies, settingRef bool, checkTarget func(dns.Name) error) error {
	if aliasOf != "" && template != "" {
		return fmt.Errorf("a zone cannot set both alias_of and template at the same time: %w", ErrInvalidInput)
	}
	field := "alias_of"
	ref := aliasOf
	if ref == "" {
		field = "template"
		ref = template
	}
	if ref == "" {
		return nil
	}
	target, err := dns.ParseName(ref)
	if err != nil || target.IsRoot() {
		return fmt.Errorf("invalid %s target zone name %q: %w", field, ref, ErrInvalidInput)
	}
	origin := zone.Lower()
	if target.Equal(origin) {
		return ErrZoneAliasCycle
	}
	if !settingRef {
		if copies != nil && hasZoneDepCycle(origin, target, copies.zones) {
			return ErrZoneAliasCycle
		}
		return nil
	}

	visited := map[dns.Name]bool{origin: true}
	cur := target.Lower()
	hop := 0
	maxHops := 2
	if copies != nil {
		maxHops = len(copies.zones) + 2
	}
	for len(visited) <= maxHops {
		if visited[cur] {
			return ErrZoneAliasCycle
		}
		if checkTarget != nil {
			if err := checkTarget(cur); err != nil {
				return err
			}
		}
		visited[cur] = true
		var curCopy *zoneCopy
		if copies != nil {
			curCopy = copies.zones[ZoneKey(cur)]
		}
		if hop == 0 {
			if curCopy == nil {
				return fmt.Errorf("the %s target zone does not exist: %w", field, ErrNotFound)
			}
			if NormalizeZoneKind(curCopy.head.kind) != ZoneKindPrimary || curCopy.head.disabled {
				return fmt.Errorf("the %s target zone must be an active primary zone: %w", field, ErrInvalidInput)
			}
		} else if curCopy == nil {
			return nil
		}
		zd := ParseZoneData([]byte(curCopy.head.rawValue))
		nextStr := zd.AliasOf
		if nextStr == "" {
			nextStr = zd.Template
		}
		if nextStr == "" {
			return nil
		}
		next := parseOptionalZoneRef(nextStr)
		if next.IsRoot() {
			return nil
		}
		cur = next
		hop++
	}
	return ErrZoneAliasCycle
}

// sortDepZones returns default-view zone keys in copies whose AliasOf or Template points to target.
func dependentZonesOf(zones map[Key]*zoneCopy, target dns.Name) []Key {
	var deps []Key
	for k, c := range zones {
		if k.View != "" || c == nil || k.Zone.Equal(target) {
			continue
		}
		if (!c.aliasOf.IsRoot() && c.aliasOf.Equal(target)) || (!c.templateOf.IsRoot() && c.templateOf.Equal(target)) {
			deps = append(deps, k)
		}
	}
	slices.SortFunc(deps, func(a, b Key) int { return cmp.Or(a.Zone.Compare(b.Zone), cmp.Compare(a.View, b.View)) })
	return deps
}

// sortDepItemsTopo returns depItems ordered so targets are materialized before dependents
// across acyclic AliasOf/Template chains of arbitrary depth (falling back safely on cycles).
func sortDepItemsTopo(depItems []Item, zones map[Key]*zoneCopy) []Item {
	byKey := make(map[Key]Item, len(depItems))
	for _, it := range depItems {
		byKey[it.Key] = it
	}
	state := make(map[Key]uint8, len(depItems)) // 0=unvisited, 1=visiting, 2=done
	out := make([]Item, 0, len(depItems))
	var visit func(Key)
	visit = func(k Key) {
		if state[k] != 0 {
			return
		}
		state[k] = 1
		if zc := zones[k]; zc != nil {
			target := zc.aliasOf
			if target.IsRoot() {
				target = zc.templateOf
			}
			if !target.IsRoot() {
				tk := ZoneKey(target)
				if _, isDep := byKey[tk]; isDep {
					visit(tk)
				}
			}
		}
		state[k] = 2
		out = append(out, byKey[k])
	}
	for _, it := range depItems {
		visit(it.Key)
	}
	return out
}

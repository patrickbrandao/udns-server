package store

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

// The zones in memory are a copy of the ones in the database that nobody changes: each batch
// makes other ones for the zones that it concerns, and puts all of them in place at once, right
// after the database confirms it. This happens while the batch still holds the writing
// connection, so the order is the one of the database, and the next batch starts from them.

// zoneCopies has every zone that exists, of every view, plus all Record Groups and their reverse index.
type zoneCopies struct {
	zones                map[Key]*zoneCopy
	groups               map[string]*recordGroupCopy               // group name -> immutable record group copy (specs/021)
	groupDeps            map[string][]Key                          // group name -> sorted distinct zone/view Keys referencing this group
	served               *dns.Zones                                // the ones of the default view
	catalogs             map[dns.Name]*dns.Zone                    // lower-case zone name -> served producer catalog zone (RFC 9432 §4/§7)
	views                map[dns.Name][]ViewRule                   // lower-case zone name -> active named views sorted by (Priority ASC, Name ASC)
	allViews             map[dns.Name][]string                     // lower-case zone name -> all named view names in zones (including disabled zones and invalid views)
	ecsZones             map[dns.Name]bool                         // lower-case zone name -> true when ecs_enabled=true (D-0060)
	confineZones         map[dns.Name]bool                         // lower-case zone name -> per-zone confine_to_zone override (F16, D-0063)
	reportChannels       map[dns.Name]dns.Name                     // lower-case zone name -> per-zone RFC 9567 agent domain override (root=disabled, F16)
	secondaryStatus      map[dns.Name]SecondaryStatus              // lower-case zone name -> operational state for secondary zones (D-0062)
	autoPTR              map[dns.Name]*dns.AutoPTR                 // lower-case zone name -> pre-compiled AutoPTR (F11, D-0072: also allowed with DNSSEC)
	weighted             map[*dns.Zone]map[SetID]*dns.WeightedPool // served *dns.Zone -> pre-compiled weighted pools (F11)
	generate             map[zoneViewID]*CompiledGenerateSet       // (zone, view) -> pre-compiled own + paired $GENERATE rules (F21, D-0072)
	generatePairWarnings map[Key]string                            // KindGenerateRule key -> suspended paired target warning (F21)
	hasCountryViews      bool
}

type recordGroupRRset struct {
	relOwner string
	relName  dns.Name
	typ      dns.Type
	version  Version
	data     GroupRRsetData
	active   bool
}

type recordGroupCopy struct {
	name      string
	version   Version
	newest    Version
	floor     Version
	created   Version
	data      RecordGroupData
	sets      []recordGroupRRset // active sets sorted canonically by (relName, typ)
	totalSets int                // active + inactive sets
	inactive  int                // inactive sets
}

// SecondaryStatus is the immutable in-memory status of a Secondary zone checked on DNS queries.
type SecondaryStatus struct {
	State    string // "pending", "active", "expired", "error"
	ExpireAt time.Time
}

type zoneCopy struct {
	// zone is the one of the database, and served the one that the answers are made from: the same one, or
	// what the Signer made of it. With notSigned, served may be older than zone.
	zone, served *dns.Zone
	signed       bool  // served came from the Signer
	notSigned    error // why the Signer did not sign zone
	// dnssec is the one of the database, and signedAs the one that served was signed with.
	dnssec, signedAs DNSSEC
	serial           uint32
	// edited is how many sets of zone were changed since all of it was made: see patchZone.
	edited int
	// marked and head are for ZoneInfo. They may be all that a batch changes of a zone.
	marked   []markedSet
	disabled []SetID // active RRsets disabled via F10 RRsetMeta (excluded from zone/DNS/DNSSEC/AXFR)
	head     zoneHead

	// F11/F18/F21 pre-compiled routing, $GENERATE, and dependency metadata.
	autoPTR           *dns.AutoPTR
	ownGenerate       []storedGenerateRule // own KindGenerateRule items sorted by (Priority, ID)
	hasPairedGenerate bool                 // true when >= 1 active paired $GENERATE rule targets this (zone, view)
	weighted          map[SetID]*dns.WeightedPool
	aliasOf           dns.Name
	templateOf        dns.Name
	recordGroups      []string
	groupWarnings     []dns.CompositionWarning
	hasOwnSets        bool // true for AliasOf/Template/RecordGroups zones whose ownSets track SQLite-persisted active sets

	// Local secondary zone operational status (only when head.kind.IsSecondary()).
	secondaryState    string
	secondaryExpireAt time.Time

	// Named-view fields (only populated when Key.View != "").
	isView        bool
	ownSets       []SetID // active overridden sets stored directly in this view, in canonical order
	viewData      ViewData
	viewValid     bool
	viewNetworks  []netip.Prefix
	viewCountries map[string]struct{}
}

func (c *zoneCopy) hasOwnActiveGenerate() bool {
	if c == nil {
		return false
	}
	for i := range c.ownGenerate {
		if !c.ownGenerate[i].rule.Disabled && c.ownGenerate[i].compiled != nil {
			return true
		}
	}
	return false
}

func (c *zoneCopy) hasDynamicSynthesis() bool {
	return c != nil && (c.autoPTR != nil || c.hasOwnActiveGenerate() || c.hasPairedGenerate)
}

// ZoneProblem is something wrong with a zone, or a warning about it.
type ZoneProblem struct {
	Zone Key
	dns.Problem
}

func (p *ZoneProblem) Error() string { return p.Zone.String() + ": " + p.Problem.Error() }

// Zones returns the zones of the default view, to answer queries from, as the Signer left them: see
// Store.SetSigner. They never change, and the next call may return others: an answer must come from
// what a single call returned, and so has each batch whole or not at all. It never waits, nor reads
// the database. Once Commit or Apply returned, the batch is in the zones of every later call, except
// in a zone of Result.NotSigned. The zones are there until the end of the process, also after Close
// and when the database fails.
//
// The zones have what the database has. While a server makes its first copy of the ones of its
// group (specs/008), that is only a part, which is not to be answered from: whoever makes the
// copy has to see to that.
func (s *Store) Zones() *dns.Zones { return s.copies.Load().served }

// Problems returns all that is wrong with a zone, with the warnings, or nil if the zone does not
// exist. A zone may have problems that Commit refuses: see there.
func (s *Store) Problems(zone Key) []dns.Problem {
	if c := s.copies.Load().zones[zone.normalized()]; c != nil {
		return slices.Clone(c.zone.Problems())
	}
	return nil
}

func newZoneCopies(zones map[Key]*zoneCopy) *zoneCopies {
	return newZoneCopiesWithGroups(zones, nil)
}

func newZoneCopiesWithGroups(zones map[Key]*zoneCopy, groups map[string]*recordGroupCopy) *zoneCopies {
	var served []*dns.Zone
	var catalogs map[dns.Name]*dns.Zone
	var views map[dns.Name][]ViewRule
	var allViews map[dns.Name][]string
	var ecsZones map[dns.Name]bool
	var confineZones map[dns.Name]bool
	var reportChannels map[dns.Name]dns.Name
	var secStatus map[dns.Name]SecondaryStatus
	var autoPTR map[dns.Name]*dns.AutoPTR
	var weighted map[*dns.Zone]map[SetID]*dns.WeightedPool
	var groupDeps map[string][]Key
	hasCountryViews := false
	addGroupDeps := func(k Key, list []string) {
		if len(list) == 0 {
			return
		}
		if groupDeps == nil {
			groupDeps = make(map[string][]Key)
		}
		var seen map[string]struct{}
		if len(list) > 1 {
			seen = make(map[string]struct{}, len(list))
		}
		for _, g := range list {
			if seen != nil {
				if _, dup := seen[g]; dup {
					continue
				}
				seen[g] = struct{}{}
			}
			groupDeps[g] = append(groupDeps[g], k)
		}
	}
	for k, c := range zones {
		if k.View == "" {
			kind := NormalizeZoneKind(c.head.kind)
			if kind == ZoneKindPrimary {
				addGroupDeps(k, c.recordGroups)
			}
			switch {
			case kind == ZoneKindSecondary:
				if c.head.disabled {
					break
				}
				if secStatus == nil {
					secStatus = map[dns.Name]SecondaryStatus{}
				}
				st := c.secondaryState
				if st == "" {
					st = "pending"
				}
				secStatus[k.Zone] = SecondaryStatus{State: st, ExpireAt: c.secondaryExpireAt}
				if st == "active" && c.served != nil {
					served = append(served, c.served)
				}
			case kind == ZoneKindSecondaryCatalog:
				// Consumer catalog zones are never answered to regular DNS queries (RFC 9432 §4).
			case kind == ZoneKindCatalog:
				// Producer catalog zones are excluded from regular public DNS queries (RFC 9432 §4/§7);
				// keep them indexed separately for authorized AXFR/IXFR and allow_transfer SOA refresh checks.
				if !c.head.disabled && c.served != nil {
					if catalogs == nil {
						catalogs = map[dns.Name]*dns.Zone{}
					}
					catalogs[k.Zone] = c.served
				}
			case !c.head.disabled && c.served != nil:
				served = append(served, c.served)
				if c.autoPTR != nil {
					if autoPTR == nil {
						autoPTR = map[dns.Name]*dns.AutoPTR{}
					}
					autoPTR[k.Zone] = c.autoPTR
				}
				if len(c.weighted) > 0 {
					if weighted == nil {
						weighted = map[*dns.Zone]map[SetID]*dns.WeightedPool{}
					}
					weighted[c.served] = c.weighted
				}
			}
			if c.head.ecsEnabled {
				if ecsZones == nil {
					ecsZones = map[dns.Name]bool{}
				}
				ecsZones[k.Zone] = true
			}
			if c.head.hasConfineOverride {
				if confineZones == nil {
					confineZones = map[dns.Name]bool{}
				}
				confineZones[k.Zone] = c.head.confineToZone
			}
			if c.head.hasReportChannelOverride {
				if reportChannels == nil {
					reportChannels = map[dns.Name]dns.Name{}
				}
				if c.head.reportChannel == "" {
					reportChannels[k.Zone] = dns.Name{}
				} else if agent, err := dns.ParseName(c.head.reportChannel); err == nil && !agent.IsRoot() {
					reportChannels[k.Zone] = agent.Lower()
				}
			}
			continue
		}
		if allViews == nil {
			allViews = map[dns.Name][]string{}
		}
		allViews[k.Zone] = append(allViews[k.Zone], k.View)
		if parent := zones[ZoneKey(k.Zone)]; parent == nil || NormalizeZoneKind(parent.head.kind) != ZoneKindPrimary || !c.viewValid {
			continue
		}
		addGroupDeps(k, c.recordGroups)
		if parent := zones[ZoneKey(k.Zone)]; parent.head.disabled {
			continue
		}
		if views == nil {
			views = map[dns.Name][]ViewRule{}
		}
		if len(c.viewCountries) > 0 {
			hasCountryViews = true
		}
		if len(c.weighted) > 0 && c.served != nil {
			if weighted == nil {
				weighted = map[*dns.Zone]map[SetID]*dns.WeightedPool{}
			}
			weighted[c.served] = c.weighted
		}
		views[k.Zone] = append(views[k.Zone], ViewRule{
			Name:      k.View,
			Priority:  c.viewData.Priority,
			Networks:  c.viewNetworks,
			Countries: c.viewCountries,
			Private:   c.viewData.Private,
			Zone:      c.served,
		})
	}
	for _, list := range views {
		slices.SortFunc(list, func(a, b ViewRule) int {
			return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(a.Name, b.Name))
		})
	}
	for _, list := range groupDeps {
		slices.SortFunc(list, compareZones)
	}
	genComp := compileAllGenerateSets(zones)
	return &zoneCopies{
		zones:                zones,
		groups:               groups,
		groupDeps:            groupDeps,
		served:               dns.NewZones(served),
		catalogs:             catalogs,
		views:                views,
		allViews:             allViews,
		ecsZones:             ecsZones,
		confineZones:         confineZones,
		reportChannels:       reportChannels,
		secondaryStatus:      secStatus,
		autoPTR:              autoPTR,
		weighted:             weighted,
		generate:             genComp.sets,
		generatePairWarnings: genComp.pairWarnings,
		hasCountryViews:      hasCountryViews,
	}
}

func newZoneCopy(name dns.Name, sets []dns.RRset, serial uint32) *zoneCopy {
	zone, _ := dns.NewZone(name, sets)
	return &zoneCopy{zone: zone, served: zone, serial: serial}
}

// loadZones makes the zones and record groups from the database, when the server starts, and warns
// of the sets that this version of the program does not accept.
func (s *Store) loadZones(ctx context.Context) error {
	var zones map[Key]*zoneCopy
	var groups map[string]*recordGroupCopy
	var certSummaries map[string]DefaultZoneCertSummary
	err := s.view(ctx, func(t *txn) error {
		var err error
		if zones, groups, err = s.loadAllZones(t, true); err != nil {
			return err
		}
		if certSummaries, err = s.loadDefaultZoneCertSummaries(t); err != nil {
			return err
		}
		return s.loadServedTTLs(t)
	})
	if err == nil {
		s.storeDefaultZoneCertSummaries(certSummaries)
		s.copies.Store(newZoneCopiesWithGroups(zones, groups))
	}
	return err
}

func (s *Store) loadAllRecordGroups(t *txn) (map[string]*recordGroupCopy, error) {
	if !s.hasRecordGroups {
		return nil, nil
	}
	var groups map[string]*recordGroupCopy
	err := t.each(
		`SELECT id, version, value, floor, created, newest FROM item
		 WHERE kind = 'record-group' AND zone = x'' AND view = '' AND account = '' AND created <> zeroblob(16)
		 ORDER BY id`,
		nil,
		func(scan func(...any) error) error {
			var id string
			var ver, floor, created, newest Version
			var val []byte
			if err := scan(&id, &ver, &val, &floor, &created, &newest); err != nil {
				return dbError("load record groups", err)
			}
			if groups == nil {
				groups = make(map[string]*recordGroupCopy)
			}
			groups[id] = &recordGroupCopy{
				name:    id,
				version: ver,
				newest:  newest,
				floor:   floor,
				created: created,
				data:    ParseRecordGroupData(val),
			}
			return nil
		},
	)
	if err != nil || len(groups) == 0 {
		return groups, err
	}
	err = t.each(
		`SELECT id, name, type, version, value, active FROM group_rrset
		 WHERE value IS NOT NULL ORDER BY id, name, type`,
		nil,
		func(scan func(...any) error) error {
			var id string
			var relName dns.Name
			var typ dns.Type
			var ver Version
			var val []byte
			var active bool
			if err := scan(&id, nameColumn{&relName}, &typ, &ver, &val, &active); err != nil {
				return dbError("load group rrsets", err)
			}
			g := groups[id]
			if g == nil {
				return nil
			}
			g.totalSets++
			if !active {
				g.inactive++
				return nil
			}
			if gd, perr := ParseGroupRRsetData(val); perr == nil {
				relLower := relName.Lower()
				g.sets = append(g.sets, recordGroupRRset{
					relOwner: dns.FormatGroupOwner(relLower),
					relName:  relLower,
					typ:      typ,
					version:  ver,
					data:     gd,
					active:   true,
				})
			}
			return nil
		},
	)
	return groups, err
}

func (s *Store) loadRecordGroup(t *txn, name string) (*recordGroupCopy, error) {
	if !s.hasRecordGroups {
		return nil, nil
	}
	var ver, floor, created, newest Version
	var val []byte
	found, err := t.get(
		`SELECT version, value, floor, created, newest FROM item
		 WHERE kind = 'record-group' AND zone = x'' AND view = '' AND account = '' AND id = ? AND created <> zeroblob(16)`,
		[]any{name}, &ver, &val, &floor, &created, &newest,
	)
	if err != nil || !found {
		return nil, err
	}
	g := &recordGroupCopy{
		name:    name,
		version: ver,
		newest:  newest,
		floor:   floor,
		created: created,
		data:    ParseRecordGroupData(val),
	}
	err = t.each(
		`SELECT name, type, version, value, active FROM group_rrset
		 WHERE id = ? AND value IS NOT NULL ORDER BY name, type`,
		[]any{name},
		func(scan func(...any) error) error {
			var relName dns.Name
			var typ dns.Type
			var rver Version
			var rval []byte
			var active bool
			if err := scan(nameColumn{&relName}, &typ, &rver, &rval, &active); err != nil {
				return dbError("load group rrsets", err)
			}
			g.totalSets++
			if !active {
				g.inactive++
				return nil
			}
			if gd, perr := ParseGroupRRsetData(rval); perr == nil {
				relLower := relName.Lower()
				g.sets = append(g.sets, recordGroupRRset{
					relOwner: dns.FormatGroupOwner(relLower),
					relName:  relLower,
					typ:      typ,
					version:  rver,
					data:     gd,
					active:   true,
				})
			}
			return nil
		},
	)
	if err != nil {
		return nil, err
	}
	return g, nil
}

// loadAllZones loads every Record Group first, then every default zone (materializing
// Record Groups and AliasOf/Template dependencies), then every active named view merged over
// its default zone and Record Groups.
func (s *Store) loadAllZones(t *txn, warnRejected bool) (map[Key]*zoneCopy, map[string]*recordGroupCopy, error) {
	groups, err := s.loadAllRecordGroups(t)
	if err != nil {
		return nil, nil, err
	}
	items, err := s.listItems(t, Query{Kind: KindZone})
	if err != nil {
		return nil, nil, err
	}
	zones := make(map[Key]*zoneCopy, len(items))
	var viewItems []Item
	var depItems []Item
	for _, item := range items {
		if item.Key.View != "" {
			viewItems = append(viewItems, item)
			continue
		}
		zone, rejected, err := s.loadZone(t, item, nil, groups)
		if err != nil {
			return nil, nil, err
		}
		zones[item.Key] = zone
		if !zone.aliasOf.IsRoot() || !zone.templateOf.IsRoot() {
			depItems = append(depItems, item)
		}
		if warnRejected {
			s.warnRejected(item.Key, zone, rejected)
		}
	}
	// Materialize AliasOf/Template zones in topological dependency order (handles chains of any depth).
	if len(depItems) > 0 {
		orderedDeps := sortDepItemsTopo(depItems, zones)
		for _, item := range orderedDeps {
			zone, _, err := s.loadZone(t, item, zones, groups)
			if err != nil {
				return nil, nil, err
			}
			zones[item.Key] = zone
		}
	}
	for _, item := range viewItems {
		def := zones[ZoneKey(item.Key.Zone)]
		if def == nil || NormalizeZoneKind(def.head.kind) != ZoneKindPrimary {
			continue
		}
		head, err := loadHead(t, item.Key)
		if err != nil {
			return nil, nil, err
		}
		if head.created.Less(def.head.floor) {
			continue
		}
		vc, rejected, err := s.loadViewZone(t, item, head, def, zones, groups)
		if err != nil {
			return nil, nil, err
		}
		zones[item.Key] = vc
		if warnRejected {
			s.warnRejected(item.Key, vc, rejected)
		}
	}
	genComp := compileAllGenerateSets(zones)
	for k, c := range zones {
		c.hasPairedGenerate = genComp.pairedTarget[k]
	}
	return zones, groups, nil
}

// loadZone makes a zone from the sets that it has in the database. The other ones that it
// returns are the ones that this version of the program does not accept.
func (s *Store) loadZone(t *txn, zone Item, allZones map[Key]*zoneCopy, allGroups map[string]*recordGroupCopy) (c *zoneCopy, rejected []Item, err error) {
	head, err := loadHead(t, zone.Key)
	if err != nil {
		return nil, nil, err
	}
	if head.kind.IsSecondary() {
		st, secSets, found, lerr := loadLocalSecondary(t, zone.Key.Zone)
		if lerr != nil {
			return nil, nil, lerr
		}
		c = &zoneCopy{head: head, secondaryState: "pending"}
		if c.dnssec, err = loadDNSSEC(t, zone.Key); err != nil {
			return nil, nil, err
		}
		if found {
			c.serial = st.Serial
			c.secondaryState = st.State
			c.secondaryExpireAt = st.ExpireAt
			if len(secSets) > 0 {
				z := dnssec.BuildPresigned(zone.Key.Zone, secSets)
				c.zone = z
				c.served = z
			}
		}
		if c.zone == nil {
			c.zone, _ = dns.NewZone(zone.Key.Zone, nil)
		}
		return c, nil, nil
	}
	var sets []dns.RRset
	var marked []markedSet
	var rrMeta map[SetID]RRsetMeta
	err = s.eachRRset(t, zone.Key.setsQuery(), func(item Item) {
		marked = mark(marked, item)
		switch {
		case item.Value.Rejected != nil:
			rejected = append(rejected, item)
		case item.Active:
			sets = append(sets, *item.Value.RRset)
			if item.Value.Meta != nil && !item.Value.Meta.IsZero() {
				if rrMeta == nil {
					rrMeta = make(map[SetID]RRsetMeta)
				}
				rrMeta[SetID{Name: item.Key.Name, Type: item.Key.Type}] = *item.Value.Meta
			}
		}
	})
	if err != nil {
		return nil, nil, err
	}
	serial := zone.Newest.Serial()
	ls, ok, lerr := loadLocalSerial(t, zone.Key.Zone)
	if lerr != nil {
		return nil, nil, lerr
	}
	if ok && dns.SerialGreater(ls, serial) {
		serial = ls
	}
	zd := ParseZoneData([]byte(head.rawValue))
	ownEnabled, ownDisabled := splitDisabledSets(zone.Key.Zone, sets, rrMeta)
	attachedGroups := dedupKeepOrder(zd.RecordGroups)

	if len(attachedGroups) > 0 && zd.AliasOf == "" && NormalizeZoneKind(head.kind) == ZoneKindPrimary {
		layers := buildDefaultZoneLayers(zone.Key.Zone, sets, rrMeta, attachedGroups, zd.Template, allZones, allGroups, serial)
		composed := dns.ComposeZoneLayers(zone.Key.Zone, layers)
		c = newZoneCopy(zone.Key.Zone, composed.Sets, serial)
		c.zone = applyComposedAutoHints(c.zone, composed.EffectiveAutoHints)
		c.zone = recomputeUnsignedZONEMD(c.zone)
		c.served = c.zone
		c.marked = marked
		c.disabled = ownDisabled
		c.hasOwnSets = true
		c.ownSets = make([]SetID, len(ownEnabled))
		for i, rr := range ownEnabled {
			c.ownSets[i] = SetID{Name: rr.Name.Lower(), Type: rr.Type}
		}
		slices.SortFunc(c.ownSets, func(a, b SetID) int { return a.compare(b) })
		c.head = head
		c.dnssec, err = loadDNSSEC(t, zone.Key)
		if err != nil {
			return nil, nil, err
		}
		c.weighted = compileWeightedPoolsFromComposed(c.zone, composed.EffectiveWeights)
		c.autoPTR = compileAutoPTR(zone.Key.Zone, zd.AutoPTR)
		c.ownGenerate, err = loadGenerateRules(t, zone.Key)
		if err != nil {
			return nil, nil, err
		}
		c.aliasOf = parseOptionalZoneRef(zd.AliasOf)
		c.templateOf = parseOptionalZoneRef(zd.Template)
		c.recordGroups = attachedGroups
		c.groupWarnings = composed.Warnings
		return c, rejected, nil
	}

	hasDep := zd.AliasOf != "" || zd.Template != ""
	effectiveSets := applyAliasOrTemplate(zone.Key.Zone, zd, sets, allZones, serial)
	enabledSets, _ := splitDisabledSets(zone.Key.Zone, effectiveSets, rrMeta)
	c = newZoneCopy(zone.Key.Zone, enabledSets, serial)
	c.zone = recomputeUnsignedZONEMD(c.zone)
	c.served = c.zone
	c.marked = marked
	c.disabled = ownDisabled
	if hasDep {
		c.hasOwnSets = true
		c.ownSets = make([]SetID, len(ownEnabled))
		for i, rr := range ownEnabled {
			c.ownSets[i] = SetID{Name: rr.Name.Lower(), Type: rr.Type}
		}
		slices.SortFunc(c.ownSets, func(a, b SetID) int { return a.compare(b) })
	}
	c.head = head
	c.dnssec, err = loadDNSSEC(t, zone.Key)
	if err != nil {
		return nil, nil, err
	}
	c.weighted = compileWeightedPools(c.zone, rrMeta)
	c.autoPTR = compileAutoPTR(zone.Key.Zone, zd.AutoPTR)
	c.ownGenerate, err = loadGenerateRules(t, zone.Key)
	if err != nil {
		return nil, nil, err
	}
	c.aliasOf = parseOptionalZoneRef(zd.AliasOf)
	c.templateOf = parseOptionalZoneRef(zd.Template)
	return c, rejected, nil
}

// loadViewZone builds a named view's effective zone by merging its active override sets and
// view-attached Record Groups on top of the default zone's own sets, Record Groups, and template
// in strict specs/021 §3 precedence order, inheriting the default zone's DNSSEC state (specs/017).
func (s *Store) loadViewZone(t *txn, viewItem Item, head zoneHead, def *zoneCopy, allZones map[Key]*zoneCopy, allGroups map[string]*recordGroupCopy) (c *zoneCopy, rejected []Item, err error) {
	overrides := map[SetID]dns.RRset{}
	var viewSets []dns.RRset
	var viewMeta map[SetID]RRsetMeta
	var ownSets []SetID
	var marked []markedSet
	err = s.eachRRset(t, viewItem.Key.setsQuery(), func(item Item) {
		marked = mark(marked, item)
		switch {
		case item.Value.Rejected != nil:
			rejected = append(rejected, item)
		case item.Active:
			id := SetID{item.Key.Name, item.Key.Type}
			overrides[id] = *item.Value.RRset
			viewSets = append(viewSets, *item.Value.RRset)
			if item.Value.Meta != nil && !item.Value.Meta.IsZero() {
				if viewMeta == nil {
					viewMeta = make(map[SetID]RRsetMeta)
				}
				viewMeta[id] = *item.Value.Meta
			}
			ownSets = append(ownSets, id)
		}
	})
	if err != nil {
		return nil, nil, err
	}

	vd, nets, countries, vdErr := compileViewData(viewItem.Value.Data)
	viewGroups := dedupKeepOrder(vd.RecordGroups)

	effectiveNewest := newer(def.head.newest, viewItem.Newest)
	for _, gName := range viewGroups {
		if g := allGroups[gName]; g != nil {
			effectiveNewest = newer(effectiveNewest, g.newest)
		}
	}
	for _, gName := range def.recordGroups {
		if g := allGroups[gName]; g != nil {
			effectiveNewest = newer(effectiveNewest, g.newest)
		}
	}
	serial := effectiveNewest.Serial()
	if def.serial != 0 && dns.SerialGreater(def.serial, serial) {
		serial = def.serial
	}

	// Use full 5-tier composition whenever the view or default zone uses Record Groups
	// (or the view carries RRsetMeta such as disabled/override_groups/weights/auto_hints).
	if vdErr == nil && def.aliasOf.IsRoot() && (len(viewGroups) > 0 || len(def.recordGroups) > 0 || len(viewMeta) > 0) {
		var zoneSets []dns.RRset
		var zoneMeta map[SetID]RRsetMeta
		err = s.eachRRset(t, ZoneKey(viewItem.Key.Zone).setsQuery(), func(item Item) {
			if item.Value.Rejected == nil && item.Active {
				zoneSets = append(zoneSets, *item.Value.RRset)
				if item.Value.Meta != nil && !item.Value.Meta.IsZero() {
					if zoneMeta == nil {
						zoneMeta = make(map[SetID]RRsetMeta)
					}
					zoneMeta[SetID{Name: item.Key.Name, Type: item.Key.Type}] = *item.Value.Meta
				}
			}
		})
		if err != nil {
			return nil, nil, err
		}
		defZD := ParseZoneData([]byte(def.head.rawValue))
		layers := buildNamedViewLayers(
			viewItem.Key.Zone,
			viewSets, viewMeta, viewGroups,
			zoneSets, zoneMeta, def.recordGroups,
			defZD.Template, allZones, allGroups, serial,
		)
		composed := dns.ComposeZoneLayers(viewItem.Key.Zone, layers)
		c = newZoneCopy(viewItem.Key.Zone, composed.Sets, serial)
		c.zone = applyComposedAutoHints(c.zone, composed.EffectiveAutoHints)
		c.zone = recomputeUnsignedZONEMD(c.zone)
		c.served = c.zone
		c.isView = true
		viewEnabled, viewDisabled := splitDisabledSets(viewItem.Key.Zone, viewSets, viewMeta)
		c.ownSets = make([]SetID, len(viewEnabled))
		for i, rr := range viewEnabled {
			c.ownSets[i] = SetID{Name: rr.Name.Lower(), Type: rr.Type}
		}
		slices.SortFunc(c.ownSets, func(a, b SetID) int { return a.compare(b) })
		c.disabled = viewDisabled
		c.marked = marked
		c.head = head
		c.head.kind = def.head.kind
		c.dnssec = def.dnssec
		c.autoPTR = def.autoPTR
		c.ownGenerate, err = loadGenerateRules(t, viewItem.Key)
		if err != nil {
			return nil, nil, err
		}
		c.weighted = compileWeightedPoolsFromComposed(c.zone, composed.EffectiveWeights)
		c.viewData = vd
		c.viewValid = true
		c.viewNetworks = nets
		c.viewCountries = countries
		c.recordGroups = viewGroups
		c.groupWarnings = composed.Warnings
		return c, rejected, nil
	}

	merged := make([]dns.RRset, 0, def.zone.NumSets()+len(overrides))
	for i := range def.zone.NumNames() {
		n := def.zone.NameAt(i)
		for j := range n.NumSets() {
			set := n.Set(j)
			id := SetID{set.Name.Lower(), set.Type}
			if ov, ok := overrides[id]; ok {
				merged = append(merged, ov)
				delete(overrides, id)
				continue
			}
			if set.Type == dns.TypeSOA {
				set = withSOASerial(set, serial)
			}
			merged = append(merged, set)
		}
	}
	for _, id := range ownSets {
		if ov, ok := overrides[id]; ok {
			merged = append(merged, ov)
		}
	}

	c = newZoneCopy(viewItem.Key.Zone, merged, serial)
	c.zone = recomputeUnsignedZONEMD(c.zone)
	c.served = c.zone
	c.isView = true
	c.ownSets = ownSets
	c.marked = marked
	c.head = head
	c.head.kind = def.head.kind
	c.dnssec = def.dnssec
	c.autoPTR = def.autoPTR
	c.ownGenerate, err = loadGenerateRules(t, viewItem.Key)
	if err != nil {
		return nil, nil, err
	}
	if len(def.weighted) > 0 {
		ownSetLookup := make(map[SetID]bool, len(ownSets))
		for _, id := range ownSets {
			ownSetLookup[id] = true
		}
		for id, pool := range def.weighted {
			if ownSetLookup[id] {
				continue
			}
			if _, ok := c.zone.FindSet(id.Name, id.Type); !ok {
				continue
			}
			if c.weighted == nil {
				c.weighted = make(map[SetID]*dns.WeightedPool, len(def.weighted))
			}
			c.weighted[id] = pool
		}
	}
	if vdErr == nil {
		c.viewData = vd
		c.viewValid = true
		c.viewNetworks = nets
		c.viewCountries = countries
		c.recordGroups = viewGroups
	}
	return c, rejected, nil
}

func withSOASerial(set dns.RRset, serial uint32) dns.RRset {
	raw := rawOf(&set)
	for i, d := range raw.Data {
		if soa, err := dns.ReadSOA(d); err == nil {
			soa.Serial = serial
			raw.Data[i] = soa.AppendData(nil)
		}
	}
	if updated, err := dns.NewRRset(set.Name, set.Type, raw.TTL, raw.Data); err == nil {
		return updated
	}
	return set
}

func (s *Store) warnRejected(k Key, zone *zoneCopy, rejected []Item) {
	if len(rejected) == 0 {
		return
	}
	first := rejected[0]
	text := fmt.Sprintf("%s: not used, because this version of the program does not accept them: %d sets of records "+
		"made by a server of another version. The first one is %s %s: %v", k, len(rejected), first.Key.Name, first.Key.Type,
		first.Value.Rejected)
	for _, p := range zone.zone.Problems() {
		if p.Err == dns.ErrNoSOA || p.Err == dns.ErrNoNS { //nolint:errorlint // it is the reason itself, never wrapped
			text += "; " + p.Err.Error()
		}
	}
	s.warn("%s", text)
}

// foundProblem is something wrong with a zone after a batch.
type foundProblem struct {
	ZoneProblem
	isNew   bool // it was not there before the batch
	created bool // nor was the zone
}

// renewal has the zones and record groups as they are after a batch, before they take the place of the ones in memory.
type renewal struct {
	current       *zoneCopies
	zones         map[Key]*zoneCopy
	groups        map[string]*recordGroupCopy
	renewed       []renewedZone // the ones that are not the same as before, less the ones deleted
	changed       bool
	groupsChanged bool
	rebuild       bool // forces full newZoneCopiesWithGroups rebuild (e.g. secondary/kind/voided/snapshot changes)
}

type renewedZone struct {
	key           Key
	before, after *zoneCopy // before is nil when the zone did not exist
	sets          []Key     // that changed
	whole         bool      // any set may have changed
	noResign      bool      // true when only groupWarnings changed without altering served DNS records/weights
}

// publishedKeys returns changed plus the ZoneKeys of any renewed default zones (or view-only
// group-impacted named views) not already represented in changed, without mutating changed.
func (r *renewal) publishedKeys(changed []Key) []Key {
	if len(r.renewed) == 0 {
		return changed
	}
	var extra []Key
	var seen map[Key]struct{}
	ensureSeen := func() {
		if seen != nil {
			return
		}
		seen = make(map[Key]struct{}, len(changed)+len(r.renewed))
		for _, k := range changed {
			seen[k] = struct{}{}
			if k.hasZoneOwner() {
				seen[k.zoneKey()] = struct{}{}
			}
		}
	}
	for _, z := range r.renewed {
		if z.noResign || z.key.View != "" {
			continue
		}
		ensureSeen()
		if _, ok := seen[z.key]; !ok {
			seen[z.key] = struct{}{}
			extra = append(extra, z.key)
		}
	}
	for _, z := range r.renewed {
		if z.noResign || z.key.View == "" {
			continue
		}
		ensureSeen()
		if _, hasDefault := seen[ZoneKey(z.key.Zone)]; hasDefault {
			continue
		}
		if _, ok := seen[z.key]; !ok {
			seen[z.key] = struct{}{}
			extra = append(extra, z.key)
		}
	}
	if len(extra) == 0 {
		return changed
	}
	out := make([]Key, 0, len(changed)+len(extra))
	out = append(out, changed...)
	out = append(out, extra...)
	return out
}

// copies returns what takes the place of the zones in memory.
func (r *renewal) copies() *zoneCopies {
	if !r.changed {
		return r.current
	}
	groups := r.groups
	if !r.groupsChanged && groups == nil && r.current != nil {
		groups = r.current.groups
	}
	viewsTouched := slices.ContainsFunc(r.renewed, func(z renewedZone) bool { return z.key.View != "" })
	metaChanged := r.rebuild || r.groupsChanged || r.current.served == nil
	if !metaChanged {
		for k, after := range r.zones {
			before := r.current.zones[k]
			if before == nil ||
				before.head.kind != after.head.kind ||
				before.head.disabled != after.head.disabled ||
				before.head.ecsEnabled != after.head.ecsEnabled ||
				before.head.hasConfineOverride != after.head.hasConfineOverride ||
				before.head.confineToZone != after.head.confineToZone ||
				before.head.hasReportChannelOverride != after.head.hasReportChannelOverride ||
				before.head.reportChannel != after.head.reportChannel ||
				before.head.rawValue != after.head.rawValue ||
				before.autoPTR != after.autoPTR ||
				before.hasPairedGenerate != after.hasPairedGenerate ||
				!storedGenerateRulesEqual(before.ownGenerate, after.ownGenerate) ||
				len(before.weighted) > 0 ||
				len(after.weighted) > 0 {
				metaChanged = true
				break
			}
		}
	}
	if !viewsTouched && !metaChanged && len(r.zones) == len(r.current.zones) && !slices.ContainsFunc(r.renewed, func(z renewedZone) bool { return z.before == nil }) {
		var served []*dns.Zone // the ones that are not the same
		for _, z := range r.renewed {
			if z.key.View == "" {
				if z.after.head.disabled || z.after.head.kind.IsSecondary() || z.after.head.kind.IsCatalog() || z.before.served == nil || z.after.served == nil {
					return newZoneCopiesWithGroups(r.zones, groups)
				}
				if z.before.served != z.after.served {
					served = append(served, z.after.served)
				}
			}
		}
		out := &zoneCopies{
			zones:                r.zones,
			groups:               groups,
			groupDeps:            r.current.groupDeps,
			served:               r.current.served,
			catalogs:             r.current.catalogs,
			views:                r.current.views,
			allViews:             r.current.allViews,
			ecsZones:             r.current.ecsZones,
			confineZones:         r.current.confineZones,
			reportChannels:       r.current.reportChannels,
			secondaryStatus:      r.current.secondaryStatus,
			autoPTR:              r.current.autoPTR,
			weighted:             r.current.weighted,
			generate:             r.current.generate,
			generatePairWarnings: r.current.generatePairWarnings,
			hasCountryViews:      r.current.hasCountryViews,
		}
		if len(served) > 0 {
			replaced := r.current.served.Replace(served...)
			if replaced == nil {
				return newZoneCopiesWithGroups(r.zones, groups)
			}
			out.served = replaced
		}
		return out
	}
	return newZoneCopiesWithGroups(r.zones, groups)
}

// renew returns the zones and record groups as they are after the batch that a has settled,
// and what is wrong with the zones that it changed.
func (s *Store) renew(a *applier, changes []preparedChange) (*renewal, []foundProblem, error) {
	current := s.copies.Load()
	next := &renewal{current: current, zones: maps.Clone(current.zones), groups: maps.Clone(current.groups)}
	changedSets := map[Key][]Key{} // of each zone
	changedGenerate := map[Key]bool{}
	touchedGroups := map[string]struct{}{}
	for _, k := range a.changed {
		switch {
		case k.Kind == KindRRset:
			changedSets[k.zoneKey()] = append(changedSets[k.zoneKey()], k)
		case k.Kind == KindGenerateRule:
			changedGenerate[k.zoneKey()] = true
		case kinds[k.Kind].groupContent:
			touchedGroups[k.ID] = struct{}{}
		}
	}
	onlySets := map[Key]bool{} // the zones that the batch concerns
	var defaultOrder []Key
	var viewOrder []Key
	viewSeen := map[Key]struct{}{}
	addView := func(k Key) {
		if _, ok := viewSeen[k]; !ok {
			viewSeen[k] = struct{}{}
			viewOrder = append(viewOrder, k)
		}
	}
	for _, c := range changes {
		if kinds[c.Key.Kind].groupContent {
			touchedGroups[c.Key.ID] = struct{}{}
			continue
		}
		if !kinds[c.Key.Kind].content {
			continue
		}
		k := c.Key.zoneKey()
		if c.Key.Kind == KindGenerateRule {
			changedGenerate[k] = true
		}
		only, again := onlySets[k]
		if !again {
			if k.View == "" {
				defaultOrder = append(defaultOrder, k)
			} else {
				addView(k)
			}
		}
		onlySets[k] = (only || !again) && c.Key.Kind == KindRRset
	}

	groupForced := map[Key]bool{}
	if len(touchedGroups) > 0 {
		next.groupsChanged = true
		next.changed = true
		if next.groups == nil {
			next.groups = make(map[string]*recordGroupCopy, len(touchedGroups))
		}
		defaultEnqueued := make(map[Key]bool, len(defaultOrder))
		for _, k := range defaultOrder {
			defaultEnqueued[k] = true
		}
		for _, gName := range slices.Sorted(maps.Keys(touchedGroups)) {
			gc, err := s.loadRecordGroup(a.t, gName)
			if err != nil {
				return nil, nil, err
			}
			if gc == nil {
				delete(next.groups, gName)
			} else {
				next.groups[gName] = gc
			}
			for _, depKey := range current.groupDeps[gName] {
				if depKey.View == "" {
					groupForced[depKey] = true
					if !defaultEnqueued[depKey] {
						defaultEnqueued[depKey] = true
						defaultOrder = append(defaultOrder, depKey)
					}
				} else {
					groupForced[depKey] = true
					addView(depKey)
				}
			}
		}
	}

	var problems []foundProblem

	enqueueViews := func(zone dns.Name) error {
		for vk := range next.zones {
			if vk.View != "" && vk.Zone == zone {
				addView(vk)
			}
		}
		return a.t.each("SELECT view FROM item WHERE kind = 'zone' AND zone = ? AND view <> '' AND created <> zeroblob(16)",
			[]any{nameKey(zone)}, func(scan func(...any) error) error {
				var view string
				if err := scan(&view); err != nil {
					return err
				}
				addView(ZoneViewKey(zone, view))
				return nil
			})
	}

	// Pass 1: renew default zones first so named views and dependent alias/template zones
	// can merge against updated default zones. Re-enqueueing is bounded by depRebuilds so
	// dependent zones that ran before their target in defaultOrder are rebuilt after the target.
	type savedLocalSerial struct {
		serial uint32
		ok     bool
	}
	renewedIdx := map[Key]int{}
	recordRenewed := func(z renewedZone) {
		if idx, exists := renewedIdx[z.key]; exists {
			orig := next.renewed[idx]
			z.before = orig.before
			z.whole = z.whole || orig.whole
			if len(orig.sets) > 0 && len(z.sets) == 0 {
				z.sets = orig.sets
			}
			next.renewed[idx] = z
			return
		}
		renewedIdx[z.key] = len(next.renewed)
		next.renewed = append(next.renewed, z)
	}
	visitedDefault := map[Key]bool{}
	origLocalSerial := map[Key]savedLocalSerial{}
	resetIXFR := map[Key]bool{}
	effCreatedMS := map[Key]int64{}

	depRebuilds := map[Key]int{}
	depForced := map[Key]bool{}
	maxDepRebuilds := len(next.zones) + len(defaultOrder) + 2
	enqueueDep := func(dep Key) {
		if depRebuilds[dep] >= maxDepRebuilds {
			return
		}
		depRebuilds[dep]++
		depForced[dep] = true
		defaultOrder = append(defaultOrder, dep)
	}
	for idx := 0; idx < len(defaultOrder); idx++ {
		k := defaultOrder[idx]
		origBefore := next.current.zones[k]
		before := next.zones[k]
		revisit := visitedDefault[k]
		r, err := a.load(k)
		if err != nil {
			return nil, nil, err
		}
		if !r.exists(k) {
			if before != nil {
				delete(next.zones, k)
				next.changed = true
			}
			_ = deleteLocalSerialAndDiffs(a.t, k.Zone)
			_, _ = a.t.exec("DELETE FROM local_secondary_rrset WHERE zone = ?", nameKey(k.Zone))
			_, _ = a.t.exec("DELETE FROM local_secondary_state WHERE zone = ?", nameKey(k.Zone))
			// Remove any named views of this deleted default zone from memory.
			for vk := range next.zones {
				if vk.View != "" && vk.Zone == k.Zone {
					delete(next.zones, vk)
					next.changed = true
				}
			}
			for _, dep := range dependentZonesOf(next.zones, k.Zone) {
				enqueueDep(dep)
			}
			continue
		}
		_, voided := a.voided[k]
		zd := ParseZoneData(r.value)
		afterKind := NormalizeZoneKind(zd.Kind)
		if afterKind.IsSecondary() {
			// Secondary / SecondaryCatalog zones store RRsets locally (outside HLC sync).
			z := renewedZone{key: k, before: before, sets: changedSets[k], whole: before == nil || voided}
			uidRotated := before != nil && before.head.kind.IsSecondary() &&
				before.head.ownerCatalog != "" &&
				zd.Transfer != nil &&
				before.head.ownerCatalog == zd.Transfer.OwnerCatalog &&
				before.head.catalogUID != "" &&
				zd.Transfer.CatalogUID != "" &&
				before.head.catalogUID != zd.Transfer.CatalogUID
			transition := before == nil || voided || before.head.kind != afterKind || before.head.created != r.created || uidRotated
			if transition {
				if _, err = a.t.exec("DELETE FROM local_secondary_rrset WHERE zone = ?", nameKey(k.Zone)); err != nil {
					return nil, nil, err
				}
				if _, err = a.t.exec("DELETE FROM local_secondary_state WHERE zone = ?", nameKey(k.Zone)); err != nil {
					return nil, nil, err
				}
			}
			if voided || (before != nil && !before.head.kind.IsSecondary()) {
				if err = deleteLocalSerialAndDiffs(a.t, k.Zone); err != nil {
					return nil, nil, err
				}
			}
			if transition {
				if z.after, _, err = s.loadZone(a.t, Item{Key: k, Newest: r.newest}, next.zones, next.groups); err != nil {
					return nil, nil, err
				}
				next.rebuild = true
			} else {
				cp := *before
				z.after = &cp
				if z.after.dnssec, err = loadDNSSEC(a.t, k); err != nil {
					return nil, nil, err
				}
			}
			z.renewHead(r)
			next.zones[k] = z.after
			next.changed = true
			if transition {
				if err = enqueueViews(k.Zone); err != nil {
					return nil, nil, err
				}
				for _, dep := range dependentZonesOf(next.zones, k.Zone) {
					enqueueDep(dep)
				}
			}
			continue
		}
		wasSecondary := origBefore != nil && origBefore.head.kind.IsSecondary()
		if wasSecondary {
			if _, err = a.t.exec("DELETE FROM local_secondary_rrset WHERE zone = ?", nameKey(k.Zone)); err != nil {
				return nil, nil, err
			}
			if _, err = a.t.exec("DELETE FROM local_secondary_state WHERE zone = ?", nameKey(k.Zone)); err != nil {
				return nil, nil, err
			}
			next.rebuild = true
		}
		rawMetaChanged := origBefore != nil && origBefore.head.rawValue != string(r.value)
		var dnsMetaChanged, autoPTRChanged bool
		if rawMetaChanged {
			beforeZD := ParseZoneData([]byte(origBefore.head.rawValue))
			dnsMetaChanged = beforeZD.AliasOf != zd.AliasOf ||
				beforeZD.Template != zd.Template ||
				!slices.Equal(beforeZD.RecordGroups, zd.RecordGroups) ||
				NormalizeZoneKind(beforeZD.Kind) != NormalizeZoneKind(zd.Kind) ||
				!reflect.DeepEqual(beforeZD.RRsetMeta, zd.RRsetMeta)
			autoPTRChanged = !reflect.DeepEqual(beforeZD.AutoPTR, zd.AutoPTR)
		}
		genChanged := changedGenerate[k]
		hasDep := zd.AliasOf != "" || zd.Template != "" || len(zd.RecordGroups) > 0 ||
			(origBefore != nil && (!origBefore.aliasOf.IsRoot() || !origBefore.templateOf.IsRoot() || len(origBefore.recordGroups) > 0))
		isGroupOnly := groupForced[k] && !depForced[k] && len(changedSets[k]) == 0 && !genChanged && !rawMetaChanged && !voided && !wasSecondary && origBefore != nil
		z := renewedZone{
			key:    k,
			before: origBefore,
			sets:   changedSets[k],
			whole:  origBefore == nil || voided || wasSecondary || dnsMetaChanged || hasDep || depForced[k] || groupForced[k],
		}
		effVer := newer(r.newest, a.version)
		effTimeSec := int64((effVer.Time / 1000) & 0x7fffffffffffffff)
		effCreatedMS[k] = int64(effVer.Time & 0x7fffffffffffffff)
		if voided || wasSecondary {
			resetIXFR[k] = true
		}

		var found []dns.Finding
		hasDNSSECBefore := origBefore != nil && len(origBefore.dnssec.Keys) > 0
		shouldBump := len(z.sets) > 0 || genChanged || (autoPTRChanged && hasDNSSECBefore) || dnsMetaChanged || depForced[k] || groupForced[k] || voided || wasSecondary
		nextSerial := r.newest.Serial()
		if origBefore != nil && !z.whole {
			if shouldBump {
				nextSerial = dns.NextMonotonicSerial(origBefore.serial, effTimeSec)
			} else if dns.SerialGreater(origBefore.serial, nextSerial) {
				nextSerial = origBefore.serial
			}
		} else {
			var prevSerial uint32
			var hasPrev bool
			if saved, ok := origLocalSerial[k]; ok {
				prevSerial, hasPrev = saved.serial, saved.ok
			} else {
				var serr error
				prevSerial, hasPrev, serr = loadLocalSerial(a.t, k.Zone)
				if serr != nil {
					return nil, nil, serr
				}
				origLocalSerial[k] = savedLocalSerial{serial: prevSerial, ok: hasPrev}
			}
			if !hasPrev && origBefore != nil && origBefore.serial != 0 {
				prevSerial, hasPrev = origBefore.serial, true
			} else if hasPrev && origBefore != nil && dns.SerialGreater(origBefore.serial, prevSerial) {
				prevSerial = origBefore.serial
			}
			if hasPrev {
				if shouldBump {
					nextSerial = dns.NextMonotonicSerial(prevSerial, effTimeSec)
				} else if dns.SerialGreater(prevSerial, nextSerial) {
					nextSerial = prevSerial
				}
			} else if shouldBump && (depForced[k] || groupForced[k]) && dns.SerialGreater(effVer.Serial(), nextSerial) {
				nextSerial = effVer.Serial()
			}
		}
		visitedDefault[k] = true
		if isGroupOnly {
			// When a zone is recompiled solely because an attached Record Group changed,
			// only bump its serial, record IXFR, resign, and notify if its effective DNS data
			// or weighted pools actually changed (specs/021 §4).
			compiled, _, lerr := s.loadZone(a.t, Item{Key: k, Newest: r.newest}, next.zones, next.groups)
			if lerr != nil {
				return nil, nil, lerr
			}
			dnsChanged := !zonesEqualIgnoringSOASerial(origBefore.zone, compiled.zone) ||
				!weightedPoolsEqual(origBefore.weighted, compiled.weighted)
			warningsChanged := !slices.Equal(origBefore.groupWarnings, compiled.groupWarnings)
			switch {
			case !dnsChanged && !warningsChanged:
				continue
			case !dnsChanged && warningsChanged:
				cp := *origBefore
				cp.groupWarnings = compiled.groupWarnings
				z.after = &cp
				z.noResign = true
				recordRenewed(z)
				next.zones[k] = z.after
				next.changed = true
				continue
			default:
				if err = saveLocalSerial(a.t, k.Zone, nextSerial); err != nil {
					return nil, nil, err
				}
				if soa, ok := compiled.zone.FindSet(k.Zone, dns.TypeSOA); ok {
					updatedSOA := withSOASerial(soa, nextSerial)
					if patched, _ := compiled.zone.Patch([]dns.RRset{updatedSOA}); patched != nil {
						compiled.zone = recomputeUnsignedZONEMD(patched)
						compiled.served = compiled.zone
					}
				}
				compiled.serial = nextSerial
				z.after = compiled
				found = dns.NewProblems(origBefore.zone, z.after.zone)
			}
		} else {
			if err = saveLocalSerial(a.t, k.Zone, nextSerial); err != nil {
				return nil, nil, err
			}
			switch {
			case z.whole:
				if z.after, _, err = s.loadZone(a.t, Item{Key: k, Newest: r.newest}, next.zones, next.groups); err == nil {
					var zone *dns.Zone
					if origBefore != nil {
						zone = origBefore.zone
					}
					found = dns.NewProblems(zone, z.after.zone)
				}
			case len(z.sets) == 0 && origBefore.serial == nextSerial:
				z.after, found = origBefore, dns.NewProblems(origBefore.zone, origBefore.zone)
			default:
				z.after, found, err = s.patchZone(a.t, k, origBefore, z.sets, nextSerial)
			}
		}
		if err == nil && !z.whole {
			err = z.renewDNSSEC(a.t, onlySets[k])
		}
		if err != nil {
			return nil, nil, err
		}
		if !z.whole && genChanged {
			ownGen, gerr := loadGenerateRules(a.t, k)
			if gerr != nil {
				return nil, nil, gerr
			}
			if z.after == origBefore {
				cp := *origBefore
				z.after = &cp
			}
			z.after.ownGenerate = ownGen
		}
		if !z.whole && autoPTRChanged {
			compiled := compileAutoPTR(k.Zone, zd.AutoPTR)
			if z.after == origBefore {
				cp := *origBefore
				z.after = &cp
			}
			z.after.autoPTR = compiled
			if !hasDNSSECBefore && len(z.after.dnssec.Keys) > 0 && origBefore != nil && !dns.SerialGreater(z.after.serial, origBefore.serial) {
				bumped := dns.NextMonotonicSerial(origBefore.serial, effTimeSec)
				if err = saveLocalSerial(a.t, k.Zone, bumped); err != nil {
					return nil, nil, err
				}
				if z.after.zone != nil {
					if soa, ok := z.after.zone.FindSet(k.Zone, dns.TypeSOA); ok {
						updatedSOA := withSOASerial(soa, bumped)
						if patched, _ := z.after.zone.Patch([]dns.RRset{updatedSOA}); patched != nil {
							z.after.zone = recomputeUnsignedZONEMD(patched)
							z.after.served = z.after.zone
						}
					}
				}
				z.after.serial = bumped
			}
		}
		if origBefore != nil && origBefore.hasDynamicSynthesis() != z.after.hasDynamicSynthesis() {
			z.whole = true
		}
		if z.after != origBefore {
			recordRenewed(z)
		}
		if z.renewHead(r); z.after != origBefore {
			next.zones[k] = z.after
			next.changed = true
		}
		if revisit {
			problems = slices.DeleteFunc(problems, func(p foundProblem) bool { return p.Zone == k })
		}
		for _, f := range found {
			problems = append(problems, foundProblem{ZoneProblem: ZoneProblem{Zone: k, Problem: f.Problem}, isNew: f.New, created: origBefore == nil})
		}

		// Whenever a default zone's DNS data, availability, kind, DNSSEC, AutoPTR, or weighted pools change,
		// rebuild its named views; rebuild dependent AliasOf/Template zones when served DNS data,
		// disabled state, or kind changes.
		zoneDataChanged := origBefore == nil || voided ||
			z.after.zone != origBefore.zone ||
			z.after.head.disabled != origBefore.head.disabled ||
			z.after.head.kind != origBefore.head.kind
		viewsNeedRebuild := zoneDataChanged ||
			autoPTRChanged ||
			z.after.serial != origBefore.serial ||
			!reflect.DeepEqual(z.after.dnssec, origBefore.dnssec) ||
			!maps.Equal(z.after.weighted, origBefore.weighted)
		if viewsNeedRebuild {
			if err = enqueueViews(k.Zone); err != nil {
				return nil, nil, err
			}
		}
		if zoneDataChanged {
			for _, dep := range dependentZonesOf(next.zones, k.Zone) {
				enqueueDep(dep)
			}
		}
	}

	// Record IXFR diffs (or clear stale diffs on voided/secondary transitions) once per final
	// deduplicated default zone in next.renewed.
	for _, z := range next.renewed {
		if z.key.View != "" || z.after == nil || z.after.head.kind.IsSecondary() {
			continue
		}
		if resetIXFR[z.key] {
			if err := deleteLocalIXFRDiffs(a.t, z.key.Zone); err != nil {
				return nil, nil, err
			}
			continue
		}
		if z.before == nil || z.after == z.before || z.before.serial == z.after.serial {
			continue
		}
		createdMS := effCreatedMS[z.key]
		if !z.whole && len(z.sets) > 0 {
			if err := recordIXFRDiff(a.t, z.key.Zone, z.before.zone, z.after.zone, z.sets, z.before.serial, z.after.serial, createdMS); err != nil {
				return nil, nil, err
			}
		} else {
			if err := recordWholeIXFRDiff(a.t, z.key.Zone, z.before.zone, z.after.zone, z.before.serial, z.after.serial, createdMS); err != nil {
				return nil, nil, err
			}
		}
	}

	// Pass 2: renew named views merged over their default zones.
	for _, k := range viewOrder {
		before := next.zones[k]
		def := next.zones[ZoneKey(k.Zone)]
		r, err := a.load(k)
		if err != nil {
			return nil, nil, err
		}
		if def == nil || NormalizeZoneKind(def.head.kind) != ZoneKindPrimary || !r.exists(k) || r.created.Less(def.head.floor) {
			if before != nil {
				delete(next.zones, k)
				next.changed = true
			}
			continue
		}
		head := headFromZoneData(r.version, r.newest, r.floor, r.created, r.value)
		after, _, err := s.loadViewZone(a.t, Item{Key: k, Newest: r.newest, Value: Value{Data: r.value}}, head, def, next.zones, next.groups)
		if err != nil {
			return nil, nil, err
		}
		isViewGroupOnly := groupForced[k] && len(changedSets[k]) == 0 && !changedGenerate[k] && before != nil && before.head == head &&
			def == next.current.zones[ZoneKey(k.Zone)]
		if isViewGroupOnly {
			dnsChanged := !zonesEqualIgnoringSOASerial(before.zone, after.zone) ||
				!weightedPoolsEqual(before.weighted, after.weighted)
			warningsChanged := !slices.Equal(before.groupWarnings, after.groupWarnings)
			if !dnsChanged && !warningsChanged {
				continue
			}
			if !dnsChanged && warningsChanged {
				cp := *before
				cp.groupWarnings = after.groupWarnings
				z := renewedZone{key: k, before: before, after: &cp, whole: true, noResign: true}
				recordRenewed(z)
				next.zones[k] = &cp
				next.changed = true
				continue
			}
			if !dns.SerialGreater(after.serial, before.serial) {
				effSec := int64((a.version.Time / 1000) & 0x7fffffffffffffff)
				nextSer := dns.NextMonotonicSerial(before.serial, effSec)
				if soa, ok := after.zone.FindSet(k.Zone, dns.TypeSOA); ok {
					updatedSOA := withSOASerial(soa, nextSer)
					if patched, _ := after.zone.Patch([]dns.RRset{updatedSOA}); patched != nil {
						after.zone = recomputeUnsignedZONEMD(patched)
						after.served = after.zone
					}
				}
				after.serial = nextSer
			}
		} else if changedGenerate[k] && before != nil && !dns.SerialGreater(after.serial, before.serial) {
			effSec := int64((a.version.Time / 1000) & 0x7fffffffffffffff)
			nextSer := dns.NextMonotonicSerial(before.serial, effSec)
			if soa, ok := after.zone.FindSet(k.Zone, dns.TypeSOA); ok {
				updatedSOA := withSOASerial(soa, nextSer)
				if patched, _ := after.zone.Patch([]dns.RRset{updatedSOA}); patched != nil {
					after.zone = recomputeUnsignedZONEMD(patched)
					after.served = after.zone
				}
			}
			after.serial = nextSer
		}
		var beforeZone *dns.Zone
		if before != nil {
			beforeZone = before.zone
		}
		found := dns.NewProblems(beforeZone, after.zone)
		z := renewedZone{key: k, before: before, after: after, sets: changedSets[k], whole: true}
		recordRenewed(z)
		next.zones[k] = after
		next.changed = true
		for _, f := range found {
			problems = append(problems, foundProblem{ZoneProblem: ZoneProblem{Zone: k, Problem: f.Problem}, isNew: f.New, created: before == nil})
		}
	}

	// Pass 3: synchronize bidirectional paired $GENERATE state across zones/views so changes to
	// linked_pair rules (or source/target zone lifecycle) recompile paired snapshots and trigger
	// DNSSEC DynamicSigner updates on paired target zones (specs/023 §2, D-0072).
	hasAnyGenerate := len(changedGenerate) > 0 || len(current.generate) > 0 || len(current.generatePairWarnings) > 0
	if !hasAnyGenerate {
		for _, z := range next.renewed {
			if z.after != nil && len(z.after.ownGenerate) > 0 {
				hasAnyGenerate = true
				break
			}
		}
	}
	if hasAnyGenerate {
		beforeComp := compileAllGenerateSets(current.zones)
		afterComp := compileAllGenerateSets(next.zones)
		if !maps.Equal(current.generatePairWarnings, afterComp.pairWarnings) {
			next.rebuild = true
			next.changed = true
		}

		// Collect all candidate target zone/view keys whose paired rule set or hasPairedGenerate flag changed.
		targetKeys := map[Key]struct{}{}
		for zv := range beforeComp.sets {
			targetKeys[ZoneViewKey(zv.zone, zv.view)] = struct{}{}
		}
		for zv := range afterComp.sets {
			targetKeys[ZoneViewKey(zv.zone, zv.view)] = struct{}{}
		}
		for k, c := range next.zones {
			if c.hasPairedGenerate != afterComp.pairedTarget[k] {
				targetKeys[k] = struct{}{}
			}
		}
		effTimeSecP3 := int64((a.version.Time / 1000) & 0x7fffffffffffffff)
		effCreatedMSP3 := int64(a.version.Time & 0x7fffffffffffffff)
		for _, tk := range slices.SortedFunc(maps.Keys(targetKeys), compareZones) {
			curCopy := next.zones[tk]
			if curCopy == nil {
				continue
			}
			beforeEntries := pairedRulesForTarget(beforeComp, tk)
			afterEntries := pairedRulesForTarget(afterComp, tk)
			newHasPaired := afterComp.pairedTarget[tk]
			entriesChanged := !compiledGenerateEntriesEqual(beforeEntries, afterEntries)
			if !entriesChanged && curCopy.hasPairedGenerate == newHasPaired {
				continue
			}
			next.rebuild = true
			origCopy := current.zones[tk]
			targetCopy := curCopy
			if curCopy == origCopy {
				cp := *curCopy
				targetCopy = &cp
				next.zones[tk] = targetCopy
				next.changed = true
			}
			targetCopy.hasPairedGenerate = newHasPaired
			dynToggled := origCopy != nil && origCopy.hasDynamicSynthesis() != targetCopy.hasDynamicSynthesis()

			// Advance SOA serial monotonically on the paired primary zone/view when its effective
			// paired $GENERATE set changed, so NOTIFY recipients observe a higher serial and pull AXFR/IXFR.
			defCopy := targetCopy
			if tk.View != "" {
				defCopy = next.zones[ZoneKey(tk.Zone)]
			}
			if entriesChanged && defCopy != nil && NormalizeZoneKind(defCopy.head.kind) == ZoneKindPrimary &&
				origCopy != nil && !dns.SerialGreater(targetCopy.serial, origCopy.serial) {
				prevSer := origCopy.serial
				if tk.View == "" {
					if ls, ok, lerr := loadLocalSerial(a.t, tk.Zone); lerr != nil {
						return nil, nil, lerr
					} else if ok && dns.SerialGreater(ls, prevSer) {
						prevSer = ls
					}
				}
				nextSer := dns.NextMonotonicSerial(prevSer, effTimeSecP3)
				if tk.View == "" {
					if err := saveLocalSerial(a.t, tk.Zone, nextSer); err != nil {
						return nil, nil, err
					}
				}
				if targetCopy.zone != nil {
					if soa, ok := targetCopy.zone.FindSet(tk.Zone, dns.TypeSOA); ok {
						updatedSOA := withSOASerial(soa, nextSer)
						if patched, _ := targetCopy.zone.Patch([]dns.RRset{updatedSOA}); patched != nil {
							targetCopy.zone = recomputeUnsignedZONEMD(patched)
							targetCopy.served = targetCopy.zone
						}
					}
				}
				targetCopy.serial = nextSer
				if tk.View == "" && !resetIXFR[tk] && origCopy.zone != nil && targetCopy.zone != nil {
					if err := recordWholeIXFRDiff(a.t, tk.Zone, origCopy.zone, targetCopy.zone, origCopy.serial, nextSer, effCreatedMSP3); err != nil {
						return nil, nil, err
					}
				}
			}

			if curCopy == origCopy {
				recordRenewed(renewedZone{key: tk, before: origCopy, after: targetCopy, whole: dynToggled})
			} else if idx, ok := renewedIdx[tk]; ok {
				next.renewed[idx].noResign = false
				if dynToggled {
					next.renewed[idx].whole = true
				}
			} else {
				recordRenewed(renewedZone{key: tk, before: origCopy, after: targetCopy, whole: dynToggled})
			}
		}

		// When an explicit RRset override changes on a source zone that projects a linked_pair rule
		// with suppress_paired_override: true onto a DNSSEC-enabled paired zone, trigger an incremental
		// signZone refresh on the paired zone so its on-the-fly DNSSEC cache is invalidated atomically.
		initialRenewed := slices.Clone(next.renewed)
		for _, z := range initialRenewed {
			if z.after == nil || (len(z.sets) == 0 && !z.whole) {
				continue
			}
			for _, tk := range suppressOverrideLinkedTargets(next.zones, afterComp, z.key) {
				if _, already := renewedIdx[tk]; already {
					continue
				}
				origCopy := current.zones[tk]
				curCopy := next.zones[tk]
				if curCopy == nil {
					continue
				}
				cp := *curCopy
				next.zones[tk] = &cp
				next.changed = true
				recordRenewed(renewedZone{key: tk, before: origCopy, after: &cp, whole: false})
			}
		}
	}

	if err := s.recordDroppedTTLs(a.t, next); err != nil {
		return nil, nil, err
	}
	return next, problems, nil
}

// renewDNSSEC gives to a zone that was there its state of DNSSEC, which a batch that only has sets of it
// does not change.
func (z *renewedZone) renewDNSSEC(t *txn, onlySets bool) error {
	state := z.before.dnssec
	if !onlySets {
		var err error
		if state, err = loadDNSSEC(t, z.key); err != nil {
			return err
		}
	}
	switch {
	case z.after != z.before:
		z.after.dnssec = state
	case !reflect.DeepEqual(state, z.before.dnssec):
		after := *z.before
		after.dnssec = state
		z.after = &after
	}
	return nil
}

// patchZone makes a zone from the one before, reading only the sets that changed, and the SOA,
// for its serial. It returns also what dns.Zone.Patch says of its problems.
func (s *Store) patchZone(t *txn, zone Key, before *zoneCopy, changed []Key, serial uint32) (*zoneCopy, []dns.Finding, error) {
	soa := RRsetKey(zone.Zone, zone.Zone, dns.TypeSOA)
	soa.View = zone.View
	if !slices.Contains(changed, soa) {
		changed = append(changed[:len(changed):len(changed)], soa)
	}
	sets := make([]dns.RRset, 0, len(changed))
	marked := before.marked
	disabled := slices.Clone(before.disabled)
	weighted := before.weighted
	weightedCloned := false
	setWeighted := func(id SetID, pool *dns.WeightedPool) {
		if pool == nil {
			if _, exists := weighted[id]; !exists {
				return
			}
			if !weightedCloned {
				weighted = maps.Clone(weighted)
				weightedCloned = true
			}
			delete(weighted, id)
			if len(weighted) == 0 {
				weighted = nil
			}
			return
		}
		if !weightedCloned {
			if weighted == nil {
				weighted = make(map[SetID]*dns.WeightedPool)
			} else {
				weighted = maps.Clone(weighted)
			}
			weightedCloned = true
		}
		weighted[id] = pool
	}
	for _, k := range changed {
		id := SetID{k.Name, k.Type}
		set := dns.RRset{Name: k.Name, Type: k.Type} // it goes away, unless it is there
		var now []markedSet
		isDisabled := false
		activePresent := false
		var pool *dns.WeightedPool
		err := s.eachRRset(t, k.query(), func(item Item) {
			now = mark(now, item)
			if item.Active {
				activePresent = true
				if !isApexProtected(zone.Zone, k.Name, k.Type) && item.Value.Meta != nil && item.Value.Meta.Disabled {
					isDisabled = true
				}
				if !isDisabled {
					set = *item.Value.RRset
					if item.Value.Meta != nil && len(item.Value.Meta.Weights) > 0 {
						pool = compileWeightedPoolOne(set, item.Value.Meta.Weights)
					}
				}
			}
		})
		if err != nil {
			return nil, nil, err
		}
		sets = append(sets, set)
		setWeighted(id, pool)
		if dIdx, dFound := slices.BinarySearchFunc(disabled, id, func(a, b SetID) int { return a.compare(b) }); dFound {
			if !activePresent || !isDisabled {
				disabled = slices.Delete(disabled, dIdx, dIdx+1)
			}
		} else if activePresent && isDisabled {
			disabled = slices.Insert(disabled, dIdx, id)
		}
		i, found := slices.BinarySearchFunc(marked, id, func(m markedSet, id SetID) int { return m.compare(id) })
		if found || len(now) > 0 {
			rest := marked[i:]
			if found {
				rest = rest[1:]
			}
			marked = slices.Concat(marked[:i], now, rest)
		}
	}
	after := &zoneCopy{
		serial:            serial,
		marked:            marked,
		disabled:          disabled,
		weighted:          weighted,
		edited:            before.edited + len(sets),
		autoPTR:           before.autoPTR,
		ownGenerate:       before.ownGenerate,
		hasPairedGenerate: before.hasPairedGenerate,
		aliasOf:           before.aliasOf,
		templateOf:        before.templateOf,
	}
	var found []dns.Finding
	after.zone, found = before.zone.Patch(sets)
	// What is changed keeps in memory what it took the place of, until most of the zone is new.
	if size := after.zone.NumSets(); after.edited > size {
		all := make([]dns.RRset, 0, size)
		for name := range after.zone.NumNames() {
			n := after.zone.NameAt(name)
			for i := range n.NumSets() {
				all = append(all, n.Set(i))
			}
		}
		after.zone, _ = dns.NewZone(zone.Zone, all)
		after.edited = 0
	}
	after.zone = recomputeUnsignedZONEMD(after.zone)
	after.served = after.zone
	return after, found, nil
}

// publish puts in place the zones that a confirmed batch left, and then tells who subscribed.
func (s *Store) publish(zones *zoneCopies, changed []Key) {
	old := s.copies.Load()
	s.copies.Store(zones)
	s.observeServed(old, zones)
	s.subscriptionsMu.Lock()
	defer s.subscriptionsMu.Unlock()
	for sub := range s.subscriptions {
		sub.add(changed)
	}
}

// publishAll puts in place the zones after a full snapshot import and marks every subscription as Missed.
func (s *Store) publishAll(zones *zoneCopies) {
	old := s.copies.Load()
	s.copies.Store(zones)
	s.observeServed(old, zones)
	s.subscriptionsMu.Lock()
	defer s.subscriptionsMu.Unlock()
	for sub := range s.subscriptions {
		sub.miss()
	}
}

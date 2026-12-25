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
)

// The zones in memory are a copy of the ones in the database that nobody changes: each batch
// makes other ones for the zones that it concerns, and puts all of them in place at once, right
// after the database confirms it. This happens while the batch still holds the writing
// connection, so the order is the one of the database, and the next batch starts from them.

// zoneCopies has every zone that exists, of every view.
type zoneCopies struct {
	zones           map[Key]*zoneCopy
	served          *dns.Zones                   // the ones of the default view
	views           map[dns.Name][]ViewRule      // lower-case zone name -> active named views sorted by (Priority ASC, Name ASC)
	ecsZones        map[dns.Name]bool            // lower-case zone name -> true when ecs_enabled=true (D-0060)
	confineZones    map[dns.Name]bool            // lower-case zone name -> per-zone confine_to_zone override (F16, D-0063)
	reportChannels  map[dns.Name]dns.Name        // lower-case zone name -> per-zone RFC 9567 agent domain override (root=disabled, F16)
	secondaryStatus map[dns.Name]SecondaryStatus // lower-case zone name -> operational state for secondary zones (D-0062)
	hasCountryViews bool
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
	marked []markedSet
	head   zoneHead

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
	var served []*dns.Zone
	var views map[dns.Name][]ViewRule
	var ecsZones map[dns.Name]bool
	var confineZones map[dns.Name]bool
	var reportChannels map[dns.Name]dns.Name
	var secStatus map[dns.Name]SecondaryStatus
	hasCountryViews := false
	for k, c := range zones {
		if k.View == "" {
			kind := NormalizeZoneKind(c.head.kind)
			switch {
			case kind == ZoneKindSecondary:
				if secStatus == nil {
					secStatus = map[dns.Name]SecondaryStatus{}
				}
				st := c.secondaryState
				if st == "" {
					st = "pending"
				}
				secStatus[k.Zone] = SecondaryStatus{State: st, ExpireAt: c.secondaryExpireAt}
				if !c.head.disabled && st == "active" && c.served != nil {
					served = append(served, c.served)
				}
			case kind == ZoneKindSecondaryCatalog:
				// Consumer catalog zones are never answered to regular DNS queries (RFC 9432 §4).
			case !c.head.disabled && c.served != nil:
				served = append(served, c.served)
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
		if parent := zones[ZoneKey(k.Zone)]; parent == nil || parent.head.disabled || !c.viewValid {
			continue
		}
		if views == nil {
			views = map[dns.Name][]ViewRule{}
		}
		if len(c.viewCountries) > 0 {
			hasCountryViews = true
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
	return &zoneCopies{
		zones:           zones,
		served:          dns.NewZones(served),
		views:           views,
		ecsZones:        ecsZones,
		confineZones:    confineZones,
		reportChannels:  reportChannels,
		secondaryStatus: secStatus,
		hasCountryViews: hasCountryViews,
	}
}

func newZoneCopy(name dns.Name, sets []dns.RRset, serial uint32) *zoneCopy {
	zone, _ := dns.NewZone(name, sets)
	return &zoneCopy{zone: zone, served: zone, serial: serial}
}

// loadZones makes the zones from the database, when the server starts, and warns of the sets that
// this version of the program does not accept.
func (s *Store) loadZones(ctx context.Context) error {
	var zones map[Key]*zoneCopy
	err := s.view(ctx, func(t *txn) error {
		var err error
		if zones, err = s.loadAllZones(t, true); err != nil {
			return err
		}
		return s.loadServedTTLs(t)
	})
	if err == nil {
		s.copies.Store(newZoneCopies(zones))
	}
	return err
}

// loadAllZones loads every default zone first, then every active named view merged over its default zone.
func (s *Store) loadAllZones(t *txn, warnRejected bool) (map[Key]*zoneCopy, error) {
	items, err := s.listItems(t, Query{Kind: KindZone})
	if err != nil {
		return nil, err
	}
	zones := make(map[Key]*zoneCopy, len(items))
	var viewItems []Item
	for _, item := range items {
		if item.Key.View != "" {
			viewItems = append(viewItems, item)
			continue
		}
		zone, rejected, err := s.loadZone(t, item)
		if err != nil {
			return nil, err
		}
		zones[item.Key] = zone
		if warnRejected {
			s.warnRejected(item.Key, zone, rejected)
		}
	}
	for _, item := range viewItems {
		def := zones[ZoneKey(item.Key.Zone)]
		if def == nil {
			continue
		}
		head, err := loadHead(t, item.Key)
		if err != nil {
			return nil, err
		}
		if head.created.Less(def.head.floor) {
			continue
		}
		vc, rejected, err := s.loadViewZone(t, item, head, def)
		if err != nil {
			return nil, err
		}
		zones[item.Key] = vc
		if warnRejected {
			s.warnRejected(item.Key, vc, rejected)
		}
	}
	return zones, nil
}

// loadZone makes a zone from the sets that it has in the database. The other ones that it
// returns are the ones that this version of the program does not accept.
func (s *Store) loadZone(t *txn, zone Item) (c *zoneCopy, rejected []Item, err error) {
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
		if found {
			c.serial = st.Serial
			c.secondaryState = st.State
			c.secondaryExpireAt = st.ExpireAt
			if len(secSets) > 0 {
				z, _ := dns.NewZone(zone.Key.Zone, secSets)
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
	err = s.eachRRset(t, zone.Key.setsQuery(), func(item Item) {
		marked = mark(marked, item)
		switch {
		case item.Value.Rejected != nil:
			rejected = append(rejected, item)
		case item.Active:
			sets = append(sets, *item.Value.RRset)
		}
	})
	if err != nil {
		return nil, nil, err
	}
	serial := zone.Newest.Serial()
	if ls, ok, lerr := loadLocalSerial(t, zone.Key.Zone); lerr == nil && ok && dns.SerialGreater(ls, serial) {
		serial = ls
	}
	c = newZoneCopy(zone.Key.Zone, sets, serial)
	c.marked = marked
	c.head = head
	c.dnssec, err = loadDNSSEC(t, zone.Key)
	return c, rejected, err
}

// loadViewZone builds a named view's effective zone by merging its active override sets
// on top of the default view's active sets, inheriting the default zone's DNSSEC state (specs/017).
func (s *Store) loadViewZone(t *txn, viewItem Item, head zoneHead, def *zoneCopy) (c *zoneCopy, rejected []Item, err error) {
	overrides := map[SetID]dns.RRset{}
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
			ownSets = append(ownSets, id)
		}
	})
	if err != nil {
		return nil, nil, err
	}

	effectiveNewest := newer(def.head.newest, viewItem.Newest)
	serial := effectiveNewest.Serial()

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
	c.isView = true
	c.ownSets = ownSets
	c.marked = marked
	c.head = head
	c.dnssec = def.dnssec
	if vd, nets, countries, err := compileViewData(viewItem.Value.Data); err == nil {
		c.viewData = vd
		c.viewValid = true
		c.viewNetworks = nets
		c.viewCountries = countries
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

// renewal has the zones as they are after a batch, before they take the place of the ones in memory.
type renewal struct {
	current *zoneCopies
	zones   map[Key]*zoneCopy
	renewed []renewedZone // the ones that are not the same as before, less the ones deleted
	changed bool
}

type renewedZone struct {
	key           Key
	before, after *zoneCopy // before is nil when the zone did not exist
	sets          []Key     // that changed
	whole         bool      // any set may have changed
}

// copies returns what takes the place of the zones in memory.
func (r *renewal) copies() *zoneCopies {
	if !r.changed {
		return r.current
	}
	viewsTouched := slices.ContainsFunc(r.renewed, func(z renewedZone) bool { return z.key.View != "" })
	metaChanged := false
	for k, after := range r.zones {
		if before := r.current.zones[k]; before != nil &&
			(before.head.disabled != after.head.disabled ||
				before.head.ecsEnabled != after.head.ecsEnabled ||
				before.head.hasConfineOverride != after.head.hasConfineOverride ||
				before.head.confineToZone != after.head.confineToZone ||
				before.head.hasReportChannelOverride != after.head.hasReportChannelOverride ||
				before.head.reportChannel != after.head.reportChannel) {
			metaChanged = true
			break
		}
	}
	if !viewsTouched && !metaChanged && len(r.zones) == len(r.current.zones) && !slices.ContainsFunc(r.renewed, func(z renewedZone) bool { return z.before == nil }) {
		var served []*dns.Zone // the ones that are not the same
		for _, z := range r.renewed {
			if z.key.View == "" && z.before.served != z.after.served {
				served = append(served, z.after.served)
			}
		}
		out := &zoneCopies{
			zones:           r.zones,
			served:          r.current.served,
			views:           r.current.views,
			ecsZones:        r.current.ecsZones,
			confineZones:    r.current.confineZones,
			reportChannels:  r.current.reportChannels,
			secondaryStatus: r.current.secondaryStatus,
			hasCountryViews: r.current.hasCountryViews,
		}
		if len(served) > 0 {
			out.served = r.current.served.Replace(served...)
		}
		return out
	}
	return newZoneCopies(r.zones)
}

// renew returns the zones as they are after the batch that a has settled, and what is wrong with
// the ones that it changed.
func (s *Store) renew(a *applier, changes []preparedChange) (*renewal, []foundProblem, error) {
	current := s.copies.Load()
	next := &renewal{current: current, zones: maps.Clone(current.zones)}
	changedSets := map[Key][]Key{} // of each zone
	for _, k := range a.changed {
		if k.Kind == KindRRset {
			changedSets[k.zoneKey()] = append(changedSets[k.zoneKey()], k)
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
		if !kinds[c.Key.Kind].content {
			continue
		}
		k := c.Key.zoneKey()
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

	var problems []foundProblem

	// Pass 1: renew default zones first so named views can merge against updated default zones.
	for _, k := range defaultOrder {
		before := next.zones[k]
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
			continue
		}
		_, voided := a.voided[k]
		zd := ParseZoneData(r.value)
		if NormalizeZoneKind(zd.Kind).IsSecondary() {
			// Secondary / SecondaryCatalog zones store RRsets locally (outside HLC sync).
			z := renewedZone{key: k, before: before, sets: changedSets[k], whole: before == nil || voided}
			if before == nil || voided || !before.head.kind.IsSecondary() {
				if z.after, _, err = s.loadZone(a.t, Item{Key: k, Newest: r.newest}); err != nil {
					return nil, nil, err
				}
			} else {
				cp := *before
				z.after = &cp
			}
			z.renewHead(r)
			next.zones[k] = z.after
			next.changed = true
			continue
		}
		z := renewedZone{key: k, before: before, sets: changedSets[k], whole: before == nil || voided}
		var found []dns.Finding
		nextSerial := r.newest.Serial()
		if before != nil && !z.whole {
			if len(z.sets) > 0 {
				nextSerial = dns.NextMonotonicSerial(before.serial, int64((r.newest.Time/1000)&0x7fffffffffffffff))
			} else if dns.SerialGreater(before.serial, nextSerial) {
				nextSerial = before.serial
			}
		} else if prevSerial, hasPrev, serr := loadLocalSerial(a.t, k.Zone); serr == nil && hasPrev {
			nextSerial = dns.NextMonotonicSerial(prevSerial, int64((r.newest.Time/1000)&0x7fffffffffffffff))
		}
		if err = saveLocalSerial(a.t, k.Zone, nextSerial); err != nil {
			return nil, nil, err
		}
		switch {
		case z.whole:
			if z.after, _, err = s.loadZone(a.t, Item{Key: k, Newest: r.newest}); err == nil {
				var zone *dns.Zone
				if before != nil {
					zone = before.zone
				}
				found = dns.NewProblems(zone, z.after.zone)
			}
		case len(z.sets) == 0 && before.serial == nextSerial:
			z.after, found = before, dns.NewProblems(before.zone, before.zone)
		default:
			z.after, found, err = s.patchZone(a.t, k, before, z.sets, nextSerial)
		}
		if err == nil && before != nil && !z.whole && len(z.sets) > 0 && z.after != before {
			if err = recordIXFRDiff(a.t, k.Zone, before.zone, z.after.zone, z.sets, before.serial, nextSerial, int64(r.newest.Time&0x7fffffffffffffff)); err != nil {
				return nil, nil, err
			}
		}
		if err == nil && !z.whole {
			err = z.renewDNSSEC(a.t, onlySets[k])
		}
		if err != nil {
			return nil, nil, err
		}
		if z.after != before {
			next.renewed = append(next.renewed, z)
		}
		if z.renewHead(r); z.after != before {
			next.zones[k] = z.after
			next.changed = true
		}
		for _, f := range found {
			problems = append(problems, foundProblem{ZoneProblem: ZoneProblem{Zone: k, Problem: f.Problem}, isNew: f.New, created: before == nil})
		}

		// Whenever the default view changes, rebuild, revalidate and re-sign all named views of this zone.
		if z.after != before || voided {
			for vk := range next.zones {
				if vk.View != "" && vk.Zone == k.Zone {
					addView(vk)
				}
			}
			err = a.t.each("SELECT view FROM item WHERE kind = 'zone' AND zone = ? AND view <> '' AND created <> zeroblob(16)",
				[]any{nameKey(k.Zone)}, func(scan func(...any) error) error {
					var view string
					if err := scan(&view); err != nil {
						return err
					}
					addView(ZoneViewKey(k.Zone, view))
					return nil
				})
			if err != nil {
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
		if def == nil || !r.exists(k) || r.created.Less(def.head.floor) {
			if before != nil {
				delete(next.zones, k)
				next.changed = true
			}
			continue
		}
		head := headFromZoneData(r.version, r.newest, r.floor, r.created, r.value)
		after, _, err := s.loadViewZone(a.t, Item{Key: k, Newest: r.newest, Value: Value{Data: r.value}}, head, def)
		if err != nil {
			return nil, nil, err
		}
		var beforeZone *dns.Zone
		if before != nil {
			beforeZone = before.zone
		}
		found := dns.NewProblems(beforeZone, after.zone)
		z := renewedZone{key: k, before: before, after: after, sets: changedSets[k], whole: true}
		next.renewed = append(next.renewed, z)
		next.zones[k] = after
		next.changed = true
		for _, f := range found {
			problems = append(problems, foundProblem{ZoneProblem: ZoneProblem{Zone: k, Problem: f.Problem}, isNew: f.New, created: before == nil})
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
	for _, k := range changed {
		id := SetID{k.Name, k.Type}
		set := dns.RRset{Name: k.Name, Type: k.Type} // it goes away, unless it is there
		var now []markedSet
		err := s.eachRRset(t, k.query(), func(item Item) {
			now = mark(now, item)
			if item.Active {
				set = *item.Value.RRset
			}
		})
		if err != nil {
			return nil, nil, err
		}
		sets = append(sets, set)
		i, found := slices.BinarySearchFunc(marked, id, func(m markedSet, id SetID) int { return m.compare(id) })
		if found || len(now) > 0 {
			rest := marked[i:]
			if found {
				rest = rest[1:]
			}
			marked = slices.Concat(marked[:i], now, rest)
		}
	}
	after := &zoneCopy{serial: serial, marked: marked, edited: before.edited + len(sets)}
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

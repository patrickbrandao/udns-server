package dns

import (
	"cmp"
	"slices"
	"strings"
	"sync"
	"weak"
)

// Weak-pointer provenance rings record recent Patch and WithApexSets derivations without adding
// non-deterministic fields to Zone (preserving structural equality) or retaining old Zone objects.
const provenanceRingSize = 128

type patchRecord struct {
	child       weak.Pointer[Zone]
	parent      weak.Pointer[Zone]
	changedKeys []string
}

type aliasRecord struct {
	alias weak.Pointer[Zone]
	base  weak.Pointer[Zone]
}

var (
	provenanceMu sync.Mutex
	patchRing    [provenanceRingSize]patchRecord
	patchRingPos int
	aliasRing    [provenanceRingSize]aliasRecord
	aliasRingPos int
)

func recordZonePatch(parent, child *Zone, changedKeys []string) {
	if parent == nil || child == nil || len(changedKeys) == 0 {
		return
	}
	provenanceMu.Lock()
	patchRing[patchRingPos] = patchRecord{
		child:       weak.Make(child),
		parent:      weak.Make(parent),
		changedKeys: changedKeys,
	}
	patchRingPos = (patchRingPos + 1) % provenanceRingSize
	provenanceMu.Unlock()
}

func recordZoneAlias(base, alias *Zone) {
	if base == nil || alias == nil || base == alias {
		return
	}
	provenanceMu.Lock()
	root := resolveAliasLocked(base)
	aliasRing[aliasRingPos] = aliasRecord{
		alias: weak.Make(alias),
		base:  weak.Make(root),
	}
	aliasRingPos = (aliasRingPos + 1) % provenanceRingSize
	provenanceMu.Unlock()
}

func resolveAliasLocked(z *Zone) *Zone {
	for i := range aliasRing {
		if aliasRing[i].alias.Value() == z {
			if b := aliasRing[i].base.Value(); b != nil {
				return b
			}
		}
	}
	return z
}

// IncrementalFrom reports whether z was produced by an incremental Patch from old (including
// through WithApexSets wrappers) and returns the canonical zone keys touched by that patch.
func (z *Zone) IncrementalFrom(old *Zone) ([]string, bool) {
	if z == nil || old == nil {
		return nil, false
	}
	provenanceMu.Lock()
	defer provenanceMu.Unlock()
	childBase := resolveAliasLocked(z)
	parentBase := resolveAliasLocked(old)
	for i := range patchRing {
		if patchRing[i].child.Value() == childBase && patchRing[i].parent.Value() == parentBase {
			return patchRing[i].changedKeys, true
		}
	}
	return nil, false
}

// An edit of a large zone changes a few of its sets, and to make all of it again takes tens of
// milliseconds. Patch looks again only at the names that the change may concern:
//
//   - the ones whose sets changed;
//   - the ones below a name that became a delegation, or that no longer is one;
//   - the ones whose records lead to a name that the zone now answers for in another way: the names that
//     changed and, when one appeared or disappeared, the ones that a wildcard covered, or covers now;
//   - the aliases that lead to one of those aliases, as far as an answer follows them.
//
// For the last two, the zone keeps its links. The rest is the one of the zone from before: what nodes
// and links have is copied as it is, and the records are shared.

// link says that a record of a name of the zone leads to another name that would be in the zone, whether it
// exists or not. Both are keys. The ones of a service to its own name are not there.
type link struct{ target, source string }

func (l link) compare(o link) int {
	return cmp.Or(strings.Compare(l.target, o.target), strings.Compare(l.source, o.source))
}

// hasLinks reports whether the checks of a set look at the names that its records lead to.
func hasLinks(t Type) bool {
	switch t {
	case TypeCNAME, TypeNS, TypeMX, TypeSRV, TypeSVCB, TypeHTTPS:
		return true
	default:
		return false
	}
}

// eachTarget calls f with the key of each name of the zone that the sets lead to, which is only good until
// f returns. One may come more than once.
func (c *checker) eachTarget(sets []zoneSet, f func(key []byte)) {
	for i := range sets {
		s := &sets[i]
		if !hasLinks(s.Type) {
			continue
		}
		for _, data := range s.data {
			if _, key, self, ok := c.target(c.buf[:0], s, data); ok && !self {
				f(key)
			}
		}
	}
}

// linkAll makes the links of a zone whose nodes are in place.
func (c *checker) linkAll() {
	z := c.z
	// The order of the targets is nearly all in where they are, or would be, among the names.
	type entry struct {
		place  int // twice the index, plus one when it is there
		source int
		target string
	}
	var entries []entry
	for i := range z.nodes {
		c.eachTarget(z.nodes[i].sets, func(key []byte) {
			at, found := searchKey(z.keys, key)
			e := entry{place: 2 * at, source: i}
			if found {
				e.place, e.target = e.place+1, z.keys[at]
			} else {
				e.target = string(key)
			}
			if entries == nil {
				entries = make([]entry, 0, len(z.nodes)-i)
			}
			entries = append(entries, e)
		})
	}
	if len(entries) == 0 {
		return
	}
	slices.SortFunc(entries, func(a, b entry) int {
		if a.place != b.place {
			return cmp.Compare(a.place, b.place)
		}
		return cmp.Or(strings.Compare(a.target, b.target), cmp.Compare(a.source, b.source))
	})
	z.links = make([]link, 0, len(entries))
	for _, e := range entries {
		l := link{e.target, z.keys[e.source]}
		if n := len(z.links); n == 0 || z.links[n-1] != l {
			z.links = append(z.links, l)
		}
	}
}

// Finding is a problem of a zone after a change.
type Finding struct {
	Problem
	New bool // the zone did not have it before
}

// Patch returns the zone that NewZone makes from the sets that z has, with the ones given in the place of the
// ones with the same name and type. One without records only takes the other one away. z does not change.
// Two of them with the same name and type are a problem, as in NewZone.
//
// Of the problems of the new zone, which Zone.Problems has, it returns the ones that z did not have and
// the ones that are no warnings, in the same order.
func (z *Zone) Patch(sets []RRset) (*Zone, []Finding) {
	if len(sets) <= len(z.nodes)/4+8 {
		if after, found, ok := z.patch(sets); ok {
			return after, found
		}
	}
	return z.remake(sets)
}

// patch does it by looking only at what may change. It is false when that is everything.
func (z *Zone) patch(sets []RRset) (after *Zone, found []Finding, ok bool) {
	p := patch{old: z, checker: checker{z: &Zone{name: z.name, apexWild: none}, few: true}}
	if !p.sortEdits(sets) {
		return nil, nil, false
	}
	p.place()
	p.relink()
	p.spread()
	found = p.check()
	if len(p.edits) > 0 {
		ck := make([]string, len(p.edits))
		for i := range p.edits {
			ck[i] = p.edits[i].key
		}
		recordZonePatch(z, p.z, ck)
	}
	return p.z, found, true
}

// remake does the same as Patch by making all the zone again.
func (z *Zone) remake(sets []RRset) (*Zone, []Finding) {
	type id struct {
		key string
		t   Type
	}
	c := checker{z: z}
	entries, _ := c.sortSets(sets, true)
	changed := make(map[id]struct{}, len(entries))
	all := make([]RRset, 0, z.NumSets()+len(entries))
	for _, e := range entries {
		s := &sets[e.index]
		changed[id{e.key, s.Type}] = struct{}{}
		if len(s.data) > 0 {
			all = append(all, *s)
		}
	}
	for i := range z.nodes {
		for j := range z.nodes[i].sets {
			s := &z.nodes[i].sets[j]
			if _, ok := changed[id{z.keys[i], s.Type}]; !ok {
				all = append(all, s.RRset)
			}
		}
	}
	after, _ := NewZone(z.name, all)
	after.problems = append(c.problems, after.problems...) // of the sets given that have no place
	return after, findNew(z.problems, after.problems)
}

// findNew returns the problems that Patch returns, given the ones from before and after a change.
func findNew(before, after []Problem) (found []Finding) {
	known := knownProblems(before)
	for i := range after {
		if _, old := known[after[i].id()]; !old || !after[i].Warning {
			found = append(found, Finding{after[i], !old})
		}
	}
	return found
}

// NewProblems returns what is in after and was not in before, and what is in both and is no warning, as Patch does.
// before may be nil.
func NewProblems(before, after *Zone) []Finding {
	var known []Problem
	if before != nil {
		known = before.problems
	}
	return findNew(known, after.problems)
}

// problemID tells a problem from the others of its zone, whatever the letters of the names.
type problemID struct {
	name, target Name
	t            Type
	field        string
	err          error
}

func (p *Problem) id() problemID {
	return problemID{p.Name.Lower(), p.Target.Lower(), p.Type, p.Field, p.Err}
}

func knownProblems(list []Problem) map[problemID]struct{} {
	known := make(map[problemID]struct{}, len(list))
	for i := range list {
		known[list[i].id()] = struct{}{}
	}
	return known
}

// patch is a Patch in progress. The zone of the checker is the new one.
type patch struct {
	checker
	old   *Zone
	edits []nodeEdit // in order
	moved bool       // some name appeared or disappeared
	// again has the nodes of the new zone to look at, and list the same ones.
	again []bool
	list  []int
	steps int // of the aliases gone through
}

// nodeEdit is a name whose sets change.
type nodeEdit struct {
	key  string
	was  int // its index in the old zone, or the one where it would be
	now  int // the same in the new one
	old  []zoneSet
	sets []zoneSet // without what goes along with them
}

// cuts reports whether the sets of a name that is not the one of the zone delegate it.
func cuts(sets []zoneSet) bool { return (&node{sets: sets}).set(TypeNS) != nil }

func hasDNAME(sets []zoneSet) bool { return (&node{sets: sets}).set(TypeDNAME) != nil }

// delegates reports whether the edit makes a delegation, or takes it away.
func (e *nodeEdit) delegates() bool { return e.key != "" && cuts(e.old) != cuts(e.sets) }

// redirects reports whether the edit adds or removes a DNAME record.
func (e *nodeEdit) redirects() bool { return hasDNAME(e.old) != hasDNAME(e.sets) }

// sortEdits finds the names that change. It is false when everything has to be looked at again.
func (p *patch) sortEdits(sets []RRset) bool {
	entries, _ := p.sortSets(sets, true)
	for len(entries) > 0 {
		n := 1
		for n < len(entries) && entries[n].key == entries[0].key {
			n++
		}
		e := nodeEdit{key: entries[0].key}
		at, found := searchKey(p.old.keys, []byte(e.key))
		if e.was = at; found {
			e.key, e.old = p.old.keys[at], p.old.nodes[at].sets
		} else {
			e.key = strings.Clone(e.key) // which was part of a longer string
		}
		kept := e.old
		for _, entry := range entries[:n] {
			s := &sets[entry.index]
			for len(kept) > 0 && kept[0].Type < s.Type {
				e.sets, kept = append(e.sets, zoneSet{RRset: kept[0].RRset}), kept[1:]
			}
			if len(kept) > 0 && kept[0].Type == s.Type {
				kept = kept[1:]
			}
			if len(s.data) > 0 {
				e.sets = append(e.sets, zoneSet{RRset: *s})
			}
		}
		for i := range kept {
			e.sets = append(e.sets, zoneSet{RRset: kept[i].RRset})
		}
		e.sets = slices.Clip(e.sets)
		entries = entries[n:]
		switch had, has := len(e.old) > 0, len(e.sets) > 0; {
		case !had && !has:
			continue
		case had != has:
			p.moved = true
		}
		if e.key == "" && hasSOA(e.old) != hasSOA(e.sets) {
			return false // all the aliases depend on it
		}
		p.edits = append(p.edits, e)
	}
	return true
}

func hasSOA(sets []zoneSet) bool { return (&node{sets: sets}).set(TypeSOA) != nil }

// place puts the nodes of the new zone in their places, with their delegations. What goes along with the sets
// that change, and the problems of all of them, are for check.
func (p *patch) place() {
	z, old := p.z, p.old
	z.keys = old.keys
	size := len(old.nodes)
	for i := range p.edits {
		size += min(len(p.edits[i].sets), 1) - min(len(p.edits[i].old), 1)
	}
	if p.moved {
		z.keys = make([]string, 0, size)
	}
	z.nodes = make([]node, 0, size)
	first := int32(0)
	was, now := int32(none), int32(none)   // the last delegation, in both zones
	dwas, dnow := int32(none), int32(none) // the last DNAME, in both zones
	put := func(i int, n node) {
		n.first = first
		first += int32(len(n.sets) & 0x7fffffff)
		if n.cut != none {
			if int(n.cut) == i {
				was, now = n.cut, int32(len(z.nodes)&0x7fffffff)
			}
			if n.cut == was { // or it is found below
				n.cut = now
			}
		}
		if n.dname != none {
			if int(n.dname) == i {
				dwas, dnow = n.dname, int32(len(z.nodes)&0x7fffffff)
			}
			if n.dname == dwas {
				n.dname = dnow
			}
		}
		z.nodes = append(z.nodes, n)
	}
	next := 0 // in the old zone
	copyTo := func(end int) {
		if p.moved {
			z.keys = append(z.keys, old.keys[next:end]...)
		}
		for ; next < end; next++ {
			put(next, old.nodes[next])
		}
	}
	for i := range p.edits {
		e := &p.edits[i]
		copyTo(e.was)
		e.now = len(z.nodes)
		n := node{cut: none, dname: none}
		if len(e.old) > 0 {
			n = old.nodes[e.was]
			next++
		}
		if len(e.sets) == 0 {
			continue
		}
		if n.sets = e.sets; p.moved {
			z.keys = append(z.keys, e.key)
		}
		n.short = n.shortest()
		put(e.was, n)
	}
	copyTo(len(old.nodes))

	for i := range p.edits {
		e := &p.edits[i]
		switch {
		case e.delegates() || e.redirects():
			z.setCuts(p.under(e.now, e.key))
		case len(e.old) == 0:
			z.setCuts(e.now, e.now+1)
		}
	}
	if z.soa = old.soa; len(p.edits) > 0 && p.edits[0].key == "" {
		z.setSOA()
	} else {
		z.soaSerial, z.hasSOA = old.soaSerial, old.hasSOA
	}
	if p.moved {
		z.setWildcards()
	} else {
		z.apexWild, z.hasWild = old.apexWild, old.hasWild
	}
}

// under returns the nodes of the new zone at a name or below it. They are the ones from at on.
func (p *patch) under(at int, key string) (from, to int) {
	to = at
	for to < len(p.z.keys) && under(p.z.keys[to], key) {
		to++
	}
	return at, to
}

// relink makes the links of the new zone.
func (p *patch) relink() {
	var gone, added []link
	for i := range p.edits {
		e := &p.edits[i]
		list := func(sets []zoneSet) (links []link) {
			p.eachTarget(sets, func(key []byte) { links = append(links, link{string(key), e.key}) })
			slices.SortFunc(links, link.compare)
			return slices.Compact(links)
		}
		before, after := list(e.old), list(e.sets)
		for _, l := range before {
			if _, ok := slices.BinarySearchFunc(after, l, link.compare); !ok {
				gone = append(gone, l)
			}
		}
		for _, l := range after {
			if _, ok := slices.BinarySearchFunc(before, l, link.compare); !ok {
				added = append(added, l)
			}
		}
	}
	rest := p.old.links
	if p.z.links = rest; len(gone)+len(added) == 0 {
		return
	}
	slices.SortFunc(gone, link.compare)
	slices.SortFunc(added, link.compare)
	if len(rest)+len(added) == len(gone) {
		p.z.links = nil
		return
	}
	links := make([]link, 0, len(rest)+len(added)-len(gone))
	for len(gone)+len(added) > 0 {
		leaves := len(added) == 0 || len(gone) > 0 && gone[0].compare(added[0]) < 0
		var l link
		if leaves {
			l, gone = gone[0], gone[1:]
		} else {
			l, added = added[0], added[1:]
		}
		at, _ := slices.BinarySearchFunc(rest, l, link.compare)
		links, rest = append(links, rest[:at]...), rest[at:]
		if leaves {
			rest = rest[1:]
		} else {
			links = append(links, l)
		}
	}
	links = append(links, rest...)
	p.z.links = links
}

// look takes note of a node of the new zone to be looked at again. It is false if it already was.
func (p *patch) look(i int) bool {
	if p.again[i] {
		return false
	}
	p.again[i] = true
	p.list = append(p.list, i)
	return true
}

// spread finds the nodes to look at again.
func (p *patch) spread() {
	p.again = make([]bool, len(p.z.nodes))
	for i := range p.edits {
		e := &p.edits[i]
		if len(e.sets) > 0 {
			p.look(e.now)
		}
		if e.delegates() || e.redirects() {
			for i, to := p.under(e.now, e.key); i < to; i++ {
				p.look(i)
			}
			p.lookAt(e.key, true, false)
		}
		switch had, has := len(e.old) > 0, len(e.sets) > 0; {
		case !had:
			p.lookAt(p.appeared(p.old, e.was, e.key), true, false)
		case !has:
			p.lookAt(p.appeared(p.z, e.now, e.key), true, false)
		case answersChanged(e.old, e.sets):
			p.lookAt(e.key, false, false)
		}
	}
	// From the aliases that may lead to another place now to the ones that lead to them.
	for from := 0; from < len(p.list); {
		level := p.list[from:]
		from = len(p.list)
		if p.steps++; p.steps == MaxAliases {
			break
		}
		for _, i := range level {
			if p.z.nodes[i].set(TypeCNAME) != nil {
				p.lookAt(p.z.keys[i], false, true)
			}
		}
	}
}

// appeared returns the highest name that exists only because of the name key, which is not in z, where it would be
// at the index i: it, or a name above it without records.
func (p *patch) appeared(z *Zone, i int, key string) string {
	known := 0
	if i > 0 {
		known = commonKey(key, z.keys[i-1])
	}
	if i < len(z.keys) {
		known = max(known, commonKey(key, z.keys[i]))
	}
	if known == len(key) {
		return key
	}
	return key[:known+strings.IndexByte(key[known:], 0)+1]
}

// answersChanged reports whether the records that others may lead to are not the same.
func answersChanged(old, sets []zoneSet) bool {
	a, b := node{sets: old}, node{sets: sets}
	for _, t := range []Type{TypeA, TypeCNAME, TypeAAAA, TypeSVCB, TypeHTTPS} {
		switch x, y := a.set(t), b.set(t); {
		case x == nil && y == nil:
		case x == nil || y == nil || !x.Equal(&y.RRset):
			return true
		}
	}
	return false
}

// lookAt looks again at the names that lead to a name or, with below, also to any below it. When it is a
// wildcard, they are all the ones that lead to names that it may cover. With aliases, only these count.
func (p *patch) lookAt(key string, below, aliases bool) {
	if strings.HasSuffix(key, "*\x00") && (len(key) == 2 || key[len(key)-3] == 0) {
		key, below = key[:len(key)-2], true
	}
	links := p.z.links
	at, _ := slices.BinarySearchFunc(links, link{target: key}, link.compare)
	for ; at < len(links) && under(links[at].target, key) && (below || links[at].target == key); at++ {
		i, _ := searchKey(p.z.keys, []byte(links[at].source))
		if !aliases || p.z.nodes[i].set(TypeCNAME) != nil {
			p.look(i)
		}
	}
}

// check looks at the nodes that need it, and puts the problems together.
func (p *patch) check() (found []Finding) {
	z, old := p.z, p.old
	p.checkApex()
	apex := len(p.problems)
	slices.Sort(p.list)
	type span struct{ node, from, to int } // of problems, with how many the node had
	spans := make([]span, 0, len(p.list))
	counted := make([]int32, 0, len(p.list))
	for _, i := range p.list {
		n := &z.nodes[i]
		counted = append(counted, n.problems)
		sets := make([]zoneSet, len(n.sets))
		for j := range sets {
			sets[j].RRset = n.sets[j].RRset
		}
		n.sets = sets
		from := len(p.problems)
		p.checkNode(i)
		spans = append(spans, span{i, from, len(p.problems)})
	}
	if len(old.problems)+len(p.problems) == 0 {
		return nil
	}

	// What was known of the nodes that were looked at again, and what is now.
	total := 0
	for i := range old.nodes {
		total += int(old.nodes[i].problems)
	}
	rest := old.problems[len(old.problems)-total:] // of the nodes that were not gone through yet
	before := slices.Clone(old.problems[:len(old.problems)-total])
	fresh := p.problems
	all := make([]Problem, 0, len(old.problems)+len(fresh))
	type seen struct{ from, to int }
	var again []seen // parts of all that were found again
	all = append(all, fresh[:apex]...)
	again = append(again, seen{0, apex})
	drop := func(n int32) {
		before, rest = append(before, rest[:n]...), rest[n:]
	}
	edit, at := 0, 0
	for i := range z.nodes {
		for edit < len(p.edits) && p.edits[edit].now == i && len(p.edits[edit].sets) == 0 {
			drop(old.nodes[p.edits[edit].was].problems)
			edit++
		}
		if edit < len(p.edits) && p.edits[edit].now == i {
			edit++
		}
		if at < len(spans) && spans[at].node == i {
			drop(counted[at])
			from := len(all)
			all = append(all, fresh[spans[at].from:spans[at].to]...)
			again = append(again, seen{from, len(all)})
			at++
			continue
		}
		n := z.nodes[i].problems
		all, rest = append(all, rest[:n]...), rest[n:]
	}
	before = append(before, rest...) // of the last nodes, which are gone
	if z.problems = all; len(all) == 0 {
		z.problems = nil
		return nil
	}
	known := knownProblems(before)
	for i := range all {
		for len(again) > 0 && i >= again[0].to {
			again = again[1:]
		}
		isNew := false
		if len(again) > 0 && i >= again[0].from {
			_, old := known[all[i].id()]
			isNew = !old
		}
		if isNew || !all[i].Warning {
			found = append(found, Finding{all[i], isNew})
		}
	}
	return found
}

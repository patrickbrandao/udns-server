package dns

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// patcher makes a zone, its changes and its questions from bytes.
type patcher struct {
	data []byte
	// chain is for a zone of a dozen names, most of them an alias of the next one.
	chain bool
}

// link returns the name number i of a chain.
func (*patcher) link(zone Name, i int) Name { return Name{"\x01" + string(rune('a'+i%12)) + zone.wire} }

func (p *patcher) next() (b int) {
	if len(p.data) > 0 {
		b, p.data = int(p.data[0]), p.data[1:]
	}
	return b
}

// name returns a name of up to four labels, of few, so that many of them are above one another, are wildcards or
// have nothing but names below them.
func (p *patcher) name(zone Name) Name {
	if p.chain {
		return p.link(zone, p.next())
	}
	n, b := zone, p.next()
	for range []int{0, 1, 1, 2, 2, 2, 3, 4}[b&7] {
		label := []string{"\x01a", "\x01*", "\x01b", "\x01C", "\x02a\x00", "\x01\x01", "\x01b", "\x01*"}[p.next()&7]
		n = Name{label + n.wire}
	}
	return n
}

// target returns the name that a record leads to, sometimes out of the zone.
func (p *patcher) target(zone Name) Name {
	if p.next()%16 == 0 {
		return Name{"\x01a\x03net"}
	}
	return p.name(zone)
}

var patchTypes = []Type{TypeA, TypeA, TypeCNAME, TypeCNAME, TypeCNAME, TypeNS, TypeMX, TypeAAAA, TypeHTTPS, TypeSVCB, TypeSVCB, TypeHTTPS, TypeSRV, TypeDS, TypeTXT, TypeNSEC, TypeDNAME}

// set returns a set to change: nearly one of each three times, with nothing.
func (p *patcher) set(t testing.TB, zone Name) RRset {
	name, typ := p.name(zone), patchTypes[p.next()%len(patchTypes)]
	b := p.next()
	if p.chain && b%8 > 0 {
		next := p.link(zone, int(name.wire[1]-'a')+1)
		s, err := NewRRset(name, TypeCNAME, 1, [][]byte{next.AppendWire(nil)})
		must(t, err)
		return s
	}
	if name.Equal(zone) {
		// What every zone has, with other values. From time to time, it goes away.
		switch b % 5 {
		case 0:
			typ = TypeNS
		case 1, 2:
			typ = TypeSOA
		}
		if (typ == TypeSOA || typ == TypeNS) && b < 240 {
			return p.full(t, zone, name, typ)
		}
	}
	if b%3 == 0 {
		return RRset{Name: name, Type: typ}
	}
	return p.full(t, zone, name, typ)
}

func (p *patcher) full(t testing.TB, zone, name Name, typ Type) RRset {
	var data [][]byte
	wire := func(prefix string) {
		d := p.target(zone).AppendWire([]byte(prefix))
		if !slices.ContainsFunc(data, func(o []byte) bool { return strings.EqualFold(string(o), string(d)) }) {
			data = append(data, d)
		}
	}
	for range 1 + p.next()%3 {
		b := string([]byte{byte(p.next() & 3)})
		switch typ {
		case TypeA:
			data = [][]byte{[]byte("\xc0\x00\x02" + b)}
		case TypeAAAA:
			data = [][]byte{[]byte(strings.Repeat("\x20", 15) + b)}
		case TypeTXT:
			data = [][]byte{[]byte("\x01" + b)}
		case TypeDS:
			data = [][]byte{[]byte("\x00\x01\x0d\x02" + strings.Repeat(b, 32))}
		case TypeSOA:
			data = [][]byte{[]byte("\x00\x00\x00\x00\x00" + b + strings.Repeat("\x00", 15) + b)}
		case TypeNSEC:
			data = [][]byte{append(p.target(zone).AppendWire(nil), 0, 1, 0x40)}
		case TypeCNAME, TypeDNAME:
			data = nil
			wire("")
		case TypeNS:
			wire("")
		case TypeMX:
			wire("\x00" + b)
		case TypeSRV:
			wire("\x00\x00\x00\x00\x00" + b)
		case TypeSVCB, TypeHTTPS:
			if b == "\x00" || b == "\x01" {
				wire("\x00\x01")
			} else if len(data) == 0 {
				data = append(data, []byte("\x00"+string([]byte{b[0] & 1})+"\x00")) // the name of the record
			}
		}
	}
	s, err := NewRRset(name, typ, uint32(p.next()&3)*100, data)
	must(t, err)
	return s
}

// same compares all that two things have. The errors in the problems of a zone are always the ones of this package, and
// not others with the same text.
func same(a, b any) bool { return reflect.DeepEqual(a, b) }

// checkSame compares a zone that was made from the one before it with the same one made from its sets: all that
// it has, and all the problems.
func checkSame(t testing.TB, got, want *Zone) {
	t.Helper()
	if !slices.Equal(got.keys, want.keys) {
		t.Fatalf("names %q, want %q", got.keys, want.keys)
	}
	for i := range want.nodes {
		if !reflect.DeepEqual(got.nodes[i], want.nodes[i]) {
			t.Fatalf("%s:\n got %+v\nwant %+v", want.nodes[i].sets[0].Name, got.nodes[i], want.nodes[i])
		}
	}
	if !slices.Equal(got.links, want.links) {
		t.Fatalf("links %q, want %q", got.links, want.links)
	}
	if !slices.Equal(got.problems, want.problems) {
		t.Fatalf("problems:\n got %v\nwant %v", problemTexts(got), problemTexts(want))
	}
	if !same(got, want) { // what is not above
		t.Fatalf("the zone is not the same:\n got %+v\nwant %+v", got, want)
	}
}

func problemTexts(z *Zone) (list []string) {
	for _, p := range z.Problems() {
		list = append(list, p.Error())
	}
	return list
}

type setID struct {
	name Name
	t    Type
}

// kinds counts what the changes did, to know that a test had some of each.
type kinds map[string]int

func (k kinds) count(before, after *Zone) {
	// gone has the names of one zone that are not in the other.
	gone := func(what string, z, other *Zone) {
		for i, key := range z.keys {
			if at, found := searchKey(other.keys, []byte(key)); !found {
				k["a name "+what]++
				if (&patch{}).appeared(other, at, key) != key {
					k["an empty name above another "+what]++
				}
				if strings.HasSuffix(key, "\x00*\x00") || key == "*\x00" {
					k["a wildcard "+what]++
				}
			} else if len(z.nodes[i].sets) > len(other.nodes[at].sets) {
				k["some of the sets of a name "+what]++
			}
			if n := &z.nodes[i]; int(n.cut) == i {
				if o := other.find([]byte(key)); o.node == none || int(other.nodes[o.node].cut) != o.node {
					k["a delegation "+what]++
				}
			}
			if z.nodes[i].set(TypeDNAME) != nil {
				if o := other.find([]byte(key)); o.node == none || other.nodes[o.node].set(TypeDNAME) == nil {
					k["a DNAME "+what]++
				}
			}
		}
	}
	gone("goes away", before, after)
	gone("appears", after, before)
}

// checkPatch changes a zone some times, and compares each one with the same one made from nothing.
func checkPatch(t testing.TB, data []byte, done kinds) {
	p := &patcher{data: data}
	zone := []Name{mustName(t, "Example"), {}}[p.next()%8/7]
	p.chain = p.next()%8 == 0
	sets := map[setID]RRset{}
	put := func(s RRset) {
		id := setID{s.Name.Lower(), s.Type}
		delete(sets, id)
		if len(s.data) > 0 && CheckPlace(zone, s.Name, s.Type) == nil {
			sets[id] = s
		}
	}
	for _, s := range setsOf(t, zone, apex) {
		put(s)
	}
	for range p.next() % 32 {
		put(p.set(t, zone))
	}
	made := func() *Zone {
		z, _ := NewZone(zone, slices.Collect(maps.Values(sets)))
		return z
	}
	z := made()
	for step := 0; len(p.data) > 0 && step < 40; step++ {
		var changes []RRset
		seen := map[setID]bool{}
		for range 1 + p.next()%[]int{1, 1, 2, 6}[step%4] {
			s := p.set(t, zone)
			if b := p.next(); b%2 == 0 { // one that is there goes away
				ids := slices.Collect(maps.Keys(sets))
				ids = slices.DeleteFunc(ids, func(id setID) bool { return id.name.Equal(zone) })
				slices.SortFunc(ids, func(a, b setID) int { return cmp.Or(a.name.Compare(b.name), cmp.Compare(a.t, b.t)) })
				if len(ids) > 0 {
					id := ids[b/2%len(ids)]
					s = RRset{Name: id.name, Type: id.t}
				}
			}
			if id := (setID{s.Name.Lower(), s.Type}); !seen[id] {
				seen[id] = true
				changes = append(changes, s)
			}
		}
		old := made()
		var misplaced []error
		for _, s := range changes {
			if err := CheckPlace(zone, s.Name, s.Type); err != nil && len(s.data) > 0 {
				misplaced = append(misplaced, err)
			}
			put(s)
		}
		want := made()
		for i := range misplaced { // they are not in the sets
			problem := z.misplaced(changes, misplaced, i)
			want.problems = slices.Insert(want.problems, i, problem)
		}
		after, found, ok := z.patch(changes)
		if hadSOA, hasSOA := old.soa.Type != 0, want.soa.Type != 0; ok != (hadSOA == hasSOA) {
			t.Fatalf("patched %v, with a SOA before %v and after %v", ok, hadSOA, hasSOA)
		}
		again, foundAgain := z.remake(changes)
		if !ok {
			after, found = again, foundAgain
		}
		checkSame(t, after, want)
		checkSame(t, again, want)
		done.count(old, want)
		checkFindings(t, old.problems, want.problems, found)
		checkFindings(t, old.problems, want.problems, foundAgain)
		// Who answers from the zone of before sees nothing of this.
		z.problems = slices.DeleteFunc(slices.Clone(z.problems), isMisplaced)
		checkSame(t, z, old)
		for range 4 {
			name := p.name(zone)
			for _, typ := range []Type{TypeA, TypeCNAME, TypeMX, TypeNS, TypeDS, TypeSVCB, TypeHTTPS, TypeANY} {
				compareAnswers(t, after, want, name, typ)
			}
		}
		z = after
		z.problems = slices.DeleteFunc(slices.Clone(z.problems), isMisplaced)
		if len(z.problems) == 0 {
			z.problems = nil
		}
	}
}

// misplaced returns the problem of the change number i among the ones that have no place in the zone.
func (z *Zone) misplaced(changes []RRset, errs []error, i int) Problem {
	n := 0
	for _, s := range changes {
		if CheckPlace(z.name, s.Name, s.Type) == nil || len(s.data) == 0 {
			continue
		}
		if n == i {
			return Problem{Name: s.Name, Type: s.Type, Err: errs[i]}
		}
		n++
	}
	panic("there are not so many")
}

func isMisplaced(p Problem) bool {
	return errors.Is(p.Err, ErrOutOfZone) || errors.Is(p.Err, ErrSOAPlace) || errors.Is(p.Err, ErrApexCNAME)
}

// checkFindings compares what Patch says of the problems with what all of them, before and after, say.
func checkFindings(t testing.TB, before, after []Problem, found []Finding) {
	t.Helper()
	var want []Finding
	for _, p := range after {
		isNew := !slices.ContainsFunc(before, func(o Problem) bool {
			return o.Name.Equal(p.Name) && o.Type == p.Type && o.Field == p.Field && o.Target.Equal(p.Target) && errors.Is(p.Err, o.Err)
		})
		if isNew || !p.Warning {
			want = append(want, Finding{p, isNew})
		}
	}
	if !slices.Equal(found, want) {
		t.Fatalf("found:\n got %v\nwant %v", found, want)
	}
}

// compareAnswers compares the answers of two zones, with the additional records and where their signatures are.
func compareAnswers(t testing.TB, a, b *Zone, name Name, typ Type) {
	t.Helper()
	text := func(z *Zone) string {
		r := z.Lookup(name, typ)
		var m Builder
		m.Reset(make([]byte, 4096), Header{})
		where := positions{}
		err := r.AddAdditional(&m, true, &where)
		msg, _ := m.Finish()
		return fmt.Sprintf("%s %v %d %s %x %v %v", show(&r), r.Encloser, r.Position, r.Set.Name, msg, err, where)
	}
	if got, want := text(a), text(b); got != want {
		t.Fatalf("%s %s:\n got %s\nwant %s", name, typ, got, want)
	}
}

// positions is a Signatures without any, which takes note of what it is asked for.
type positions []int

func (p *positions) NumSignatures(position int) int {
	*p = append(*p, position)
	return 0
}
func (*positions) AppendSignature(dst []byte, _, _ int) []byte { return dst }

func TestPatch(t *testing.T) {
	rnd, done := random(1), kinds{}
	for range 1000 { // FuzzPatch tries many more
		data := make([]byte, 100+rnd.IntN(900))
		for i := range data {
			data[i] = byte(rnd.Uint32N(256) & 0xff)
		}
		checkPatch(t, data, done)
	}
	for _, what := range []string{
		"a name", "an empty name above another", "a wildcard", "some of the sets of a name", "a delegation", "a DNAME",
	} {
		for _, how := range []string{" goes away", " appears"} {
			if done[what+how] < 100 {
				t.Errorf("%s%s only %d times", what, how, done[what+how])
			}
		}
	}
}

// FuzzPatch looks for a change of a zone that comes out wrong.
func FuzzPatch(f *testing.F) {
	f.Add([]byte{0, 9, 2, 0, 1, 1, 7, 9, 4, 1, 2, 3, 4, 5, 0, 1, 2, 0, 5, 3, 1, 1, 1, 1, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 2000 {
			checkPatch(t, data, kinds{})
		}
	})
}

// TestPatchReaders answers from each zone while the next ones are made from it: an answer never has a part of another
// zone. With -race, it also finds what is written where somebody may be reading.
func TestPatchReaders(t *testing.T) {
	name, sets := largeSets(t, 2000)
	z, _ := NewZone(name, append(sets, setsOf(t, name, "both MX 10 one\nboth MX 20 two\none A 192.0.2.0\ntwo A 192.0.2.0")...))
	var served atomic.Pointer[Zone]
	served.Store(z)
	both, stop := mustName(t, "both."+name.String()), make(chan struct{})
	var readers sync.WaitGroup
	for range 3 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				r := served.Load().Lookup(both, TypeMX)
				if more := r.extra; len(more) != 2 || !bytes.Equal(more[0].set.data[0], more[1].set.data[0]) {
					t.Errorf("the addresses are of two zones: %v", more)
					return
				}
			}
		})
	}
	for i := range 300 {
		lines := fmt.Sprintf("one A 192.0.2.%d\ntwo A 192.0.2.%[1]d\n", i%250)
		if i%3 == 0 {
			lines += fmt.Sprintf("a.new%d TXT a\nhost%d NS ns.example.net.\n", i, i)
		}
		next, _ := served.Load().Patch(setsOf(t, name, lines))
		served.Store(next)
	}
	close(stop)
	readers.Wait()
}

// TestPatchWork says how many names of a large zone each edit looks at again.
func TestPatchWork(t *testing.T) {
	name, sets := largeSets(t, 20000)
	sets = append(sets, setsOf(t, name, "a.one A 192.0.2.1\nto1 MX 10 x.one\nz.two A 192.0.2.1\nto2 MX 10 x.two\nto3 MX 10 x.c.host1000")...)
	z, _ := NewZone(name, sets)
	for _, tt := range []struct {
		what, lines, gone string
		most              int
	}{
		{"the serial", "@ SOA ns1.example.net. admin.example.net. 2 7200 600 3600000 60", "", 1},
		{"an address", "host1000 A 192.0.2.1", "", 2},             // and the set that leads to it
		{"a new name", "new A 192.0.2.1\nnew MX 10 host1", "", 1}, // which nothing leads to
		{"a name that goes away", "", "host1000", 1},
		{"a new name below others", "a.b.new.host1 TXT a", "", 1},
		{"a new name, after another one below the same", "b.one A 192.0.2.1", "", 1},
		{"a new name, before another one below the same", "b.two A 192.0.2.1", "", 1},
		{"a label that only ends as a wildcard", "c*.host1000 A 192.0.2.1", "", 1},
		{"a delegation", "host1000 NS ns.example.net.", "", 4}, // with what is below it
		{"a set that is not there", "", "nothing", 0},
	} {
		var changes []RRset
		if tt.lines != "" {
			changes = setsOf(t, name, tt.lines)
		}
		if tt.gone != "" {
			for _, typ := range []Type{TypeA, TypeMX} {
				changes = append(changes, RRset{Name: mustName(t, tt.gone+"."+name.String()), Type: typ})
			}
		}
		p := patch{old: z, checker: checker{z: &Zone{name: name}, few: true}}
		if !p.sortEdits(changes) {
			t.Fatalf("%s: all the zone", tt.what)
		}
		p.place()
		p.relink()
		p.spread()
		if len(p.list) > tt.most {
			t.Errorf("%s: looks at %d names, want %d at most", tt.what, len(p.list), tt.most)
		}
		// What did not change is there only once.
		p.check()
		was, _ := searchKey(z.keys, []byte("host5000\x00"))
		now, found := searchKey(p.z.keys, []byte("host5000\x00"))
		if !found || &p.z.nodes[now].sets[0] != &z.nodes[was].sets[0] {
			t.Errorf("%s: the records of other names are not the same ones", tt.what)
		}
	}
}

func BenchmarkPatch(b *testing.B) {
	name, sets := largeSets(b, 50000)
	z, _ := NewZone(name, sets)
	for what, lines := range map[string]string{
		"address": "host1000 A 192.0.2.%d", "new name": "new A 192.0.2.%d", "mail server": "host1000 MX 10 x%d",
	} {
		b.Run(what, func(b *testing.B) {
			b.ReportAllocs()
			start := cpuTime(b)
			for i := 0; b.Loop(); i++ {
				z.Patch(setsOf(b, name, fmt.Sprintf("@ SOA a. b. %d 2 3 4 5\n"+lines, i, i%250)))
			}
			b.ReportMetric(float64(cpuTime(b)-start)/float64(b.N)/1e6, "cpu-ms/op")
		})
	}
}

// TestReplace puts zones in the place of others, with the same answers as when all of them are put in order.
func TestReplace(t *testing.T) {
	named := func(serial int) (zones []*Zone) {
		for _, name := range []string{"example", "b.example", "net", "a.b.example"} {
			z, _ := zoneOf(t, name, fmt.Sprintf("@ SOA a. b. %d 2 3 4 5\n@ NS ns.example.org.", serial))
			zones = append(zones, z)
		}
		return zones
	}
	before, after := named(1), named(2)
	all := NewZones(before)
	got := all.Replace(after[3], after[0])
	if !same(got, NewZones([]*Zone{after[0], before[1], before[2], after[3]})) {
		t.Error("the zones are not the ones of NewZones")
	}
	if !same(all, NewZones(before)) {
		t.Error("the ones from before changed")
	}
	other, _ := zoneOf(t, "c.example", apex)
	if all.Replace(after[0], other) != nil {
		t.Error("a zone took the place of none")
	}
}

// TestPatchDelegationWithCNAME checks that Patch and NewZone produce identical zones, problems,
// and lookup results when a delegation also has a conflicting CNAME, with and without DS.
func TestPatchDelegationWithCNAME(t *testing.T) {
	const dsLine = "sub DS 1 13 2 0000000000000000000000000000000000000000000000000000000000000000\n"
	const base = apex + "www A 192.0.2.1\nalias CNAME sub\nns.sub A 192.0.2.2\n"
	origin := mustName(t, "example")
	sub := mustName(t, "sub.example")
	below := mustName(t, "a.sub.example")
	alias := mustName(t, "alias.example")

	steps := []struct {
		what   string
		extra  string
		wantDS string
	}{
		{"delegation with CNAME, no DS", "sub NS ns.sub\nsub CNAME www\n", "NoData example. SOA"},
		{"delegation with CNAME and DS", "sub NS ns.sub\nsub CNAME www\n" + dsLine, "Found sub.example. DS"},
		{"DS removed", "sub NS ns.sub\nsub CNAME www\n", "NoData example. SOA"},
		{"NS removed, CNAME authoritative", "sub CNAME www\n", "Alias sub.example. CNAME"},
		{"NS and DS restored with CNAME", "sub NS ns.sub\nsub CNAME www\n" + dsLine, "Found sub.example. DS"},
		{"CNAME removed, clean signed delegation", "sub NS ns.sub\n" + dsLine, "Found sub.example. DS"},
	}

	z, _ := NewZone(origin, setsOf(t, origin, base))
	for _, step := range steps {
		want, _ := NewZone(origin, setsOf(t, origin, base+step.extra))
		type id struct {
			name Name
			typ  Type
		}
		prev := make(map[id]RRset, z.NumSets())
		for i := range z.NumSets() {
			s := z.Set(i)
			prev[id{s.Name.Lower(), s.Type}] = s
		}
		var changes []RRset
		for i := range want.NumSets() {
			s := want.Set(i)
			k := id{s.Name.Lower(), s.Type}
			if old, ok := prev[k]; !ok || !old.Equal(&s) {
				changes = append(changes, s)
			}
			delete(prev, k)
		}
		for _, removed := range prev {
			changes = append(changes, RRset{Name: removed.Name, Type: removed.Type})
		}

		after, found, ok := z.patch(changes)
		if !ok {
			t.Fatalf("%s: expected incremental patch", step.what)
		}
		remade, foundRemade := z.remake(changes)
		checkSame(t, after, want)
		checkSame(t, remade, want)
		checkFindings(t, z.problems, want.problems, found)
		checkFindings(t, z.problems, want.problems, foundRemade)

		if r := after.Lookup(sub, TypeDS); show(&r) != step.wantDS {
			t.Errorf("%s: Lookup(sub, DS) = %s, want %s", step.what, show(&r), step.wantDS)
		}
		for _, q := range []Name{sub, below, alias} {
			for _, typ := range []Type{TypeDS, TypeA, TypeCNAME, TypeANY, TypeNS} {
				compareAnswers(t, after, want, q, typ)
			}
		}
		z = after
	}
}

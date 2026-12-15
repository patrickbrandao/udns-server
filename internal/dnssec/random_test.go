package dnssec

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"iter"
	"slices"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
)

// choices makes a zone, its changes and the questions from bytes.
type choices struct{ data []byte }

func (c *choices) next() (b int) {
	if len(c.data) > 0 {
		b, c.data = int(c.data[0]), c.data[1:]
	}
	return b
}

func (c *choices) more() bool { return len(c.data) > 0 }

// name returns a name of up to four labels, of few, so that many of them are above one another.
func (c *choices) name(t testing.TB, zone dns.Name) dns.Name {
	t.Helper()
	b := c.next()
	n := zone
	for range b % 5 {
		var err error
		n, err = n.Child([]string{"a", "*", "\x00", "\x01", "B", "a\x00", "\xff", "zz"}[c.next()%8])
		must(t, err)
	}
	return n
}

// set returns a set that is not of the zone itself.
func (c *choices) set(t testing.TB, zone dns.Name) dns.RRset {
	t.Helper()
	n := c.name(t, zone)
	if n.Equal(zone) {
		n, _ = n.Child("www")
	}
	i := c.next() % 7
	typ := []dns.Type{dns.TypeA, dns.TypeNS, dns.TypeCNAME, dns.TypeDS, dns.TypeMX, 1000, 65280}[i]
	if typ == dns.TypeNS && n.IsWildcard() { // see TestWildcardDelegation
		typ, i = dns.TypeA, 0
	}
	text := []string{"192.0.2.%d", "ns%d", "B.A", "%d 13 2 d4b7d520e7bb5f0f67674a0cceb1e3e0614b93c4f9e99b8383f6a1e4469da50a", "%d Mail", `\# 1 %02x`, `\# 1 %02x`}[i]
	if typ != dns.TypeCNAME {
		text = fmt.Sprintf(text, 10+c.next()%80)
	}
	s, err := dns.ParseRRset(n, typ, uint32(c.next()&0xff), []string{text}, zone)
	must(t, err)
	return s
}

// other returns the position of a set that is not of the zone itself, if there is one.
func (c *choices) other(top, sets []dns.RRset) (int, bool) {
	b, n := c.next(), len(sets)-len(top)
	if n == 0 {
		return 0, false
	}
	return len(top) + b%n, true
}

// patched returns the zone that Patch makes from the one before, to be the same as zone.
func patched(t testing.TB, before, zone *dns.Zone) *dns.Zone {
	t.Helper()
	type id struct {
		name dns.Name
		typ  dns.Type
	}
	previous := make(map[id]dns.RRset, before.NumSets())
	for set := range allSets(before) {
		previous[id{set.Name.Lower(), set.Type}] = set
	}
	var changes []dns.RRset
	for set := range allSets(zone) {
		k := id{set.Name.Lower(), set.Type}
		was, ok := previous[k]
		if !ok || !was.Equal(&set) {
			changes = append(changes, set)
		}
		delete(previous, k)
	}
	for _, removed := range previous {
		changes = append(changes, dns.RRset{Name: removed.Name, Type: removed.Type})
	}
	out, _ := before.Patch(changes)
	if got, want := slices.Collect(allSets(out)), slices.Collect(allSets(zone)); !slices.EqualFunc(got, want, func(a, b dns.RRset) bool { return a.Type == b.Type && a.Equal(&b) }) {
		t.Fatalf("the zone has %d sets after Patch, want %d, or they are not the same", len(got), len(want))
	}
	return out
}

func allSets(z *dns.Zone) iter.Seq[dns.RRset] {
	return func(yield func(dns.RRset) bool) {
		for i := range z.NumSets() {
			if !yield(z.Set(i)) {
				return
			}
		}
	}
}

// checkRandom makes a zone, changes it some times, and checks all that is signed and some answers.
func checkRandom(t testing.TB, data []byte) {
	c := &choices{data}
	name := mustName(t, "Example")
	config := Config{Denial: Denial(c.next() & 1), Keys: []*PrivateKey{testKey(t, 1)}}
	top := setsOf(t, name, "@ SOA ns1 admin 1 7200 600 3600000 60\n@ NS ns1\n")
	sets := slices.Clone(top)
	for range c.next() % 24 {
		sets = append(sets, c.set(t, name))
	}
	var old, weak *Zone
	for round := 0; round == 0 || c.more() && round < 6; round++ {
		rebuilt := newZone(t, name, sets, config)
		zone := rebuilt
		if old != nil { // as the server makes it
			zone = patched(t, old.zone, zone)
		}
		z, made := signAll(t, zone, config, old, testNow)
		checkZone(t, z, testNow)
		fresh := z
		// What is kept is all that did not change, and is as good as new.
		if old != nil {
			fresh, _ = signAll(t, rebuilt, config, nil, testNow)
			checkPatch(t, zone, old, hashName)
			want := 0
			before := map[string]bool{}
			for _, l := range signedTexts(t, old) {
				before[l] = true
			}
			for _, l := range signedTexts(t, z) {
				if !before[l] {
					want++
				}
			}
			if made != want*len(config.Keys) {
				t.Fatalf("%d signatures were made, for %d changes", made, want)
			}
		}
		for range 4 {
			q := c.name(t, name)
			typ := []dns.Type{dns.TypeA, dns.TypeNS, dns.TypeCNAME, dns.TypeDS, dns.TypeTXT, 65280, dns.TypeDNSKEY}[c.next()%7]
			kind := checkAnswer(t, z, q, typ)
			if fresh != z {
				compareSignedAnswer(t, z, fresh, q, typ)
			}
			if r := zone.Lookup(q, typ); r.Kind != dns.Alias {
				want := map[dns.Kind][]validate.Kind{
					dns.Found: {validate.Positive}, dns.NoData: {validate.NoData}, dns.NoName: {validate.NoName},
					dns.Referral: {validate.SignedDelegation, validate.UnsignedDelegation},
				}[r.Kind]
				if !slices.Contains(want, kind) {
					t.Fatalf("%s %s is %q, want %q", q, typ, kind, want)
				}
			}
		}
		old = z
		// The same with a hash that gives many names the same one.
		if config.Denial == NSEC3 {
			if weak != nil {
				checkPatch(t, zone, weak, weakHash)
			}
			weak = &Zone{zone: zone, name: name.Lower(), layout: newLayout(zone, NSEC3, weakHash, nil)}
		}
		switch c.next() % 4 {
		case 0:
			sets = append(sets, c.set(t, name))
		case 1:
			if i, ok := c.other(top, sets); ok {
				sets = slices.Delete(slices.Clone(sets), i, i+1)
			}
		case 2:
			if i, ok := c.other(top, sets); ok {
				sets = slices.Clone(sets)
				sets[i] = c.set(t, name)
			}
		case 3: // the serial, as every edit does
			sets = slices.Clone(sets)
			sets[0] = setsOf(t, name, fmt.Sprintf("@ SOA ns1 admin %d 7200 600 3600000 60", 2+c.next()))[0]
		}
	}
}

// TestEmptyNames takes away, and puts back, the name that the record of an empty name above it comes with: another
// name below the same one is then the one to have it.
func TestEmptyNames(t *testing.T) {
	name := mustName(t, "example")
	for _, d := range denials() {
		config := Config{d, []*PrivateKey{testKey(t, 1)}}
		both := setsOf(t, name, soaLine+"a.b A 192.0.2.1\nx.b A 192.0.2.1\nc.d.e A 192.0.2.1\nx.e A 192.0.2.1\n")
		fewer := setsOf(t, name, soaLine+"x.b A 192.0.2.1\nx.e A 192.0.2.1\n")
		var old *Zone
		for step, sets := range [][]dns.RRset{both, fewer, both} {
			zone := newZone(t, name, sets, config)
			if old != nil {
				checkPatch(t, zone, old, hashName)
				zone = patched(t, old.zone, zone)
			}
			z, _ := signAll(t, zone, config, old, testNow)
			checkZone(t, z, testNow)
			for _, q := range []string{"b", "e", "n.b", "n.e", "a.b", "d.e", "c.d.e"} {
				want := validate.NoData
				if q[0] == 'n' || step == 1 && len(q) > 1 {
					want = validate.NoName
				}
				if kind := checkAnswer(t, z, mustName(t, q+".example"), dns.TypeTXT); kind != want {
					t.Errorf("%s, step %d: %s is %q, want %q", d, step, q, kind, want)
				}
			}
			old = z
		}
	}
}

// TestLayoutChanges changes what a name is, and not how many sets it has.
func TestLayoutChanges(t *testing.T) {
	name := mustName(t, "example")
	for _, d := range denials() {
		config := Config{d, []*PrivateKey{testKey(t, 1)}}
		for _, c := range []struct{ what, one, other string }{
			{"the type of a set", "a A 192.0.2.1\n", "a MX 10 b\n"},
			{"a delegation above", "x.a A 192.0.2.1\na TXT a\n", "x.a A 192.0.2.1\na NS x.a\n"},
			{"a DNAME above", "x.a A 192.0.2.1\na TXT a\n", "x.a A 192.0.2.1\na DNAME \\# 3 016200\n"},
			{"a delegation far above", "x.y.a A 192.0.2.1\n", "x.y.a A 192.0.2.1\na NS x.y.a\n"},
		} {
			for _, texts := range [][2]string{{c.one, c.other}, {c.other, c.one}} {
				old, _ := signAll(t, newZone(t, name, setsOf(t, name, soaLine+texts[0]), config), config, nil, testNow)
				zone := newZone(t, name, setsOf(t, name, soaLine+texts[1]), config)
				checkPatch(t, zone, old, hashName)
				z, _ := signAll(t, patched(t, old.zone, zone), config, old, testNow)
				checkZone(t, z, testNow)
			}
		}
	}
}

// weakHash has only 32 values.
func weakHash(n dns.Name) (h hash) {
	h[0] = hashName(n)[0] & 31
	return h
}

// checkPatch checks that the chain made from the one that the zone had before is the same as one made
// from nothing.
func checkPatch(t testing.TB, zone *dns.Zone, old *Zone, hashOf func(dns.Name) hash) {
	t.Helper()
	got, want := newLayout(zone, old.chain.denial, hashOf, old), newLayout(zone, old.chain.denial, hashOf, nil)
	if got.chain.len() != want.chain.len() || got.chain.ttl != want.chain.ttl || got.chain.merged != want.chain.merged || !slices.Equal(got.owned, want.owned) {
		t.Fatalf("%d records in the chain, want %d; %d signed sets, want %d", got.chain.len(), want.chain.len(), len(got.owned), len(want.owned))
	}
	for i := range want.chain.len() {
		if !got.chain.sameLink(i, &want.chain, i) {
			t.Fatalf("record %d of the chain is %x, want %x", i, got.chain.appendData(nil, i), want.chain.appendData(nil, i))
		}
	}
}

// compareSignedAnswer compares the records in each section, including the denial proofs.
// Independently generated ECDSA signatures can differ in their final 64 octets.
func compareSignedAnswer(t testing.TB, patched, rebuilt *Zone, name dns.Name, typ dns.Type) {
	t.Helper()
	equal := func(a, b dns.Record) bool {
		if a.Name != b.Name || a.Class != b.Class || a.Type != b.Type || a.TTL != b.TTL {
			return false
		}
		if a.Type == dns.TypeRRSIG {
			const signatureSize = 64 // RFC 6605, section 4
			if len(a.Data) < signatureSize || len(b.Data) < signatureSize {
				return false
			}
			a.Data, b.Data = a.Data[:len(a.Data)-signatureSize], b.Data[:len(b.Data)-signatureSize]
		}
		return bytes.Equal(a.Data, b.Data)
	}
	got, answer, authority := patched.answer(t, name, typ)
	want, fullAnswer, fullAuthority := rebuilt.answer(t, name, typ)
	if got != want || !slices.EqualFunc(answer, fullAnswer, equal) || !slices.EqualFunc(authority, fullAuthority, equal) {
		t.Fatalf("%s %s: patched and rebuilt signed responses differ", name, typ)
	}
}

// signedTexts returns each set and each record of the chain that is signed, in text.
func signedTexts(t testing.TB, z *Zone) (list []string) {
	t.Helper()
	for i := range z.zone.NumSets() {
		if z.Signatures(i).Len() > 0 {
			set := z.zone.Set(i)
			list = append(list, textOf(z.withSignatures(set, set.Name.Lower(), Signatures{})))
		}
	}
	for i := range z.NumLinks() {
		r := z.Link(i).records(t)
		list = append(list, textOf(r[:1]))
	}
	return list
}

func TestRandomZones(t *testing.T) {
	for i := range 60 { // FuzzSign tries many more
		var data []byte // always the same for each i
		for len(data) < 20+5*i {
			sum := sha256.Sum256(fmt.Append(nil, i, len(data)))
			data = append(data, sum[:]...)
		}
		checkRandom(t, data)
		if t.Failed() {
			t.Fatalf("zone %d", i)
		}
	}
}

// FuzzSign looks for a zone, or a change of one, that comes out wrong.
func FuzzSign(f *testing.F) {
	f.Add([]byte{0, 3, 2, 0, 1, 1, 7, 9})
	f.Add([]byte{1, 5, 2, 0, 1, 1, 7, 9, 4, 1, 2, 3, 4, 5, 0, 1, 2, 0, 5, 3, 1, 1, 1, 1, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 2000 {
			checkRandom(t, data)
		}
	})
}

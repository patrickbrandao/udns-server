package dnssec

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
)

// testNow is when the zones of the tests are signed.
var testNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustName(t testing.TB, s string) dns.Name {
	t.Helper()
	n, err := dns.ParseName(s)
	must(t, err)
	return n
}

// testKey returns a key that is always the same for the same number, which is not zero.
func testKey(t testing.TB, n byte) *PrivateKey {
	t.Helper()
	k, err := ParsePrivateKey(append(bytes.Repeat([]byte{n}, SecretLen-1), 1))
	must(t, err)
	return k
}

func publicKeys(keys []*PrivateKey) (public []PublicKey) {
	for _, k := range keys {
		public = append(public, k.Public())
	}
	return public
}

const soaLine = "@ SOA ns1 admin 1 7200 600 3600000 60\n"

// setsOf makes sets from lines with a name, a TTL, if it is not 3600, a type and data, as in a zone
// file.
func setsOf(t testing.TB, origin dns.Name, lines string) (sets []dns.RRset) {
	t.Helper()
	type key struct {
		name dns.Name
		typ  dns.Type
	}
	texts, ttls := map[key][]string{}, map[key]uint32{}
	var order []key
	for line := range strings.Lines(lines) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		ttl := uint32(3600)
		if _, err := fmt.Sscanf(f[1], "%d", &ttl); err == nil {
			f = slices.Delete(f, 1, 2)
		}
		name, err := dns.ParseRelativeName(f[0], origin)
		must(t, err)
		typ, err := dns.ParseType(f[1])
		must(t, err)
		k := key{name.Lower(), typ}
		if texts[k] == nil {
			order = append(order, key{name, typ})
		}
		texts[k] = append(texts[k], strings.Join(f[2:], " "))
		ttls[k] = ttl
	}
	for _, k := range order {
		lower := key{k.name.Lower(), k.typ}
		s, err := dns.ParseRRset(k.name, k.typ, ttls[lower], texts[lower], origin)
		if err != nil {
			t.Fatalf("%s %s: %v", k.name, k.typ, err)
		}
		sets = append(sets, s)
	}
	return sets
}

// newZone makes a zone with its sets and the ones of ApexSets.
func newZone(t testing.TB, name dns.Name, sets []dns.RRset, c Config) *dns.Zone {
	t.Helper()
	more, err := ApexSets(name, 3600, c.Denial, publicKeys(c.Keys)...)
	must(t, err)
	z, _ := dns.NewZone(name, append(slices.Clone(sets), more...))
	return z
}

// signAll signs all that there is to sign, and returns how many signatures it made.
func signAll(t testing.TB, zone *dns.Zone, c Config, old *Zone, now time.Time) (*Zone, int) {
	t.Helper()
	s, err := Start(zone, c, old)
	must(t, err)
	missing := s.Missing()
	for s.Missing() > 0 {
		must(t, s.Sign(now, 100))
	}
	z, err := s.Finish()
	must(t, err)
	return z, missing
}

// signedZone makes and signs a zone from text.
func signedZone(t testing.TB, origin, lines string, c Config) *Zone {
	t.Helper()
	name := mustName(t, origin)
	z, _ := signAll(t, newZone(t, name, setsOf(t, name, lines), c), c, nil, testNow)
	return z
}

// withSignatures returns the records of a set, with another name and TTL, and their signatures.
func (z *Zone) withSignatures(set dns.RRset, name dns.Name, signatures Signatures) []dns.Record {
	set = set.WithName(name)
	records := slices.Collect(set.Records())
	for i := range signatures.Len() {
		records = append(records, dns.Record{
			Name: name, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: set.TTL, Data: signatures.At(i).AppendData(nil, z.zone.Name()),
		})
	}
	return records
}

func (l Link) records(t testing.TB) []dns.Record {
	t.Helper()
	set, err := dns.NewRRset(l.Name(), l.Type(), l.TTL(), [][]byte{l.AppendData(nil)})
	must(t, err)
	return l.z.withSignatures(set, set.Name, l.Signatures())
}

// records returns all the records of the signed zone.
func (z *Zone) records(t testing.TB) (records []dns.Record) {
	t.Helper()
	for i := range z.zone.NumSets() {
		set := z.zone.Set(i)
		records = append(records, z.withSignatures(set, set.Name, z.Signatures(i))...)
	}
	for i := range z.NumLinks() {
		records = append(records, z.Link(i).records(t)...)
	}
	return records
}

func validator(z *Zone, now time.Time) *validate.Validator {
	v := &validate.Validator{Zone: z.zone.Name(), Now: now}
	for _, k := range z.Keys() {
		v.Keys = append(v.Keys, k.AppendData(nil))
	}
	return v
}

// checkZone checks all of a signed zone with the package validate, and with each key alone: a zone
// whose key is being changed has to be good for who knows only one of them.
func checkZone(t testing.TB, z *Zone, now time.Time) {
	t.Helper()
	records := z.records(t)
	must(t, validator(z, now).Records(records))
	if len(z.keys) == 1 {
		return
	}
	for _, k := range z.keys {
		var some []dns.Record
		for _, r := range records {
			if r.Type != dns.TypeRRSIG || k.Tag() == uint16(r.Data[16])<<8|uint16(r.Data[17]) {
				some = append(some, r)
			}
		}
		v := &validate.Validator{Zone: z.zone.Name(), Now: now, Keys: [][]byte{k.AppendData(nil)}}
		must(t, v.Records(some))
	}
}

// answer is the response to a question, as RFC 4035, section 3.1, and RFC 5155, section 7.2, say it,
// without the additional section.
func (z *Zone) answer(t testing.TB, name dns.Name, typ dns.Type) (rcode dns.RCode, answer, authority []dns.Record) {
	t.Helper()
	signatures := func(owner dns.Name, typ dns.Type) Signatures {
		for i := range z.zone.NumSets() {
			if set := z.zone.Set(i); set.Type == typ && set.Name.Equal(owner) {
				return z.Signatures(i)
			}
		}
		t.Fatalf("no set %s %s", owner, typ)
		return Signatures{}
	}
	used := map[Link]bool{}
	prove := func(name dns.Name) (matches bool) {
		l, matches := z.Find(name)
		if !used[l] {
			used[l] = true
			authority = append(authority, l.records(t)...)
		}
		return matches
	}
	child := func(n dns.Name, count int) dns.Name { // n with that many labels
		for n.NumLabels() > count {
			n = n.Parent()
		}
		return n
	}
	wildcard := func(encloser dns.Name) dns.Name {
		n, err := encloser.Child("*")
		must(t, err)
		return n
	}

	seen := map[dns.Name]bool{}
	for !seen[name.Lower()] { // the end of a loop of aliases
		seen[name.Lower()] = true
		r := z.zone.Lookup(name, typ)
		owner := r.Set.Name
		if r.Wildcard && (r.Kind == dns.Found || r.Kind == dns.Alias) {
			owner = wildcard(r.Encloser)
			if z.Denial() == NSEC { // the one that covers the name; with NSEC3, the next closer one
				prove(name)
			} else {
				prove(child(name, r.Encloser.NumLabels()+1))
			}
		}
		switch r.Kind {
		case dns.Found, dns.Alias:
			answer = append(answer, z.withSignatures(r.Set, r.Set.Name, signatures(owner, r.Set.Type))...)
			if r.Kind == dns.Found || !r.Target().IsSubdomainOf(z.zone.Name()) {
				return dns.RCodeNoError, answer, authority
			}
			name = r.Target()
			continue
		case dns.Referral:
			authority = append(authority, slices.Collect(r.Set.Records())...)
			if ds := z.zone.Lookup(r.Set.Name, dns.TypeDS); ds.Kind == dns.Found {
				authority = append(authority, z.withSignatures(ds.Set, ds.Set.Name, signatures(ds.Set.Name, dns.TypeDS))...)
			} else {
				prove(r.Set.Name)
			}
			return dns.RCodeNoError, answer, authority
		}

		authority = append(authority, z.withSignatures(r.Set, r.Set.Name, signatures(r.Set.Name, dns.TypeSOA))...)
		switch exists := r.Encloser.Equal(name); {
		case z.Denial() == NSEC:
			prove(name)
			if !exists {
				prove(wildcard(r.Encloser))
			}
		case exists:
			prove(name)
		default:
			prove(r.Encloser)
			prove(child(name, r.Encloser.NumLabels()+1))
			prove(wildcard(r.Encloser))
		}
		if r.Kind == dns.NoName {
			rcode = dns.RCodeNXDomain
		}
		return rcode, answer, authority
	}
	return dns.RCodeNoError, answer, authority
}

// checkAnswer checks the answer to a question, and that it says what the zone has.
func checkAnswer(t testing.TB, z *Zone, name dns.Name, typ dns.Type) validate.Kind {
	t.Helper()
	rcode, answer, authority := z.answer(t, name, typ)
	kind, err := validator(z, testNow).Response(dns.Question{Name: name, Type: typ, Class: dns.ClassIN}, rcode, answer, authority, nil)
	if err != nil {
		t.Fatalf("%s %s %s: %v\n%s", z.Denial(), name, typ, err, textOf(slices.Concat(answer, authority)))
	}
	return kind
}

// textOf writes records as in a zone file.
func textOf(records []dns.Record) string {
	var b strings.Builder
	for _, r := range records {
		fmt.Fprintf(&b, "%s %d IN %s %s\n", r.Name, r.TTL, r.Type, dns.AppendData(nil, r.Type, r.Data))
	}
	return b.String()
}

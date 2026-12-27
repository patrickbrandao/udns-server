package dnssec

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
)

// hardZone has what tends to go wrong.
const hardZone = soaLine + `
@ NS ns1
@ NS NS2.Example.NET.
@ MX 10 Mail
@ TYPE65400 \# 1 00
@ CAA 0 issue "ca.example.net"
ns1 A 192.0.2.1
Mail 300 A 192.0.2.25
Mail 300 A 192.0.2.5
Mail 60 AAAA 2001:db8::25
a.b.c.d.Deep TXT "four names above it have no records"
x.d.deep TXT "one of them has two names below"
*.wild A 192.0.2.3
*.wild MX 10 mail
there.wild TXT "not covered"
x.*.hollow A 192.0.2.4
a.*.inside A 192.0.2.4
*.toalias CNAME www.wild
alias CNAME Mail
chain CNAME alias
lost CNAME nothing
out CNAME www.example.net.
loop CNAME loop
unsigned NS ns.unsigned
unsigned NS ns.example.net.
ns.unsigned A 192.0.2.6
ns.unsigned AAAA 2001:db8::6
signed NS ns1
signed DS 12345 13 2 d4b7d520e7bb5f0f67674a0cceb1e3e0614b93c4f9e99b8383f6a1e4469da50a
signed A 192.0.2.7
below.nothing.cut NS ns1
\000 A 192.0.2.8
\000.\001 A 192.0.2.8
a\000 A 192.0.2.8
\255\200 A 192.0.2.9
\@\. A 192.0.2.9
zerottl 0 A 192.0.2.10
longttl 2147483647 A 192.0.2.11
z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z.z A 192.0.2.12
`

func denials() []Denial { return []Denial{NSEC3, NSEC} }

func TestSignedZone(t *testing.T) {
	questions := []struct {
		name string
		typ  dns.Type
		want validate.Kind
	}{
		{"example.com", dns.TypeSOA, validate.Positive},
		{"example.com", dns.TypeNS, validate.Positive},
		{"example.com", dns.TypeDNSKEY, validate.Positive},
		{"example.com", dns.TypeAAAA, validate.NoData},
		{"example.com", dns.TypeDS, validate.NoData},
		{"EXAMPLE.com", 65400, validate.Positive},
		{"mail.EXAMPLE.com", dns.TypeA, validate.Positive},
		{"mail.example.com", dns.TypeTXT, validate.NoData},
		{"a.b.c.d.deep.example.com", dns.TypeTXT, validate.Positive},
		{"b.c.d.deep.example.com", dns.TypeTXT, validate.NoData},
		{"deep.example.com", dns.TypeA, validate.NoData},
		{"y.d.deep.example.com", dns.TypeA, validate.NoName},
		{"y.y.y.example.com", dns.TypeA, validate.NoName},
		{"a.wild.example.com", dns.TypeA, validate.Positive},
		{"c.b.a.wild.example.com", dns.TypeMX, validate.Positive},
		{"*.wild.example.com", dns.TypeA, validate.Positive},
		{"a.*.wild.example.com", dns.TypeA, validate.NoName},
		{"b.a.wild.example.com", dns.TypeTXT, validate.NoData},
		{"wild.example.com", dns.TypeA, validate.NoData},
		{"there.wild.example.com", dns.TypeA, validate.NoData},
		{"a.there.wild.example.com", dns.TypeA, validate.NoName},
		{"a.hollow.example.com", dns.TypeA, validate.NoData},
		{"*.hollow.example.com", dns.TypeA, validate.NoData},
		{"a.*.inside.example.com", dns.TypeA, validate.Positive},
		{"a.toalias.example.com", dns.TypeA, validate.Positive},
		{"a.toalias.example.com", dns.TypeTXT, validate.NoData},
		{"chain.example.com", dns.TypeA, validate.Positive},
		{"chain.example.com", dns.TypeTXT, validate.NoData},
		{"chain.example.com", dns.TypeCNAME, validate.Positive},
		{"lost.example.com", dns.TypeA, validate.NoName},
		{"out.example.com", dns.TypeA, validate.Alias},
		{"unsigned.example.com", dns.TypeA, validate.UnsignedDelegation},
		{"ns.unsigned.example.com", dns.TypeA, validate.UnsignedDelegation},
		{"unsigned.example.com", dns.TypeDS, validate.NoData},
		{"a.signed.example.com", dns.TypeA, validate.SignedDelegation},
		{"signed.example.com", dns.TypeDS, validate.Positive},
		{"a.below.nothing.cut.example.com", dns.TypeA, validate.UnsignedDelegation},
		{"nothing.cut.example.com", dns.TypeA, validate.NoData},
		{`\000.example.com`, dns.TypeA, validate.Positive},
		{`\001.example.com`, dns.TypeA, validate.NoData},
		{`\000.\000.example.com`, dns.TypeA, validate.NoName},
		{`\255\201.example.com`, dns.TypeA, validate.NoName},
		{`\255\200.example.com`, dns.TypeMX, validate.NoData},
		{"zerottl.example.com", dns.TypeA, validate.Positive},
		{"longttl.example.com", dns.TypeA, validate.Positive},
		{"z.z.z.z.example.com", dns.TypeA, validate.NoData},
		{"0.example.com", dns.TypeA, validate.NoName},      // after the name of the zone
		{"zzzzzz.example.com", dns.TypeA, validate.NoName}, // near the last one
	}
	for _, d := range denials() {
		for _, keys := range [][]*PrivateKey{{testKey(t, 1)}, {testKey(t, 1), testKey(t, 2)}} {
			z := signedZone(t, "Example.com", hardZone, Config{d, keys})
			checkZone(t, z, testNow)
			for _, q := range questions {
				if kind := checkAnswer(t, z, mustName(t, q.name), q.typ); kind != q.want {
					t.Errorf("%s, %d keys: %s %s is %q, want %q", d, len(keys), q.name, q.typ, kind, q.want)
				}
			}
		}
	}
}

// TestSmallZones has the chains of one and of two names.
func TestSmallZones(t *testing.T) {
	for _, origin := range []string{".", "com", "a.b.example", "*.example", `\000.example`} {
		for lines, names := range map[string]int{soaLine: 1, soaLine + "A.b A 192.0.2.1\n": 2} {
			for _, d := range denials() {
				z := signedZone(t, origin, lines, Config{d, []*PrivateKey{testKey(t, 1)}})
				want := names
				if d == NSEC3 && names == 2 {
					want++ // b
				}
				if z.NumLinks() != want {
					t.Errorf("%s: %d %s records, want %d", origin, z.NumLinks(), d, want)
				}
				checkZone(t, z, testNow)
				zone := z.zone.Name()
				kinds := []validate.Kind{checkAnswer(t, z, zone, dns.TypeSOA), checkAnswer(t, z, zone, dns.TypeA)}
				for _, label := range []string{"\x00", "a", "b", "zz"} {
					name, err := zone.Child(label)
					must(t, err)
					kinds = append(kinds, checkAnswer(t, z, name, dns.TypeA))
				}
				b := validate.NoName
				if names == 2 {
					b = validate.NoData
				}
				if want := []validate.Kind{validate.Positive, validate.NoData, validate.NoName, validate.NoName, b, validate.NoName}; !slices.Equal(kinds, want) {
					t.Errorf("%s, %s, %d names: %q, want %q", origin, d, names, kinds, want)
				}
			}
		}
	}
}

// TestWildcardDelegation has NS records at a wildcard. They delegate nothing, so they are signed, and so
// is the rest of the name: who asks for a name that the wildcard covers gets a good answer. No
// other program signs a zone like that, and RFC 4592, section 4.2, does not say what it means.
func TestWildcardDelegation(t *testing.T) {
	for _, d := range denials() {
		z := signedZone(t, "example", soaLine+"*.w NS ns.example.net.\n*.w A 192.0.2.1\na.*.w A 192.0.2.2\n", Config{d, []*PrivateKey{testKey(t, 1)}})
		for _, typ := range []dns.Type{dns.TypeNS, dns.TypeA} {
			if kind := checkAnswer(t, z, mustName(t, "a.w.example"), typ); kind != validate.Positive {
				t.Errorf("%s: %s is %q", d, typ, kind)
			}
		}
		if kind := checkAnswer(t, z, mustName(t, "a.*.w.example"), dns.TypeA); kind != validate.UnsignedDelegation {
			t.Errorf("%s: below the wildcard is %q", d, kind)
		}
	}
}

// TestNotSigned has the types of the records that go along with a zone, in the zone.
func TestNotSigned(t *testing.T) {
	lines := soaLine + "a A 192.0.2.1\na RRSIG A 13 1 1 20260101000000 20250101000000 1 example. AAAA\na NSEC b A\nb NSEC3 1 0 0 - 0p9mhaveqvm6t7vbl5lop2u3t2rp3tom A\n"
	for _, d := range denials() {
		z := signedZone(t, "example", lines, Config{d, []*PrivateKey{testKey(t, 1)}})
		for i := range z.zone.NumSets() {
			if set := z.zone.Set(i); isDenial(set.Type) != (z.Signatures(i).Len() == 0) {
				t.Errorf("%s %s has %d signatures", set.Name, set.Type, z.Signatures(i).Len())
			}
		}
		for name, want := range map[string][2]string{"a.example": {"1 0 0 - HASH A RRSIG", "b.example. A RRSIG NSEC"}, "b.example": {"1 0 0 - HASH", "example. RRSIG NSEC"}} {
			l, matches := z.Find(mustName(t, name))
			data := string(dns.AppendData(nil, l.Type(), l.AppendData(nil)))
			if d == NSEC3 {
				f := strings.Fields(data)
				f[4] = "HASH"
				data = strings.Join(f, " ")
			}
			if !matches || data != want[d] {
				t.Errorf("%s %s has %s, want %s", name, d, data, want[d])
			}
		}
	}
}

// TestNextNameInLowerCase is for who follows RFC 4034, section 6.2, and not the correction of RFC 6840.
func TestNextNameInLowerCase(t *testing.T) {
	z := signedZone(t, "Example", soaLine+"WWW A 192.0.2.1\n", Config{NSEC, []*PrivateKey{testKey(t, 1)}})
	for i := range z.NumLinks() {
		if text := textOf(z.Link(i).records(t)[:1]); strings.Contains(text, "WWW") || strings.Contains(text, "Example") {
			t.Errorf("record %s", text)
		}
	}
}

// TestSignerInLowerCase is for the same readers: RFC 4034, section 3.1.7, has the name of the signer.
func TestSignerInLowerCase(t *testing.T) {
	z := signedZone(t, "Example", soaLine, Config{NSEC3, []*PrivateKey{testKey(t, 1)}})
	for _, r := range z.records(t) {
		if text := textOf([]dns.Record{r}); r.Type == dns.TypeRRSIG && !strings.Contains(text, " 8933 example. ") {
			t.Errorf("record %s", text)
		}
	}
}

func TestApexSets(t *testing.T) {
	name := mustName(t, "example")
	key := testKey(t, 1).Public()
	text := string(dns.AppendData(nil, dns.TypeDNSKEY, key.AppendData(nil)))
	for d, want := range map[Denial][]string{
		NSEC3: {"DNSKEY 300 " + text, "NSEC3PARAM 0 1 0 0 -"}, NSEC: {"DNSKEY 300 " + text},
	} {
		sets, err := ApexSets(name, 300, d, key)
		must(t, err)
		var got []string
		for _, s := range sets {
			for r := range s.Records() {
				got = append(got, fmt.Sprintf("%s %d %s", r.Type, r.TTL, dns.AppendData(nil, r.Type, r.Data)))
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}

// TestHashCollision gives many names the same hash, also the first and the last ones of the chain.
func TestHashCollision(t *testing.T) {
	name := mustName(t, "example")
	config := Config{NSEC3, []*PrivateKey{testKey(t, 1)}}
	zone := newZone(t, name, setsOf(t, name, soaLine+"a A 192.0.2.1\nb MX 1 a\nc TYPE1000 \\# 0\nc A 192.0.2.1\nd.e AAAA 2001:db8::1\n"), config)
	for buckets := range 4 {
		count := 0
		s, err := start(zone, config, StartOptions{}, nil, func(dns.Name) (h hash) {
			count++
			h[0] = byte(count % (buckets + 1) & 0xff)
			return h
		})
		must(t, err)
		must(t, s.Sign(testNow, 1000))
		z, err := s.Finish()
		must(t, err)
		if z.NumLinks() != buckets+1 {
			t.Fatalf("%d records, want %d", z.NumLinks(), buckets+1)
		}
		seen := map[dns.Type]bool{}
		for i := range z.NumLinks() {
			r := z.Link(i).records(t) // which checks its data
			if want := byte((i + 1) % z.NumLinks() & 0xff); r[0].Data[6] != want {
				t.Errorf("record %d leads to %d", i, r[0].Data[6])
			}
			for _, typ := range bitmapTypes(string(r[0].Data[6+hashLen:])) {
				seen[typ] = true
			}
		}
		for _, typ := range []dns.Type{dns.TypeA, dns.TypeMX, dns.TypeAAAA, dns.TypeSOA, dns.TypeRRSIG, 1000} {
			if !seen[typ] {
				t.Errorf("no record has the type %s", typ)
			}
		}
	}
}

func TestStartErrors(t *testing.T) {
	a, b := testKey(t, 1), testKey(t, 2)
	name := mustName(t, "example")
	sets := setsOf(t, name, soaLine+"a A 192.0.2.1\n")
	plain, _ := dns.NewZone(name, sets)
	empty, _ := dns.NewZone(name, nil)
	topless, _ := dns.NewZone(name, sets[1:])
	withA := func(d Denial) *dns.Zone { return newZone(t, name, sets, Config{d, []*PrivateKey{a}}) }
	dnskey, err := ApexSets(name, 1, NSEC, a.Public())
	must(t, err)
	edKey, err := GenerateKeyWithAlgorithm(AlgED25519, 0)
	must(t, err)
	diffAlgDNSKEY, err := ApexSets(name, 1, NSEC, a.Public(), edKey.Public())
	must(t, err)
	withDiffAlgPub, _ := dns.NewZone(name, append(setsOf(t, name, soaLine+"a A 192.0.2.1\n"), diffAlgDNSKEY...))
	salted, _ := dns.NewZone(name, append(setsOf(t, name, soaLine+"@ NSEC3PARAM 1 0 0 00\n"), dnskey...))
	long := mustName(t, strings.Repeat(strings.Repeat("a", 60)+".", 3)+strings.Repeat("a", 36)+".a")
	longest := mustName(t, strings.Repeat(strings.Repeat("a", 60)+".", 3)+strings.Repeat("a", 35)+".a")
	if long.Len() != 223 || longest.Len() != 222 {
		t.Fatalf("the names have %d and %d bytes, want 223 and 222", long.Len(), longest.Len())
	}
	if _, err := Start(newZone(t, longest, setsOf(t, longest, soaLine), Config{NSEC3, []*PrivateKey{a}}), Config{NSEC3, []*PrivateKey{a}}, nil); err != nil {
		t.Errorf("the longest name, with NSEC3: %v", err)
	}
	for _, c := range []struct {
		what   string
		zone   *dns.Zone
		config Config
		want   error
	}{
		{"no key", withA(NSEC3), Config{}, ErrNoKey},
		{"a key that is not published", withA(NSEC3), Config{NSEC3, []*PrivateKey{a, b}}, ErrApex},
		{"published DNSKEY algorithm without signing key (RFC 4035 §2.2)", withDiffAlgPub, Config{NSEC, []*PrivateKey{a}}, ErrApex},
		{"no DNSKEY", plain, Config{NSEC, []*PrivateKey{a}}, ErrApex},
		{"no NSEC3PARAM", withA(NSEC), Config{NSEC3, []*PrivateKey{a}}, ErrApex},
		{"NSEC3PARAM with NSEC", withA(NSEC3), Config{NSEC, []*PrivateKey{a}}, ErrApex},
		{"NSEC3PARAM with a salt", salted, Config{NSEC3, []*PrivateKey{a}}, ErrApex},
		{"a zone without records", empty, Config{NSEC, []*PrivateKey{a}}, ErrApex},
		{"a zone without records at its name", topless, Config{NSEC, []*PrivateKey{a}}, ErrApex},
		{"the same key twice", withA(NSEC), Config{NSEC, []*PrivateKey{a, a}}, ErrSameKey},
		{"a long name, with NSEC3", newZone(t, long, nil, Config{NSEC, []*PrivateKey{a}}), Config{NSEC3, []*PrivateKey{a}}, ErrZoneName},
	} {
		if s, err := Start(c.zone, c.config, nil); !errors.Is(err, c.want) || s != nil {
			t.Errorf("%s: %v, want %v", c.what, err, c.want)
		}
	}

	for _, c := range []struct {
		name dns.Name
		ttl  uint32
		d    Denial
		keys []PublicKey
		want error
	}{
		{name, 1, NSEC3, nil, ErrNoKey},
		{long, 1, NSEC3, []PublicKey{a.Public()}, ErrZoneName},
		{long, 1, NSEC, []PublicKey{a.Public()}, nil},
		{longest, 1, NSEC3, []PublicKey{a.Public()}, nil},
		{name, dns.MaxTTL + 1, NSEC3, []PublicKey{a.Public()}, dns.ErrTTL},
	} {
		if _, err := ApexSets(c.name, c.ttl, c.d, c.keys...); !errors.Is(err, c.want) {
			t.Errorf("ApexSets(%s, %d, %s): %v, want %v", c.name, c.ttl, c.d, err, c.want)
		}
	}

	// The longest name that has room for the hashes.
	longest, err = mustName(t, strings.Repeat(strings.Repeat("a", 60)+".", 3)+"a").Child(strings.Repeat("a", 35))
	must(t, err)
	if longest.Len() != 222 {
		t.Fatalf("the name has %d bytes", longest.Len())
	}
	checkZone(t, signedZone(t, longest.String(), soaLine+"a A 192.0.2.1\n", Config{NSEC3, []*PrivateKey{a}}), testNow)
}

// TestTrustedKeys goes from the DS record of each key to the keys of the zone, as who validates does.
func TestTrustedKeys(t *testing.T) {
	a, b := testKey(t, 1), testKey(t, 2)
	z := signedZone(t, "Example", soaLine, Config{Keys: []*PrivateKey{a, b}})
	var keys []dns.Record
	for i := range z.zone.NumSets() {
		if set := z.zone.Set(i); set.Type == dns.TypeDNSKEY {
			keys = z.withSignatures(set, set.Name, z.Signatures(i))
		}
	}
	zone := z.zone.Name()
	for _, c := range []struct {
		what string
		ds   []byte
		now  time.Time
		good bool
	}{
		{"the first key", a.Public().DS(zone), testNow, true},
		{"the second key", b.Public().DS(zone.Lower()), testNow, true},
		{"a key that is not there", testKey(t, 3).Public().DS(zone), testNow, false},
		{"the key of another zone", a.Public().DS(mustName(t, "example.org")), testNow, false},
		{"an expired signature", a.Public().DS(zone), testNow.Add(Validity + time.Second), false},
	} {
		got, err := validate.TrustedKeys(zone, [][]byte{{1}, c.ds}, keys, c.now)
		if (err == nil) != c.good || c.good && len(got) != 2 {
			t.Errorf("%s: %d keys, %v", c.what, len(got), err)
		}
	}
}

// TestDelegationWithCNAME checks a delegation that also has a conflicting CNAME, with and without DS,
// across NSEC and NSEC3, and across incremental Patch and re-signing transitions.
func TestDelegationWithCNAME(t *testing.T) {
	const dsLine = "sub DS 12345 13 2 d4b7d520e7bb5f0f67674a0cceb1e3e0614b93c4f9e99b8383f6a1e4469da50a\n"
	const base = soaLine + "@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.2\nalias CNAME sub\n"
	origin := mustName(t, "Example")

	type query struct {
		name string
		typ  dns.Type
		want validate.Kind
	}
	steps := []struct {
		what  string
		extra string
		tests []query
	}{
		{
			what:  "delegation with CNAME, no DS",
			extra: "sub NS ns.sub\nns.sub A 192.0.2.3\nsub CNAME www\n",
			tests: []query{
				{"sub.Example", dns.TypeDS, validate.NoData},
				{"SUB.Example", dns.TypeDS, validate.NoData},
				{"sub.Example", dns.TypeA, validate.UnsignedDelegation},
				{"sub.Example", dns.TypeCNAME, validate.UnsignedDelegation},
				{"sub.Example", dns.TypeANY, validate.UnsignedDelegation},
				{"sub.Example", dns.TypeNS, validate.UnsignedDelegation},
				{"a.sub.Example", dns.TypeDS, validate.UnsignedDelegation},
				{"a.sub.Example", dns.TypeA, validate.UnsignedDelegation},
				{"a.sub.Example", dns.TypeCNAME, validate.UnsignedDelegation},
				{"a.sub.Example", dns.TypeANY, validate.UnsignedDelegation},
				{"alias.Example", dns.TypeDS, validate.NoData},
				{"alias.Example", dns.TypeA, validate.UnsignedDelegation},
			},
		},
		{
			what:  "delegation with CNAME and DS",
			extra: "sub NS ns.sub\nns.sub A 192.0.2.3\nsub CNAME www\n" + dsLine,
			tests: []query{
				{"sub.Example", dns.TypeDS, validate.Positive},
				{"SUB.Example", dns.TypeDS, validate.Positive},
				{"sub.Example", dns.TypeA, validate.SignedDelegation},
				{"sub.Example", dns.TypeCNAME, validate.SignedDelegation},
				{"sub.Example", dns.TypeANY, validate.SignedDelegation},
				{"sub.Example", dns.TypeNS, validate.SignedDelegation},
				{"a.sub.Example", dns.TypeDS, validate.SignedDelegation},
				{"a.sub.Example", dns.TypeA, validate.SignedDelegation},
				{"a.sub.Example", dns.TypeCNAME, validate.SignedDelegation},
				{"a.sub.Example", dns.TypeANY, validate.SignedDelegation},
				{"alias.Example", dns.TypeDS, validate.Positive},
				{"alias.Example", dns.TypeA, validate.SignedDelegation},
			},
		},
		{
			what:  "DS removed, delegation with CNAME remains",
			extra: "sub NS ns.sub\nns.sub A 192.0.2.3\nsub CNAME www\n",
			tests: []query{
				{"sub.Example", dns.TypeDS, validate.NoData},
				{"sub.Example", dns.TypeA, validate.UnsignedDelegation},
				{"sub.Example", dns.TypeCNAME, validate.UnsignedDelegation},
				{"sub.Example", dns.TypeANY, validate.UnsignedDelegation},
			},
		},
		{
			what:  "NS removed, CNAME becomes authoritative",
			extra: "ns.sub A 192.0.2.3\nsub CNAME www\n",
			tests: []query{
				{"sub.Example", dns.TypeDS, validate.NoData},
				{"sub.Example", dns.TypeA, validate.Positive},
				{"sub.Example", dns.TypeCNAME, validate.Positive},
				{"sub.Example", dns.TypeANY, validate.Positive},
			},
		},
		{
			what:  "NS and DS restored alongside CNAME",
			extra: "sub NS ns.sub\nns.sub A 192.0.2.3\nsub CNAME www\n" + dsLine,
			tests: []query{
				{"sub.Example", dns.TypeDS, validate.Positive},
				{"sub.Example", dns.TypeA, validate.SignedDelegation},
				{"sub.Example", dns.TypeCNAME, validate.SignedDelegation},
				{"sub.Example", dns.TypeANY, validate.SignedDelegation},
			},
		},
	}

	for _, d := range denials() {
		config := Config{d, []*PrivateKey{testKey(t, 1)}}
		var old *Zone
		for _, step := range steps {
			rebuilt := newZone(t, origin, setsOf(t, origin, base+step.extra), config)
			zone := rebuilt
			if old != nil {
				checkPatch(t, rebuilt, old, hashName)
				zone = patched(t, old.zone, rebuilt)
			}
			z, _ := signAll(t, zone, config, old, testNow)
			checkZone(t, z, testNow)
			fresh := z
			if old != nil {
				fresh, _ = signAll(t, rebuilt, config, nil, testNow)
			}
			for _, q := range step.tests {
				name := mustName(t, q.name)
				if kind := checkAnswer(t, z, name, q.typ); kind != q.want {
					t.Errorf("%s (%s): %s %s is %q, want %q", d, step.what, q.name, q.typ, kind, q.want)
				}
				if q.typ == dns.TypeDS && strings.EqualFold(q.name, "sub.Example") && step.what != "NS removed, CNAME becomes authoritative" {
					_, ans, _ := z.answer(t, name, q.typ)
					for _, r := range ans {
						if r.Type == dns.TypeCNAME {
							t.Errorf("%s (%s): %s DS returned CNAME in answer section", d, step.what, q.name)
						}
					}
					if q.want == validate.NoData && len(ans) != 0 {
						t.Errorf("%s (%s): %s DS returned %d answer records, want 0", d, step.what, q.name, len(ans))
					}
				}
				if fresh != z {
					compareSignedAnswer(t, z, fresh, name, q.typ)
				}
			}
			old = z
		}
	}
}

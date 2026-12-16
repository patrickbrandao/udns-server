package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
)

// signedAt is when the zones of the tests are signed.
var signedAt = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

// testKey returns a key that is always the same for the same number, which is not zero.
func testKey(t testing.TB, n int) *dnssec.PrivateKey {
	t.Helper()
	secret := bytes.Repeat([]byte{1}, dnssec.SecretLen)
	binary.BigEndian.PutUint32(secret[8:], uint32(n)) //nolint:gosec // G115: a few thousand
	k, err := dnssec.ParsePrivateKey(secret)
	must(t, err)
	return k
}

// sameTag returns two keys with the same tag.
func sameTag(t testing.TB) []*dnssec.PrivateKey {
	t.Helper()
	known := map[uint16]*dnssec.PrivateKey{}
	for i := 1; ; i++ {
		k := testKey(t, i)
		if o := known[k.Public().Tag()]; o != nil {
			return []*dnssec.PrivateKey{o, k}
		}
		known[k.Public().Tag()] = k
	}
}

// sign returns a zone with its signatures.
func sign(t testing.TB, zone *dns.Zone, d dnssec.Denial, keys ...*dnssec.PrivateKey) *dns.Zone {
	t.Helper()
	var public []dnssec.PublicKey
	for _, k := range keys {
		public = append(public, k.Public())
	}
	sets, err := dnssec.ApexSets(zone.Name(), 300, d, public...)
	must(t, err)
	zone = zone.WithApexSets(sets...)
	s, err := dnssec.Start(zone, dnssec.Config{Denial: d, Keys: keys}, nil)
	must(t, err)
	must(t, s.Sign(signedAt, s.Missing()))
	signed, err := s.Finish()
	must(t, err)
	return zone.With(signed)
}

// signZones signs all the zones of a source.
func signZones(t testing.TB, s Source, d dnssec.Denial, keys ...*dnssec.PrivateKey) source {
	t.Helper()
	var zones []*dns.Zone
	for zone := range s.Zones().All() {
		zones = append(zones, sign(t, zone, d, keys...))
	}
	return zonesOf(zones...)
}

func askDO(s string, typ dns.Type, size uint16) *message {
	m := ask(s, typ)
	m.edns = &dns.EDNS{UDPSize: size, DO: true}
	return m
}

// check checks an answer with the package validate, which shares no code with the one that signs, and
// with each key alone: while a key is changed, a resolver may know only one of them.
func check(t testing.TB, reply Reply, keys ...*dnssec.PrivateKey) (kind validate.Kind, err error) {
	t.Helper()
	var m dns.Message
	must(t, m.Unpack(reply.Message))
	for _, k := range keys {
		v := validate.Validator{Zone: reply.Zone.Name(), Now: signedAt, Keys: [][]byte{k.Public().AppendData(nil)}}
		if kind, err = v.Message(&m); err != nil {
			return "", err
		}
	}
	// The validator lets signatures be missing in the additional section, and this server does not.
	signed := map[dns.Name]int{}
	for r := range m.Records(dns.SectionAdditional) {
		if place := reply.Zone.Lookup(r.Name, dns.TypeDS); r.Type != dns.TypeRRSIG && place.Kind != dns.Referral {
			signed[r.Name.Lower()] |= 1
		} else if r.Type == dns.TypeRRSIG {
			signed[r.Name.Lower()] |= 2
		}
	}
	for n, what := range signed {
		if what != 3 {
			return "", fmt.Errorf("the additional section has records and signatures of %s: %b", n, what)
		}
	}
	return kind, nil
}

// signedQuestions has what each question gets from the zones of testZones.
var signedQuestions = []struct {
	line string // of the table of specs/005
	name string
	typ  dns.Type
	want validate.Kind
}{
	{"name and type exist", "www.example", dns.TypeA, validate.Positive},
	{"name and type exist", "example", dns.TypeSOA, validate.Positive},
	{"name and type exist", "example", dns.TypeDNSKEY, validate.Positive},
	{"name and type exist", "mail.example", dns.TypeMX, validate.Positive},
	{"name and type exist", "two.example", dns.TypeMX, validate.Positive},
	{"name and type exist", "1.2.0.192.in-addr.arpa", dns.TypePTR, validate.Positive},
	{"name exists, type does not", "www.example", dns.TypeAAAA, validate.NoData},
	{"name exists, type does not", "example", dns.TypeAAAA, validate.NoData},
	{"name exists, type does not", "www.example", 1000, validate.NoData},
	{"name does not exist", "nothing.www.example", dns.TypeA, validate.NoName},
	{"name does not exist", "a.b.nothing.www.example", dns.TypeA, validate.NoName},
	{"name does not exist", "0.2.0.192.in-addr.arpa", dns.TypePTR, validate.NoName},
	{"only the parent of another", "b.c.example", dns.TypeA, validate.NoData},
	{"only the parent of another", "wild.example", dns.TypeA, validate.NoData},
	{"wildcard", "x.y.example", dns.TypeTXT, validate.Positive},
	{"wildcard", "x.example", dns.TypeTXT, validate.Positive},
	{"wildcard", "*.example", dns.TypeTXT, validate.Positive},
	{"wildcard", "x.y.example", dns.TypeA, validate.NoData},
	{"wildcard", "b.wild.example", dns.TypeA, validate.Positive},
	{"below a delegation", "www.sub.example", dns.TypeA, validate.SignedDelegation},
	{"below a delegation", "sub.example", dns.TypeNS, validate.SignedDelegation},
	{"below a delegation", "ns.sub.example", dns.TypeA, validate.SignedDelegation},
	{"below a delegation", "x.wide.example", dns.TypeA, validate.UnsignedDelegation},
	{"below a delegation", "wide.example", dns.TypeRRSIG, validate.UnsignedDelegation},
	{"DS at the delegation", "sub.example", dns.TypeDS, validate.Positive},
	{"DS at the delegation", "wide.example", dns.TypeDS, validate.NoData},
	{"DS at the delegation", "child.example", dns.TypeDS, validate.NoData},
	{"DS at the delegation", "example", dns.TypeDS, validate.NoData},
	{"CNAME", "alias.example", dns.TypeA, validate.Positive},
	{"CNAME", "alias2.example", dns.TypeA, validate.Positive},
	{"CNAME", "alias.example", dns.TypeCNAME, validate.Positive},
	{"CNAME", "gone.example", dns.TypeA, validate.NoName},
	{"CNAME", "nodata.example", dns.TypeTXT, validate.NoData},
	{"CNAME", "away.example", dns.TypeA, validate.Alias},
	{"CNAME", "tochild.example", dns.TypeA, validate.Alias},
	{"CNAME", "tosub.example", dns.TypeA, validate.SignedDelegation},
	{"CNAME", "a.deep.example", dns.TypeCNAME, validate.Positive},
	{"CNAME", "c4.example", dns.TypeA, validate.Positive},
	{"CNAME", "c0.example", dns.TypeA, validate.Alias},
	{"ANY", "mail.example", dns.TypeANY, validate.Positive},
	{"ANY", "example", dns.TypeANY, validate.Positive},
	{"ANY", "nothing.www.example", dns.TypeANY, validate.NoName},
}

// Criterion of the task: each line of the table of specs/005, with DO, with NSEC3 and with NSEC, and while
// the key is changed, also by one that has the same tag.
func TestSignedAnswers(t *testing.T) {
	one := []*dnssec.PrivateKey{testKey(t, 1)}
	for _, d := range []dnssec.Denial{dnssec.NSEC3, dnssec.NSEC} {
		for what, keys := range map[string][]*dnssec.PrivateKey{"one key": one, "two keys": {testKey(t, 1), testKey(t, 2)}, "two keys with the same tag": sameTag(t)} {
			r, l := newResponder(signZones(t, testZones(t), d, keys...))
			for _, q := range signedQuestions {
				reply := respond(t, r, askDO(q.name, q.typ, 0).pack(t), TCP)
				kind, err := check(t, reply, keys...)
				if err != nil || kind != q.want {
					t.Errorf("%s, %s: %s: %s %s is %q, want %q: %v\n%s", d, what, q.line, q.name, q.typ, kind, q.want, err, show(t, reply.Message))
				}
			}
			if len(l.lines) > 0 {
				t.Errorf("log: %s", l.lines)
			}
		}
	}
}

// What the server gives in each case, which is no more than what the RFCs ask for.
func TestProofs(t *testing.T) {
	lines := apex + "a A 192.0.2.1\n*.w TXT x\nd NS ns.example.net.\ne CNAME x.w\n"
	key := testKey(t, 1)
	for _, tt := range []struct {
		name string
		typ  dns.Type
		want map[dnssec.Denial]int // records of the chain
	}{
		{"a.example", dns.TypeA, map[dnssec.Denial]int{}},
		{"a.example", dns.TypeTXT, map[dnssec.Denial]int{dnssec.NSEC3: 1, dnssec.NSEC: 1}},
		{"x.w.example", dns.TypeTXT, map[dnssec.Denial]int{dnssec.NSEC3: 1, dnssec.NSEC: 1}},
		{"e.example", dns.TypeTXT, map[dnssec.Denial]int{dnssec.NSEC3: 1, dnssec.NSEC: 1}},
		{"d.example", dns.TypeA, map[dnssec.Denial]int{dnssec.NSEC3: 1, dnssec.NSEC: 1}},
		// With NSEC, *.w.example both covers the name and does not have the type.
		{"x.w.example", dns.TypeA, map[dnssec.Denial]int{dnssec.NSEC3: 3, dnssec.NSEC: 1}},
		{"b.a.example", dns.TypeA, map[dnssec.Denial]int{dnssec.NSEC3: 3, dnssec.NSEC: 1}},
	} {
		for _, d := range []dnssec.Denial{dnssec.NSEC3, dnssec.NSEC} {
			r, _ := newResponder(zonesOf(sign(t, zoneOf(t, "example", lines), d, key)))
			reply := respond(t, r, askDO(tt.name, tt.typ, MaxUDPSize).pack(t), UDP)
			if _, err := check(t, reply, key); err != nil {
				t.Errorf("%s: %s %s: %v", d, tt.name, tt.typ, err)
			}
			var m dns.Message
			must(t, m.Unpack(reply.Message))
			links, others := 0, 0
			for rec := range m.Records(dns.SectionAuthority) {
				switch rec.Type {
				case d.Type():
					links++
				case dns.TypeNSEC, dns.TypeNSEC3:
					others++
				}
			}
			// In a small zone, the same record may prove two things.
			if want := tt.want[d]; links > want || want > 0 && links == 0 || others > 0 {
				t.Errorf("%s: %s %s has %d records of the chain, want %d:\n%s", d, tt.name, tt.typ, links, want, show(t, reply.Message))
			}
		}
	}
}

// TestWithoutDO asks a signed zone as someone who knows nothing of DNSSEC: the answers are the same, byte
// by byte, as the ones of the zone that is not signed.
func TestWithoutDO(t *testing.T) {
	plain, _ := newResponder(testZones(t))
	for _, d := range []dnssec.Denial{dnssec.NSEC3, dnssec.NSEC} {
		signed, _ := newResponder(signZones(t, testZones(t), d, testKey(t, 1)))
		for _, q := range signedQuestions {
			if q.typ == dns.TypeDNSKEY || q.typ == dns.TypeRRSIG {
				continue
			}
			for _, edns := range []*dns.EDNS{nil, {UDPSize: MaxUDPSize}} {
				for _, transport := range []Transport{UDP, TCP} {
					m := ask(q.name, q.typ)
					m.edns = edns
					want, got := respond(t, plain, m.pack(t), transport), respond(t, signed, m.pack(t), transport)
					if !bytes.Equal(got.Message, want.Message) || got.Name != want.Name || got.RCode != want.RCode {
						t.Errorf("%s: %s %s:\n got %s\nwant %s", d, q.name, q.typ, show(t, got.Message), show(t, want.Message))
					}
				}
			}
		}
	}
	// And the one that asks for DNSSEC to a zone that is not signed gets the same too, with the flag.
	for _, q := range signedQuestions {
		m := ask(q.name, q.typ)
		m.edns = &dns.EDNS{UDPSize: MaxUDPSize}
		want := show(t, respond(t, plain, m.pack(t), UDP).Message)
		if got := show(t, respond(t, plain, askDO(q.name, q.typ, MaxUDPSize).pack(t), UDP).Message); got != want {
			t.Errorf("%s %s: %s, want %s", q.name, q.typ, got, want)
		}
	}
}

// TestSignedSizes asks with every size that a client may take. An answer is whole, with all its signatures
// and proofs, or it has TC and no records.
func TestSignedSizes(t *testing.T) {
	key := testKey(t, 1)
	for _, d := range []dnssec.Denial{dnssec.NSEC3, dnssec.NSEC} {
		r, _ := newResponder(signZones(t, testZones(t), d, key))
		for _, q := range signedQuestions {
			cut, whole := 0, 0
			for size := dns.MinUDPSize; size <= MaxUDPSize; size++ {
				reply := respond(t, r, askDO(q.name, q.typ, uint16(size)).pack(t), UDP)
				var m dns.Message
				must(t, m.Unpack(reply.Message))
				if len(reply.Message) > size {
					t.Fatalf("%s: %s %s: %d bytes for a client that takes %d", d, q.name, q.typ, len(reply.Message), size)
				}
				if m.Header.Truncated {
					cut++
					if n := m.Len(dns.SectionAnswer) + m.Len(dns.SectionAuthority) + m.Len(dns.SectionAdditional); n > 0 || whole > 0 || !m.HasEDNS {
						t.Fatalf("%s: %s %s, up to %d bytes: %s", d, q.name, q.typ, size, show(t, reply.Message))
					}
					continue
				}
				whole++
				if size%16 != 0 && whole > 2 { // checking takes long
					continue
				}
				if kind, err := check(t, reply, key); err != nil || kind != q.want {
					t.Fatalf("%s: %s %s, up to %d bytes: %q, %v", d, q.name, q.typ, size, kind, err)
				}
			}
		}
	}
	// A set that fits alone, and not with its signature: 60 addresses take 1001 bytes, and the signature
	// 2 of the name, 10, 18, 9 of the zone and 64 more.
	r, _ := newResponder(signZones(t, testZones(t), dnssec.NSEC3, key))
	for size, want := range map[uint16]bool{1001: true, 1103: true, 1104: false} {
		var m dns.Message
		must(t, m.Unpack(respond(t, r, askDO("many.example", dns.TypeA, size).pack(t), UDP).Message))
		if m.Header.Truncated != want {
			t.Errorf("up to %d bytes: TC %v, want %v", size, m.Header.Truncated, want)
		}
	}
	// Wildcard CNAME leading to another zone: every UDP size where the CNAME and its RRSIG fit
	// but the wildcard expansion proof does not must set TC and send no records (finishAliases).
	longLabel := strings.Repeat("a", 60)
	target := strings.Repeat("t", 60) + "." + strings.Repeat("u", 60) + ".other."
	wild := apex + "*." + longLabel + " CNAME " + target + "\n"
	qname := strings.Repeat("q", 60) + "." + longLabel + ".example"
	for _, d := range []dnssec.Denial{dnssec.NSEC3, dnssec.NSEC} {
		z := sign(t, zoneOf(t, "example", wild), d, key)
		other := zoneOf(t, "other", apex)
		r, _ := newResponder(zonesOf(z, other))
		cut, whole := 0, 0
		for size := dns.MinUDPSize; size <= MaxUDPSize; size++ {
			reply := respond(t, r, askDO(qname, dns.TypeA, uint16(size)).pack(t), UDP)
			var m dns.Message
			must(t, m.Unpack(reply.Message))
			if len(reply.Message) > size {
				t.Fatalf("%s: wildcard CNAME: %d bytes for limit %d", d, len(reply.Message), size)
			}
			if m.Header.Truncated {
				cut++
				if n := m.Len(dns.SectionAnswer) + m.Len(dns.SectionAuthority) + m.Len(dns.SectionAdditional); n > 0 || whole > 0 || !m.HasEDNS {
					t.Fatalf("%s: wildcard CNAME, up to %d bytes: %s", d, size, show(t, reply.Message))
				}
				continue
			}
			whole++
			if kind, err := check(t, reply, key); err != nil || kind != validate.Alias {
				t.Fatalf("%s: wildcard CNAME, up to %d bytes: %q, %v\n%s", d, size, kind, err, show(t, reply.Message))
			}
		}
		if cut == 0 || whole == 0 {
			t.Errorf("%s: wildcard CNAME: %d cut and %d whole (expected both)", d, cut, whole)
		}
	}
}

// TestOwnRecords asks for the records that only the server makes.
func TestOwnRecords(t *testing.T) {
	key := testKey(t, 1)
	for _, d := range []dnssec.Denial{dnssec.NSEC3, dnssec.NSEC} {
		r, _ := newResponder(signZones(t, testZones(t), d, key))
		for _, tt := range []struct {
			name string
			typ  dns.Type
			do   bool
			want map[dnssec.Denial]string // the types of the records of the answer, and then of the authority
		}{
			{"www.example", dns.TypeRRSIG, false, map[dnssec.Denial]string{dnssec.NSEC3: "RRSIG/", dnssec.NSEC: "RRSIG/"}},
			{"www.example", dns.TypeRRSIG, true, map[dnssec.Denial]string{dnssec.NSEC3: "RRSIG/", dnssec.NSEC: "RRSIG/"}},
			{"alias.example", dns.TypeRRSIG, true, map[dnssec.Denial]string{dnssec.NSEC3: "RRSIG/", dnssec.NSEC: "RRSIG/"}},
			{"x.y.example", dns.TypeRRSIG, true, map[dnssec.Denial]string{dnssec.NSEC3: "RRSIG/NSEC3 RRSIG", dnssec.NSEC: "RRSIG/NSEC RRSIG"}},
			{"x.y.example", dns.TypeRRSIG, false, map[dnssec.Denial]string{dnssec.NSEC3: "RRSIG/", dnssec.NSEC: "RRSIG/"}},
			{"b.c.example", dns.TypeRRSIG, false, map[dnssec.Denial]string{dnssec.NSEC3: "/SOA", dnssec.NSEC: "/SOA"}},
			{"www.example", dns.TypeNSEC, false, map[dnssec.Denial]string{dnssec.NSEC3: "/SOA", dnssec.NSEC: "NSEC/"}},
			{"www.example", dns.TypeNSEC, true, map[dnssec.Denial]string{dnssec.NSEC3: "/SOA RRSIG NSEC3 RRSIG", dnssec.NSEC: "NSEC RRSIG/"}},
			{"alias.example", dns.TypeNSEC, true, map[dnssec.Denial]string{dnssec.NSEC3: "CNAME RRSIG/SOA RRSIG NSEC3 RRSIG", dnssec.NSEC: "NSEC RRSIG/"}},
			// RFC 4592, section 4.8: only with this question.
			{"x.y.example", dns.TypeNSEC, true, map[dnssec.Denial]string{
				dnssec.NSEC3: "/SOA RRSIG NSEC3 RRSIG NSEC3 RRSIG NSEC3 RRSIG", dnssec.NSEC: "NSEC RRSIG/NSEC RRSIG"}},
			{"b.c.example", dns.TypeNSEC, true, map[dnssec.Denial]string{dnssec.NSEC3: "/SOA RRSIG NSEC3 RRSIG", dnssec.NSEC: "/SOA RRSIG NSEC RRSIG"}},
			{"example", dns.TypeNSEC3PARAM, false, map[dnssec.Denial]string{dnssec.NSEC3: "NSEC3PARAM/", dnssec.NSEC: "/SOA"}},
		} {
			m := ask(tt.name, tt.typ)
			m.edns = &dns.EDNS{UDPSize: MaxUDPSize, DO: tt.do}
			reply := respond(t, r, m.pack(t), UDP)
			var got dns.Message
			must(t, got.Unpack(reply.Message))
			var types []string
			for _, s := range []dns.Section{dns.SectionAnswer, dns.SectionAuthority} {
				var list []string
				for rec := range got.Records(s) {
					list = append(list, rec.Type.String())
					if s == dns.SectionAnswer && !rec.Name.Equal(got.Question.Name) {
						t.Errorf("%s: %s %s: a record of %s", d, tt.name, tt.typ, rec.Name)
					}
				}
				types = append(types, strings.Join(list, " "))
			}
			if text := strings.Join(types, "/"); text != tt.want[d] || got.Header.RCode != dns.RCodeNoError || !got.Header.Authoritative {
				t.Errorf("%s: %s %s, DO %v: %s, want %s", d, tt.name, tt.typ, tt.do, text, tt.want[d])
			}
			if tt.do && tt.typ != dns.TypeRRSIG { // the signatures of signatures do not exist
				if _, err := check(t, reply, key); err != nil {
					t.Errorf("%s: %s %s: %v", d, tt.name, tt.typ, err)
				}
			}
		}
	}
	// An NSEC3 record does not exist as a name (RFC 5155, section 7.2.8).
	zone := sign(t, zoneOf(t, "example", apex+"a A 192.0.2.1\n"), dnssec.NSEC3, key)
	link := signedZone(zone).Link(0)
	r, _ := newResponder(zonesOf(zone))
	reply := respond(t, r, askDO(link.Name().String(), dns.TypeNSEC3, MaxUDPSize).pack(t), UDP)
	if kind, err := check(t, reply, key); kind != validate.NoName {
		t.Errorf("an NSEC3 record: %q, %v", kind, err)
	}
	// Signatures that do not fit.
	wide := sign(t, zoneOf(t, "example", apex+"a A 192.0.2.1\n"), dnssec.NSEC, testKey(t, 1), testKey(t, 2), testKey(t, 3), testKey(t, 4), testKey(t, 5), testKey(t, 6))
	r, _ = newResponder(zonesOf(wide))
	for _, typ := range []dns.Type{dns.TypeRRSIG, dns.TypeNSEC} {
		if got := show(t, respond(t, r, askDO("a.example", typ, 512).pack(t), UDP).Message); got != "NOERROR AA TC OPT" {
			t.Errorf("%s that do not fit: %s", typ, got)
		}
	}
}

// TestSignedLetters asks in capital letters: every name that is also in the question is written as there,
// and so takes no more than in small ones.
func TestSignedLetters(t *testing.T) {
	key := testKey(t, 1)
	for _, d := range []dnssec.Denial{dnssec.NSEC3, dnssec.NSEC} {
		r, _ := newResponder(signZones(t, testZones(t), d, key))
		for _, q := range signedQuestions {
			small := respond(t, r, askDO(q.name, q.typ, 0).pack(t), TCP)
			large := respond(t, r, askDO(strings.ToUpper(q.name), q.typ, 0).pack(t), TCP)
			if _, err := check(t, large, key); err != nil {
				t.Errorf("%s: %s %s: %v", d, q.name, q.typ, err)
			}
			// The data that leads to another name of the zone has it in small letters.
			var m dns.Message
			must(t, m.Unpack(large.Message))
			leads := false
			for _, s := range []dns.Section{dns.SectionAnswer, dns.SectionAuthority} {
				for rec := range m.Records(s) {
					leads = leads || rec.Type == dns.TypeCNAME || rec.Type == dns.TypeMX || rec.Type == dns.TypeNS
				}
			}
			if !leads && len(large.Message) != len(small.Message) {
				t.Errorf("%s: %s %s: %d bytes, and %d in small letters\n%s", d, q.name, q.typ, len(large.Message), len(small.Message), show(t, large.Message))
			}
		}
	}
}

// TestWithheldZone has a zone that has to be signed and is not.
func TestWithheldZone(t *testing.T) {
	r, _ := newResponder(zonesOf(zoneOf(t, "example", apex+"www A 192.0.2.1\n").With(withheld{}), zoneOf(t, "other", apex)))
	for _, n := range []string{"www.example", "nothing.example", "example"} {
		for _, do := range []bool{false, true} {
			m := ask(n, dns.TypeA)
			m.edns = &dns.EDNS{UDPSize: MaxUDPSize, DO: do}
			reply := respond(t, r, m.pack(t), UDP)
			if got := show(t, reply.Message); got != "SERVFAIL OPT" || !reply.Name.IsRoot() {
				t.Errorf("%s, DO %v: %s, for %s", n, do, got, reply.Name)
			}
		}
	}
	if got := show(t, respond(t, r, ask("other", dns.TypeNS).pack(t), UDP).Message); !strings.HasPrefix(got, "NOERROR AA |") {
		t.Errorf("the other zone: %s", got)
	}
}

// TestSignedLimit has the limit of answers of a client that asks for DNSSEC: above it, what is sent is no
// longer than the query, however long the answer is.
func TestSignedLimit(t *testing.T) {
	r, _ := newResponder(signZones(t, testZones(t), dnssec.NSEC3, testKey(t, 1)))
	l, _ := newTestLimiter(1)
	sizes := [3]int{}
	query := askDO("nothing.www.example", dns.TypeA, 4096).pack(t)
	for range 4 {
		reply := respond(t, r, query, UDP)
		switch v := l.check(netip.MustParseAddr("192.0.2.99"), &reply); v {
		case pass:
			sizes[v] = len(reply.Message)
		case truncate:
			out := truncateAnswer(make([]byte, MaxUDPSize), reply.Message)
			sizes[v] = len(out)
			if got := show(t, out); got != "NXDOMAIN AA TC OPT" {
				t.Error(got)
			}
		}
	}
	if sizes[pass] < 600 || sizes[truncate] != len(query) {
		t.Errorf("an answer of %d bytes, and %d above the limit, for a query of %d", sizes[pass], sizes[truncate], len(query))
	}
}

// checkRandom makes a zone from bytes, signs it, and checks the answers to some questions.
func checkRandom(t testing.TB, data []byte, questions int) {
	next := func() (b int) {
		if len(data) > 0 {
			b, data = int(data[0]), data[1:]
		}
		return b
	}
	randomName := func() string {
		n := ""
		for range next() % 5 {
			n += []string{"a.", "*.", `\000.`, "B.", "zz."}[next()%5]
		}
		return n + "Example"
	}
	d := dnssec.Denial(next() & 1)
	lines := map[string]string{}
	for range next() % 24 {
		n, i := randomName()+".", next()%6
		if n == "Example." || i == 1 && strings.HasPrefix(n, "*") { // a wildcard delegates nothing, and resolvers do not agree on it
			continue
		}
		typ := []string{"A 192.0.2.1", "NS ns.b", "CNAME b.a", "DS 1 13 2 " + strings.Repeat("00", 32), "MX 1 a.b", "HTTPS 1 . port=1"}[i]
		key := strings.ToLower(n) + typ[:2]
		lines[key] = n + " " + typ + "\n"
		if i == 2 { // what does not go with an alias
			for _, o := range []string{"A ", "NS", "DS", "MX", "HT"} {
				delete(lines, strings.ToLower(n)+o)
			}
		} else {
			delete(lines, strings.ToLower(n)+"CN")
		}
	}
	text := apex
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range lines {
			if !yield(k) {
				return
			}
		}
	}) {
		text += lines[k]
	}
	key := testKey(t, 1)
	plain := zoneOf(t, "Example", text)
	zone := sign(t, plain, d, key)
	r, l := newResponder(zonesOf(zone))
	before, _ := newResponder(zonesOf(plain))
	for range questions {
		q := ask(randomName(), []dns.Type{dns.TypeA, dns.TypeNS, dns.TypeCNAME, dns.TypeDS, dns.TypeMX, dns.TypeHTTPS, dns.TypeTXT, dns.TypeNSEC, dns.TypeANY}[next()%9])
		q.edns = &dns.EDNS{UDPSize: MaxUDPSize, DO: true}
		for _, transport := range []Transport{UDP, TCP} {
			reply := respond(t, r, q.pack(t), transport)
			if len(l.lines) > 0 {
				t.Fatal(l.lines)
			}
			if reply.Message[2]&2 != 0 && transport == UDP {
				continue
			}
			if _, err := check(t, reply, key); err != nil {
				t.Fatalf("%s: %s %s: %v\n%s\nzone:\n%s", d, q.name, q.typ, err, show(t, reply.Message), text)
			}
		}
		if q.edns.DO = false; q.typ != dns.TypeNSEC {
			want, got := respond(t, before, q.pack(t), TCP), respond(t, r, q.pack(t), TCP)
			if !bytes.Equal(want.Message, got.Message) {
				t.Fatalf("%s %s without DO: %s, want %s", q.name, q.typ, show(t, got.Message), show(t, want.Message))
			}
		}
	}
}

func TestRandomSignedZones(t *testing.T) {
	for i := range 150 { // FuzzSignedAnswers tries many more
		var data []byte // always the same for each i
		for len(data) < 300 {
			sum := sha256.Sum256(fmt.Append(nil, i, len(data)))
			data = append(data, sum[:]...)
		}
		checkRandom(t, data, 30)
	}
}

// FuzzSignedAnswers looks for a zone and a question whose answer a resolver would refuse.
func FuzzSignedAnswers(f *testing.F) {
	f.Add([]byte{0, 3, 2, 0, 1, 1, 7, 9})
	f.Add([]byte{1, 5, 2, 0, 1, 1, 7, 9, 4, 1, 2, 3, 4, 5, 0, 1, 2, 0, 5, 3, 1, 1, 1, 1, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 2000 {
			checkRandom(t, data, 4) // checking signatures is most of the time
		}
	})
}

// BenchmarkSigned answers the common questions, with DO and without it.
func BenchmarkSigned(b *testing.B) {
	for _, d := range []dnssec.Denial{dnssec.NSEC3, dnssec.NSEC} {
		r, _ := newResponder(signZones(b, testZones(b), d, testKey(b, 1)))
		for _, q := range []struct {
			what, name string
			typ        dns.Type
		}{{"address", "www.example", dns.TypeA}, {"no name", "nothing.www.example", dns.TypeA}, {"wildcard", "x.y.example", dns.TypeTXT},
			{"delegation", "www.sub.example", dns.TypeA}, {"chain", "c4.example", dns.TypeA}} {
			for _, do := range []bool{false, true} {
				b.Run(fmt.Sprintf("%s/%s/DO=%v", d, q.what, do), func(b *testing.B) {
					m := askDO(q.name, q.typ, 4096)
					m.edns.DO = do
					query := Query{Message: m.pack(b)}
					buf := make([]byte, MaxUDPSize)
					b.ReportAllocs()
					size := 0
					for b.Loop() {
						size = len(r.Respond(buf, query).Message)
					}
					b.ReportMetric(float64(size), "bytes")
				})
			}
		}
	}
}

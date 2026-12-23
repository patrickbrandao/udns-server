package dns

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// setsOf makes sets from lines with a name, a type and data, as in a zone file. The lines of the
// same name and type that are one after the other are one set. The TTL is 3600.
func setsOf(t testing.TB, origin Name, lines string) (sets []RRset) {
	t.Helper()
	var last string
	var texts []string
	flush := func() {
		if texts == nil {
			return
		}
		owner, typ, _ := strings.Cut(last, " ")
		name, err := ParseRelativeName(owner, origin)
		must(t, err)
		kind, err := ParseType(typ)
		must(t, err)
		s, err := ParseRRset(name, kind, 3600, texts, origin)
		if err != nil {
			t.Fatalf("%s: %v", last, err)
		}
		sets = append(sets, s)
		texts = nil
	}
	for line := range strings.Lines(lines) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if key := f[0] + " " + f[1]; key != last {
			flush()
			last = key
		}
		texts = append(texts, strings.Join(f[2:], " "))
	}
	flush()
	return sets
}

func zoneOf(t testing.TB, origin, lines string) (*Zone, []Problem) {
	t.Helper()
	name := mustName(t, origin)
	return NewZone(name, setsOf(t, name, lines))
}

const apex = `
@ SOA ns1.example.net. admin.example.net. 1 7200 600 3600000 60
@ NS ns1.example.net.
`

// wildcards is the zone of RFC 4592, section 2.2.1.
const wildcards = apex + `
* TXT "this is a wildcard"
* MX 10 host1.example.
sub.* TXT "this is not a wildcard"
host1 A 192.0.2.1
_ssh._tcp.host1 SRV 0 0 22 host1.example.
_ssh._tcp.host2 SRV 0 0 22 host1.example.
subdel NS ns.example.com.
subdel NS ns.example.net.
`

// show writes a result in one line: the kind, the set and where the name is in the zone.
func show(r *Result) string {
	s := [...]string{"NotInZone", "Found", "Alias", "Redirect", "Referral", "NoData", "NoName", "NoSOA"}[r.Kind]
	if r.Set.Type != 0 {
		s += " " + r.Set.Name.String() + " " + r.Set.Type.String()
	}
	if r.Wildcard {
		s += " *"
	}
	return s
}

func TestLookup(t *testing.T) {
	const others = apex + `
@ MX 10 mail
www A 192.0.2.1
www TXT "more bytes than the address"
Deep.In.The.Tree A 192.0.2.1
alias CNAME www
sub NS ns.sub
sub NS ns.other.example.
sub DS 1 13 2 0000000000000000000000000000000000000000000000000000000000000000
ns.sub A 192.0.2.2
under.sub NS ns.sub
lame NS ns.example.net.
lamecname NS ns.example.net.
lamecname CNAME www
subcname NS ns.example.net.
subcname CNAME www
subcname DS 1 13 2 0000000000000000000000000000000000000000000000000000000000000000
star.x A 192.0.2.1
star.x TXT a
*.x CNAME www
`
	tests := []struct{ zone, name, typ, want, encloser string }{
		// RFC 4592, section 2.2.1.
		{wildcards, "host3", "MX", "Found host3.example. MX *", "@"},
		{wildcards, "host3", "A", "NoData example. SOA *", "@"},
		{wildcards, "foo.bar", "TXT", "Found foo.bar.example. TXT *", "@"},
		{wildcards, "host1", "MX", "NoData example. SOA", "host1"},
		{wildcards, "sub.*", "MX", "NoData example. SOA", "sub.*"},
		{wildcards, "_telnet._tcp.host1", "SRV", "NoName example. SOA", "_tcp.host1"},
		{wildcards, "host.subdel", "A", "Referral subdel.example. NS", ""},
		{wildcards, "ghost.*", "MX", "NoName example. SOA", "*"},
		// The other ones of section 3.3.2.
		{wildcards, "_dns._udp.host2", "SRV", "NoName example. SOA", "host2"},
		{wildcards, "_telnet._tcp.host3", "SRV", "NoData example. SOA *", "@"},
		{wildcards, "_chat._udp.host3", "TXT", "Found _chat._udp.host3.example. TXT *", "@"},
		{wildcards, "foobar.*", "TXT", "NoName example. SOA", "*"},
		// Section 2.3: in a question, an asterisk is a label like any other.
		{wildcards, "*", "TXT", "Found *.example. TXT", "*"},
		// Section 2.2.2: names without records.
		{wildcards, "_tcp.host1", "SRV", "NoData example. SOA", "_tcp.host1"},
		{wildcards, "host2", "A", "NoData example. SOA", "host2"},
		// Section 4.9: so is this wildcard, and it covers names all the same.
		{apex + "a.*.x TXT a", "b.x", "TXT", "NoData example. SOA *", "x"},
		{apex + "a.*.x TXT a", "*.x", "TXT", "NoData example. SOA", "*.x"},
		{apex + "a.*.x TXT a", "y", "TXT", "NoName example. SOA", "@"},
		// Section 4.2: not defined. Here, it delegates no name that it covers.
		{apex + "* NS ns.example.net.", "a.b", "NS", "Found a.b.example. NS *", "@"},
		{apex + "* NS ns.example.net.", "a.b", "A", "NoData example. SOA *", "@"},

		{others, "@", "SOA", "Found example. SOA", "@"},
		{others, "@", "NS", "Found example. NS", "@"},
		{others, "@", "AAAA", "NoData example. SOA", "@"},
		{others, "WwW", "a", "Found WwW.example. A", "WwW"},
		{others, "www", "TYPE1000", "NoData example. SOA", "www"},
		{others, "deep.in.the.tree", "A", "Found deep.in.the.tree.example. A", "deep.in.the.tree"},
		{others, "IN.the.tree", "A", "NoData example. SOA", "IN.the.tree"},
		{others, "n.the.tree", "A", "NoName example. SOA", "the.tree"},
		{others, "zz.zz", "A", "NoName example. SOA", "@"},
		{others, "example.com.", "A", "NotInZone", ""},
		{others, "xexample.", "A", "NotInZone", ""},
		{others, "alias", "A", "Alias alias.example. CNAME", "alias"},
		{others, "alias", "CNAME", "Found alias.example. CNAME", "alias"},
		{others, "alias", "RRSIG", "NoData example. SOA", "alias"},
		{others, "y.x", "A", "Alias y.x.example. CNAME *", "x"},
		// RFC 8482: the shortest set, and for an alias the CNAME (RFC 1034, section 3.6.2).
		{others, "www", "ANY", "Found www.example. A", "www"},
		{others, "star.x", "ANY", "Found star.x.example. TXT", "star.x"},
		{others, "alias", "ANY", "Found alias.example. CNAME", "alias"},
		{others, "in.the.tree", "ANY", "NoData example. SOA", "in.the.tree"},
		{others, "sub", "ANY", "Referral sub.example. NS", ""},
		// Delegations. The one above counts.
		{others, "sub", "A", "Referral sub.example. NS", ""},
		{others, "SUB", "NS", "Referral SUB.example. NS", ""},
		{others, "ns.sub", "A", "Referral sub.example. NS", ""},
		{others, "a.b.Under.Sub", "A", "Referral Sub.example. NS", ""},
		{others, "under.sub", "DS", "Referral sub.example. NS", ""},
		{others, "a.sub", "DS", "Referral sub.example. NS", ""},
		{others, "sub", "DS", "Found sub.example. DS", "sub"},
		{others, "lame", "DS", "NoData example. SOA", "lame"},
		{others, "lamecname", "DS", "NoData example. SOA", "lamecname"},
		{others, "LaMeCnAmE", "DS", "NoData example. SOA", "LaMeCnAmE"},
		{others, "lamecname", "A", "Referral lamecname.example. NS", ""},
		{others, "lamecname", "CNAME", "Referral lamecname.example. NS", ""},
		{others, "lamecname", "ANY", "Referral lamecname.example. NS", ""},
		{others, "a.lamecname", "DS", "Referral lamecname.example. NS", ""},
		{others, "subcname", "DS", "Found subcname.example. DS", "subcname"},
		{others, "SuBcNaMe", "DS", "Found SuBcNaMe.example. DS", "SuBcNaMe"},
		{others, "subcname", "A", "Referral subcname.example. NS", ""},
		{others, "subcname", "CNAME", "Referral subcname.example. NS", ""},
		{others, "subcname", "ANY", "Referral subcname.example. NS", ""},
		{others, "a.subcname", "DS", "Referral subcname.example. NS", ""},
		{others, "sub0", "A", "NoName example. SOA", "@"},

		{"www A 192.0.2.1", "www", "A", "Found www.example. A", "www"},
		{"www A 192.0.2.1", "www", "MX", "NoSOA", "www"},
		{"www A 192.0.2.1", "ftp", "A", "NoSOA", "@"},
		{"www A 192.0.2.1", "@", "A", "NoSOA", "@"},
		{"sub NS ns.example.net.\nsub CNAME www", "sub", "DS", "NoSOA", "sub"},
		{"sub NS ns.example.net.\nsub CNAME www\nsub DS 1 13 2 0000000000000000000000000000000000000000000000000000000000000000", "sub", "DS", "Found sub.example. DS", "sub"},
		{"", "@", "SOA", "NoSOA", "@"},
	}
	origin := mustName(t, "example")
	for _, tt := range tests {
		z, _ := zoneOf(t, "example", tt.zone)
		name, err := ParseRelativeName(tt.name, origin)
		must(t, err)
		typ, err := ParseType(tt.typ)
		must(t, err)
		r := z.Lookup(name, typ)
		if got := show(&r); got != tt.want {
			t.Errorf("%s %s: %s, want %s", tt.name, tt.typ, got, tt.want)
		}
		var encloser Name
		if tt.encloser != "" {
			encloser, err = ParseRelativeName(tt.encloser, origin)
			must(t, err)
		}
		if r.Encloser != encloser {
			t.Errorf("%s: closest encloser %s, want %s", tt.name, r.Encloser, encloser)
		}
	}
}

// TestNegativeTTL follows RFC 2308, section 3: the lowest of the TTL of the SOA and its MINIMUM.
func TestNegativeTTL(t *testing.T) {
	name := mustName(t, "Example")
	for _, tt := range []struct {
		ttl     uint32
		minimum string
		want    uint32
	}{{3600, "60", 60}, {30, "60", 30}, {3600, "4294967295", 3600}, {5, "0", 0}} {
		soa, err := ParseRRset(name, TypeSOA, tt.ttl, []string{"a b 1 2 3 4 " + tt.minimum}, name)
		must(t, err)
		z, _ := NewZone(name, []RRset{soa})
		if r := z.Lookup(mustName(t, "a.example"), TypeA); r.Kind != NoName || r.Set.TTL != tt.want {
			t.Errorf("TTL %d, minimum %s: %s with TTL %d, want %d", tt.ttl, tt.minimum, show(&r), r.Set.TTL, tt.want)
		}
		if r := z.Lookup(name, TypeSOA); r.Set.TTL != tt.ttl {
			t.Errorf("the SOA itself has TTL %d, want %d", r.Set.TTL, tt.ttl)
		}
	}
}

// additional returns what goes with the answer, in a message of the given size.
func additional(t testing.TB, z *Zone, name string, typ Type, size int) (names []string, err error) {
	t.Helper()
	r := z.Lookup(mustName(t, name), typ)
	var b Builder
	b.Reset(make([]byte, size), Header{})
	err = r.AddAdditional(&b, false, nil)
	for r := range unpack(t, string(finish(t, &b))).Records(SectionAdditional) {
		names = append(names, r.Name.String()+" "+r.Type.String())
	}
	return names, err
}

func TestAdditional(t *testing.T) {
	z, _ := zoneOf(t, "example", apex+`
www A 192.0.2.1
www A 192.0.2.2
www AAAA 2001:db8::1
www HTTPS 1 .
www TXT a
mail MX 10 www
mail MX 10 WWW.sub
mail MX 20 other.example.net.
mail MX 30 alias
mail MX 40 any.wild
null MX 0 .
_sip._udp SRV 1 1 5060 Www
_sip._udp SRV 1 1 5061 www
_no._udp SRV 0 0 0 .
alias CNAME www
*.wild A 192.0.2.3
*.wild HTTPS 1 .
svc HTTPS 0 www
svc HTTPS 2 svc
svc2 HTTPS 0 .
svc2 A 192.0.2.4
svc3 HTTPS 1 www alpn=h2 port=443
svc3 SVCB 1 www.sub port=53
sub NS ns.elsewhere
sub NS ns.SUB
sub NS sub
sub NS mail.other
sub A 192.0.2.5
ns.sub A 192.0.2.6
ns.sub AAAA 2001:db8::6
www.sub A 192.0.2.7
other NS mail.other
mail.other A 192.0.2.8
ns.elsewhere A 192.0.2.9
`)
	for _, tt := range []struct {
		name string
		typ  Type
		want string
	}{
		{"mail.example", TypeMX, "WWW.sub.example. A, www.example. A, www.example. A, www.example. AAAA, any.wild.example. A"},
		{"null.example", TypeMX, ""},
		{"_sip._udp.example", TypeSRV, "Www.example. A, Www.example. A, Www.example. AAAA"},
		{"_no._udp.example", TypeSRV, ""},
		{"mail.example", TypeANY, ""}, // RFC 8482: a short answer
		{"alias.example", TypeA, ""},
		{"www.example", TypeTXT, ""},
		// RFC 9460: section 4.1, and 2.5.2 for the target that is a single dot.
		{"WWW.example", TypeHTTPS, "WWW.example. A, WWW.example. A, WWW.example. AAAA"},
		{"a.wild.example", TypeHTTPS, "a.wild.example. A"},
		{"svc.example", TypeHTTPS, "www.example. A, www.example. A, www.example. AAAA, www.example. HTTPS"},
		{"svc2.example", TypeHTTPS, ""},
		{"svc3.example", TypeHTTPS, "www.example. A, www.example. A, www.example. AAAA, www.example. HTTPS"},
		{"svc3.example", TypeSVCB, "www.sub.example. A"},
		// In a referral, the servers that are inside come first (RFC 9471).
		{"a.sub.example", TypeA, "ns.SUB.example. A, ns.SUB.example. AAAA, sub.example. A, ns.elsewhere.example. A, mail.other.example. A"},
	} {
		got, err := additional(t, z, tt.name, tt.typ, 4096)
		if must(t, err); strings.Join(got, ", ") != tt.want {
			t.Errorf("%s %s:\n got %s\nwant %s", tt.name, tt.typ, strings.Join(got, ", "), tt.want)
		}
	}

	// At the root, the target that is a single dot is not taken for the name of the record.
	root, _ := zoneOf(t, ".", "@ HTTPS 1 .\n@ SVCB 1 .\n@ A 192.0.2.1")
	for _, typ := range []Type{TypeHTTPS, TypeSVCB} {
		if got, err := additional(t, root, ".", typ, 512); err != nil || len(got) > 0 {
			t.Errorf("%s of the root: %v, %v", typ, got, err)
		}
	}

	// In an answer with authority, even the servers inside the zone are optional.
	own, _ := zoneOf(t, "example", "@ NS ns\nns A 192.0.2.1")
	if got, err := additional(t, own, "example", TypeNS, headerLen); err != nil || len(got) > 0 {
		t.Errorf("servers of the zone: %v, %v", got, err)
	}
	if got, _ := additional(t, own, "example", TypeNS, 512); len(got) != 1 {
		t.Errorf("servers of the zone: %v", got)
	}
	// The server of this delegation is not inside it, even if its address is the one of the wildcard.
	wild, _ := zoneOf(t, "example", apex+"* NS ns\n* A 192.0.2.1")
	if got, err := additional(t, wild, "*.example", TypeNS, headerLen); err != nil || len(got) > 0 {
		t.Errorf("server outside the delegation: %v, %v", got, err)
	}
	if got, _ := additional(t, wild, "*.example", TypeNS, 512); len(got) != 1 {
		t.Errorf("server outside the delegation: %v", got)
	}
	// Less room each time. The three sets that the referral needs have 3 records.
	for size := headerLen; size < 200; size++ {
		got, err := additional(t, z, "a.sub.example", TypeA, size)
		if len(got) < 3 != errors.Is(err, ErrNoSpace) || err != nil && !errors.Is(err, ErrNoSpace) {
			t.Errorf("referral in %d bytes: %v, %v", size, got, err)
		}
		// A set is there whole or not at all, and no error: a client can ask for the addresses.
		got, err = additional(t, z, "_sip._udp.example", TypeSRV, size)
		if len(got) == 1 || err != nil {
			t.Errorf("addresses in %d bytes: %v, %v", size, got, err)
		}
	}
}

// TestAdditionalRoom has sets that do not fit before others that do. The answer that goes out also
// without some of them has all that fit; the other one, none after the first that does not.
func TestAdditionalRoom(t *testing.T) {
	lines := func(owner string, typ, n int) (s string) {
		for i := range n {
			s += owner + []string{" A 192.0.2.", " AAAA 2001:db8::"}[typ] + strconv.Itoa(i+1) + "\n"
		}
		return s
	}
	z, _ := zoneOf(t, "example", apex+"sub NS a.sub\nsub NS b.sub\nsub NS c.sub\nsub NS d\nmx MX 1 a.sub\nmx MX 2 b.sub\n"+
		lines("a.sub", 0, 2)+lines("a.sub", 1, 9)+lines("b.sub", 0, 9)+lines("c.sub", 0, 1)+lines("d", 0, 1))
	const a, b = "a.sub.example. A, a.sub.example. A", "c.sub.example. A"
	for _, tt := range []struct {
		name    string
		typ     Type
		size    int
		partial bool
		want    string
		missing bool
	}{
		{"x.sub.example", TypeA, 200, false, a, true},
		{"x.sub.example", TypeA, 200, true, a + ", " + b + ", d.example. A", true},
		{"x.sub.example", TypeA, 90, true, a + ", " + b, true},
		{"x.sub.example", TypeA, 30, true, "", true},
		{"mx.example", TypeMX, 250, false, a, false},
		{"mx.example", TypeMX, 250, true, a + strings.Repeat(", b.sub.example. A", 9), false},
	} {
		var m Builder
		buf := make([]byte, tt.size)
		for i := range buf {
			buf[i] = 0xee
		}
		m.Reset(buf, Header{})
		r := z.Lookup(mustName(t, tt.name), tt.typ)
		err := r.AddAdditional(&m, tt.partial, nil)
		if errors.Is(err, ErrNoSpace) != tt.missing || err != nil && !tt.missing {
			t.Errorf("%s in %d bytes, partial %v: %v", tt.name, tt.size, tt.partial, err)
		}
		msg := finish(t, &m)
		var got []string
		for r := range unpack(t, string(msg)).Records(SectionAdditional) {
			got = append(got, r.Name.String()+" "+r.Type.String())
		}
		if got := strings.Join(got, ", "); got != tt.want {
			t.Errorf("%s in %d bytes, partial %v:\n got %s\nwant %s", tt.name, tt.size, tt.partial, got, tt.want)
		}
		// What does not fit is not written, for its name at most: there may be thousands of sets.
		if rest := buf[min(len(buf), len(msg)+len("\x01b\x03sub\x07example\x00")):]; len(bytes.Trim(rest, "\xee")) > 0 {
			t.Errorf("%s in %d bytes, partial %v: the sets left out were written: %x", tt.name, tt.size, tt.partial, rest)
		}
	}
}

// TestBadDataInZone has a set that did not come from NewRRset: the zone is made all the same, and
// the error is for who writes the message.
func TestBadDataInZone(t *testing.T) {
	name := mustName(t, "example")
	sets := setsOf(t, name, "@ MX 10 mail\nwww CNAME x")
	z, problems := NewZone(name, append(sets,
		RRset{Name: name, Type: TypeSOA, data: [][]byte{{1}}},
		RRset{Name: name, Type: TypeNS, data: [][]byte{{1}}},
		RRset{Name: name, Type: TypeA},
		RRset{Name: mustName(t, "mail.example"), Type: TypeA, data: [][]byte{{1}}},
		RRset{Name: mustName(t, "alias.example"), Type: TypeCNAME, data: [][]byte{{1}}}))
	if r := z.Lookup(name, TypeA); r.Kind != NoData {
		t.Errorf("a set without records: %s", show(&r))
	}
	if len(problems) == 0 {
		t.Error("no problem")
	}
	var b Builder
	b.Reset(make([]byte, 512), Header{})
	r := z.Lookup(name, TypeNS)
	if err := r.Set.AddTo(&b, SectionAnswer); !errors.Is(err, ErrData) {
		t.Errorf("malformed data: %v", err)
	}
	r = z.Lookup(name, TypeMX)
	r.extra = append(r.extra, extra{set: RRset{Type: TypeNS, data: [][]byte{{1}}}})
	if err := r.AddAdditional(&b, false, nil); !errors.Is(err, ErrData) {
		t.Errorf("malformed additional data: %v", err)
	}
}

func TestZoneProblems(t *testing.T) {
	const soa, ns = "@ SOA ns1.example.net. a.b. 1 2 3 4 5\n", "@ NS ns1.example.net.\n"
	for _, tt := range []struct {
		lines string
		want  []string // a warning begins with "warning: "
		errs  []error
	}{
		{apex, nil, nil},
		{wildcards, nil, nil},
		{ns, []string{"example. SOA: the zone has no SOA record"}, []error{ErrNoSOA}},
		{soa, []string{"example. NS: the zone has no NS record at its own name"}, []error{ErrNoNS}},
		{soa + "www NS ns1.example.net.", []string{"example. NS: "}, []error{ErrNoNS}},
		{"", []string{"example. SOA: ", "example. NS: "}, []error{ErrNoSOA, ErrNoNS}},
		{apex + "www SOA a. b. 1 2 3 4 5", []string{"www.example. SOA: only"}, []error{ErrSOAPlace}},
		{apex + "www.example.com. A 192.0.2.1", []string{"www.example.com. A: the name is not in the zone"}, []error{ErrOutOfZone}},
		{apex + "www A 192.0.2.1\nx A 192.0.2.1\nWWW A 192.0.2.2", []string{"WWW.example. A: the zone has another"}, []error{ErrRepeatedSet}},

		{apex + "www CNAME a.b.\nwww A 192.0.2.1\nwww TXT a", []string{"www.example. CNAME: a name with a CNAME"}, []error{ErrCNAMEAlone}},
		{apex + `www CNAME a.b.` + "\n" + `www NSEC a.b. A`, nil, nil},
		{apex + "@ CNAME a.b.", []string{"example. CNAME: the name of the zone"}, []error{ErrApexCNAME}},

		{apex + "alias CNAME www\nwww A 192.0.2.1\n@ MX 10 alias", []string{"example. MX exchange alias.example.: the name is an alias"}, []error{ErrTargetAlias}},
		{apex + "alias CNAME a.b.\n_a._b SRV 1 2 3 ALIAS", []string{"_a._b.example. SRV target ALIAS.example.: "}, []error{ErrTargetAlias}},
		{apex + "alias CNAME a.b.\nsub NS alias", []string{"sub.example. NS name server alias.example.: "}, []error{ErrTargetAlias}},
		{soa + "@ NS alias\nalias CNAME a.b.", []string{"example. NS name server alias.example.: "}, []error{ErrTargetAlias}},
		{apex + "* CNAME a.b.\n@ MX 10 mail", []string{"example. MX exchange mail.example.: "}, []error{ErrTargetAlias}},
		{apex + "alias CNAME a.b.\n@ HTTPS 1 alias", nil, nil}, // RFC 9460, section 2.4.2, allows it
		{apex + "@ MX 10 a.b.\nsub NS c.d.\n@ TXT a", nil, nil},
		// What is below a delegation is of another zone.
		{apex + "sub NS c.d.\na.sub CNAME a.b.\n@ MX 10 a.sub", []string{"warning: a.sub.example. CNAME: the name is delegated"}, []error{ErrDelegated}},

		{apex + "@ MX 10 mail", []string{"warning: example. MX exchange mail.example.: the name has no address"}, []error{ErrNoAddress}},
		{apex + "sub NS ns.sub", []string{"warning: sub.example. NS name server ns.sub.example.: "}, []error{ErrNoAddress}},
		{apex + "sub NS ns.sub\nns.sub A 192.0.2.1", nil, nil},
		{apex + "sub NS ns.other\nother NS c.d.", nil, nil},
		{apex + "sub NS c.d.\nsub TXT a\na.sub TXT a\nb.sub A 192.0.2.1\nb.sub NS c.d.\nsub DS 1 1 99 00",
			[]string{"warning: sub.example. TXT: ", "warning: a.sub.example. TXT: ", "warning: b.sub.example. NS: "},
			[]error{ErrDelegated, ErrDelegated, ErrDelegated}},
		{apex + "@ DS 1 1 99 00\nwww DS 1 1 99 00", []string{"warning: example. DS: ", "warning: www.example. DS: "}, []error{ErrLoneDS, ErrLoneDS}},
		{apex + "*.a NS c.d.", []string{"*.a.example. NS: a wildcard"}, []error{ErrWildcardNS}},
		{apex + "a CNAME b", []string{"warning: a.example. CNAME target b.example.: the alias leads to"}, []error{ErrAliasEnd}},
		{apex + "a CNAME b\nb CNAME A", []string{"warning: a.example. CNAME target b.example.: ", "warning: b.example. CNAME target A.example.: "}, []error{ErrAliasLoop, ErrAliasLoop}},
		// What the zone does not know is no problem: a name of another zone, below a delegation or at
		// it, and whether a name exists, without a SOA.
		{apex + "sub NS c.d.\na CNAME x.sub", nil, nil},
		{apex + "a CNAME sub\nsub NS c.d.\nsub CNAME a", []string{"sub.example. CNAME: a name with a CNAME", "warning: sub.example. CNAME: the name is delegated"},
			[]error{ErrCNAMEAlone, ErrDelegated}},
		{ns + "a CNAME b", []string{"example. SOA: the zone has no SOA record"}, []error{ErrNoSOA}},
		{apex + "a CNAME a", []string{"warning: a.example. CNAME target a.example.: the alias is in a loop"}, []error{ErrAliasLoop}},
		{apex + "1 CNAME 2\n2 CNAME 3\n3 CNAME 4\n4 CNAME 5\n5 CNAME 6\n6 CNAME 7\n7 CNAME 8\n8 CNAME 9\n9 A 192.0.2.1", nil, nil},
		{apex + "0 CNAME 1\n1 CNAME 2\n2 CNAME 3\n3 CNAME 4\n4 CNAME 5\n5 CNAME 6\n6 CNAME 7\n7 CNAME 8\n8 CNAME 9\n9 A 192.0.2.1",
			[]string{"warning: 0.example. CNAME target 1.example.: "}, []error{ErrAliasLoop}},
	} {
		_, problems := zoneOf(t, "example", tt.lines)
		ok := len(problems) == len(tt.want)
		var got []string
		for i := range problems {
			p := &problems[i]
			text := p.Error()
			if p.Warning {
				text = "warning: " + text
			}
			got = append(got, text)
			ok = ok && strings.HasPrefix(text, tt.want[i]) && errors.Is(p, tt.errs[i])
		}
		if !ok {
			t.Errorf("%s\n got %q\nwant %q", tt.lines, got, tt.want)
		}
	}
}

// TestCheckPlace compares what the store asks before an edit with what NewZone then says.
func TestCheckPlace(t *testing.T) {
	zone := mustName(t, "a.example")
	for _, owner := range []string{"a.example", "A.Example", "b.a.example", "example", "ba.example", "b.example", "."} {
		for _, typ := range []Type{TypeSOA, TypeCNAME, TypeA} {
			name := mustName(t, owner)
			var want error
			switch {
			case !name.IsSubdomainOf(zone):
				want = ErrOutOfZone
			case typ == TypeSOA && !name.Equal(zone):
				want = ErrSOAPlace
			case typ == TypeCNAME && name.Equal(zone):
				want = ErrApexCNAME
			}
			if err := CheckPlace(zone, name, typ); !errors.Is(err, want) {
				t.Errorf("%s %s: %v, want %v", owner, typ, err, want)
			}
			z, problems := NewZone(zone, []RRset{{Name: name, Type: typ, data: [][]byte{{0}}}})
			if left := len(z.nodes) == 0; left != (want != nil) || left && !errors.Is(&problems[0], want) {
				t.Errorf("%s %s: left out %v, %v; want %v", owner, typ, left, problems, want)
			}
		}
	}
}

// TestRepeatedSet keeps the first of two sets with the same name and type.
func TestRepeatedSet(t *testing.T) {
	z, _ := zoneOf(t, "example", apex+"a TXT 1\nb TXT 1\na TXT 2")
	r := z.Lookup(mustName(t, "a.example"), TypeTXT)
	if got := string(r.Set.data[0]); got != "\x011" {
		t.Errorf("answered with %q", got)
	}
	// The other ones are not there for any question: neither for ANY, which takes the shortest.
	z, problems := zoneOf(t, "example", apex+"a TXT first-one\nb TXT 1\nA TXT 2\na MX 1 a.b.\na TXT 34\nA MX 2 a.b.")
	r = z.Lookup(mustName(t, "a.example"), TypeANY)
	if got := string(r.Set.data[0]); r.Set.Type != TypeMX || got != "\x00\x01\x01a\x01b\x00" {
		t.Errorf("ANY answered with %s %q", r.Set.Type, got)
	}
	z2, _ := zoneOf(t, "example", apex+"a TXT first\nb TXT 1\nA TXT 2")
	r = z2.Lookup(mustName(t, "a.example"), TypeANY)
	if got := string(r.Set.data[0]); got != "\x05first" {
		t.Errorf("ANY answered with %q", got)
	}
	if n := len(z.nodes[1].sets); n != 2 || len(problems) != 3 {
		t.Errorf("%d sets and %d problems, want 2 and 3", n, len(problems))
	}
}

// TestManyTypes has a name with sets of many types, given in any order.
func TestManyTypes(t *testing.T) {
	name, owner := mustName(t, "example"), mustName(t, "a.example")
	const count = 1000
	size := func(i int) int { return 2 + (i*7919+count/2)%count/2 } // each one of two types, 2 the lowest
	var sets []RRset
	for i := range count {
		i = i * 1009 % count // any order
		s, err := NewRRset(owner, Type(1000+i), 1, [][]byte{make([]byte, size(i))})
		must(t, err)
		sets = append(sets, s)
	}
	z, _ := NewZone(name, append(sets, setsOf(t, name, apex+"a A 192.0.2.1\nb MX 1 a")...))
	for i := range count {
		if r := z.Lookup(owner, Type(1000+i)); r.Kind != Found || r.Set.Type != Type(1000+i) || len(r.Set.data[0]) != size(i) {
			t.Fatalf("type %d: %s", 1000+i, show(&r))
		}
	}
	for _, typ := range []Type{TypeNS, 999, 1000 + count, 65535} {
		if r := z.Lookup(owner, typ); r.Kind != NoData {
			t.Errorf("type %d: %s", typ, show(&r))
		}
	}
	// Of the shortest ones, the one of the lowest type. The address has 4 bytes.
	want := Type(0)
	for i := range count {
		if size(i) == 2 {
			want = Type(1000 + i)
			break
		}
	}
	if r := z.Lookup(owner, TypeANY); r.Kind != Found || r.Set.Type != want {
		t.Errorf("ANY: %s, want type %d", show(&r), want)
	}
	if got, err := additional(t, z, "b.example", TypeMX, 512); err != nil || len(got) != 1 || got[0] != "a.example. A" {
		t.Errorf("address of the name with many types: %v, %v", got, err)
	}

	// The search counts on the order, and looks at a few sets: one that is out of its place is not
	// found, as it would be by looking at all of them.
	n := node{sets: []zoneSet{{RRset: RRset{Type: 9}}, {RRset: RRset{Type: 1}}, {RRset: RRset{Type: 2}}, {RRset: RRset{Type: 3}}}}
	if n.set(9) != nil || n.set(2) != &n.sets[2] {
		t.Error("the search is not by halves")
	}
}

// TestAliasChainWork makes a zone whose aliases are a single chain. There is no allocation for each
// alias: their targets are names that the zone has. And each one is looked for once, whatever the
// number of aliases that lead to it: what its data says later changes nothing.
func TestAliasChainWork(t *testing.T) {
	const count = 500
	name := mustName(t, "example")
	sets := setsOfShape(t, name, count, zoneShapes["one chain of aliases"])
	if n := testing.AllocsPerRun(5, func() { NewZone(name, sets) }); n > 100 {
		t.Errorf("%v allocations for %d aliases", n, count)
	}
	_, problems := NewZone(name, sets)
	aliases := count - 2 // without the SOA and the NS
	if len(problems) != aliases {
		t.Fatalf("%d problems, want %d", len(problems), aliases)
	}
	ends := 0
	for i := range problems {
		p := &problems[i]
		if errors.Is(p, ErrAliasEnd) {
			ends++
		} else if !errors.Is(p, ErrAliasLoop) {
			t.Fatal(p)
		}
		number := func(n Name) int {
			v, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(n.String(), "a"), ".example."))
			must(t, err)
			return v
		}
		if number(p.Target) != number(p.Name)+1 {
			t.Fatalf("%v: wrong target", p)
		}
	}
	if ends != MaxAliases {
		t.Errorf("%d aliases lead to the name that does not exist, want %d", ends, MaxAliases)
	}

	z, _ := zoneOf(t, "example", apex+"a CNAME b\nb CNAME c\nc A 192.0.2.1")
	c := checker{z: z}
	before := c.follow(1)
	z.nodes[1].sets[0].data = [][]byte{[]byte("\x01x\x00")}
	if after := c.follow(1); before != after || before != (alias{toAlias, 2}) {
		t.Errorf("the alias leads to %v, and then to %v", before, after)
	}
}

func TestZones(t *testing.T) {
	var zones []*Zone
	for _, name := range []string{"b.example", "example", "a.b.example", "c.example", "x.c.example", "net", "Example"} {
		z, _ := zoneOf(t, name, apex+"b NS ns.example.net.\nb.b NS ns.example.net.")
		zones = append(zones, z)
	}
	all := NewZones(zones)
	last := zones[len(zones)-1]
	for _, tt := range []struct {
		name string
		typ  Type
		want string
	}{
		{"example", TypeA, "Example."},
		{"www.EXAMPLE", TypeA, "Example."},
		{"b.example", TypeA, "b.example."},
		{"x.b.example", TypeA, "b.example."},
		{"a.b.example", TypeA, "a.b.example."},
		{"z.z.z.a.b.example", TypeA, "a.b.example."},
		{"bb.example", TypeA, "Example."},
		{"c.example", TypeNS, "c.example."},
		{"d.c.example", TypeA, "c.example."},
		{"net", TypeA, "net."},
		{"nets", TypeA, ""},
		{"com", TypeA, ""},
		{".", TypeA, ""},
		{"a.a", TypeA, ""},
		// The DS is in the zone above, when the delegation is.
		{"b.example", TypeDS, "Example."},
		{"a.b.example", TypeDS, "a.b.example."}, // there is no delegation in b.example
		{"c.example", TypeDS, "c.example."},
		{"x.b.example", TypeDS, "b.example."},
		{"example", TypeDS, "Example."},
		{"net", TypeDS, "net."},
	} {
		z := all.Find(mustName(t, tt.name), tt.typ)
		got := ""
		if z != nil {
			got = z.Name().String()
		}
		if got != tt.want {
			t.Errorf("%s %s: zone %q, want %q", tt.name, tt.typ, got, tt.want)
		}
	}
	if z := all.Find(mustName(t, "example"), TypeA); z != last {
		t.Error("the first of two zones with the same name counts")
	}
	if z := NewZones(nil).Find(mustName(t, "example"), TypeDS); z != nil {
		t.Errorf("no zones, and found %s", z.Name())
	}
	root, _ := zoneOf(t, ".", apex+"example NS ns.example.net.")
	all = NewZones([]*Zone{last, root})
	for name, want := range map[string]*Zone{".": root, "com": root, "a.com": root, "a.example": last} {
		if z := all.Find(mustName(t, name), TypeA); z != want {
			t.Errorf("%s: zone %s", name, z.Name())
		}
	}
	if z := all.Find(mustName(t, "example"), TypeDS); z != root {
		t.Errorf("DS of example in the zone %s", z.Name())
	}
	// The grandparent does not have the delegation, but one above it: it is not the parent zone.
	above, _ := zoneOf(t, "example", apex+"b NS ns.example.net.\na.b NS ns.example.net.")
	below, _ := zoneOf(t, "a.b.example", apex)
	if z := NewZones([]*Zone{above, below}).Find(mustName(t, "a.b.example"), TypeDS); z != below {
		t.Errorf("DS in the zone %s", z.Name())
	}
}

// model answers as RFC 1034, section 4.3.2, with the words of RFC 4592, says it: label by label
// from the zone down, with a list of the names that exist.
type model struct {
	name  Name
	names map[Name][]RRset // in lower case; without sets when it is only the parent of another
}

func newModel(name Name, sets []RRset) *model {
	m := &model{name, map[Name][]RRset{name.Lower(): nil}}
	for _, s := range sets {
		owner := s.Name.Lower()
		if !owner.IsSubdomainOf(name) || s.Type == TypeCNAME && owner.Equal(name) {
			continue
		}
		if !slices.ContainsFunc(m.names[owner], func(o RRset) bool { return o.Type == s.Type }) {
			m.names[owner] = append(m.names[owner], s)
		}
		for n := owner; !n.Equal(name); n = n.Parent() {
			m.names[n] = append(m.names[n], []RRset{}...)
		}
	}
	return m
}

func (m *model) has(n Name, t Type) bool {
	return slices.ContainsFunc(m.names[n], func(s RRset) bool { return s.Type == t })
}

func (m *model) lookup(name Name, t Type) (want string, encloser Name) {
	if !name.IsSubdomainOf(m.name) {
		return "NotInZone", Name{}
	}
	var path []Name // from the name up to the zone, without it
	for n := name; !n.Equal(m.name); n = n.Parent() {
		path = append(path, n)
	}
	encloser = name.suffixAs(m.name)
	for i := len(path) - 1; i >= 0; i-- {
		n := path[i]
		if _, ok := m.names[n.Lower()]; !ok {
			break
		}
		if m.has(n.Lower(), TypeNS) {
			if i > 0 || t != TypeDS {
				return "Referral " + n.String() + " NS", Name{}
			}
			if m.has(n.Lower(), TypeDS) {
				return "Found " + name.String() + " DS", n
			}
			return "NoData " + name.suffixAs(m.name).String() + " SOA", n
		}
		encloser = n
	}
	source, star := encloser.Lower(), ""
	if encloser != name {
		source, star = Name{"\x01*" + source.wire}, " *"
		if _, ok := m.names[source]; !ok {
			return "NoName " + name.suffixAs(m.name).String() + " SOA", encloser
		}
	}
	switch {
	case m.has(source, TypeCNAME) && t != TypeCNAME:
		return "Alias " + name.String() + " CNAME" + star, encloser
	case m.has(source, t):
		return "Found " + name.String() + " " + t.String() + star, encloser
	}
	return "NoData " + name.suffixAs(m.name).String() + " SOA" + star, encloser
}

// checkModel makes a zone as data says and compares its answers with the ones of the model.
func checkModel(t *testing.T, data []byte) {
	labels := []string{"a", "*", "\x00", "\x01", "B", "a\x00", "\x01\x01", "aa"}
	types := []Type{TypeA, TypeNS, TypeCNAME, TypeDS, TypeMX}
	texts := []string{"192.0.2.1", "a.example.", "a.example.", "1 1 99 00", "1 a.example."}
	name := mustName(t, "example")
	next := func() (c int) {
		if len(data) > 0 {
			c, data = int(data[0]), data[1:]
		}
		return c
	}
	random := func() Name {
		n := name
		for c := next(); c&3 != 0; c = next() {
			label := labels[c>>2&7]
			if n.NumLabels() == 20 {
				break
			}
			n = Name{string(byte(len(label)&0x3f)) + label + n.wire}
		}
		return n
	}
	sets := setsOf(t, name, "@ SOA a. b. 1 2 3 4 5")
	var asked []Name
	for range next() % 16 {
		i := next() % len(types)
		n := random()
		s, err := ParseRRset(n, types[i], 1, []string{texts[i]}, name)
		must(t, err)
		sets = append(sets, s)
		asked = append(asked, n, n.Parent(), Name{"\x01a" + n.wire}, Name{"\x01*" + n.wire}, Name{"\x01a" + n.Parent().wire})
	}
	asked = append(asked, name, random(), random())
	z, _ := NewZone(name, sets)
	m := newModel(name, sets)
	for _, n := range asked {
		if len(n.wire) > maxWire {
			continue
		}
		for _, typ := range append(types, TypeTXT) {
			want, encloser := m.lookup(n, typ)
			if r := z.Lookup(n, typ); show(&r) != want || r.Encloser != encloser {
				t.Fatalf("%s %s: %s below %s, want %s below %s; zone %v", n, typ, show(&r), r.Encloser, want, encloser, m.names)
			}
		}
	}
}

func TestLookupModel(t *testing.T) {
	rnd := random(1)
	for range 100 {
		data := make([]byte, 100)
		for i := range data {
			data[i] = byte(rnd.Uint32N(256) & 0xff)
		}
		checkModel(t, data)
	}
}

func FuzzLookupModel(f *testing.F) {
	f.Add([]byte{3, 0, 1, 5, 0, 1, 9, 0, 2, 17, 5, 0})
	f.Fuzz(checkModel)
}

// TestKeyOrder compares the order of the keys with the one of Name.Compare.
func TestKeyOrder(t *testing.T) {
	var names []Name
	for _, s := range []string{".", "example", "a.example", "yljkjljk.a.example", "Z.a.example", "zABC.a.EXAMPLE", "z.example",
		`\001.z.example`, `*.z.example`, `\200.z.example`, `\000.example`, `\000\000.example`, `\000\001.example`, `\001\000.example`,
		`\002.example`, `a.\000.example`, `a\000.example`, `a\001.example`, `a\002.example`, `b.a\000.example`, "aa.example", "e", "f"} {
		names = append(names, mustName(t, s))
	}
	key := func(n Name) string {
		var buf keyBuffer
		key, _ := appendKey(buf[:0], n.wire, Name{})
		return string(key)
	}
	for _, a := range names {
		for _, b := range names {
			if got, want := cmp.Compare(key(a), key(b)), a.Compare(b); got != want {
				t.Errorf("%s and %s: %d, want %d", a, b, got, want)
			}
			if got, want := under(key(a), key(b)), a.IsSubdomainOf(b); got != want {
				t.Errorf("%s below %s: %v, want %v", a, b, got, want)
			}
		}
	}
	// The longest key: every byte takes two.
	long := Name{strings.Repeat("\x3f"+strings.Repeat("\x01", 63), 3) + "\x3d" + strings.Repeat("\x00", 61)}
	if n := len(key(long)); long.Len() != MaxNameLen || n > len(keyBuffer{}) {
		t.Errorf("key of %d bytes for a name of %d", n, long.Len())
	}
	z, _ := zoneOf(t, ".", apex+"* A 192.0.2.1")
	if r := z.Lookup(long, TypeA); r.Kind != Found || !r.Wildcard || !r.Encloser.IsRoot() {
		t.Errorf("longest name: %s", show(&r))
	}
}

// checkKey compares appendKey with a plain way of making the same key, and the target that the
// checks find in data with the one of DataTarget.
func checkKey(t *testing.T, zone Name, typ Type, data []byte) {
	var buf keyBuffer
	prefix := string([]byte{7, 0, 7})
	if target, ok := DataTarget(typ, data); ok {
		var want []byte
		for n := target; n.Len() > zone.Len(); n = n.Parent() {
			var label []byte
			for _, c := range []byte(n.wire[1 : 1+n.wire[0]]) {
				if c = lower(c); c <= 1 {
					label = append(label, 1)
					c++
				}
				label = append(label, c)
			}
			want = append(append(label, 0), want...)
		}
		key, ok := appendKey([]byte(prefix), target.wire, zone)
		if ok != target.IsSubdomainOf(zone) || ok && string(key) != prefix+string(want) {
			t.Fatalf("key of %s in %s: %x, %v; want %x", target, zone, key, ok, want)
		}
	}
	owner := Name{"\x01o" + zone.wire}
	c := checker{z: &Zone{name: zone}}
	wire, key, self, ok := c.target(buf[:0], &zoneSet{RRset: RRset{Name: owner, Type: typ}}, data)
	if ValidateData(typ, data) != nil {
		// What matters is that there is no panic, and no name that is not valid.
		if n, valid := plainName(append(bytes.Clone(wire), 0)); ok && (!valid || n != len(wire)) {
			t.Fatalf("%s %x: the name %x", typ, data, wire)
		}
		return
	}
	want, known := DataTarget(typ, data)
	wantSelf := isService(typ) && want.IsRoot() && binary.BigEndian.Uint16(data) != 0
	name := Name{string(wire)}
	if wantSelf {
		name, want = owner, owner
	}
	if wantOK := known && want.IsSubdomainOf(zone); ok != wantOK || ok && (name != want || self != wantSelf) {
		t.Fatalf("%s %x: %s, self %v, %v; want %s, %v, %v", typ, data, name, self, ok, want, wantSelf, wantOK)
	}
	if again, inZone := appendKey(nil, want.wire, zone); ok && (!inZone || !bytes.Equal(key, again)) {
		t.Fatalf("%s %x: key %x, want %x", typ, data, key, again)
	}
}

var targetTypes = []Type{TypeNS, TypeCNAME, TypeMX, TypeSRV, TypeSVCB, TypeHTTPS, TypeA}

func TestKeyAndTarget(t *testing.T) {
	zones := []Name{{}, mustName(t, "example"), mustName(t, "B.a"), {"\x01\x01"}}
	ends := []string{"\x00", "\x07example\x00", "\x07EXAMPLE\x00", "\x01b\x01a\x00", "\x01a\x00", "\x01\x01\x00", "\x00\x00", "", "\x40",
		"\x08\x07example\x00", "\x09\x07example\x00", "\x03\x01b\x01a\x00", "\x07exampl\x00"}
	labels := []string{"\x01a", "\x01A", "\x01\x00", "\x01\x01", "\x02\x01a", "\x02b\x00", "\x03www", "\x3f" + strings.Repeat("Z", 63),
		"\x3f" + strings.Repeat("\x01", 63), "\x00", "\x40", "\xc0\x0c", "\x02a"}
	rnd := random(1)
	for range 5000 {
		typ := targetTypes[rnd.IntN(len(targetTypes))]
		size, _ := targetPrefix(typ)
		data := []byte([]string{"\x00\x00\x00\x00\x00\x00", "\x00\x01\x00\x00\x00\x00"}[rnd.IntN(2)][:size])
		for range rnd.IntN(6) {
			// Most names are valid, and some are of 255 bytes or longer.
			label := labels[rnd.IntN(9)]
			if rnd.IntN(20) == 0 {
				label = labels[rnd.IntN(len(labels))]
			}
			if rnd.IntN(20) == 0 {
				label = strings.Repeat(label, 1+rnd.IntN(127))
			}
			data = append(data, label...)
		}
		data = append(data, ends[rnd.IntN(len(ends))]...)
		checkKey(t, zones[rnd.IntN(len(zones))], typ, data)
	}
}

func FuzzKeyAndTarget(f *testing.F) {
	f.Add("\x01b\x01a\x00", uint8(0), []byte("\x01\x00\x01b\x01a\x00"))
	f.Add("\x00", uint8(4), []byte("\x00\x01\x00"))
	f.Fuzz(func(t *testing.T, zone string, typ uint8, data []byte) {
		n, ok := plainName([]byte(zone))
		if ok && n < maxWire-2 {
			checkKey(t, Name{zone[:n]}, targetTypes[int(typ)%len(targetTypes)], data)
		}
	})
}

// largeSets returns a zone of n sets, with the shapes that take the longest: names of many
// labels, wildcards, aliases and delegations.
func largeSets(t testing.TB, n int) (Name, []RRset) {
	name := mustName(t, "example.com")
	sets := setsOf(t, name, apex+"* A 192.0.2.1")
	add := func(owner string, typ Type, text string) {
		owned, err := ParseRelativeName(owner, name)
		must(t, err)
		s, err := ParseRRset(owned, typ, 300, []string{text}, name)
		must(t, err)
		sets = append(sets, s)
	}
	for i := 0; len(sets) < n; i++ {
		host := "host" + strconv.Itoa(i)
		add(host, TypeA, fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255))
		switch i % 4 {
		case 0:
			add(host, TypeMX, "10 "+host)
		case 1:
			add("www."+host, TypeCNAME, host)
		case 2:
			add("a.b.c.d."+host, TypeTXT, `"some text"`)
		case 3:
			add("sub."+host, TypeNS, "ns.sub."+host)
		}
	}
	return name, sets[:n]
}

// TestLookupAllocations is about a large zone: no allocation at all means that none depends on
// its size.
func TestLookupAllocations(t *testing.T) {
	name, sets := largeSets(t, 20000)
	z, problems := NewZone(name, sets)
	if slices.ContainsFunc(problems, func(p Problem) bool { return !p.Warning }) {
		t.Errorf("problems: %v", problems[0])
	}
	zones := NewZones([]*Zone{z})
	longest := mustName(t, strings.Repeat("a.", 121)+"example.com")
	mixed := mustName(t, "HOST1000.Example.Com")
	for _, n := range []Name{longest, mixed, mustName(t, "www.host5.example.com"), mustName(t, "a.sub.host7.example.com")} {
		for _, typ := range []Type{TypeA, TypeMX, TypeDS, TypeANY} {
			if allocs := testing.AllocsPerRun(100, func() {
				if zones.Find(n, typ) != z {
					t.Error("another zone")
				}
				if r := z.Lookup(n, typ); r.Kind == NotInZone {
					t.Error("not found")
				}
			}); allocs != 0 {
				t.Errorf("%s %s: %v allocations", n, typ, allocs)
			}
		}
	}
}

func TestCapTTL(t *testing.T) {
	const limit = 345600 // 4 days
	origin := mustName(t, "example")
	rr := func(owner string, typ Type, ttl uint32, data ...string) RRset {
		n, err := ParseRelativeName(owner, origin)
		if err != nil {
			t.Fatal(err)
		}
		set, err := ParseRRset(n, typ, ttl, data, origin)
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	orig, _ := NewZone(origin, []RRset{
		rr("@", TypeSOA, 600000, "ns1.example. admin.example. 1 7200 600 3600000 500000"),
		rr("@", TypeNS, 3600, "ns1.example."),
		rr("ns1", TypeA, 700000, "192.0.2.1"),
		rr("www", TypeA, 100, "192.0.2.2"),
	})
	if same := orig.CapTTL(1_000_000); same != orig {
		t.Error("zone within limit was copied")
	}
	capped := orig.CapTTL(limit)
	if capped == orig {
		t.Fatal("zone above limit was not copied")
	}
	if got := capped.Lookup(mustName(t, "example"), TypeSOA).Set.TTL; got != limit {
		t.Errorf("SOA TTL %d, want %d", got, limit)
	}
	if got, ok := capped.NegativeTTL(); !ok || got != limit {
		t.Errorf("negative TTL %d %v, want %d", got, ok, limit)
	}
	if got := capped.Lookup(mustName(t, "ns1.example"), TypeA).Set.TTL; got != limit {
		t.Errorf("ns1 A TTL %d, want %d", got, limit)
	}
	if got := capped.Lookup(mustName(t, "www.example"), TypeA).Set.TTL; got != 100 {
		t.Errorf("www A TTL %d, want 100", got)
	}
	// Additional records attached to NS must also be capped.
	var b Builder
	b.Reset(make([]byte, 512), Header{Response: true})
	ns := capped.Lookup(mustName(t, "example"), TypeNS)
	if err := ns.AddAdditional(&b, false, nil); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	var m Message
	if err := m.Unpack(msg); err != nil {
		t.Fatal(err)
	}
	for r := range m.Records(SectionAdditional) {
		if r.TTL != limit {
			t.Errorf("additional %s TTL %d, want %d", r.Name, r.TTL, limit)
		}
	}
	// Original zone is unchanged.
	if got := orig.Lookup(mustName(t, "ns1.example"), TypeA).Set.TTL; got != 700000 {
		t.Errorf("original changed: %d", got)
	}
}

func BenchmarkLookup(b *testing.B) {
	long := strings.Repeat("a.", 121)
	run := func(what string, z *Zone, name string, t Type) {
		zones, n := NewZones([]*Zone{z}), mustName(b, name)
		b.Run(what, func(b *testing.B) {
			b.ReportAllocs()
			start := cpuTime(b)
			for b.Loop() {
				r := zones.Find(n, t).Lookup(n, t)
				if r.Kind == NotInZone {
					b.Fatal("not found")
				}
			}
			b.ReportMetric(float64(cpuTime(b)-start)/float64(b.N), "cpu-ns/op")
		})
	}
	for _, size := range []int{100, 50000} {
		z, _ := NewZone(largeSets(b, size))
		for _, tt := range []struct {
			what, name string
		}{{"exact", "host17."}, {"parent", "b.c.d.host18."}, {"wildcard", "nothing."}, {"referral", "www.sub.host15."}, {"longest", long}} {
			run(fmt.Sprintf("%s/%d", tt.what, size), z, tt.name+"example.com", TypeA)
		}
	}
	name := mustName(b, "example.com")
	z, _ := NewZone(name, setsOfShape(b, name, 50000, zoneShapes["one name with every type"]))
	run("last of 50000 types", z, "a.example.com", 50000)
	run("ANY of 50000 types", z, "a.example.com", TypeANY)
}

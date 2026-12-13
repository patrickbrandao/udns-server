package dns

import (
	"cmp"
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
	s := [...]string{"NotInZone", "Found", "Alias", "Referral", "NoData", "NoName", "NoSOA"}[r.Kind]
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
		{others, "sub0", "A", "NoName example. SOA", "@"},

		{"www A 192.0.2.1", "www", "A", "Found www.example. A", "www"},
		{"www A 192.0.2.1", "www", "MX", "NoSOA", "www"},
		{"www A 192.0.2.1", "ftp", "A", "NoSOA", "@"},
		{"www A 192.0.2.1", "@", "A", "NoSOA", "@"},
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
	err = r.AddAdditional(&b)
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
		// In a referral, the servers that are inside come first (RFC 9471).
		{"a.sub.example", TypeA, "ns.SUB.example. A, ns.SUB.example. AAAA, sub.example. A, ns.elsewhere.example. A, mail.other.example. A"},
	} {
		got, err := additional(t, z, tt.name, tt.typ, 4096)
		if must(t, err); strings.Join(got, ", ") != tt.want {
			t.Errorf("%s %s:\n got %s\nwant %s", tt.name, tt.typ, strings.Join(got, ", "), tt.want)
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
	if err := r.AddAdditional(&b); !errors.Is(err, ErrData) {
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
		{apex + "*.a NS c.d.", []string{"warning: *.a.example. NS: a wildcard"}, []error{ErrWildcardNS}},
		{apex + "a CNAME b", []string{"warning: a.example. CNAME target b.example.: the alias leads to"}, []error{ErrAliasEnd}},
		{apex + "a CNAME b\nb CNAME A", []string{"warning: a.example. CNAME target b.example.: ", "warning: b.example. CNAME target A.example.: "}, []error{ErrAliasLoop, ErrAliasLoop}},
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

// TestRepeatedSet keeps the first of two sets with the same name and type.
func TestRepeatedSet(t *testing.T) {
	z, _ := zoneOf(t, "example", apex+"a TXT 1\nb TXT 1\na TXT 2")
	r := z.Lookup(mustName(t, "a.example"), TypeTXT)
	if got := string(r.Set.data[0]); got != "\x011" {
		t.Errorf("answered with %q", got)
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
		if m.has(n.Lower(), TypeNS) && (i > 0 || t != TypeDS) {
			return "Referral " + n.String() + " NS", Name{}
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
		return string(appendKey(buf[:0], n.wire))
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
	name, sets := largeSets(t, 50000)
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

func BenchmarkNewZone(b *testing.B) {
	name, sets := largeSets(b, 50000)
	b.ReportAllocs()
	for b.Loop() {
		NewZone(name, sets)
	}
}

func BenchmarkLookup(b *testing.B) {
	long := strings.Repeat("a.", 121)
	for _, size := range []int{100, 50000} {
		name, sets := largeSets(b, size)
		z, _ := NewZone(name, sets)
		zones := NewZones([]*Zone{z})
		for _, tt := range []struct {
			what, name string
		}{{"exact", "host17"}, {"parent", "b.c.d.host18"}, {"wildcard", "nothing"}, {"referral", "www.sub.host15"}, {"longest", long}} {
			n := mustName(b, strings.TrimSuffix(tt.name, ".")+".example.com")
			b.Run(fmt.Sprintf("%s/%d", tt.what, size), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					r := zones.Find(n, TypeA).Lookup(n, TypeA)
					if r.Kind == NotInZone {
						b.Fatal("not found")
					}
				}
			})
		}
	}
}

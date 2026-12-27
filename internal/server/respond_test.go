package server

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/log"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func name(t testing.TB, s string) dns.Name {
	t.Helper()
	n, err := dns.ParseName(s)
	must(t, err)
	return n
}

// zoneOf makes a zone from lines as in a zone file. The lines of a set are one after the other.
func zoneOf(t testing.TB, origin, lines string) *dns.Zone {
	t.Helper()
	zone := name(t, origin)
	texts := map[string][]string{}
	var order []string
	for line := range strings.Lines(lines) {
		if f := strings.Fields(line); len(f) > 0 {
			key := f[0] + " " + f[1]
			if texts[key] == nil {
				order = append(order, key)
			}
			texts[key] = append(texts[key], strings.Join(f[2:], " "))
		}
	}
	var sets []dns.RRset
	for _, key := range order {
		owner, typ, _ := strings.Cut(key, " ")
		n, err := dns.ParseRelativeName(owner, zone)
		must(t, err)
		kind, err := dns.ParseType(typ)
		must(t, err)
		s, err := dns.ParseRRset(n, kind, 300, texts[key], zone)
		must(t, err)
		sets = append(sets, s)
	}
	z, _ := dns.NewZone(zone, sets)
	return z
}

// source is a Source, or what a defect in one may do.
type source func() *dns.Zones

func (s source) Zones() *dns.Zones { return s() }

func zonesOf(zones ...*dns.Zone) source {
	all := dns.NewZones(zones)
	return func() *dns.Zones { return all }
}

// logs keeps what is logged.
type logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *logs) Log(_ log.Type, level log.Level, msg string, fields ...log.Field) {
	l.mu.Lock()
	defer l.mu.Unlock()
	line := level.String() + " " + msg
	for _, f := range fields {
		line += fmt.Sprintf(" %s=%v", f.Key, f)
	}
	l.lines = append(l.lines, line)
}

// fuzzLogs keeps every log entry except security events (log.TypeSecurity), which FuzzRespond
// legitimately triggers on unauthenticated DNS UPDATE or invalid TSIG fuzz inputs. Service logs
// (such as recovered panics) and any other log types are recorded and fail the fuzz check.
type fuzzLogs struct {
	logs
}

func (l *fuzzLogs) Log(t log.Type, level log.Level, msg string, fields ...log.Field) {
	if t == log.TypeSecurity {
		return
	}
	l.logs.Log(t, level, msg, fields...)
}

const apex = `
@ SOA ns1.example.net. admin.example.net. 7 7200 600 3600000 60
@ NS ns1.example.net.
`

// testZones has a case for each line of the table of specs/005.
func testZones(t testing.TB) source {
	var many, servers, chain strings.Builder
	for i := range 60 {
		fmt.Fprintf(&many, "many A 10.0.0.%d\nfew MX %d many\n", i, i)
	}
	for i := range 20 {
		fmt.Fprintf(&servers, "wide NS a-name-server-%d.wide\na-name-server-%d.wide A 10.0.1.%d\na-name-server-%d.wide AAAA 2001:db8::%d\n", i, i, i, i, i)
	}
	for i := range 12 {
		fmt.Fprintf(&chain, "c%d CNAME c%d\n", i, i+1)
	}
	return zonesOf(
		zoneOf(t, "example", apex+many.String()+servers.String()+chain.String()+`
www A 192.0.2.1
www TXT "more bytes than the address"
mail MX 10 www
two MX 10 many
two MX 20 www
a.b.c A 192.0.2.2
* TXT wildcard
alias CNAME www
alias2 CNAME alias
gone CNAME nothing.a.b.c
nodata CNAME a.b.c
away CNAME www.example.net.
tochild CNAME www.child
tosub CNAME www.sub
loop1 CNAME loop2
loop2 CNAME loop1
self CNAME self
*.wild CNAME www
*.deep CNAME x.deep
sub NS ns.sub
sub NS ns.example.net.
sub DS 1 13 2 0000000000000000000000000000000000000000000000000000000000000000
ns.sub A 192.0.2.3
child NS ns.example.net.
c12 A 192.0.2.4
`),
		zoneOf(t, "child.example", apex+"www A 192.0.2.5"),
		zoneOf(t, "nosoa.example", "www A 192.0.2.6"),
		zoneOf(t, "2.0.192.in-addr.arpa", apex+"1 PTR www.example."),
	)
}

// message is a query being made.
type message struct {
	header  dns.Header
	name    string
	typ     dns.Type
	class   dns.Class
	edns    *dns.EDNS
	records []dns.Record // of the authority section
}

func ask(s string, typ dns.Type) *message {
	return &message{header: dns.Header{ID: 0x1234}, name: s, typ: typ, class: dns.ClassIN}
}

func (m *message) pack(t testing.TB) []byte {
	t.Helper()
	var b dns.Builder
	b.Reset(make([]byte, dns.MaxMessageLen), m.header)
	b.Header.Truncated = m.header.Truncated
	if m.name != "" {
		must(t, b.AddQuestion(dns.Question{Name: name(t, m.name), Type: m.typ, Class: m.class}))
	}
	if m.edns != nil {
		must(t, b.SetEDNS(*m.edns))
	}
	for _, r := range m.records {
		must(t, b.AddRecord(dns.SectionAuthority, r))
	}
	msg, err := b.Finish()
	must(t, err)
	return msg
}

func newResponder(s Source) (*Responder, *logs) {
	l := &logs{}
	return NewResponder(s, l), l
}

// show writes an answer: response code, flags, and the records of each section.
func show(t testing.TB, msg []byte) string {
	t.Helper()
	if msg == nil {
		return "none"
	}
	var m dns.Message
	must(t, m.Unpack(msg))
	s := m.Header.RCode.String()
	for _, f := range []struct {
		set  bool
		name string
	}{
		{!m.Header.Response, "!QR"}, {m.Header.Authoritative, "AA"}, {m.Header.Truncated, "TC"}, {m.Header.RecursionDesired, "RD"},
		{m.Header.RecursionAvailable, "RA"}, {m.Header.AuthenticData, "AD"}, {m.Header.CheckingDisabled, "CD"}, {m.HasEDNS, "OPT"},
	} {
		if f.set {
			s += " " + f.name
		}
	}
	for section, label := range []string{"|", "| auth:", "| add:"} {
		if m.Len(dns.Section(section)) == 0 {
			continue
		}
		s += " " + label
		for r := range m.Records(dns.Section(section)) {
			s += fmt.Sprintf(" %s %s %s;", r.Name, r.Type, dns.AppendData(nil, r.Type, r.Data))
		}
	}
	return s
}

func respond(t testing.TB, r *Responder, msg []byte, transport Transport) Reply {
	t.Helper()
	size := dns.MaxMessageLen
	if transport == UDP {
		size = MaxUDPSize
	}
	reply := r.Respond(make([]byte, size), Query{Message: msg, Source: netip.MustParseAddr("192.0.2.99"), Transport: transport})
	if reply.Message == nil {
		return reply
	}
	var m dns.Message
	must(t, m.Unpack(reply.Message))
	if m.Header.ID != binary.BigEndian.Uint16(msg) || m.Header.RCode != reply.RCode {
		t.Errorf("identifier %x and code %s, in an answer that has %s", m.Header.ID, reply.RCode, m.Header.RCode)
	}
	if m.Question.Type != reply.Type { // zero without a question
		t.Errorf("type %s, in an answer that has %s", reply.Type, m.Question.Type)
	}
	return reply
}

const (
	soa     = "example. SOA ns1.example.net. admin.example.net. 7 7200 600 3600000 60;"
	subNS   = "sub.example. NS ns.sub.example.; sub.example. NS ns.example.net.;"
	subGlue = " | add: ns.sub.example. A 192.0.2.3;"
	refused = "REFUSED"
)

// TestAnswers has every line of the table "Respostas" of specs/005, and what the RFCs say about
// each one.
func TestAnswers(t *testing.T) {
	r, l := newResponder(testZones(t))
	for _, tt := range []struct {
		line string // of the table
		name string
		typ  dns.Type
		want string
	}{
		{"name and type exist", "www.example", dns.TypeA, "NOERROR AA | www.example. A 192.0.2.1;"},
		{"name and type exist", "example", dns.TypeSOA, "NOERROR AA | " + soa},
		{"name and type exist", "1.2.0.192.in-addr.arpa", dns.TypePTR, "NOERROR AA | 1.2.0.192.in-addr.arpa. PTR www.example.;"},
		{"name and type exist", "mail.example", dns.TypeMX, "NOERROR AA | mail.example. MX 10 www.example.; | add: www.example. A 192.0.2.1;"},

		{"name exists, type does not", "www.example", dns.TypeAAAA, "NOERROR AA | auth: " + soa},
		{"name exists, type does not", "www.example", 1000, "NOERROR AA | auth: " + soa},
		{"name does not exist", "nothing.www.example", dns.TypeA, "NXDOMAIN AA | auth: " + soa},
		{"only the parent of another", "b.c.example", dns.TypeA, "NOERROR AA | auth: " + soa},
		{"wildcard", "x.y.example", dns.TypeTXT, `NOERROR AA | x.y.example. TXT "wildcard";`},
		{"wildcard", "x.y.example", dns.TypeA, "NOERROR AA | auth: " + soa},
		{"wildcard", "b.wild.example", dns.TypeA, "NOERROR AA | b.wild.example. CNAME www.example.; www.example. A 192.0.2.1;"},

		{"below a delegation", "www.sub.example", dns.TypeA, "NOERROR | auth: " + subNS + subGlue},
		{"below a delegation", "sub.example", dns.TypeNS, "NOERROR | auth: " + subNS + subGlue},
		{"below a delegation", "ns.sub.example", dns.TypeA, "NOERROR | auth: " + subNS + subGlue},
		{"DS at the delegation", "sub.example", dns.TypeDS,
			"NOERROR AA | sub.example. DS 1 13 2 0000000000000000000000000000000000000000000000000000000000000000;"},
		{"DS at the delegation", "child.example", dns.TypeDS, "NOERROR AA | auth: " + soa}, // of the parent, which is here too
		{"DS at the delegation", "example", dns.TypeDS, "NOERROR AA | auth: " + soa},       // the parent is not (RFC 4035, section 3.1.4.1)

		{"CNAME", "alias.example", dns.TypeA, "NOERROR AA | alias.example. CNAME www.example.; www.example. A 192.0.2.1;"},
		{"CNAME", "alias2.example", dns.TypeA, "NOERROR AA | alias2.example. CNAME alias.example.; alias.example. CNAME www.example.; www.example. A 192.0.2.1;"},
		{"CNAME", "alias.example", dns.TypeCNAME, "NOERROR AA | alias.example. CNAME www.example.;"},
		// RFC 6604, section 3: the code is of the last name.
		{"CNAME", "gone.example", dns.TypeA, "NXDOMAIN AA | gone.example. CNAME nothing.a.b.c.example.; | auth: " + soa},
		{"CNAME", "nodata.example", dns.TypeTXT, "NOERROR AA | nodata.example. CNAME a.b.c.example.; | auth: " + soa},
		{"CNAME", "away.example", dns.TypeA, "NOERROR AA | away.example. CNAME www.example.net.;"},
		{"CNAME", "tochild.example", dns.TypeA, "NOERROR AA | tochild.example. CNAME www.child.example.;"}, // another zone
		// RFC 2308, section 2.1, has this referral; AA is of the first name (RFC 6604, section 2.1).
		{"CNAME", "tosub.example", dns.TypeA, "NOERROR AA | tosub.example. CNAME www.sub.example.; | auth: " + subNS + subGlue},
		{"CNAME", "loop1.example", dns.TypeA, "NOERROR AA | loop1.example. CNAME loop2.example.; loop2.example. CNAME loop1.example.;"},
		{"CNAME", "self.example", dns.TypeA, "NOERROR AA | self.example. CNAME self.example.;"},
		{"CNAME", "a.deep.example", dns.TypeA, "NOERROR AA | a.deep.example. CNAME x.deep.example.; x.deep.example. CNAME x.deep.example.;"},

		{"zone that is not here", "example.com", dns.TypeA, refused},
		{"zone that is not here", ".", dns.TypeNS, refused},
		{"AXFR or IXFR", "example", dns.TypeAXFR, refused},
		{"AXFR or IXFR", "example", dns.TypeIXFR, refused},
		{"AXFR or IXFR", "example.com", dns.TypeAXFR, refused},

		{"ANY", "www.example", dns.TypeANY, "NOERROR AA | www.example. A 192.0.2.1;"},
		{"ANY", "mail.example", dns.TypeANY, "NOERROR AA | mail.example. MX 10 www.example.;"},
		{"ANY", "alias.example", dns.TypeANY, "NOERROR AA | alias.example. CNAME www.example.;"},
		{"ANY", "nothing.www.example", dns.TypeANY, "NXDOMAIN AA | auth: " + soa},
		{"ANY", "sub.example", dns.TypeANY, "NOERROR | auth: " + subNS + subGlue},

		// A zone without its SOA, after edits in two servers, answers with what it has.
		{"", "www.nosoa.example", dns.TypeA, "NOERROR AA | www.nosoa.example. A 192.0.2.6;"},
		{"", "www.nosoa.example", dns.TypeAAAA, "SERVFAIL"},
		{"", "nothing.nosoa.example", dns.TypeA, "SERVFAIL"},
	} {
		for _, transport := range []Transport{UDP, TCP} {
			reply := respond(t, r, ask(tt.name, tt.typ).pack(t), transport)
			if got := show(t, reply.Message); got != tt.want {
				t.Errorf("%s: %s %s\n got %s\nwant %s", tt.line, tt.name, tt.typ, got, tt.want)
			}
		}
	}
	if len(l.lines) > 0 {
		t.Errorf("log: %s", l.lines)
	}
}

// TestRefusals has the lines of the table that are not about names.
func TestRefusals(t *testing.T) {
	r, _ := newResponder(testZones(t))
	with := func(change func(m *message)) []byte {
		m := ask("www.example", dns.TypeA)
		change(m)
		return m.pack(t)
	}
	edit := func(msg []byte, off int, b ...byte) []byte {
		copy(msg[off:], b)
		return msg
	}
	plain := func() []byte { return ask("www.example", dns.TypeA).pack(t) }
	withOPT := func(e dns.EDNS) []byte { return with(func(m *message) { m.edns = &e }) }
	record := dns.Record{Name: name(t, "example"), Type: dns.TypeSOA, Class: dns.ClassIN,
		Data: []byte("\x00\x00" + strings.Repeat("\x00", 20))}
	badOption := withOPT(dns.EDNS{UDPSize: 1232, Options: dns.Options("\x00\x0a\x00\x01\x00")})
	for _, tt := range []struct {
		what string
		msg  []byte
		want string
	}{
		{"no header", plain()[:11], "none"},
		{"nothing", nil, "none"},
		{"an answer", with(func(m *message) { m.header.Response = true }), "none"},
		{"an answer that is malformed", edit(plain(), 2, 0x80, 0, 0, 9), "none"},
		{"cut", plain()[:20], "FORMERR"},
		{"only a header", []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"), "FORMERR RD"},
		{"two questions (RFC 9619)", edit(plain(), 4, 0, 2), "FORMERR"},
		{"no question", with(func(m *message) { m.name = "" }), "FORMERR"},
		{"bytes after the last record", append(plain(), 0), "FORMERR"},
		{"a query with answers", edit(plain(), 6, 0, 1), "FORMERR"},
		// The answer has only a header, and none of the flags of the query but RD.
		{"a query with answers, AA, TC and RD", edit(plain(), 2, 0x07, 0xff, 0, 1, 0, 9), "FORMERR RD"},
		{"operation 15 with AA and TC, of many records", edit(plain(), 2, 0x7e, 0xff, 0, 1, 0, 9), "NOTIMP"},
		// RFC 6891, section 7: the OPT record is there when the one of the query is wrong.
		{"options that are cut", edit(badOption, len(badOption)-2, 9), "FORMERR OPT"},

		{"NOTIFY", with(func(m *message) { m.header.Opcode = dns.OpcodeNotify }), "NOTIMP"},
		{"NOTIFY with OPT", with(func(m *message) { m.header.Opcode, m.edns = dns.OpcodeNotify, &dns.EDNS{} }), "NOTIMP OPT"},
		{"UPDATE without TSIG", with(func(m *message) { m.header.Opcode, m.records = dns.OpcodeUpdate, []dns.Record{record} }), refused},
		{"UPDATE without TSIG and with OPT", with(func(m *message) {
			m.header.Opcode, m.edns, m.records = dns.OpcodeUpdate, &dns.EDNS{}, []dns.Record{record}
		}), refused + " OPT"},
		{"STATUS, malformed", edit(plain(), 2, 0x10, 0, 0, 9), "NOTIMP"},
		{"operation 15", edit(plain(), 2, 0x79), "NOTIMP RD"},
		{"NOTIFY of many records", with(func(m *message) {
			m.header.Opcode, m.edns, m.records = dns.OpcodeNotify, &dns.EDNS{}, slices.Repeat([]dns.Record{record}, 4)
		}), "NOTIMP"}, // without OPT: it was not read
		{"NOTIFY of as many records as are read", with(func(m *message) {
			m.header.Opcode, m.edns, m.records = dns.OpcodeNotify, &dns.EDNS{}, slices.Repeat([]dns.Record{record}, 3)
		}), "NOTIMP OPT"}, // the fourth one is the OPT record

		{"EDNS version 1", withOPT(dns.EDNS{Version: 1, DO: true}), "BADVERS OPT"},
		{"EDNS version 1, other class", with(func(m *message) { m.class, m.edns = dns.ClassCH, &dns.EDNS{Version: 1} }), "BADVERS OPT"},
		{"class CH", with(func(m *message) { m.class = dns.ClassCH }), refused},
		{"class ANY", with(func(m *message) { m.class = dns.ClassANY }), refused},
		{"version of the software", with(func(m *message) { m.name, m.typ, m.class = "version.bind", dns.TypeTXT, dns.ClassCH }), refused},
		{"IXFR", with(func(m *message) { m.name, m.typ, m.records = "example", dns.TypeIXFR, []dns.Record{record} }), refused},

		// RFC 8906, sections 3.1.3 and 3.2: what is not known is ignored, and not copied.
		{"all the flags", with(func(m *message) {
			m.header = dns.Header{ID: 1, Authoritative: true, Truncated: true, RecursionDesired: true, RecursionAvailable: true,
				AuthenticData: true, CheckingDisabled: true, RCode: 5}
		}), "NOERROR AA RD | www.example. A 192.0.2.1;"},
		{"reserved flag", edit(plain(), 3, 0x40), "NOERROR AA | www.example. A 192.0.2.1;"},
		{"OPT", withOPT(dns.EDNS{UDPSize: 1232, Options: dns.Options("\xff\xf0\x00\x01x")}), "NOERROR AA OPT | www.example. A 192.0.2.1;"},
	} {
		for _, transport := range []Transport{UDP, TCP} {
			reply := respond(t, r, tt.msg, transport)
			if got := show(t, reply.Message); got != tt.want {
				t.Errorf("%s: %s, want %s", tt.what, got, tt.want)
			}
			if len(reply.Message) > 3 && reply.Message[3]&0x40 != 0 {
				t.Errorf("%s: the reserved flag is set", tt.what)
			}
		}
	}

	// What the answer says of the server, and the question that it repeats.
	for _, do := range []bool{false, true} {
		reply := respond(t, r, withOPT(dns.EDNS{UDPSize: 4096, DO: do, Options: dns.Options("\x00\x0a\x00\x00")}), UDP)
		var m dns.Message
		must(t, m.Unpack(reply.Message))
		if m.EDNS.UDPSize != MaxUDPSize || m.EDNS.Version != 0 || m.EDNS.DO != do || len(m.EDNS.Options) > 0 {
			t.Errorf("OPT record %+v", m.EDNS)
		}
	}
	reply := respond(t, r, edit(withOPT(dns.EDNS{Version: 3}), 13, 'W'), UDP)
	var m dns.Message
	must(t, m.Unpack(reply.Message))
	if m.Question != (dns.Question{Name: name(t, "Www.example"), Type: dns.TypeA, Class: dns.ClassIN}) || m.EDNS.Version != 0 {
		t.Errorf("question %v, version %d", m.Question, m.EDNS.Version)
	}
}

// TestFirstCopy is the line of the server that has not finished its first copy.
func TestFirstCopy(t *testing.T) {
	r, l := newResponder(source(func() *dns.Zones { return nil }))
	if got := show(t, respond(t, r, ask("www.example", dns.TypeA).pack(t), UDP).Message); got != "SERVFAIL" {
		t.Error(got)
	}
	if got := show(t, respond(t, r, ask("www.example", dns.TypeAXFR).pack(t), UDP).Message); got != refused {
		t.Error(got)
	}
	if len(l.lines) > 0 {
		t.Errorf("log: %s", l.lines)
	}
	// With the copy, and without zones.
	r, _ = newResponder(zonesOf())
	if got := show(t, respond(t, r, ask("www.example", dns.TypeA).pack(t), UDP).Message); got != refused {
		t.Error(got)
	}
}

// TestLetters asks with letters in both cases: the names that the query has come out as they are
// in it, wherever they are.
func TestLetters(t *testing.T) {
	r, _ := newResponder(testZones(t))
	for _, tt := range []struct {
		name string
		typ  dns.Type
		want string
	}{
		{"wWw.eXample", dns.TypeA, "NOERROR AA | wWw.eXample. A 192.0.2.1;"},
		{"X.Y.example", dns.TypeTXT, `NOERROR AA | X.Y.example. TXT "wildcard";`},
		{"wWw.eXample", dns.TypeMX, "NOERROR AA | auth: " + strings.Replace(soa, "example.", "eXample.", 1)},
		{"a.wWw.eXample", dns.TypeMX, "NXDOMAIN AA | auth: " + strings.Replace(soa, "example.", "eXample.", 1)},
		{"a.SuB.eXample", dns.TypeA, "NOERROR | auth: " + strings.ReplaceAll(subNS, "sub.example. NS", "SuB.eXample. NS") + subGlue},
		{"ALIAS.example", dns.TypeA, "NOERROR AA | ALIAS.example. CNAME www.example.; www.example. A 192.0.2.1;"},
	} {
		if got := show(t, respond(t, r, ask(tt.name, tt.typ).pack(t), UDP).Message); got != tt.want {
			t.Errorf("%s:\n got %s\nwant %s", tt.name, got, tt.want)
		}
	}
}

// TestLimits has answers that do not fit. The sets have 60 addresses, and 20 servers with two
// addresses each.
func TestLimits(t *testing.T) {
	r, _ := newResponder(testZones(t))
	for _, tt := range []struct {
		what      string
		name      string
		edns      *dns.EDNS
		transport Transport
		limit     int
		truncated bool
	}{
		{"960 bytes of addresses without EDNS", "many.example", nil, UDP, 512, true},
		{"size below 512", "many.example", &dns.EDNS{UDPSize: 10}, UDP, 512, true},
		{"size of 900", "many.example", &dns.EDNS{UDPSize: 900}, UDP, 900, true},
		// 12 of the header, 18 of the question, 60 records of 16 and 11 of the OPT record.
		{"one byte less than it takes", "many.example", &dns.EDNS{UDPSize: 1000}, UDP, 1000, true},
		{"what it takes", "many.example", &dns.EDNS{UDPSize: 1001}, UDP, 1001, false},
		{"more than the server sends", "many.example", &dns.EDNS{UDPSize: 4096}, UDP, MaxUDPSize, false},
		{"TCP without EDNS", "many.example", nil, TCP, dns.MaxMessageLen, false},
		{"TCP ignores the size of UDP (RFC 8906, section 3.2.7)", "many.example", &dns.EDNS{UDPSize: 512}, TCP, dns.MaxMessageLen, false},
		// The NS records fit, and the addresses do not (RFC 9471, section 3.1).
		{"referral", "x.wide.example", &dns.EDNS{UDPSize: 4096}, UDP, MaxUDPSize, true},
		{"referral over TCP", "x.wide.example", nil, TCP, dns.MaxMessageLen, false},
	} {
		m := ask(tt.name, dns.TypeA)
		m.edns = tt.edns
		msg := respond(t, r, m.pack(t), tt.transport).Message
		var got dns.Message
		must(t, got.Unpack(msg))
		records := got.Len(dns.SectionAnswer) + got.Len(dns.SectionAuthority)
		if len(msg) > tt.limit || got.Header.Truncated != tt.truncated || got.HasEDNS != (tt.edns != nil) || !got.HasQuestion ||
			tt.truncated != (records == 0) {
			t.Errorf("%s: %d bytes, limit %d, TC %v, %d records", tt.what, len(msg), tt.limit, got.Header.Truncated, records)
		}
	}
	// 60 MX records fit in the answer, and the 60 addresses that go along do not: no TC.
	m := ask("few.example", dns.TypeMX)
	m.edns = &dns.EDNS{UDPSize: MaxUDPSize}
	var got dns.Message
	must(t, got.Unpack(respond(t, r, m.pack(t), UDP).Message))
	if got.Header.Truncated || got.Len(dns.SectionAnswer) != 60 || got.Len(dns.SectionAdditional) != 0 {
		t.Errorf("MX: TC %v, %d answers, %d addresses", got.Header.Truncated, got.Len(dns.SectionAnswer), got.Len(dns.SectionAdditional))
	}
}

// TestAdditionalStops has a server with 60 addresses, which do not fit over UDP, before one with a
// single address, which does. Over UDP no address goes along after the first ones that do not fit.
func TestAdditionalStops(t *testing.T) {
	r, _ := newResponder(testZones(t))
	for _, tt := range []struct {
		transport Transport
		size      uint16
		want      int
	}{
		{UDP, 512, 0},
		{UDP, MaxUDPSize, 61}, // all fit: both servers do have addresses to send
		{TCP, 512, 61},
	} {
		m := ask("two.example", dns.TypeMX)
		m.edns = &dns.EDNS{UDPSize: tt.size}
		var got dns.Message
		must(t, got.Unpack(respond(t, r, m.pack(t), tt.transport).Message))
		if n := got.Len(dns.SectionAdditional); got.Header.Truncated || got.Len(dns.SectionAnswer) != 2 || n != tt.want {
			t.Errorf("transport %v, %d bytes: TC %v, %d answers, %d addresses, want %d", tt.transport, tt.size, got.Header.Truncated,
				got.Len(dns.SectionAnswer), n, tt.want)
		}
	}
}

// TestTruncatedChain has aliases that do not fit: what was already written of the chain leaves too.
func TestTruncatedChain(t *testing.T) {
	var lines strings.Builder
	long := func(i int) string { // each name shares only the zone with the others
		return strings.Repeat(strings.Repeat("abcdefgh"[i:i+1], 60)+".", 3) + "x"
	}
	for i := range 7 {
		fmt.Fprintf(&lines, "%s CNAME %s\n", long(i), long(i+1))
	}
	fmt.Fprintf(&lines, "%s A 192.0.2.1\n", long(7))
	r, _ := newResponder(zonesOf(zoneOf(t, "example", apex+lines.String())))
	for i, want := range map[int]bool{0: true, 1: true, 6: false} { // from 6 on, it fits
		m := ask(long(i)+".example", dns.TypeA)
		m.edns = &dns.EDNS{UDPSize: MaxUDPSize}
		reply := respond(t, r, m.pack(t), UDP)
		got := show(t, reply.Message)
		if want && got != "NOERROR AA TC OPT" || !want && !strings.HasPrefix(got, "NOERROR AA OPT |") {
			t.Errorf("chain of %d over UDP: %s", 7-i, got)
		}
		var whole dns.Message
		must(t, whole.Unpack(respond(t, r, m.pack(t), TCP).Message))
		if n := whole.Len(dns.SectionAnswer); n != 8-i || whole.Header.Truncated {
			t.Errorf("chain of %d over TCP: %d records, TC %v", 7-i, n, whole.Header.Truncated)
		}
	}
}

// TestLargeReferral has a delegation whose addresses do not fit even over TCP: 5 servers, each
// with 1000 addresses, which take 16 bytes each. The client has what it needs to go on.
func TestLargeReferral(t *testing.T) {
	const servers, addresses = 5, 1000
	var lines strings.Builder
	for i := range servers {
		fmt.Fprintf(&lines, "sub NS ns%d.sub\n", i)
	}
	for i := range servers {
		for j := range addresses {
			fmt.Fprintf(&lines, "ns%d.sub A 10.%d.%d.%d\n", i, i, j>>8, j&255)
		}
	}
	// The set of the fifth server does not fit, and this one, after it, does.
	lines.WriteString("sub NS ns9.sub\nns9.sub A 192.0.2.9\n")
	r, l := newResponder(zonesOf(zoneOf(t, "example", apex+lines.String())))
	for _, edns := range []*dns.EDNS{nil, {UDPSize: 4096}} {
		m := ask("www.sub.example", dns.TypeA)
		m.edns = edns
		reply := respond(t, r, m.pack(t), TCP)
		var got dns.Message
		must(t, got.Unpack(reply.Message))
		if !got.Header.Truncated || got.Header.Authoritative || reply.RCode != dns.RCodeNoError || got.HasEDNS != (edns != nil) ||
			!got.HasQuestion || reply.Name != name(t, "sub.example") {
			t.Errorf("over TCP: %+v, for %s", got.Header, reply.Name)
		}
		if n := got.Len(dns.SectionAuthority); n != servers+1 || got.Len(dns.SectionAnswer) != 0 {
			t.Errorf("over TCP: %d of %d servers", n, servers+1)
		}
		// Each set is there whole or not at all.
		count := map[dns.Name]int{}
		for record := range got.Records(dns.SectionAdditional) {
			count[record.Name]++
		}
		if last := name(t, "ns9.sub.example"); count[last] != 1 {
			t.Errorf("over TCP: %d addresses of %s, want 1", count[last], last)
		} else {
			delete(count, last)
		}
		for server, n := range count {
			if n != addresses {
				t.Errorf("over TCP: %d of the %d addresses of %s", n, addresses, server)
			}
		}
		if len(count) != 4 {
			t.Errorf("over TCP: addresses of %d servers, want 4", len(count))
		}
		want := "NOERROR TC"
		if edns != nil {
			want += " OPT"
		}
		if got := show(t, respond(t, r, m.pack(t), UDP).Message); got != want {
			t.Errorf("over UDP: %s, want %s", got, want)
		}
	}
	if len(l.lines) > 0 {
		t.Errorf("log: %s", l.lines)
	}
}

// TestLongChain has an alias of 12: the answer stops after the eighth, and the client goes on.
func TestLongChain(t *testing.T) {
	r, _ := newResponder(testZones(t))
	for i, want := range map[int]int{0: 8, 3: 8, 4: 9, 11: 2} { // the last one has the address too
		var m dns.Message
		must(t, m.Unpack(respond(t, r, ask(fmt.Sprintf("c%d.example", i), dns.TypeA).pack(t), UDP).Message))
		if n := m.Len(dns.SectionAnswer); n != want || m.Header.RCode != dns.RCodeNoError {
			t.Errorf("c%d: %d records, want %d; %s", i, n, want, m.Header.RCode)
		}
	}
}

// TestReplyName has what makes two answers the same for the limit of answers.
func TestReplyName(t *testing.T) {
	r, _ := newResponder(testZones(t))
	for _, tt := range []struct {
		name       string
		typ        dns.Type
		want, zone string
	}{
		{"www.example", dns.TypeA, "www.example.", "example."},
		{"www.example", dns.TypeMX, "www.example.", "example."},
		{"a1.www.Example", dns.TypeA, "Example.", "example."},
		{"a1.b2.Wild.example", dns.TypeA, "Wild.example.", "example."},
		{"a1.b2.sub.example", dns.TypeA, "sub.example.", "example."},
		{"a1.b2.example.com", dns.TypeA, ".", ""},
		{"www.child.example", dns.TypeA, "www.child.example.", "child.example."},
	} {
		reply := respond(t, r, ask(tt.name, tt.typ).pack(t), UDP)
		zone := ""
		if reply.Zone != nil {
			zone = reply.Zone.Name().String()
		}
		if reply.Name.String() != tt.want || zone != tt.zone {
			t.Errorf("%s: %s in the zone %q, want %s in %q", tt.name, reply.Name, zone, tt.want, tt.zone)
		}
	}
}

func TestPanic(t *testing.T) {
	r, l := newResponder(source(func() *dns.Zones { panic(errors.New("a defect")) }))
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { return now }
	msg := ask("www.example", dns.TypeA)
	msg.header.RecursionDesired = true
	send := func(n int) {
		t.Helper()
		for range n {
			if got := show(t, respond(t, r, msg.pack(t), UDP).Message); got != "SERVFAIL RD" {
				t.Fatal(got)
			}
		}
	}
	lines := func(want int) {
		t.Helper()
		if len(l.lines) != want {
			t.Fatalf("%d lines in the log, want %d", len(l.lines), want)
		}
	}
	send(1000)
	lines(1)
	for _, part := range []string{"error panic while", "a defect", "www.example.", "respond_test.go"} {
		if !strings.Contains(l.lines[0], part) {
			t.Errorf("%q is not in the log: %s", part, l.lines[0])
		}
	}
	if strings.Contains(l.lines[0], "192.0.2.99") {
		t.Error("the log has the address of the client")
	}
	now = now.Add(logInterval - 1)
	send(1)
	lines(1)
	now = now.Add(1)
	send(2)
	lines(2)
	if want := fmt.Sprint(log.Int64("", 1000)); !strings.Contains(l.lines[1], strings.Trim(want, "{} ")) {
		t.Errorf("the second line does not have the 1000 that were not logged: %s", l.lines[1])
	}
	// The number begins again with each line: after the second one, there was a single panic more.
	now = now.Add(logInterval)
	send(1)
	lines(3)
	if want := fmt.Sprintf(" not_logged=%v ", log.Int64("not_logged", 1)); !strings.Contains(l.lines[2], want) {
		t.Errorf("the third line does not have %q: %s", want, l.lines[2])
	}
	// The answer has what was read of the query.
	for _, edns := range []*dns.EDNS{nil, {UDPSize: 4096, DO: true}} {
		q := ask("wWw.example", dns.TypeMX)
		q.edns = edns
		for _, transport := range []Transport{UDP, TCP} {
			reply := respond(t, r, q.pack(t), transport)
			var m dns.Message
			must(t, m.Unpack(reply.Message))
			if !m.HasQuestion || m.Question != (dns.Question{Name: name(t, "wWw.example"), Type: dns.TypeMX, Class: dns.ClassIN}) ||
				m.HasEDNS != (edns != nil) || m.EDNS.DO != m.HasEDNS || reply.Zone != nil || reply.Name != (dns.Name{}) {
				t.Errorf("answer %+v, question %v, EDNS %+v", m.Header, m.Question, m.EDNS)
			}
		}
	}
	// Not even a panic in the log goes further.
	r = NewResponder(source(func() *dns.Zones { panic("a defect") }), nil)
	send(1)

	// A buffer that is too small is a defect of who calls.
	r, l = newResponder(testZones(t))
	for size, want := range map[int]string{0: "none", 11: "none", 12: "SERVFAIL", 20: "SERVFAIL", 30: "SERVFAIL"} {
		q := ask("www.example", dns.TypeA)
		q.edns = &dns.EDNS{}
		if got := show(t, r.Respond(make([]byte, size), Query{Message: q.pack(t)}).Message); got != want {
			t.Errorf("buffer of %d bytes: %s, want %s", size, got, want)
		}
	}
	lines(1)
}

// TestRecovered has what a panic leaves behind at each point of an answer.
func TestRecovered(t *testing.T) {
	q := ask("www.example", dns.TypeA)
	q.header.ID, q.header.RecursionDesired = 0x1234, true
	msg := q.pack(t)

	// The zone had already been found: what went wrong is not an answer of it.
	a := answer{buf: make([]byte, dns.MinUDPSize)}
	must(t, a.query.Unpack(msg))
	z := zoneOf(t, "example", apex+"www A 192.0.2.1")
	a.resolve(testZones(t)(), z, z)
	if a.reply.Zone == nil || a.reply.Name.IsRoot() {
		t.Fatalf("the answer has not begun: %+v", a.reply)
	}
	reply := a.recovered(msg)
	if got := show(t, reply.Message); got != "SERVFAIL RD" || reply.RCode != dns.RCodeServFail || reply.Zone != nil || !reply.Name.IsRoot() {
		t.Errorf("%s, %+v", got, reply)
	}

	// Nothing of the query had been read: the header of the answer comes from its bytes.
	a = answer{buf: make([]byte, dns.MinUDPSize)}
	reply = a.recovered(msg)
	if want := []byte{0x12, 0x34, 0x81, 2, 0, 0, 0, 0, 0, 0, 0, 0}; !bytes.Equal(reply.Message, want) || reply.RCode != dns.RCodeServFail {
		t.Errorf("%x, want %x; %+v", reply.Message, want, reply)
	}
}

// TestLogInterval checks that the time between two records of the log does not come from the clock
// of the machine, which may be set back. It is the monotonic one, which a time.Time from time.Now
// has, and which its text shows as "m=".
func TestLogInterval(t *testing.T) {
	var o occasional
	now := time.Now()
	if _, ok := o.allow(now); !ok {
		t.Fatal("the first one is not logged")
	}
	if last := o.last.Load(); !strings.Contains(last.String(), " m=") {
		t.Errorf("only the time of the clock is kept: %s", last)
	}
	for _, after := range []time.Duration{0, -1, logInterval - 1} { // another goroutine may have read the clock before
		if _, ok := o.allow(now.Add(after)); ok {
			t.Errorf("logged again after %s", after)
		}
	}
	if skipped, ok := o.allow(now.Add(logInterval)); !ok || skipped != 3 {
		t.Errorf("after the interval: %d not logged, %v", skipped, ok)
	}
}

// TestConcurrent shares a Responder, with the race detector.
func TestConcurrent(t *testing.T) {
	a, b := testZones(t)(), zonesOf(zoneOf(t, "example", apex+"www A 192.0.2.77"))()
	var mu sync.Mutex
	n := 0
	r, _ := newResponder(source(func() *dns.Zones {
		mu.Lock()
		defer mu.Unlock()
		if n++; n%2 == 0 {
			return a
		}
		return b
	}))
	var wg sync.WaitGroup
	for range 8 {
		msg := ask("www.example", dns.TypeA).pack(t)
		wg.Go(func() {
			buf := make([]byte, MaxUDPSize)
			for range 200 {
				reply := r.Respond(buf, Query{Message: msg})
				if reply.RCode != dns.RCodeNoError || !bytes.Contains(reply.Message, []byte{192, 0, 2}) {
					t.Errorf("answer %x", reply.Message)
					return
				}
			}
		})
	}
	wg.Wait()
}

// hostileZone has what takes the most work, for who can only ask.
func hostileZone(t testing.TB) (source, map[string]*message) {
	var b strings.Builder
	b.WriteString(apex)
	for i := range 1300 { // each set has nearly the 32 KB that it may have
		fmt.Fprintf(&b, "* A 10.0.%d.%d\n", i>>8, i&255)
	}
	for i := range 750 {
		fmt.Fprintf(&b, "big MX %d n%d.cut\n", i, i)
		fmt.Fprintf(&b, "cut NS n%d.cut\n", i)
		fmt.Fprintf(&b, "n%d.cut A 10.1.%d.%d\nn%d.cut AAAA 2001:db8::%x\n", i, i>>8, i&255, i, i)
	}
	long := strings.Repeat("a.", 118)
	for i := range dns.MaxAliases {
		next := fmt.Sprintf("%sk%d", long, i+1)
		if i == dns.MaxAliases-1 {
			next = long + "b"
		}
		fmt.Fprintf(&b, "*.k%d CNAME %s\n", i, next)
	}
	return zonesOf(zoneOf(t, "example", b.String())), map[string]*message{
		"typical":         ask("t1.example", dns.TypeTXT),
		"longest name":    ask(long+"c.example", dns.TypeA),
		"many servers":    ask("a.cut.example", dns.TypeA),
		"many names":      ask("big.example", dns.TypeMX),
		"chain":           ask(long+"k0.example", dns.TypeA),
		"ANY":             ask(long+"c.example", dns.TypeANY),
		"does not exist":  ask("cut2.big.example", dns.TypeA),
		"not in the zone": ask(long+"com", dns.TypeA),
	}
}

// minAllocsPerRun measures testing.AllocsPerRun and retries briefly when an earlier DoQ/XoQ test's
// unstoppable quic-go ReplaceWithClosed draining timer (time.AfterFunc) fires mid-window and adds
// process-wide allocations. A genuine allocation inside f occurs on every attempt and still fails.
func minAllocsPerRun(runs int, want float64, f func()) float64 {
	best := testing.AllocsPerRun(runs, f)
	for attempt := 0; best > want && attempt < 5; attempt++ {
		time.Sleep(50 * time.Millisecond)
		if n := testing.AllocsPerRun(runs, f); n < best {
			best = n
		}
	}
	return best
}

// TestAllocations has no allocation but the name of the question and one for each alias, also in
// the largest answers: what a query costs in memory does not depend on the zone.
func TestAllocations(t *testing.T) {
	s, queries := hostileZone(t)
	r, l := newResponder(s)
	buf := make([]byte, dns.MaxMessageLen)
	for what, m := range queries {
		m.edns = &dns.EDNS{UDPSize: 4096}
		msg := m.pack(t)
		want := 1.0
		if what == "chain" {
			want += dns.MaxAliases
		}
		for _, transport := range []Transport{UDP, TCP} {
			limit := MaxUDPSize
			if transport == TCP {
				limit = len(buf)
			}
			size := 0
			if n := minAllocsPerRun(10, want, func() {
				size = len(r.Respond(buf[:limit], Query{Message: msg, Transport: transport}).Message)
			}); n > want {
				t.Errorf("%s: %v allocations, want %v", what, n, want)
			}
			// Over TCP, all fits.
			if transport == TCP && buf[2]&2 != 0 {
				t.Errorf("%s: TC over TCP, in %d bytes", what, size)
			}
		}
	}
	if len(l.lines) > 0 {
		t.Errorf("log: %s", l.lines)
	}
}

// TestFuzzLogsIgnoresSecurity verifies that fuzzLogs ignores expected security events while
// still capturing service logs (such as recovered panics) and every other log type.
func TestFuzzLogsIgnoresSecurity(t *testing.T) {
	l := &fuzzLogs{}
	l.Log(log.TypeSecurity, log.LevelWarn, "DNS UPDATE refused", log.String("reason", "missing TSIG"))
	l.Log(log.TypeSecurity, log.LevelWarn, "TSIG verification failed", log.String("error", "BADKEY"))
	if len(l.lines) != 0 {
		t.Fatalf("expected TypeSecurity logs to be ignored, got %v", l.lines)
	}

	l.Log(log.TypeService, log.LevelError, "panic while answering", log.String("error", "boom"))
	l.Log(log.TypeQuery, log.LevelInfo, "unexpected query log")
	l.Log(log.TypeDebug, log.LevelDebug, "unexpected debug log")
	if len(l.lines) != 3 {
		t.Fatalf("expected 3 recorded lines for non-security log types, got %d: %v", len(l.lines), l.lines)
	}
	if !strings.Contains(l.lines[0], "error panic while answering") {
		t.Errorf("unexpected service log line: %q", l.lines[0])
	}
	if !strings.Contains(l.lines[1], "info unexpected query log") {
		t.Errorf("unexpected query log line: %q", l.lines[1])
	}
	if !strings.Contains(l.lines[2], "debug unexpected debug log") {
		t.Errorf("unexpected debug log line: %q", l.lines[2])
	}

	// End-to-end with Responder: an unsigned DNS UPDATE emits TypeSecurity and is ignored.
	updateLog := &fuzzLogs{}
	r := NewResponder(testZones(t), updateLog)
	upd := ask("example", dns.TypeSOA)
	upd.header.Opcode = dns.OpcodeUpdate
	reply := respond(t, r, upd.pack(t), TCP)
	if reply.RCode != dns.RCodeRefused {
		t.Fatalf("unsigned UPDATE rcode = %s, want REFUSED", reply.RCode)
	}
	if len(updateLog.lines) != 0 {
		t.Fatalf("expected unsigned UPDATE security log to be ignored, got %v", updateLog.lines)
	}

	// End-to-end with Responder: a recovered panic emits TypeService and is still caught.
	panicLog := &fuzzLogs{}
	pr := NewResponder(source(func() *dns.Zones { panic(errors.New("a defect")) }), panicLog)
	reply = respond(t, pr, ask("www.example", dns.TypeA).pack(t), UDP)
	if reply.RCode != dns.RCodeServFail {
		t.Fatalf("panicking responder rcode = %s, want SERVFAIL", reply.RCode)
	}
	if len(panicLog.lines) != 1 || !strings.Contains(panicLog.lines[0], "error panic while") {
		t.Fatalf("expected recovered panic in fuzzLogs, got %v", panicLog.lines)
	}
}

// FuzzRespond answers any message. Whatever it is, the answer is one that a client can read, and
// there is no panic or other non-security log entry.
func FuzzRespond(f *testing.F) {
	for _, m := range []*message{ask("www.example", dns.TypeA), ask("a.sub.example", dns.TypeA), ask("c0.example", dns.TypeANY),
		ask("x.deep.example", dns.TypeA), ask("sub.example", dns.TypeDS), ask("x.wide.example", dns.TypeAAAA)} {
		f.Add(m.pack(f), false)
		m.edns = &dns.EDNS{UDPSize: 600, DO: true}
		f.Add(m.pack(f), true)
	}
	s := testZones(f)
	f.Fuzz(func(t *testing.T, msg []byte, tcp bool) {
		l := &fuzzLogs{}
		r := NewResponder(s, l)
		transport, limit := UDP, MaxUDPSize
		if tcp {
			transport, limit = TCP, dns.MaxMessageLen
		}
		before := bytes.Clone(msg)
		reply := r.Respond(make([]byte, limit), Query{Message: msg, Transport: transport})
		if len(l.lines) > 0 {
			t.Fatal(l.lines)
		}
		if !bytes.Equal(before, msg) {
			t.Fatal("the query changed")
		}
		var q, a dns.Message
		unpacked := q.Unpack(msg) == nil
		if len(msg) < headerLen || q.Header.Response {
			if reply.Message != nil {
				t.Fatalf("answer to %x", msg)
			}
			return
		}
		if err := a.Unpack(reply.Message); err != nil {
			t.Fatalf("answer %x: %v", reply.Message, err)
		}
		want := dns.Header{ID: q.Header.ID, Response: true, Opcode: q.Header.Opcode, RecursionDesired: q.Header.RecursionDesired,
			Authoritative: a.Header.Authoritative, Truncated: a.Header.Truncated, RCode: reply.RCode}
		if a.Header != want || reply.RCode == dns.RCodeServFail && a.HasQuestion && !q.Question.Name.IsSubdomainOf(name(t, "nosoa.example")) {
			t.Fatalf("header %+v, want %+v", a.Header, want)
		}
		if a.Question.Type != reply.Type || a.HasQuestion && a.Question != q.Question || a.HasEDNS && !q.HasEDNS {
			t.Fatalf("question %v, OPT %v", a.Question, a.HasEDNS)
		}
		size := dns.MinUDPSize
		if q.HasEDNS {
			size = q.EDNS.MaxUDP()
		}
		if !tcp && unpacked && len(reply.Message) > size {
			t.Fatalf("%d bytes for a client that takes %d", len(reply.Message), size)
		}
	})
}

func BenchmarkRespond(b *testing.B) {
	s, queries := hostileZone(b)
	r, _ := newResponder(s)
	for what, m := range queries {
		m.edns = &dns.EDNS{UDPSize: 4096}
		msg := m.pack(b)
		for transport, limit := range []int{MaxUDPSize, dns.MaxMessageLen} {
			b.Run(fmt.Sprintf("%s/%s", what, []string{"UDP", "TCP"}[transport]), func(b *testing.B) {
				buf := make([]byte, limit)
				b.ReportAllocs()
				var reply Reply
				for b.Loop() {
					reply = r.Respond(buf, Query{Message: msg, Transport: Transport(transport)}) //nolint:gosec // 0 or 1
				}
				b.ReportMetric(float64(len(reply.Message)), "bytes")
			})
		}
	}
}

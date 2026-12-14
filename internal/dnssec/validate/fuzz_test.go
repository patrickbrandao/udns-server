package validate

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// message writes an example response as a server would send it.
func (r *response) message(t testing.TB) []byte {
	t.Helper()
	var b dns.Builder
	b.Reset(make([]byte, 1<<16), dns.Header{Response: true, RCode: r.rcode})
	must(t, b.AddQuestion(r.question))
	for i, s := range []dns.Section{dns.SectionAnswer, dns.SectionAuthority, dns.SectionAdditional} {
		for _, record := range r.sections[i] {
			must(t, b.AddRecord(s, record))
		}
	}
	msg, err := b.Finish()
	must(t, err)
	return bytes.Clone(msg)
}

func TestMessage(t *testing.T) {
	for rfc := range rfcZones {
		v, _ := rfcValidator(t, rfc)
		for _, r := range responses(t, rfc) {
			want, err := r.check(v)
			must(t, err)
			var m dns.Message
			must(t, m.Unpack(r.message(t)))
			if kind, err := v.Message(&m); kind != want || err != nil {
				t.Errorf("%s: %q, %v; want %q", r.title, kind, err, want)
			}
		}
		if _, err := v.Message(&dns.Message{}); !errors.Is(err, ErrBogus) {
			t.Errorf("without a question: %v", err)
		}
	}
}

// TestResponseErrors has responses whose signatures are good, but that do not say what they seem to.
func TestResponseErrors(t *testing.T) {
	v, zone := rfcValidator(t, "rfc4035")
	byTitle := map[string]*response{}
	for _, r := range responses(t, "rfc4035") {
		byTitle[strings.TrimPrefix(r.title, "rfc4035 ")] = r
	}
	sets := func(owner string, types ...dns.Type) (list []dns.Record) {
		for _, r := range zone {
			typ := r.Type
			if typ == dns.TypeRRSIG {
				typ = dns.Type(binary.BigEndian.Uint16(r.Data))
			}
			if r.Name.Equal(mustName(t, owner)) && slices.Contains(types, typ) {
				list = append(list, r)
			}
		}
		return list
	}
	for _, c := range []struct {
		what, title, want string
		change            func(r *response)
	}{
		{"of another zone", "x.w.example. MX", "is not in the zone", func(r *response) { r.question.Name = mustName(t, "example.net") }},
		{"a failure", "x.w.example. MX", "the response code", func(r *response) { r.rcode = dns.RCodeServFail }},
		{"records with NXDOMAIN", "x.w.example. MX", "the records do not say so", func(r *response) { r.rcode = dns.RCodeNXDomain }},
		{"records of another name", "x.w.example. MX", "no SOA", func(r *response) { r.question.Name = mustName(t, "xx.example") }},
		{"records of another type", "x.w.example. MX", "was not asked for", func(r *response) { r.question.Type = dns.TypeA }},
		{"records more than asked for", "x.w.example. MX", "was not asked for", func(r *response) {
			r.sections[0] = append(slices.Clone(r.sections[0]), sets("xx.example", dns.TypeA)...)
		}},
		{"mixed TTLs in the answer", "x.w.example. MX", "", func(r *response) {
			extra := r.sections[0][0]
			extra.TTL++
			extra.Data = []byte{0, 9, 0}
			r.sections[0] = append(slices.Clone(r.sections[0]), extra)
		}},
		{"a class that is not IN", "x.w.example. MX", "class", func(r *response) {
			r.sections[1] = slices.Clone(r.sections[1])
			r.sections[1][0].Class = dns.ClassCH
		}},
		{"a class that is not IN, at the end", "x.w.example. MX", "class", func(r *response) {
			r.sections[2] = slices.Clone(r.sections[2])
			r.sections[2][0].Class = dns.ClassCH
		}},
		{"a changed address at the end", "x.w.example. MX", "does not match", func(r *response) {
			r.sections[2] = slices.Clone(r.sections[2])
			r.sections[2][0].Data = []byte{1, 2, 3, 4}
		}},
		{"a wildcard without the proof", "a.z.w.example. MX", "no proof", func(r *response) {
			r.sections[1] = sets("example", dns.TypeNS)
		}},
		{"a wildcard with the proof of another name", "a.z.w.example. MX", "no NSEC record covers", func(r *response) {
			r.sections[1] = sets("ns1.example", dns.TypeNSEC)
		}},
		{"NXDOMAIN for a name that exists", "ns1.example. MX", "", func(r *response) { r.rcode = dns.RCodeNXDomain }},
		{"no records for a name that does not", "ml.example. A", "", func(r *response) { r.rcode = dns.RCodeNoError }},
		{"no records for another type", "ns1.example. MX", "there are A records", func(r *response) { r.question.Type = dns.TypeA }},
		{"a delegation of another name", "mc.a.example. MX", "is not below the delegation", func(r *response) { r.question.Name = mustName(t, "mc.example") }},
		{"a delegation with the code of no name", "mc.a.example. MX", "the records do not say so", func(r *response) { r.rcode = dns.RCodeNXDomain }},
		{"two delegations", "mc.a.example. MX", "is not the only one", func(r *response) {
			r.sections[1] = append(slices.Clone(r.sections[1]), sets("b.example", dns.TypeNS)...)
		}},
		{"an unsigned delegation without the proof", "mc.b.example. MX", "no proof", func(r *response) { r.sections[1] = sets("b.example", dns.TypeNS) }},
		{"a delegation next to an answer", "x.w.example. MX", "is of no use", func(r *response) { r.sections[1] = sets("b.example", dns.TypeNS) }},
		{"a wildcard in the authority", "a.z.w.example. AAAA", "comes from a wildcard", func(r *response) {
			wild := sets("*.w.example", dns.TypeNSEC)
			for i := range wild {
				wild[i].Name = mustName(t, "a.w.example")
			}
			r.sections[1] = append(slices.Clone(r.sections[1]), wild...)
		}},
		{"only the SOA", "ns1.example. MX", "no proof", func(r *response) { r.sections[1] = sets("example", dns.TypeSOA) }},
	} {
		r := *byTitle[c.title]
		c.change(&r)
		if kind, err := r.check(v); !errors.Is(err, ErrBogus) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %q, %v; want %q", c.what, kind, err, c.want)
		}
	}
}

func TestTrustedKeys(t *testing.T) {
	// The example of RFC 6605, section 6.1, does not sign its own DNSKEY record: what is here only shows
	// which keys are tried. The tests of the package dnssec have whole zones.
	key, err := dns.ParseData(dns.TypeDNSKEY, "257 3 13 GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==", dns.Name{})
	must(t, err)
	zone := mustName(t, "example.net")
	ds, err := dns.ParseData(dns.TypeDS, "55648 13 2 b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17", dns.Name{})
	must(t, err)
	dnskey := dns.Record{Name: zone, Type: dns.TypeDNSKEY, Class: dns.ClassIN, TTL: 1, Data: key}
	for what, c := range map[string]struct {
		ds      []byte
		records []dns.Record
	}{
		"no records": {ds, nil}, "another type": {ds, []dns.Record{record(t, "example.net. A 192.0.2.1")}},
		"another name":  {ds, []dns.Record{{Name: mustName(t, "a.example.net"), Type: dns.TypeDNSKEY, Class: dns.ClassIN, Data: key}}},
		"another class": {ds, []dns.Record{{Name: zone, Type: dns.TypeDNSKEY, Class: dns.ClassCH, Data: key}}},
		"not signed":    {ds, []dns.Record{dnskey}}, "a cut DS": {ds[:35], []dns.Record{dnskey}},
		"another digest": {append(bytes.Clone(ds[:35]), ds[35]^1), []dns.Record{dnskey}},
	} {
		if keys, err := TrustedKeys(zone, [][]byte{c.ds}, c.records, rfcZones["rfc5155"]); err == nil || keys != nil {
			t.Errorf("%s: trusted", what)
		}
	}
}

// FuzzResponse looks for a message that is taken as good and says what the zone does not.
func FuzzResponse(f *testing.F) {
	validators := []*Validator{}
	known := []map[string]bool{}
	for i, rfc := range []string{"rfc4035", "rfc5155"} {
		v, zone := rfcValidator(f, rfc)
		validators = append(validators, v)
		known = append(known, map[string]bool{})
		for _, r := range zone {
			form, ok := canonicalData(r.Type, r.Data)
			if !ok {
				f.Fatalf("%s %s is malformed", r.Name, r.Type)
			}
			known[i][r.Type.String()+" "+string(form)] = true
		}
		for _, r := range responses(f, rfc) {
			f.Add(i == 1, r.message(f))
		}
	}
	f.Fuzz(func(t *testing.T, nsec3 bool, msg []byte) {
		i := 0
		if nsec3 {
			i = 1
		}
		var m dns.Message
		if m.Unpack(msg) != nil {
			return
		}
		kind, err := validators[i].Message(&m)
		if (err == nil) != (kind != "") {
			t.Fatalf("%q, %v", kind, err)
		}
		// All of the answer is in the zone, because only who has the key can sign another.
		for r := range m.Records(dns.SectionAnswer) {
			form, ok := canonicalData(r.Type, r.Data)
			if err == nil && r.Type != dns.TypeRRSIG && (!ok || !known[i][r.Type.String()+" "+string(form)]) {
				t.Errorf("%s %s is good, and is not of the zone", r.Name, r.Type)
			}
		}
		// The same records as if they were a whole zone, or its keys.
		var all []dns.Record
		for _, s := range []dns.Section{dns.SectionAnswer, dns.SectionAuthority, dns.SectionAdditional} {
			all = slices.AppendSeq(all, m.Records(s))
		}
		if err := validators[i].Records(all); err == nil {
			t.Error("a message is a whole zone")
		}
		if _, err := TrustedKeys(validators[i].Zone, [][]byte{msg[:min(36, len(msg))]}, all, validators[i].Now); err == nil {
			t.Error("the keys of a message are trusted")
		}
	})
}

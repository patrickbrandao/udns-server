package validate

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// TestRecordsChanged takes each record of the example zones away, changes each byte of some, and adds
// some that should not be there.
func TestRecordsChanged(t *testing.T) {
	for rfc := range rfcZones {
		v, zone := rfcValidator(t, rfc)
		optional := 0
		for i, r := range zone {
			less := slices.Delete(slices.Clone(zone), i, i+1)
			err := v.Records(less)
			// What is at or below a delegation may change without any signature, and one of the two signatures of
			// the keys of RFC 4035 is enough.
			unsigned := r.Type == dns.TypeA && r.Name.NumLabels() == 3 || r.Type == dns.TypeNS && !r.Name.Equal(v.Zone)
			second := rfc == "rfc4035" && r.Type == dns.TypeRRSIG && dns.Type(binary.BigEndian.Uint16(r.Data)) == dns.TypeDNSKEY
			if (err == nil) != (unsigned || second) || err != nil && !errors.Is(err, ErrBogus) {
				t.Errorf("%s without record %d, %s %s: %v", rfc, i, r.Name, r.Type, err)
			}
			if err == nil {
				optional++
			}
		}
		if optional < 6 || optional > 10 {
			t.Errorf("%s: %d records may be missing", rfc, optional)
		}
		for i, r := range zone {
			if r.Type != dns.TypeRRSIG || i > 20 {
				continue
			}
			for at := range r.Data {
				changed := slices.Clone(zone)
				changed[i].Data = bytes.Clone(r.Data)
				changed[i].Data[at] ^= 1
				if err := v.Records(changed); !errors.Is(err, ErrBogus) {
					t.Errorf("%s with byte %d of record %d changed: %v", rfc, at, i, err)
				}
			}
		}
		for _, line := range []string{
			"new.example. A 192.0.2.1", "ns1.example. TXT new", "a.example.net. A 192.0.2.1", "example. NSEC example. A", "example. SOA . . 1 1 1 1 1",
		} {
			if err := v.Records(append(slices.Clone(zone), record(t, line))); !errors.Is(err, ErrBogus) {
				t.Errorf("%s with %s: %v", rfc, line, err)
			}
		}
		if err := v.Records(nil); !errors.Is(err, ErrBogus) {
			t.Errorf("no records: %v", err)
		}
	}
}

func TestSignatureErrors(t *testing.T) {
	v, zone := rfcValidator(t, "rfc4035")
	find := func(owner string, typ dns.Type) (list []dns.Record) {
		for _, r := range zone {
			if r.Name.Equal(mustName(t, owner)) && (r.Type == typ || r.Type == dns.TypeRRSIG && dns.Type(binary.BigEndian.Uint16(r.Data)) == typ) {
				r.Data = bytes.Clone(r.Data)
				list = append(list, r)
			}
		}
		return list
	}
	check := func(v *Validator, records []dns.Record) (name, bool, error) {
		sets, err := newSets(records)
		if err != nil {
			return nil, false, err
		}
		return v.verify(sets[0])
	}
	if _, expanded, err := check(v, find("xx.example", dns.TypeA)); err != nil || expanded {
		t.Fatalf("the example: %v, %v", expanded, err)
	}
	moved := find("*.w.example", dns.TypeMX)
	for i := range moved {
		moved[i].Name = mustName(t, "A.b.W.example")
	}
	if encloser, expanded, err := check(v, moved); err != nil || !expanded || encloser.String() != `"w.example."` {
		t.Errorf("wildcard: %s, %v, %v", encloser, expanded, err)
	}

	for want, change := range map[string]func(v *Validator, r []dns.Record) []dns.Record{
		"has no signature":               func(_ *Validator, r []dns.Record) []dns.Record { return r[:1] },
		"records that are not there":     func(_ *Validator, r []dns.Record) []dns.Record { return r[1:] },
		"cut RRSIG":                      func(_ *Validator, r []dns.Record) []dns.Record { r[1].Data = r[1].Data[:17]; return r },
		"without a signer":               func(_ *Validator, r []dns.Record) []dns.Record { r[1].Data = r[1].Data[:20]; return r },
		"has class CH":                   func(_ *Validator, r []dns.Record) []dns.Record { r[0].Class = dns.ClassCH; return r },
		"the TTL of the RRSIG":           func(_ *Validator, r []dns.Record) []dns.Record { r[1].TTL--; return r },
		"above the one that was signed":  func(_ *Validator, r []dns.Record) []dns.Record { r[0].TTL++; r[1].TTL++; return r },
		"is not in the zone":             func(v *Validator, r []dns.Record) []dns.Record { v.Zone = mustName(t, "a.example"); return r },
		"which is not the zone":          func(v *Validator, r []dns.Record) []dns.Record { v.Zone = dns.Name{}; return r },
		"the signature says 3 labels":    func(_ *Validator, r []dns.Record) []dns.Record { r[1].Data[3] = 3; return r },
		"the signature says 0 labels":    func(_ *Validator, r []dns.Record) []dns.Record { r[1].Data[3] = 0; return r },
		"is not good yet":                func(v *Validator, r []dns.Record) []dns.Record { v.Now = v.Now.AddDate(0, -1, 0); return r },
		"has expired":                    func(v *Validator, r []dns.Record) []dns.Record { v.Now = v.Now.AddDate(0, 1, 0); return r },
		"same record twice":              func(_ *Validator, r []dns.Record) []dns.Record { return append(r, r[0]) },
		"different TTLs":                 func(_ *Validator, r []dns.Record) []dns.Record { r = append(r, r[0]); r[2].TTL = 1; return r },
		"does not match":                 func(_ *Validator, r []dns.Record) []dns.Record { r[0].Data[3]++; return r },
		"has tag 38518":                  func(_ *Validator, r []dns.Record) []dns.Record { r[1].Data[17]--; return r },
		"has tag 38519 and algorithm 13": func(_ *Validator, r []dns.Record) []dns.Record { r[1].Data[2] = 13; return r },
		"no key of the zone":             func(v *Validator, r []dns.Record) []dns.Record { v.Keys = nil; return r },
	} {
		changed := *v
		if _, _, err := check(&changed, change(&changed, find("xx.example", dns.TypeA))); !errors.Is(err, ErrBogus) || !strings.Contains(err.Error(), want) {
			t.Errorf("%q, want %q", err, want)
		}
	}

	// Keys that do not sign a zone: without the flag, revoked, of another protocol, or cut.
	for at, b := range map[int]byte{0: 0, 1: 0x80, 2: 2} {
		changed := *v
		changed.Keys = nil
		for _, k := range v.Keys {
			k = bytes.Clone(k)
			k[at] = b
			changed.Keys = append(changed.Keys, k)
		}
		r := find("xx.example", dns.TypeA)
		binary.BigEndian.PutUint16(r[1].Data[16:], tagOf(changed.Keys[0]))
		if _, _, err := check(&changed, r); err == nil {
			t.Errorf("a key whose byte %d is %d was used", at, b)
		}
	}
	if signsZone([]byte{1, 1, 3, 13}) {
		t.Error("a cut key was used")
	}

	// Data that does not fit its type.
	for typ, data := range map[dns.Type]string{dns.TypeNS: "\x05a", dns.TypeMX: "\x00", dns.TypeNAPTR: "\x00\x00\x00\x00\x09", dns.TypeSOA: "\x00"} {
		r := find("xx.example", dns.TypeA)
		r[0].Type, r[0].Data = typ, []byte(data)
		binary.BigEndian.PutUint16(r[1].Data, uint16(typ))
		if _, _, err := check(v, r); err == nil || !strings.Contains(err.Error(), "does not fit") {
			t.Errorf("%s with % x: %v", typ, data, err)
		}
	}
}

// TestECDSA has the example of RFC 6605, section 6.1, and its signature changed.
func TestECDSA(t *testing.T) {
	key, err := dns.ParseData(dns.TypeDNSKEY, "257 3 13 GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==", dns.Name{})
	must(t, err)
	signature := "www.example.net. RRSIG A 13 3 3600 20100909100439 20100812100439 55648 example.net. " +
		"qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw=="
	records := []dns.Record{record(t, "www.example.net. A 192.0.2.1"), record(t, signature)}
	v := &Validator{Zone: mustName(t, "example.net"), Keys: [][]byte{key}, Now: time.Date(2010, 9, 1, 0, 0, 0, 0, time.UTC)}
	q := dns.Question{Name: mustName(t, "WWW.example.net"), Type: dns.TypeA, Class: dns.ClassIN}
	if kind, err := v.Response(q, 0, records, nil, nil); kind != Positive || err != nil {
		t.Errorf("%q, %v", kind, err)
	}
	good := records[1].Data
	for i := range good {
		records[1].Data = bytes.Clone(good)
		records[1].Data[i] ^= 0x40
		if kind, err := v.Response(q, 0, records, nil, nil); err == nil {
			t.Errorf("%q with byte %d changed", kind, i)
		}
	}
	for what, key := range map[string][]byte{"short": key[:60], "not a point": append(bytes.Clone(key[:4]), make([]byte, 64)...)} {
		if v.check(13, key[4:], nil, make([]byte, 64)) {
			t.Errorf("a key that is %s was used", what)
		}
	}

	ds, err := dns.ParseData(dns.TypeDS, "55648 13 2 b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17", dns.Name{})
	must(t, err)
	if _, err := TrustedKeys(v.Zone, [][]byte{ds}, []dns.Record{{Name: v.Zone, Type: dns.TypeDNSKEY, Class: dns.ClassIN, Data: key}}, v.Now); err == nil {
		t.Error("keys without a signature are trusted")
	}
}

// proofs are records without signatures, to see what they prove.
func proofs(t *testing.T, zone string, lines string) (denial, error) {
	t.Helper()
	var records []dns.Record
	for line := range strings.Lines(lines) {
		if line = strings.TrimSpace(line); line != "" {
			records = append(records, record(t, line))
		}
	}
	sets, err := newSets(records)
	must(t, err)
	return newDenial(nameOf(mustName(t, zone)), sets)
}

// TestNSECProofs has what a record does not prove, in spite of looks (RFC 4035, section 5.4; RFC 6840,
// section 4).
func TestNSECProofs(t *testing.T) {
	const lines = `
example. NSEC a.example. NS SOA RRSIG NSEC DNSKEY
a.example. NSEC cut.example. CNAME RRSIG NSEC
cut.example. NSEC dname.example. NS RRSIG NSEC
dname.example. NSEC x.y.example. DNAME RRSIG NSEC
x.y.example. NSEC safe.z.example. A RRSIG NSEC
safe.z.example. NSEC example. NS DS RRSIG NSEC
`
	p, err := proofs(t, "example", lines)
	must(t, err)
	n := func(s string) name { return nameOf(mustName(t, s)) }
	noName := func(q string) error { _, err := p.noName(n(q)); return err }
	for _, c := range []struct {
		what string
		err  error
		want string // "" when it is proven
	}{
		{"b.example", noName("b.example"), ""},
		{"b.a.example", noName("b.a.example"), ""},
		{"zz.example", noName("zz.example"), ""},
		{"a.x.y.example", noName("a.x.y.example"), ""},
		{"a.example", noName("a.example"), "no NSEC record covers"},
		{"y.example, which is above another", noName("y.example"), "is below it"},
		{"a name below a delegation", noName("a.cut.example"), "does not tell what is below"},
		{"a name below a DNAME", noName("a.dname.example"), "does not tell what is below"},
		{"a name of the zone above", noName("com"), "no NSEC record covers"},

		{"no TXT at the zone", p.noType(n("example"), dns.TypeTXT), ""},
		{"no DS at the zone itself", p.noType(n("example"), dns.TypeDS), ""},
		{"no NS at the zone", p.noType(n("example"), dns.TypeNS), "there are NS records"},
		{"no TXT at an alias", p.noType(n("a.example"), dns.TypeTXT), "is an alias"},
		{"no TXT at a delegation", p.noType(n("cut.example"), dns.TypeTXT), "above a delegation"},
		{"no DS at a delegation", p.noType(n("cut.example"), dns.TypeDS), ""},
		{"no DS at a signed delegation", p.noType(n("safe.z.example"), dns.TypeDS), "there are DS records"},
		{"nothing at y.example", p.noType(n("y.example"), dns.TypeA), ""},
		{"nothing at b.example", p.noType(n("b.example"), dns.TypeA), "no NSEC record is of"},

		{"unsigned delegation", p.noDS(n("cut.example")), ""},
		{"signed delegation", p.noDS(n("safe.z.example")), "not of a delegation without DS"},
		{"no delegation", p.noDS(n("x.y.example")), "not of a delegation without DS"},
		{"the zone itself", p.noDS(n("example")), "not of a delegation without DS"},
		{"a delegation without a record", p.noDS(n("b.example")), "is of the delegation"},

		{"wildcard of the zone", p.noCloser(n("b.b.example"), n("example")), ""},
		{"wildcard with a closer name", p.noCloser(n("b.y.example"), n("example")), "exists"},
		{"wildcard of a name that exists", p.noCloser(n("a.example"), n("example")), "no NSEC record covers"},
	} {
		if c.want == "" && c.err != nil || c.want != "" && (c.err == nil || !strings.Contains(c.err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", c.what, c.err, c.want)
		}
	}

	// The proof that there is no DS, from the zone below.
	p, err = proofs(t, "example", "a.example. NSEC b.example. NS SOA RRSIG NSEC")
	must(t, err)
	if err := p.noType(n("a.example"), dns.TypeDS); err == nil || !strings.Contains(err.Error(), "zone below") {
		t.Errorf("no DS, from the zone below: %v", err)
	}
}

func TestProofErrors(t *testing.T) {
	const hash = "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"
	for lines, want := range map[string]string{
		"example. A 192.0.2.1":                                                                                     "there is no proof",
		"a.example. NSEC example.net. A NSEC":                                                                      "leads out of the zone",
		"a.example. NSEC b.example. A\na.example. NSEC c.example. A":                                               "more than one record",
		hash + ".example. NSEC3 1 0 0 - " + hash + " A\na.example. NSEC b.example. A":                              "together",
		hash + ".a.example. NSEC3 1 0 0 - " + hash + " A":                                                          "not right below",
		"a.example. NSEC3 1 0 0 - " + hash + " A":                                                                  "not a hash",
		"0p9mhave.example. NSEC3 1 0 0 - " + hash + " A":                                                           "not a hash",
		hash + ".example. NSEC3 1 2 0 - " + hash + " A":                                                            "unknown flags",
		hash + ".example. NSEC3 2 0 0 - " + hash + " A":                                                            "unknown hash",
		hash + ".example. NSEC3 1 0 151 - " + hash + " A":                                                          "too many iterations",
		hash + ".example. NSEC3 1 0 1 - " + hash + " A\n1" + hash[1:] + ".example. NSEC3 1 0 0 - " + hash + " A":   "other settings",
		hash + ".example. NSEC3 1 0 0 aa " + hash + " A\n1" + hash[1:] + ".example. NSEC3 1 0 0 bb " + hash + " A": "other settings",
	} {
		if _, err := proofs(t, "example", lines); !errors.Is(err, ErrBogus) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", lines, err, want)
		}
	}
	r := dns.Record{Name: mustName(t, "a.example"), Type: dns.TypeNSEC, Class: dns.ClassIN, Data: []byte{0, 9, 9}}
	sets, err := newSets([]dns.Record{r})
	must(t, err)
	if _, err := newDenial(name{"example"}, sets); !errors.Is(err, ErrBogus) {
		t.Errorf("malformed bit maps: %v", err)
	}
	if (typeSet{0, 4, 0x40}).has(dns.TypeA) || (typeSet{1, 1, 0x40}).has(dns.TypeA) {
		t.Error("a type that is not there was found")
	}
}

// TestNSEC3Proofs uses the zone of RFC 5155, and says what its records do not prove.
func TestNSEC3Proofs(t *testing.T) {
	_, zone := rfcValidator(t, "rfc5155")
	// only returns the proof with the records of those names.
	only := func(optOut bool, names ...string) denial {
		p := &nsec3s{zone: name{"example"}}
		for _, r := range zone {
			if r.Type != dns.TypeNSEC3 {
				continue
			}
			data := bytes.Clone(r.Data)
			if !optOut {
				data[1] = 0
			}
			one := &nsec3s{zone: p.zone}
			must(t, one.add(&set{owner: nameOf(r.Name), typ: r.Type}, data))
			for _, s := range names {
				if one.hash(nameOf(mustName(t, s))) == one.records[0].hash || one.covering(nameOf(mustName(t, s))) != nil {
					must(t, p.add(&set{owner: nameOf(r.Name), typ: r.Type}, data))
					break
				}
			}
		}
		if len(p.records) == 0 {
			t.Fatalf("no records for %v", names)
		}
		return p
	}
	n := func(s string) name { return nameOf(mustName(t, s)) }
	noName := func(p denial, q string) error { _, err := p.noName(n(q)); return err }
	for _, c := range []struct {
		what string
		err  error
		want string
	}{
		{"a name", noName(only(true, "x.w.example", "c.x.w.example"), "a.c.x.w.example"), ""},
		{"a name that exists", noName(only(true, "ns1.example"), "ns1.example"), "exists"},
		// The record that covers c.x.w.example is the one of the zone.
		{"a name without the closest encloser", noName(only(true, "c.x.w.example"), "a.c.x.w.example"), `"example." exists, and no NSEC3 record covers`},
		{"a name without any encloser", noName(only(true, "ns1.example"), "a.c.x.w.example"), "no NSEC3 record is of a name above"},
		{"a name without the next closer one", noName(only(true, "w.example"), "a.c.x.w.example"), "no NSEC3 record covers"},
		{"a name below a delegation", noName(only(true, "a.example", "b.a.example"), "b.a.example"), "does not tell what is below"},
		{"no MX", only(true, "ns1.example").noType(n("ns1.example"), dns.TypeMX), ""},
		{"no A", only(true, "ns1.example").noType(n("ns1.example"), dns.TypeA), "there are A records"},
		{"no MX, from another name", only(true, "ns2.example").noType(n("ns1.example"), dns.TypeMX), "no NSEC3 record is of"},
		{"no DS, of one that was left out", only(true, "example", "c.example").noType(n("c.example"), dns.TypeDS), ""},
		{"no DS, of one that could not be left out", only(false, "example", "c.example").noType(n("c.example"), dns.TypeDS), "does not let it be left out"},
		{"unsigned delegation that was left out", only(true, "example", "c.example").noDS(n("c.example")), ""},
		{"unsigned delegation that could not be", only(false, "example", "c.example").noDS(n("c.example")), "does not let it be left out"},
		{"unsigned delegation without a proof", only(true, "example").noDS(n("c.example")), "no NSEC3 record covers"},
		{"signed delegation", only(true, "a.example").noDS(n("a.example")), "not of a delegation without DS"},
		{"a wildcard", only(true, "z.w.example").noCloser(n("a.z.w.example"), n("w.example")), ""},
		{"a wildcard without a proof", only(true, "w.example").noCloser(n("a.z.w.example"), n("w.example")), "no NSEC3 record covers"},
	} {
		if c.want == "" && c.err != nil || c.want != "" && (c.err == nil || !strings.Contains(c.err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", c.what, c.err, c.want)
		}
	}
}

// TestNSEC3Cover has the last record of a chain, and the only one.
func TestNSEC3Cover(t *testing.T) {
	p := &nsec3s{zone: name{"example"}, params: "\x00\x00\x00"}
	h := p.hash(name{"a", "example"})
	low, high := strings.Repeat("\x00", 20), strings.Repeat("\xff", 20)
	for _, c := range []struct {
		hash, next string
		want       bool
	}{
		{low, high, true}, {high, low, false}, {h, h, false}, {low, low, true}, {high, high, true}, {h, high, false}, {low, h, false},
		{high, h, false}, {h, low, false}, {high, h[:19] + string([]byte{h[19] + 1}), true},
	} {
		p.records = []nsec3{{hash: c.hash, next: c.next}}
		if got := p.covering(name{"a", "example"}) != nil; got != c.want {
			t.Errorf("% x to % x covers % x: %v, want %v", c.hash, c.next, h, got, c.want)
		}
	}
}

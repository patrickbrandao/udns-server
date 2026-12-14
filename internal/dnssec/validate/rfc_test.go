package validate

import (
	"crypto"
	"crypto/sha1" //nolint:gosec // the examples of the RFCs are signed with RSA and SHA-1
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// The examples of the RFCs, as they are in the text, with a record in each line. They are signed
// with RSA and SHA-1, which the server does not use.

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

// record reads a record as "name type data", with a TTL of 3600.
func record(t testing.TB, line string) dns.Record {
	t.Helper()
	f := strings.SplitN(line, " ", 3)
	typ, err := dns.ParseType(f[1])
	must(t, err)
	if typ == dns.TypeHINFO { // which has no text form in the server: two strings
		f[2] = hinfo(f[2])
	}
	data, err := dns.ParseData(typ, f[2], dns.Name{})
	if err != nil {
		t.Fatalf("%s: %v", line, err)
	}
	return dns.Record{Name: mustName(t, f[0]), Type: typ, Class: dns.ClassIN, TTL: 3600, Data: data}
}

func hinfo(text string) string {
	var data []byte
	for s := range strings.FieldsSeq(text) {
		s = strings.Trim(s, `"`)
		data = append(append(data, byte(len(s)&0xff)), s...)
	}
	return string(dns.AppendUnknownData(nil, data))
}

// lines returns the ones of a file of testdata, without the comments.
func lines(t testing.TB, file string) (list []string) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + file)
	must(t, err)
	for line := range strings.Lines(string(b)) {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' {
			list = append(list, line)
		}
	}
	return list
}

func zoneFile(t testing.TB, file string) (records []dns.Record) {
	t.Helper()
	for _, line := range lines(t, file) {
		records = append(records, record(t, line))
	}
	return records
}

// rsaVerify checks a signature of RFC 3110 (and 5702), with keys of any length: the ones of RFC 5155
// have 512 bits, which crypto/rsa refuses.
func rsaVerify(h crypto.Hash) func(key, data, signature []byte) bool {
	digestInfo := map[crypto.Hash]string{
		crypto.SHA1:   "\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14",
		crypto.SHA256: "\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20",
	}[h]
	return func(key, data, signature []byte) bool {
		exponent, modulus := key[1:1+key[0]], key[1+key[0]:]
		n := new(big.Int).SetBytes(modulus)
		got := new(big.Int).Exp(new(big.Int).SetBytes(signature), new(big.Int).SetBytes(exponent), n)
		d := h.New()
		d.Write(data)
		tail := "\x00" + digestInfo + string(d.Sum(nil))
		want := "\x00\x01" + strings.Repeat("\xff", len(modulus)-2-len(tail)) + tail
		return string(got.FillBytes(make([]byte, len(modulus)))) == want
	}
}

var _, _ = sha1.New, sha256.New // for crypto.Hash

// rfcZones has the example zones, and a time at which each one is good.
var rfcZones = map[string]time.Time{
	"rfc4035": time.Date(2004, 4, 20, 0, 0, 0, 0, time.UTC),
	"rfc5155": time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC),
}

func rfcValidator(t testing.TB, rfc string) (v *Validator, zone []dns.Record) {
	t.Helper()
	zone = zoneFile(t, rfc+".zone")
	v = &Validator{Zone: mustName(t, "example"), Now: rfcZones[rfc], algorithms: map[byte]func(key, data, signature []byte) bool{
		5: rsaVerify(crypto.SHA1), 7: rsaVerify(crypto.SHA1),
	}}
	for _, r := range zone {
		if r.Type == dns.TypeDNSKEY {
			v.Keys = append(v.Keys, r.Data)
		}
	}
	return v, zone
}

func TestRFCZones(t *testing.T) {
	for rfc := range rfcZones {
		v, zone := rfcValidator(t, rfc)
		if err := v.Records(zone); err != nil {
			t.Errorf("%s: %v", rfc, err)
		}
	}
}

type response struct {
	title    string
	question dns.Question
	rcode    dns.RCode
	sections [3][]dns.Record
}

func (r *response) check(v *Validator) (Kind, error) {
	return v.Response(r.question, r.rcode, r.sections[0], r.sections[1], r.sections[2])
}

func responses(t testing.TB, rfc string) (list []*response) {
	t.Helper()
	for _, line := range lines(t, rfc+".responses") {
		what, rest, _ := strings.Cut(line, " ")
		if what == "question" {
			f := strings.Fields(rest)
			typ, err := dns.ParseType(f[1])
			must(t, err)
			rcode, err := strconv.Atoi(f[2])
			must(t, err)
			list = append(list, &response{
				title: rfc + " " + f[0] + " " + f[1], question: dns.Question{Name: mustName(t, f[0]), Type: typ, Class: dns.ClassIN},
				rcode: dns.RCode(rcode & 0xffff),
			})
			continue
		}
		r := list[len(list)-1]
		section := map[string]int{"answer": 0, "authority": 1, "additional": 2}[what]
		r.sections[section] = append(r.sections[section], record(t, rest))
	}
	return list
}

func TestRFCResponses(t *testing.T) {
	want := map[string]Kind{
		"rfc4035 x.w.example. MX":     Positive,
		"rfc4035 ml.example. A":       NoName,
		"rfc4035 ns1.example. MX":     NoData,
		"rfc4035 mc.a.example. MX":    SignedDelegation,
		"rfc4035 mc.b.example. MX":    UnsignedDelegation,
		"rfc4035 a.z.w.example. MX":   Positive,
		"rfc4035 a.z.w.example. AAAA": NoData,
		"rfc4035 example. DS":         NoData,
		"rfc5155 a.c.x.w.example. A":  NoName,
		"rfc5155 ns1.example. MX":     NoData,
		"rfc5155 y.w.example. A":      NoData,
		"rfc5155 mc.c.example. MX":    UnsignedDelegation,
		"rfc5155 a.z.w.example. MX":   Positive,
		"rfc5155 a.z.w.example. AAAA": NoData,
		"rfc5155 example. DS":         NoData,
	}
	for rfc := range rfcZones {
		v, _ := rfcValidator(t, rfc)
		for _, r := range responses(t, rfc) {
			if kind, err := r.check(v); err != nil || kind != want[r.title] {
				t.Errorf("%s: %q, %v; want %q", r.title, kind, err, want[r.title])
			}
			delete(want, r.title)

			// None of the sets that are signed may be missing, but for the ones that have nothing to do with the
			// answer: the NS records of the zone, and the additional section.
			for section := range 2 {
				for i, gone := range r.sections[section] {
					if gone.Type == dns.TypeRRSIG || gone.Type == dns.TypeNS {
						continue
					}
					less := *r
					less.sections[section] = nil
					for _, o := range r.sections[section] {
						same := o.Name.Equal(gone.Name) && (o.Type == gone.Type ||
							o.Type == dns.TypeRRSIG && dns.Type(binary.BigEndian.Uint16(o.Data)) == gone.Type)
						if !same {
							less.sections[section] = append(less.sections[section], o)
						}
					}
					if kind, err := less.check(v); !errors.Is(err, ErrBogus) {
						t.Errorf("%s: %q, %v without record %d of section %d", r.title, kind, err, i, section)
					}
				}
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("not in the files: %v", want)
	}
}

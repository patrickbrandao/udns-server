package dnssec

import (
	"encoding/base32"
	"encoding/base64"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// readRecords reads the records of a file with a name, a TTL, a type and data in each line. Without
// the TTL, it is 3600.
func readRecords(t testing.TB, file string) (records []dns.Record) {
	t.Helper()
	b, err := os.ReadFile(file)
	must(t, err)
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.SplitN(line, " ", 4)
		ttl, err := strconv.ParseUint(f[1], 10, 32)
		if err != nil {
			ttl, f = 3600, append([]string{f[0], "3600"}, strings.SplitN(line, " ", 3)[1:]...)
		}
		typ, err := dns.ParseType(f[2])
		must(t, err)
		if typ == dns.TypeHINFO { // which has no text form in the server
			typ = dns.TypeTXT
		}
		data, err := dns.ParseData(typ, f[3], dns.Name{})
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if f[2] == "HINFO" {
			typ = dns.TypeHINFO
		}
		records = append(records, dns.Record{Name: mustName(t, f[0]), Type: typ, Class: dns.ClassIN, TTL: uint32(ttl), Data: data})
	}
	return records
}

// newSets puts records together in sets.
func newSets(t testing.TB, records []dns.Record) (sets []dns.RRset) {
	t.Helper()
	for len(records) > 0 {
		first := records[0]
		var data [][]byte
		records = slices.DeleteFunc(slices.Clone(records), func(r dns.Record) bool {
			same := r.Type == first.Type && r.Name.Equal(first.Name)
			if same {
				data = append(data, r.Data)
			}
			return same
		})
		s, err := dns.NewRRset(first.Name, first.Type, first.TTL, data)
		must(t, err)
		sets = append(sets, s)
	}
	return sets
}

// chainOf returns the records of one type, in order, as text.
func chainOf(records []dns.Record, typ dns.Type) (list []string) {
	for _, r := range records {
		if r.Type == typ {
			// The name that an NSEC record leads to may be in any case.
			list = append(list, strings.ToLower(strings.TrimSpace(textOf([]dns.Record{r}))))
		}
	}
	slices.Sort(list)
	return list
}

// compareChains compares the chain of a layout with the records that another program, or an RFC,
// has for the same zone.
func compareChains(t *testing.T, what string, zone *dns.Zone, l layout, want []dns.Record, change func(string) string) {
	t.Helper()
	z := &Zone{zone: zone, name: zone.Name().Lower(), layout: l}
	var got []dns.Record
	for i := range z.NumLinks() {
		got = append(got, z.Link(i).records(t)...)
	}
	a, b := chainOf(got, z.Denial().Type()), chainOf(want, z.Denial().Type())
	for i := range b {
		b[i] = change(b[i])
	}
	slices.Sort(b)
	if len(b) == 0 {
		t.Errorf("%s: nothing to compare with", what)
	}
	for _, s := range a {
		if !slices.Contains(b, s) {
			t.Errorf("%s: only in ours: %s", what, s)
		}
	}
	for _, s := range b {
		if !slices.Contains(a, s) {
			t.Errorf("%s: missing in ours: %s", what, s)
		}
	}
}

// TestChainOfBIND signs the zones of testdata again, from what they have without signatures. The
// chains have to be the same, and each one has to take the signatures of the other as good.
func TestChainOfBIND(t *testing.T) {
	for _, d := range denials() {
		records := readRecords(t, "testdata/bind-"+strings.ToLower(d.String())+".zone")
		c := Config{Denial: d, Keys: []*PrivateKey{testKey(t, 1)}}
		plain := slices.DeleteFunc(slices.Clone(records), func(r dns.Record) bool { return isDenial(r.Type) })
		zone, _ := dns.NewZone(mustName(t, "example.com"), newSets(t, plain))
		z, missing := signAll(t, zone, c, nil, testNow)
		compareChains(t, d.String(), zone, z.layout, records, func(s string) string { return s })
		signatures := 0
		for i, r := range records {
			if r.Type != dns.TypeRRSIG {
				continue
			}
			signatures++
			// BIND does not let the TTL of a signature go past its end. RFC 4034, section 3, says that it is the one
			// of the set.
			if r.TTL == 31*24*3600 {
				records[i].TTL = dns.MaxTTL
			}
		}
		if missing != signatures {
			t.Errorf("%s: %d signatures, and BIND made %d", d, missing, signatures)
		}
		must(t, validator(z, testNow).Records(records))
		checkZone(t, z, testNow)
	}
}

// TestChainOfRFC makes the chains of the example zones of RFC 4035, appendix A, and RFC 5155, appendix
// A. The second one has settings that the server does not use: a salt, 12 iterations and opt-out,
// which leaves out c.example.
func TestChainOfRFC(t *testing.T) {
	salted := func(n dns.Name) hash { return iteratedHash(n, []byte("\xaa\xbb\xcc\xdd"), 12) }
	for _, c := range []struct {
		file   string
		denial Denial
		hash   func(dns.Name) hash
		change func(string) string
	}{
		{"rfc4035", NSEC, hashName, func(s string) string { return s }},
		{"rfc5155", NSEC3, salted, func(s string) string { return strings.Replace(s, "nsec3 1 1 12 aabbccdd", "nsec3 1 0 0 -", 1) }},
	} {
		records := readRecords(t, "validate/testdata/"+c.file+".zone")
		plain := slices.DeleteFunc(slices.Clone(records), func(r dns.Record) bool {
			return isDenial(r.Type) || c.denial == NSEC3 && r.Name.IsSubdomainOf(mustName(t, "c.example"))
		})
		zone, _ := dns.NewZone(mustName(t, "example"), newSets(t, plain))
		compareChains(t, c.file, zone, newLayout(zone, c.denial, c.hash, nil), records, c.change)
	}
}

// TestHash has the hashes that RFC 5155, appendix A, lists.
func TestHash(t *testing.T) {
	for name, want := range map[string]string{
		"example":       "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
		"a.example":     "35mthgpgcu1qg68fab165klnsnk3dpvl",
		"ai.example":    "gjeqe526plbf1g8mklp59enfd789njgi",
		"ns1.example":   "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
		"ns2.example":   "q04jkcevqvmu85r014c7dkba38o0ji5r",
		"w.example":     "k8udemvp1j2f7eg6jebps17vp3n8i58h",
		"*.w.example":   "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
		"x.w.example":   "b4um86eghhds6nea196smvmlo4ors995",
		"y.w.example":   "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
		"X.y.W.example": "2vptu5timamqttgl4luu9kg21e0aor3s",
		"xx.EXAMPLE":    "t644ebqk9bibcna874givr6joj62mlhv",
		"2t7b4g4vsa5smi47k61mv5bv1a22bojr.example": "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
	} {
		h := iteratedHash(mustName(t, name), []byte("\xaa\xbb\xcc\xdd"), 12)
		if got := strings.ToLower(base32.HexEncoding.EncodeToString(h[:])); got != want {
			t.Errorf("%s is %s, want %s", name, got, want)
		}
	}
}

func decode(t testing.TB, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	must(t, err)
	return b
}

// TestKeyOfRFC6605 has the example of RFC 6605, section 6.1, with its private key.
func TestKeyOfRFC6605(t *testing.T) {
	secret := decode(t, "GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=")
	k, err := ParsePrivateKey(secret)
	must(t, err)
	zone := mustName(t, "example.net")
	if got, want := string(dns.AppendData(nil, dns.TypeDNSKEY, k.Public().AppendData(nil))),
		"257 3 13 GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA=="; got != want {
		t.Errorf("DNSKEY %s, want %s", got, want)
	}
	if got, want := string(dns.AppendData(nil, dns.TypeDS, k.Public().DS(zone))),
		"55648 13 2 b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17"; got != want {
		t.Errorf("DS %s, want %s", got, want)
	}
	if string(k.Secret()) != string(secret) {
		t.Error("the secret changed")
	}

	// The signature of the RFC, and one made here for the same time: only the 64 bytes at the end may differ.
	set := setsOf(t, zone, "www A 192.0.2.1")[0]
	want, err := dns.ParseData(dns.TypeRRSIG, "A 13 3 3600 20100909100439 20100812100439 55648 example.net. "+
		"qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==", dns.Name{})
	must(t, err)
	c := Config{Denial: NSEC, Keys: []*PrivateKey{k}}
	inception := time.Date(2010, 8, 12, 10, 4, 39, 0, time.UTC)
	z, _ := signAll(t, newZone(t, zone, []dns.RRset{set}, c), c, nil, inception.Add(Backdate))
	records := z.withSignatures(set, set.Name, z.Signatures(1))
	got := records[1].Data
	copy(got[8:12], want[8:12]) // the signature of the RFC is good for longer
	if string(got[:len(got)-64]) != string(want[:len(want)-64]) || len(got) != len(want) {
		t.Errorf("RRSIG %x, want %x", got, want)
	}
	records[1].Data = want
	v := validator(z, inception)
	if _, err := v.Response(dns.Question{Name: set.Name, Type: set.Type, Class: dns.ClassIN}, 0, records, nil, nil); err != nil {
		t.Error(err)
	}
}

// TestDigestOfRFC4509 has the key of RFC 4034, section 5.4, of another algorithm, with its tag and the
// digest of RFC 4509, section 2.3.
func TestDigestOfRFC4509(t *testing.T) {
	key, err := dns.ParseData(dns.TypeDNSKEY, "256 3 5 AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZ"+
		"DRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==", dns.Name{})
	must(t, err)
	if tag := keyTag(key); tag != 60485 {
		t.Errorf("tag %d, want 60485", tag)
	}
	digest := keyDigest256(mustName(t, "DSKEY.example.com"), key)
	ds := append([]byte{60485 >> 8, 60485 & 0xff, 5, 2}, digest[:]...)
	if got, want := string(dns.AppendData(nil, dns.TypeDS, ds)), "60485 5 2 d4b7d520e7bb5f0f67674a0cceb1e3e0614b93c4f9e99b8383f6a1e4469da50a"; got != want {
		t.Errorf("DS %s, want %s", got, want)
	}
}

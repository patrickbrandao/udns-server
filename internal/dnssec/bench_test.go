package dnssec

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// largeZones are zones of 50 thousand records each (docs/dns.md): hosts with one address each, and
// the reverse zone of IPv6 addresses, whose names have many parents without records.
var largeZones = []struct {
	name   string
	origin string
	set    func(i int) (name string, t dns.Type, data string)
}{
	{"hosts", "example.com", func(i int) (string, dns.Type, string) {
		return fmt.Sprintf("host-%d", i), dns.TypeA, fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255)
	}},
	{"reverse", "8.b.d.0.1.0.0.2.ip6.arpa", func(i int) (string, dns.Type, string) {
		// Addresses spread over the zone: the odd number gives each i another value of 32 bits.
		name := ""
		for v, n := uint32(i)*2654435761, 0; n < 24; n++ {
			name += fmt.Sprintf("%x.", v&15)
			v = v>>4 | v<<28
		}
		return name[:len(name)-1], dns.TypePTR, fmt.Sprintf("host-%d.example.com.", i)
	}},
}

func largeZone(b *testing.B, kind int, c Config, changed string) *dns.Zone {
	b.Helper()
	z := largeZones[kind]
	origin := mustName(b, z.origin)
	sets := setsOf(b, origin, "@ SOA ns1.example.com. admin.example.com. 1 7200 600 3600000 60\n@ NS ns1.example.net.\n"+changed)
	for i := range 50000 {
		name, typ, data := z.set(i)
		n, err := dns.ParseRelativeName(name, origin)
		must(b, err)
		s, err := dns.ParseRRset(n, typ, 3600, []string{data}, origin)
		must(b, err)
		sets = append(sets, s)
	}
	return newZone(b, origin, sets, c)
}

// heap returns the bytes in use.
func heap() uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// BenchmarkLargeZone signs a zone of 50 thousand records, and then changes one of them. Besides the
// time, it shows the memory that the signed zone takes.
func BenchmarkLargeZone(b *testing.B) {
	for kind := range largeZones {
		for _, d := range denials() {
			c := Config{d, []*PrivateKey{testKey(b, 1)}}
			zone := largeZone(b, kind, c, "")
			prefix := largeZones[kind].name + "/" + d.String() + "/"

			// Looking at the zone, with hashing and sorting the names, and no signature.
			b.Run(prefix+"layout", func(b *testing.B) {
				for b.Loop() {
					_, err := Start(zone, c, nil)
					must(b, err)
				}
			})

			var z *Zone
			b.Run(prefix+"sign", func(b *testing.B) {
				for b.Loop() {
					z = nil
					before := heap()
					z, _ = signAll(b, zone, c, nil, testNow)
					b.ReportMetric(float64(heap()-before)/(1<<20), "MiB")
					b.ReportMetric(float64(len(z.signatures)), "signatures")
					b.ReportMetric(float64(z.NumLinks()), "links")
				}
			})

			b.Run(prefix+"edit", func(b *testing.B) {
				next := largeZone(b, kind, c, "new A 192.0.2.1\n")
				made := 0
				for b.Loop() {
					_, made = signAll(b, next, c, z, testNow)
				}
				b.ReportMetric(float64(made), "signatures")
			})

			b.Run(prefix+"renew", func(b *testing.B) { // of none: looking at all the times
				for b.Loop() {
					s, err := Start(zone, c, z)
					must(b, err)
					_, err = s.Renew(testNow, time.Hour, 100)
					must(b, err)
				}
			})
		}
	}
}

func BenchmarkSignature(b *testing.B) {
	k := testKey(b, 1)
	for b.Loop() {
		_, err := k.sign([32]byte{1})
		must(b, err)
	}
}

func BenchmarkHash(b *testing.B) {
	name := mustName(b, "host-12345.example.com")
	for b.Loop() {
		hashName(name)
	}
}

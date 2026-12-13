package dns

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// zoneShapes has what may take long when a zone is made, by what it has. Each one makes a set from
// its number: the name, below the zone, the type and the data, with a line for each record.
var zoneShapes = map[string]func(i int) (owner string, t Type, text string){
	"addresses": func(i int) (string, Type, string) {
		return "host" + strconv.Itoa(i), TypeA, "192.0.2.1"
	},
	"one name with every type": func(i int) (string, Type, string) { return "a", Type(1000 + i), `\# 0` },
	"names that lead to one with every type": func(i int) (string, Type, string) {
		if i%2 == 0 {
			return "a", Type(1000 + i), `\# 0`
		}
		return "b" + strconv.Itoa(i/10), []Type{TypeMX, TypeSRV, TypeSVCB, TypeHTTPS, TypeNS}[i/2%5], []string{"1 a", "1 1 1 a", "1 a", "1 a", "a"}[i/2%5]
	},
	"one chain of aliases": func(i int) (string, Type, string) {
		return "a" + strconv.Itoa(i), TypeCNAME, "a" + strconv.Itoa(i+1)
	},
	"chain of aliases, of long names": func(i int) (string, Type, string) {
		return fmt.Sprintf("%06d.%s", i*7919%50000, longLabels), TypeCNAME, fmt.Sprintf("%06d.%s", (i+1)*7919%50000, longLabels)
	},
	"aliases that lead nowhere": func(i int) (string, Type, string) {
		return "a" + strconv.Itoa(i), TypeCNAME, "b" + strconv.Itoa(i)
	},
	"aliases of a wildcard": func(i int) (string, Type, string) {
		if i == 0 {
			return "*.w", TypeCNAME, "x.w"
		}
		return "a" + strconv.Itoa(i), TypeCNAME, "b" + strconv.Itoa(i) + ".w"
	},
	"mail servers without address": func(i int) (string, Type, string) {
		return "a" + strconv.Itoa(i), TypeMX, "10 b" + strconv.Itoa(i)
	},
	"mail servers without address, long names": func(i int) (string, Type, string) {
		return fmt.Sprintf("%06d.%s", i*7919%50000, longLabels), TypeMX, fmt.Sprintf("10 %06d.b.%s", i, longLabels[:200])
	},
	"mail servers that are aliases": func(i int) (string, Type, string) {
		if i%2 == 0 {
			return "a" + strconv.Itoa(i), TypeCNAME, "b.example.net."
		}
		return "a" + strconv.Itoa(i), TypeMX, "10 a" + strconv.Itoa(i-1)
	},
	"services of each name": func(i int) (string, Type, string) {
		return "a" + strconv.Itoa(i/4), []Type{TypeA, TypeAAAA, TypeHTTPS, TypeSVCB}[i%4], []string{"192.0.2.1", "2001:db8::1", "1 .", "1 ."}[i%4]
	},
	"delegations": func(i int) (string, Type, string) {
		return []string{"", "ns."}[i%2] + "a" + strconv.Itoa(i/2), []Type{TypeNS, TypeA}[i%2], []string{"ns.a" + strconv.Itoa(i/2), "192.0.2.1"}[i%2]
	},
	"below one delegation": func(i int) (string, Type, string) {
		if i == 0 {
			return "a", TypeNS, "b.example.net."
		}
		return "b" + strconv.Itoa(i) + ".a", TypeTXT, "a"
	},
	"reverse zone of IPv6": func(i int) (string, Type, string) {
		s := fmt.Sprintf("%08x", i*2654435761&0xffffffff)
		return strings.Join(strings.Split(s, ""), ".") + strings.Repeat(".0", 20), TypePTR, "a.example.net."
	},
	"mail servers without address, of 122 labels": func(i int) (string, Type, string) {
		return manyLabels(i*7919%50000, "a"), TypeMX, "10 " + manyLabels(i*7919%50000, "b")
	},
	"names with bytes that take two": func(i int) (string, Type, string) {
		return strconv.Itoa(i*7919%50000) + strings.Repeat(`.`+strings.Repeat(`\001`, 60), 3), TypeA, "192.0.2.1"
	},
	"aliases of 122 labels": func(i int) (string, Type, string) {
		return manyLabels(i*7919%50000, "a"), TypeCNAME, manyLabels((i+1)*7919%50000, "a")
	},
	"aliases of 122 labels that take two": func(i int) (string, Type, string) {
		return manyLabels(i*7919%50000, `\001`), TypeCNAME, manyLabels((i+1)*7919%50000, `\001`)
	},
	"delegations of 122 labels that take two": func(i int) (string, Type, string) {
		n := manyLabels(i*7919%50000, `\001`)
		return n, TypeNS, n
	},
	"delegations to a sibling that does not exist, of 122 labels that take two": func(i int) (string, Type, string) {
		return manyLabels(i*7919%50000, `\001`), TypeNS, missing(i)
	},
	"aliases of a sibling that does not exist, of 122 labels that take two": func(i int) (string, Type, string) {
		return manyLabels(i*7919%50000, `\001`), TypeCNAME, missing(i)
	},
	"mail servers without address, of 122 labels that take two": func(i int) (string, Type, string) {
		return manyLabels(i*7919%50000, `\001`), TypeMX, "10 " + missing(i)
	},
	"delegations of 122 labels": func(i int) (string, Type, string) {
		n := manyLabels(i*7919%50000, "a")
		return n, TypeNS, n
	},
	"services of 122 labels": func(i int) (string, Type, string) {
		return manyLabels(i/2*7919%25000, "a"), []Type{TypeSVCB, TypeHTTPS}[i%2], "1 ."
	},
	"the same set":                 func(int) (string, Type, string) { return "a", TypeA, "192.0.2.1" },
	"the same set, of a long name": func(int) (string, Type, string) { return longLabels, TypeA, "192.0.2.1" },
	"names of another zone":        func(i int) (string, Type, string) { return "a" + strconv.Itoa(i) + ".example.net.", TypeA, "192.0.2.1" },
}

// manyLabels returns a name that makes the longest ones of example.com.
func manyLabels(i int, label string) string {
	return strings.Join(strings.Split(strconv.Itoa(1000000+i), ""), ".") + strings.Repeat("."+label, 113)
}

// missing returns a name that is next to one of manyLabels, with labels that take two bytes in a
// key, and does not exist.
func missing(i int) string { return "x" + manyLabels(i*7919%50000, `\001`)[1:] }

// tenMissing has sets of ten records, each with a name of its own, as in missing.
func tenMissing(i int) (owner string, t Type, text string) {
	var lines []string
	for j := range 10 {
		lines = append(lines, "10 "+missing(10*i+j))
	}
	return manyLabels(i*7919%50000, `\001`), TypeMX, strings.Join(lines, "\n")
}

var longLabels = strings.Repeat(strings.Repeat("l", 60)+".", 3) + strings.Repeat("l", 40)

// setsOfShape makes the sets of a zone of one of zoneShapes.
func setsOfShape(t testing.TB, name Name, n int, shape func(i int) (string, Type, string)) []RRset {
	sets := setsOf(t, name, apex)
	for i := range n - len(sets) {
		owner, typ, text := shape(i)
		owned, err := ParseRelativeName(owner, name)
		must(t, err)
		s, err := ParseRRset(owned, typ, 300, strings.Split(text, "\n"), name)
		must(t, err)
		sets = append(sets, s)
	}
	return sets
}

// cpuTime returns what the process has used, which other programs do not change as they do with
// the time of the clock.
func cpuTime(t testing.TB) time.Duration {
	var u syscall.Rusage
	must(t, syscall.Getrusage(syscall.RUSAGE_SELF, &u))
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// BenchmarkNewZone has the CPU time, with the one of the garbage collector, and the memory that
// the zone keeps.
func BenchmarkNewZone(b *testing.B) {
	run := func(what string, name Name, sets []RRset) {
		b.Run(what, func(b *testing.B) {
			b.ReportAllocs()
			runtime.GC()
			start := cpuTime(b)
			for b.Loop() {
				NewZone(name, sets)
			}
			b.ReportMetric(float64(cpuTime(b)-start)/float64(b.N)/1e6, "cpu-ms/op")
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			z, _ := NewZone(name, sets)
			runtime.GC()
			runtime.ReadMemStats(&after)
			b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/1e6, "MB-kept")
			runtime.KeepAlive(z)
		})
	}
	name, sets := largeSets(b, 50000)
	run("common", name, sets)
	run("ten mail servers for each name, without address, of 122 labels that take two", name, setsOfShape(b, name, 5000, tenMissing))
	for what, shape := range zoneShapes {
		run(what, name, setsOfShape(b, name, 50000, shape))
	}
}

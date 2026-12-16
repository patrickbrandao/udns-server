package api

import (
	"fmt"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// largeZone is a server whose zone example.com has 50 thousand sets: all that specs/000 asks for, in one zone.
func largeZone(b *testing.B) (x *tester, session string) {
	b.Helper()
	const sets = 50_000
	x = newTester(b)
	x.addZone("example.com")
	session = x.signedIn("admin", true, false)
	zone := mustName("example.com")
	for from := 0; from < sets; from += store.MaxBatchItems {
		items := make([]store.EditItem, store.MaxBatchItems)
		for i := range items {
			name := must[dns.Name](b)(dns.ParseRelativeName(fmt.Sprintf("host%05d", from+i), zone))
			set := must[dns.RRset](b)(dns.ParseRRset(name, dns.TypeA, 300, []string{"192.0.2.1", "192.0.2.2"}, zone))
			items[i] = store.EditItem{Key: store.RRsetKey(zone, name, dns.TypeA), Value: store.Value{RRset: &set}}
		}
		must[store.Result](b)(x.store.Store.Commit(b.Context(), auth.New(x.store, auth.Options{}).Operator().Edit(items...)))
	}
	return x, session
}

// measured reports also the time of the processor, which what else the machine does changes much less.
func measured(b *testing.B) (done func()) {
	b.Helper()
	used := func() time.Duration {
		var u syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
			b.Fatal(err)
		}
		return time.Duration(u.Utime.Nano() + u.Stime.Nano())
	}
	before := used()
	return func() { b.ReportMetric(float64(used()-before)/float64(b.N)/1e6, "cpu-ms/op") }
}

// BenchmarkLargeZone has the requests that could cost as much as the whole zone.
func BenchmarkLargeZone(b *testing.B) {
	x, session := largeZone(b)
	for _, path := range []string{"/zones", "/zones/example.com", "/zones/example.com/rrsets", "/zones/example.com/rrsets?limit=1000",
		"/zones/example.com/rrsets?search=nothing", "/zones/example.com/rrsets?search=99", "/zones/example.com/rrsets/host25000/A",
		"/zones/example.com/history?limit=1", "/zones/example.com/history?limit=20", "/zones/example.com/history?name=host25000"} {
		b.Run(path, func(b *testing.B) {
			c := call{method: get, path: path, session: session}
			defer measured(b)()
			for b.Loop() {
				x.clock = x.clock.Add(time.Second)
				w := httptest.NewRecorder()
				if x.ServeHTTP(w, c.request(b)); w.Code != 200 {
					b.Fatal(w.Body)
				}
			}
		})
	}
	b.Run("PUT", func(b *testing.B) {
		c := call{method: put, path: "/zones/example.com/rrsets/host25000/A", session: session}
		n := 0
		defer measured(b)()
		for b.Loop() {
			n++
			c.ifMatch = must[store.Item](b)(x.store.Store.Item(b.Context(), store.RRsetKey(mustName("example.com"), mustName("host25000.example.com"), dns.TypeA))).Version.String()
			c.body = object{"records": []string{fmt.Sprintf("192.0.2.%d", n%250)}}
			x.clock = x.clock.Add(time.Second)
			w := httptest.NewRecorder()
			if x.ServeHTTP(w, c.request(b)); w.Code != 200 {
				b.Fatal(w.Body)
			}
		}
	})
	// Batches of twenty new sets, of two types, and the same without writing them.
	for _, query := range []string{"", "?dry_run=true"} {
		n := 0
		b.Run("batch"+query, func(b *testing.B) {
			c := call{method: post, path: "/zones/example.com/batches" + query, session: session}
			defer measured(b)()
			for b.Loop() {
				n++
				var changes []object
				for i := range 20 {
					changes = append(changes, object{"op": "put", "name": fmt.Sprintf("new%d-%d-%d", len(query), n, i), "type": []string{"A", "MX"}[i%2],
						"records": []string{[]string{"192.0.2.1", "10 host1"}[i%2]}, "version": nil})
				}
				c.body = object{"changes": changes}
				x.clock = x.clock.Add(time.Second)
				w := httptest.NewRecorder()
				if x.ServeHTTP(w, c.request(b)); w.Code != 200 {
					b.Fatal(w.Body)
				}
			}
		})
	}
	b.Run("history of batches", func(b *testing.B) {
		c := call{method: get, path: "/zones/example.com/history?limit=10", session: session}
		defer measured(b)()
		for b.Loop() {
			x.clock = x.clock.Add(time.Second)
			w := httptest.NewRecorder()
			if x.ServeHTTP(w, c.request(b)); w.Code != 200 {
				b.Fatal(w.Body)
			}
		}
	})
}

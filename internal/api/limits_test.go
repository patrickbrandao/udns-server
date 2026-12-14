package api

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// The tests of this file have the limits of the specs and of docs/api.md as numbers, and not as the constants of the code: a
// limit that changes only in the code has to fail here.

// Only what somebody asks for keeps a session alive, and not what the page asks for by itself.
func TestStatusDoesNotRenewTheSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newTester(t)
		for _, c := range []struct {
			path string
			want int
		}{{"/status", 401}, {"/me", 200}} {
			session := x.signedIn(strings.Trim(c.path, "/")+"-user", false, false)
			time.Sleep(29 * time.Minute)
			x.do(call{method: get, path: c.path, session: session}).want(200, "")
			time.Sleep(2 * time.Minute)
			if got := x.do(call{method: get, path: "/me", session: session}); got.status != c.want {
				t.Errorf("31 minutes after signing in, with a request for %s at 29: %d, want %d", c.path, got.status, c.want)
			}
		}
	})
}

// A body of 1 MB is read, and of 32 KB where it has passwords. One byte more is not, whether its size comes before it or not.
func TestLimitOfTheBody(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)
	found := 0
	for _, r := range x.routes {
		if r.body == 0 {
			continue
		}
		found++
		limit := 1048576
		if r.path == "/session" || r.path == "/me/password" {
			limit = 32768
		}
		path := strings.NewReplacer("{zone}", "example.com", "{name}", "www", "{type}", "A", "{user}", "nobody", "{action}", "enable").Replace(r.path)
		for _, c := range []struct {
			size    int
			unknown bool
			tooBig  bool
		}{{limit, false, false}, {limit, true, false}, {limit + 1, false, true}, {limit + 1, true, true}} {
			x.clock = x.clock.Add(time.Second)
			h := (&call{method: r.method, path: path, session: admin, ifMatch: "a", body: "{}" + strings.Repeat(" ", c.size-2)}).request(t)
			if c.unknown {
				h.ContentLength = -1
			}
			status, body := x.serveRaw(h)
			if (status == 413) != c.tooBig || status < 400 || status >= 500 {
				t.Errorf("%s %s with %d bytes (size unknown: %t): %d %v", r.method, r.path, c.size, c.unknown, status, body)
			}
		}
	}
	if found < 10 {
		t.Errorf("only %d routes with a body", found)
	}
}

func TestDefaultPage(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	zone := mustName("example.com")
	items := make([]store.EditItem, 101)
	for i := range items {
		name := must[dns.Name](t)(dns.ParseRelativeName(fmt.Sprintf("n%03d", i), zone))
		set := must[dns.RRset](t)(dns.ParseRRset(name, dns.TypeA, 1, []string{"192.0.2.1"}, zone))
		items[i] = store.EditItem{Key: store.RRsetKey(zone, name, dns.TypeA), Value: store.Value{RRset: &set}}
	}
	must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(items...)))
	got := x.do(call{method: get, path: "/zones/example.com/rrsets", session: x.signedIn("admin", true, false)}).want(200, "")
	if n := len(got.items()); n != 100 || got.body["next_cursor"] == nil {
		t.Errorf("%d items in a page without a limit", n)
	}
}

// An answer has at most 1000 of the things that are wrong.
func TestMostFindings(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	changes := make([]any, 501) // each one with the name and the type wrong
	for i := range changes {
		changes[i] = object{"op": "delete", "name": "a..b", "type": "a", "version": "a"}
	}
	got := x.do(call{method: post, path: "/zones/example.com/batches", session: x.signedIn("admin", true, false), body: object{"changes": changes}}).
		want(422, "invalid_request")
	if n := len(arrayOf(got.body["errors"])); n != 1000 {
		t.Errorf("%d errors", n)
	}
}

// The whole work of a request ends in 50 seconds, so that there is time for the answer.
func TestTimeOfARequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newTester(t)
		x.routes = append(x.routes, route{method: get, path: "/waits", segments: []string{"waits"}, credentials: noCredential, handle: func(r *request) (reply, error) {
			<-r.Done()
			return reply{}, r.Err()
		}})
		start := time.Now()
		if code := codeOf(t, x, call{method: get, path: "/waits"}); code != "overloaded" {
			t.Errorf("got %q", code)
		}
		if took := time.Since(start); took != 50*time.Second {
			t.Errorf("it took %s", took)
		}
	})
}

// fromAddress is a connection that comes from an address.
type fromAddress struct {
	net.Conn

	address string
}

func (c fromAddress) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(c.address), 1))
}

// served is the server of the product, with its own limits, over connections in memory.
func served(t *testing.T, h http.Handler, trusted string) (s *Server, dial func(address string) net.Conn) {
	t.Helper()
	ln := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	s = Serve(t.Context(), ln, ServerOptions{Handler: h, ErrorLog: log.New(io.Discard, "", 0),
		Trusted: func(a netip.Addr) bool { return a.String() == trusted }, Failed: func(err error) { t.Error(err) }})
	t.Cleanup(func() {
		_ = s.server.Close()
		time.Sleep(time.Second) // net/http waits a little after it refuses a header
	})
	return s, func(address string) net.Conn {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })
		ln.conns <- fromAddress{server, address}
		synctest.Wait()
		return client
	}
}

// 256 connections, and 64 of each address that is not of a proxy of the list. What is above the second limit never takes the
// place of a quiet one.
func TestMostConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const proxy = "192.0.2.80"
		s, dial := served(t, http.NotFoundHandler(), proxy)
		want := func(open int, refused, evicted uint64) {
			t.Helper()
			if o, r, e := s.Connections(); o != open || r != refused || e != evicted {
				t.Fatalf("%d open, %d refused, %d closed to make room; want %d, %d and %d", o, r, e, open, refused, evicted)
			}
		}
		for range 64 {
			dial("192.0.2.1")
		}
		want(64, 0, 0)
		ended(t, dial("192.0.2.1"))
		want(64, 1, 0)
		for range 192 {
			dial(proxy)
		}
		want(256, 1, 0)
		dial(proxy)
		want(256, 1, 1)
	})
}

// An answer that the client does not take is given up after 60 seconds.
func TestSlowReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		took := make(chan time.Duration, 1)
		_, dial := served(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			start := time.Now()
			for data := make([]byte, 64<<10); ; {
				if _, err := w.Write(data); err != nil {
					took <- time.Since(start)
					return
				}
			}
		}), "")
		if _, err := io.WriteString(dial("192.0.2.1"), getThis); err != nil {
			t.Fatal(err)
		}
		if got := <-took; got != time.Minute {
			t.Errorf("after %s", got)
		}
	})
}

// The headers of a request have up to 16 KB, and net/http lets 4 KB more through.
func TestLargestHeader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, dial := served(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }), "")
		for size, want := range map[int]string{20 << 10: "HTTP/1.1 204 No Content", 20<<10 + 1: "HTTP/1.1 431 Request Header Fields Too Large"} {
			const around = "GET / HTTP/1.1\r\nHost: a\r\nX: \r\n\r\n"
			c := dial("192.0.2.1")
			sent := make(chan struct{})
			go func() {
				defer close(sent)
				_, _ = io.WriteString(c, strings.Replace(around, "X: ", "X: "+strings.Repeat("x", size-len(around)), 1)) // refused before its end
			}()
			line := make([]byte, len(want))
			if _, err := io.ReadFull(c, line); err != nil || string(line) != want {
				t.Errorf("%d bytes: %q, %v", size, line, err)
			}
			_ = c.Close()
			<-sent
		}
	})
}

// What stopped a request while it waited is not taken for a wrong password by who counts them.
func TestInterruptedSignIn(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", false)
	signIn := call{method: post, path: "/session", body: object{"username": "ana", "password": testPassword}}
	for range 6 {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		x.clock = x.clock.Add(time.Second)
		w := httptest.NewRecorder()
		x.ServeHTTP(w, signIn.request(t).WithContext(ctx))
		if w.Code != 503 {
			t.Fatalf("interrupted: %d %s", w.Code, w.Body)
		}
	}
	x.do(signIn).want(200, "")
	if log := x.logged(); strings.Contains(log, "sign in refused") {
		t.Errorf("log:\n%s", log)
	}
}

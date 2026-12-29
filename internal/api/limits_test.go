package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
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

// A body of 1 MB is read, 128 KB for PEM-to-TLSA, and 32 KB for sign-in, password changes, and token creation.
// One byte more is not, whether its size comes before it or not.
func TestLimitOfTheBody(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	x.addGroup("shared-group")
	x.addTenant(auth.TenantInput{Slug: "shared-tenant", Name: "Shared Tenant"})
	admin := x.signedIn("admin", true, false)
	x.reauth(admin, newPassword)
	found := 0
	for _, r := range x.routes {
		if r.body == 0 {
			continue
		}
		found++
		limit := 1048576
		switch r.path {
		case "/session", "/session/reauthenticate", "/me/password", "/tokens",
			"/zones/{zone}/dnssec/keys/{key}/export",
			"/zones/{zone}/tsig-keys/{key}/rotate",
			"/zones/{zone}/tsig-keys/{key}/export",
			"/keys/tls/csr", "/keys/tls/export", "/keys/system/rotate-master-key":
			limit = 32768
		case "/tools/tlsa-from-pem":
			limit = 131072
		}
		path := strings.NewReplacer("{zone}", "example.com", "{group}", "shared-group", "{tenant}", "shared-tenant", "{name}", "www", "{type}", "A", "{user}", "nobody", "{action}", "enable", "{key}", "0123456789abcdef").Replace(r.path)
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

// blockingBody streams optional prefix bytes and then signals entered and blocks on release.
type blockingBody struct {
	prefix  []byte
	entered chan struct{}
	once    sync.Once
	release <-chan struct{}
	err     error
}

func (b *blockingBody) Read(p []byte) (int, error) {
	if len(b.prefix) > 0 {
		n := copy(p, b.prefix)
		b.prefix = b.prefix[n:]
		return n, nil
	}
	b.once.Do(func() { close(b.entered) })
	<-b.release
	if b.err != nil {
		return 0, b.err
	}
	return 0, io.EOF
}

func (b *blockingBody) Close() error { return nil }

func TestAudit042IncrementalBodyBudgetAndSignInDeadline(t *testing.T) {
	t.Run("BudgetUnitAndPerKeyIsolation", func(t *testing.T) {
		b := budget{limit: 100, perKey: 40}
		k1, k2 := credentialKey("k1"), credentialKey("k2")
		if !b.add(k1, 0) || !b.add(k1, -5) {
			t.Fatal("non-positive add must succeed as no-op")
		}
		if _, keys := b.keyUsage(k1); keys != 0 || b.total() != 0 {
			t.Fatalf("non-positive add mutated budget: total=%d keys=%d", b.total(), keys)
		}
		if !b.add(k1, 40) {
			t.Fatal("k1 up to perKey should succeed")
		}
		if b.add(k1, 1) {
			t.Fatal("k1 above perKey should fail")
		}
		if b.add(k1, math.MaxInt64) {
			t.Fatal("overflowing add must fail")
		}
		if !b.add(k2, 40) {
			t.Fatal("k2 independent of k1 perKey should succeed")
		}
		k3 := credentialKey("k3")
		if b.add(k3, 21) {
			t.Fatal("k3 above global limit should fail")
		}
		if !b.add(k3, 20) {
			t.Fatal("k3 up to exact global limit should succeed")
		}
		b.release(k1, 15)
		if used, keys := b.keyUsage(k1); used != 25 || keys != 3 || b.total() != 85 {
			t.Fatalf("after partial release: used=%d keys=%d total=%d, want 25/3/85", used, keys, b.total())
		}
		b.release(k1, 25)
		b.release(k2, 40)
		b.release(k3, 20)
		if _, keys := b.keyUsage(k1); keys != 0 || b.total() != 0 {
			t.Fatalf("after full release: total=%d keys=%d, want 0/0", b.total(), keys)
		}
	})

	// 16 stalled 0-byte slow requests from a viewer (on /tools/tlsa-from-pem and /tokens) or an
	// acme_only token (on /zones/{zone}/batches, with Content-Length: 1 MiB or chunked -1) must
	// reserve 0 bytes and never block writes from other users.
	t.Run("Viewer16SlowZeroByteBodiesDoNotBlockOtherWrites", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)
		viewerSess := x.signedIn("viewer", false, false)
		x.permit("viewer", "example.com", auth.Viewer)
		_, viewerTok := x.addToken(viewerSess, auth.NewToken{
			Name:  "viewer-slow",
			Scope: auth.Scope{Role: auth.Viewer, Zones: []dns.Name{mustName("example.com")}},
		})
		editorSess := x.signedIn("acmeuser", false, false)
		x.permit("acmeuser", "example.com", auth.Editor)
		_, acmeTok := x.addToken(editorSess, auth.NewToken{
			Name:  "acme-slow",
			Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}, ACMEOnly: true},
		})

		type slowSpec struct {
			path          string
			session       string
			token         string
			contentLength int64
		}
		// 16 viewer requests (8 on /tools/tlsa-from-pem, 8 on /tokens) + 16 acme_only requests on /batches.
		specs := make([]slowSpec, 0, 32)
		for i := range 8 {
			cl := int64(maxTLSABody)
			if i%2 == 1 {
				cl = -1
			}
			specs = append(specs, slowSpec{path: "/tools/tlsa-from-pem", token: viewerTok, contentLength: cl})
		}
		for i := range 8 {
			cl := int64(maxSignIn)
			if i%2 == 1 {
				cl = -1
			}
			specs = append(specs, slowSpec{path: "/tokens", session: viewerSess, contentLength: cl})
		}
		for i := range 16 {
			cl := int64(maxBody)
			if i%2 == 1 {
				cl = -1
			}
			specs = append(specs, slowSpec{path: "/zones/example.com/batches", token: acmeTok, contentLength: cl})
		}

		release := make(chan struct{})
		entered := make([]chan struct{}, len(specs))
		statuses := make([]int, len(specs))
		var wg sync.WaitGroup
		for i, sp := range specs {
			entered[i] = make(chan struct{})
			bb := &blockingBody{entered: entered[i], release: release, err: context.DeadlineExceeded}
			h := (&call{method: post, path: sp.path, session: sp.session, token: sp.token, body: "{}"}).request(t)
			h.Body = bb
			h.ContentLength = sp.contentLength
			wg.Add(1)
			go func(idx int, req *http.Request) {
				defer wg.Done()
				rec := httptest.NewRecorder()
				x.ServeHTTP(rec, req)
				statuses[idx] = rec.Code
			}(i, h)
		}
		for i, ch := range entered {
			select {
			case <-ch:
			case <-time.After(3 * time.Second):
				t.Fatalf("slow request %d did not enter Body.Read", i)
			}
		}

		// Zero bytes must have been pre-reserved in a.bodies.
		if used, keys := x.bodies.keyUsage(accountKey("acmeuser")); used != 0 || keys != 0 || x.bodies.total() != 0 {
			t.Fatalf("0-byte slow requests pre-reserved bodies: total=%d keyUsed=%d keys=%d, want 0/0/0",
				x.bodies.total(), used, keys)
		}

		// Admin write succeeds while all 32 slow requests are stalled inside readBody.
		adminReq := (&call{
			method:  post,
			path:    "/zones/example.com/batches",
			session: admin,
			body: object{"changes": []any{
				object{"op": "put", "name": "ok", "type": "A", "ttl": 300, "records": []string{"192.0.2.10"}, "version": nil},
			}},
		}).request(t)
		adminStatus, adminBody := x.serveRaw(adminReq)
		if adminStatus != http.StatusOK {
			t.Fatalf("admin write while viewer/acme stalled: status=%d body=%v, want 200", adminStatus, adminBody)
		}

		close(release)
		wg.Wait()
		for i, st := range statuses {
			if st != http.StatusBadRequest {
				t.Fatalf("slow request %d status=%d, want 400", i, st)
			}
		}
		if _, keys := x.bodies.keyUsage(accountKey("acmeuser")); keys != 0 || x.bodies.total() != 0 {
			t.Fatalf("bodies leaked after slow requests ended: total=%d keys=%d", x.bodies.total(), keys)
		}
	})

	// Even when a single user actually streams real data up to 1 MiB across 16 concurrent requests,
	// perKey = 4 MiB caps that account and leaves 12 MiB available for other users.
	t.Run("SingleUserRealDataCappedAtPerKey4MiB", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)
		editorSess := x.signedIn("flooder", false, false)
		x.permit("flooder", "example.com", auth.Editor)
		_, acmeTok := x.addToken(editorSess, auth.NewToken{
			Name:  "acme-real-data",
			Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}, ACMEOnly: true},
		})
		attackerKey := accountKey("flooder")

		// Wave 1: 4 concurrent requests stream 1 MiB each and stall right before EOF -> hits exact 4 MiB perKey cap.
		releaseWave1 := make(chan struct{})
		var wave1WG sync.WaitGroup
		wave1Entered := make([]chan struct{}, 4)
		for i := range 4 {
			wave1Entered[i] = make(chan struct{})
			payload := make([]byte, maxBody)
			for j := range payload {
				payload[j] = ' '
			}
			bb := &blockingBody{prefix: payload, entered: wave1Entered[i], release: releaseWave1, err: context.DeadlineExceeded}
			h := (&call{method: post, path: "/zones/example.com/batches", token: acmeTok, body: "{}"}).request(t)
			h.Body = bb
			h.ContentLength = maxBody
			wave1WG.Add(1)
			go func(req *http.Request) {
				defer wave1WG.Done()
				x.ServeHTTP(httptest.NewRecorder(), req)
			}(h)
		}
		for i, ch := range wave1Entered {
			select {
			case <-ch:
			case <-time.After(3 * time.Second):
				t.Fatalf("wave1 request %d did not reach perKey hold", i)
			}
		}
		if used, keys := x.bodies.keyUsage(attackerKey); used != 4<<20 || keys != 1 || x.bodies.total() != 4<<20 {
			t.Fatalf("after wave1: used=%d keys=%d total=%d, want 4MiB/1/4MiB", used, keys, x.bodies.total())
		}

		// Wave 2: 12 more requests from the same credential (total 16) streaming real data are rejected with 503
		// and release any partial bytes, never pushing the credential above 4 MiB.
		var wave2WG sync.WaitGroup
		wave2Statuses := make([]int, 12)
		for i := range 12 {
			payload := strings.Repeat(" ", 64<<10)
			h := (&call{method: post, path: "/zones/example.com/batches", token: acmeTok, body: payload}).request(t)
			wave2WG.Add(1)
			go func(idx int, req *http.Request) {
				defer wave2WG.Done()
				rec := httptest.NewRecorder()
				x.ServeHTTP(rec, req)
				wave2Statuses[idx] = rec.Code
			}(i, h)
		}
		wave2WG.Wait()
		for i, st := range wave2Statuses {
			if st != http.StatusServiceUnavailable {
				t.Fatalf("wave2 excess request %d status=%d, want 503 overloaded", i, st)
			}
		}
		if used, _ := x.bodies.keyUsage(attackerKey); used != 4<<20 || x.bodies.total() != 4<<20 {
			t.Fatalf("after wave2: used=%d total=%d, want 4MiB/4MiB", used, x.bodies.total())
		}

		// Another user (admin) succeeds with a large (~900 KiB) write while the attacker saturates perKey.
		pad := strings.Repeat(" ", 900<<10)
		largeJSON := `{"changes":[{"op":"put","name":"other","type":"A","ttl":300,"records":["192.0.2.20"],"version":null}]` + pad + `}`
		adminReq := (&call{method: post, path: "/zones/example.com/batches", session: admin, body: largeJSON}).request(t)
		adminStatus, adminBody := x.serveRaw(adminReq)
		if adminStatus != http.StatusOK {
			t.Fatalf("admin 900KiB write while attacker at perKey: status=%d body=%v, want 200", adminStatus, adminBody)
		}

		// Chunked oversized body (limit+1 with ContentLength=-1) returns 413 and leaks 0 bytes.
		overReq := (&call{method: post, path: "/zones/example.com/batches", session: admin, body: strings.Repeat(" ", maxBody+1)}).request(t)
		overReq.ContentLength = -1
		if st, body := x.serveRaw(overReq); st != http.StatusRequestEntityTooLarge {
			t.Fatalf("chunked oversized body: status=%d body=%v, want 413", st, body)
		}

		close(releaseWave1)
		wave1WG.Wait()
		if _, keys := x.bodies.keyUsage(attackerKey); keys != 0 || x.bodies.total() != 0 {
			t.Fatalf("bodies leaked after wave1 cleanup: total=%d keys=%d", x.bodies.total(), keys)
		}
	})

	// 140 stalled requests from 7 IPs (20 per IP) on POST /session — both 0-byte slowloris and
	// real-byte flood up to perKey = 64 KiB/IP — must not block login from an 8th IP.
	t.Run("SevenIPs140SlowSignInDoNotBlockEighthIP", func(t *testing.T) {
		x := newTester(t)
		x.addAccount("ana", false)

		// Phase A: 7 IPs × 20 requests = 140 concurrent 0-byte slow POST /session requests.
		releaseZero := make(chan struct{})
		enteredZero := make([]chan struct{}, 7*activeRequests)
		var zeroWG sync.WaitGroup
		for ipIdx := range 7 {
			remote := fmt.Sprintf("198.51.100.%d:443", ipIdx+1)
			for j := range activeRequests {
				idx := ipIdx*activeRequests + j
				enteredZero[idx] = make(chan struct{})
				bb := &blockingBody{entered: enteredZero[idx], release: releaseZero, err: context.DeadlineExceeded}
				h := (&call{method: post, path: "/session", remote: remote, body: "{}"}).request(t)
				h.Body = bb
				if j%2 == 0 {
					h.ContentLength = maxSignIn
				} else {
					h.ContentLength = -1
				}
				zeroWG.Add(1)
				go func(req *http.Request) {
					defer zeroWG.Done()
					x.ServeHTTP(httptest.NewRecorder(), req)
				}(h)
			}
		}
		for i, ch := range enteredZero {
			select {
			case <-ch:
			case <-time.After(5 * time.Second):
				t.Fatalf("0-byte signIn request %d did not enter Body.Read", i)
			}
		}
		if _, keys := x.anonymous.keyUsage(rateKey{}); keys != 0 || x.anonymous.total() != 0 {
			t.Fatalf("140 0-byte /session requests pre-reserved anonymous budget: total=%d keys=%d", x.anonymous.total(), keys)
		}
		eighth := (&call{
			method: post,
			path:   "/session",
			remote: "198.51.100.8:443",
			body:   object{"username": "ana", "password": testPassword},
		}).request(t)
		if st, body := x.serveRaw(eighth); st != http.StatusOK {
			t.Fatalf("8th IP sign-in during 140 0-byte slowloris: status=%d body=%v, want 200", st, body)
		}
		close(releaseZero)
		zeroWG.Wait()
		if _, keys := x.anonymous.keyUsage(rateKey{}); keys != 0 || x.anonymous.total() != 0 {
			t.Fatalf("anonymous budget leaked after phase A: total=%d keys=%d", x.anonymous.total(), keys)
		}

		// Phase B: 7 IPs actually send real bytes (2 × 32 KiB = 64 KiB/IP held + excess requests rejected at perKey).
		releaseReal := make(chan struct{})
		var realWG sync.WaitGroup
		realEntered := make([]chan struct{}, 7*2)
		for ipIdx := range 7 {
			remote := fmt.Sprintf("203.0.113.%d:443", ipIdx+1)
			for j := range 2 {
				idx := ipIdx*2 + j
				realEntered[idx] = make(chan struct{})
				payload := make([]byte, maxSignIn)
				for k := range payload {
					payload[k] = ' '
				}
				bb := &blockingBody{prefix: payload, entered: realEntered[idx], release: releaseReal, err: context.DeadlineExceeded}
				h := (&call{method: post, path: "/session", remote: remote, body: "{}"}).request(t)
				h.Body = bb
				h.ContentLength = maxSignIn
				realWG.Add(1)
				go func(req *http.Request) {
					defer realWG.Done()
					x.ServeHTTP(httptest.NewRecorder(), req)
				}(h)
			}
		}
		for i, ch := range realEntered {
			select {
			case <-ch:
			case <-time.After(5 * time.Second):
				t.Fatalf("real-data signIn request %d did not hold 32 KiB", i)
			}
		}
		const wantHeld = int64(7 * (64 << 10))
		if got := x.anonymous.total(); got != wantHeld {
			t.Fatalf("anonymous total after 7 IPs × 64 KiB = %d, want %d", got, wantHeld)
		}

		// A 3rd real-data request from any of the 7 IPs hits perKey (64 KiB) -> 503 overloaded.
		extra := (&call{
			method: post,
			path:   "/session",
			remote: "203.0.113.1:443",
			body:   object{"username": "ana", "password": testPassword},
		}).request(t)
		if st, body := x.serveRaw(extra); st != http.StatusServiceUnavailable {
			t.Fatalf("3rd request from saturated IP: status=%d body=%v, want 503", st, body)
		}

		// 8th IP login still succeeds cleanly (448 KiB << 4 MiB).
		eighthB := (&call{
			method: post,
			path:   "/session",
			remote: "203.0.113.8:443",
			body:   object{"username": "ana", "password": testPassword},
		}).request(t)
		if st, body := x.serveRaw(eighthB); st != http.StatusOK {
			t.Fatalf("8th IP sign-in during 7-IP real-data flood: status=%d body=%v, want 200", st, body)
		}

		// Two distinct IPv6 addresses in the same /56 share the 64 KiB perKey cap.
		v6Entered := make([]chan struct{}, 2)
		for j, addr := range []string{"[2001:db8:0:1::1]:443", "[2001:db8:0:2::2]:443"} {
			v6Entered[j] = make(chan struct{})
			payload := make([]byte, maxSignIn)
			for k := range payload {
				payload[k] = ' '
			}
			bb := &blockingBody{prefix: payload, entered: v6Entered[j], release: releaseReal, err: context.DeadlineExceeded}
			h := (&call{method: post, path: "/session", remote: addr, body: "{}"}).request(t)
			h.Body = bb
			h.ContentLength = maxSignIn
			realWG.Add(1)
			go func(req *http.Request) {
				defer realWG.Done()
				x.ServeHTTP(httptest.NewRecorder(), req)
			}(h)
		}
		for j, ch := range v6Entered {
			select {
			case <-ch:
			case <-time.After(3 * time.Second):
				t.Fatalf("IPv6 /56 request %d did not hold 32 KiB", j)
			}
		}
		v6Third := (&call{
			method: post,
			path:   "/session",
			remote: "[2001:db8:0:3::3]:443",
			body:   object{"username": "ana", "password": testPassword},
		}).request(t)
		if st, body := x.serveRaw(v6Third); st != http.StatusServiceUnavailable {
			t.Fatalf("3rd IPv6 address in same /56: status=%d body=%v, want 503", st, body)
		}

		close(releaseReal)
		realWG.Wait()
		if _, keys := x.anonymous.keyUsage(rateKey{}); keys != 0 || x.anonymous.total() != 0 {
			t.Fatalf("anonymous budget leaked after phase B: total=%d keys=%d", x.anonymous.total(), keys)
		}
	})

	// POST /session enforces a 5 s body read deadline (vs 30 s on other routes) via ResponseController
	// across HTTP/1.1, HTTP/2, and HTTP/3 while preserving task 006 deadline/flush semantics.
	t.Run("SignIn5sReadDeadlineAcrossH1H2H3", func(t *testing.T) {
		x := newTester(t)
		x.addAccount("ana", false)
		admin := x.signedIn("admin", true, false)

		for _, proto := range []int{1, 2, 3} {
			before := time.Now()
			h := (&call{
				method: post,
				path:   "/session",
				body:   object{"username": "ana", "password": testPassword},
			}).request(t)
			h.ProtoMajor = proto
			spy := &deadlineSpyWriter{}
			x.ServeHTTP(spy, h)
			after := time.Now()
			if spy.status != http.StatusOK {
				t.Fatalf("HTTP/%d POST /session status=%d, want 200", proto, spy.status)
			}
			if len(spy.readDeadlines) == 0 || spy.readDeadlines[0].IsZero() {
				t.Fatalf("HTTP/%d POST /session missing read deadline: %v", proto, spy.readDeadlines)
			}
			dl := spy.readDeadlines[0]
			if dl.Before(before.Add(signInReadTime-time.Second)) || dl.After(after.Add(signInReadTime+time.Second)) {
				t.Fatalf("HTTP/%d POST /session read deadline delta=%v, want ~%v", proto, dl.Sub(before), signInReadTime)
			}
			if proto == 1 {
				wantH1 := []string{"setRead", "clearRead", "setWrite", "write", "flush", "clearWrite"}
				if strings.Join(spy.events, ",") != strings.Join(wantH1, ",") {
					t.Fatalf("HTTP/1 POST /session events=%v, want %v", spy.events, wantH1)
				}
			} else {
				wantStream := []string{"setRead", "setWrite", "write"}
				if strings.Join(spy.events, ",") != strings.Join(wantStream, ",") {
					t.Fatalf("HTTP/%d POST /session events=%v, want %v", proto, spy.events, wantStream)
				}
			}
		}

		// Non-signIn route retains the 30 s readTime deadline.
		before := time.Now()
		hLarge := (&call{
			method:  post,
			path:    "/tools/tlsa-from-pem",
			session: admin,
			body:    object{"pem": "invalid"},
		}).request(t)
		hLarge.ProtoMajor = 3
		spyLarge := &deadlineSpyWriter{}
		x.ServeHTTP(spyLarge, hLarge)
		after := time.Now()
		if len(spyLarge.readDeadlines) != 1 {
			t.Fatalf("HTTP/3 POST /tools/tlsa-from-pem read deadlines = %v, want 1", spyLarge.readDeadlines)
		}
		dl := spyLarge.readDeadlines[0]
		if dl.Before(before.Add(readTime-time.Second)) || dl.After(after.Add(readTime+time.Second)) {
			t.Fatalf("HTTP/3 POST /tools/tlsa-from-pem read deadline delta=%v, want ~%v", dl.Sub(before), readTime)
		}

		// Real HTTP/1.1 stalled body timing test inside synctest: POST /session times out at 5 s,
		// whereas POST /tools/tlsa-from-pem times out at 30 s.
		synctest.Test(t, func(t *testing.T) {
			xs := newTester(t)
			xs.now = time.Now
			xs.addAccount("ana", false)
			sAdmin := xs.signedIn("admin", true, false)
			_, tok := xs.addToken(sAdmin, auth.NewToken{
				Name:  "synctest-deadline",
				Scope: auth.Scope{Role: auth.Viewer, AllZones: true},
			})
			_, dial := served(t, xs.API, "")

			checkTimeout := func(rawReq string, want time.Duration) {
				t.Helper()
				c := dial("127.0.0.1")
				start := time.Now()
				if _, err := io.WriteString(c, rawReq); err != nil {
					t.Fatal(err)
				}
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				if err != nil {
					t.Fatalf("ReadResponse: %v", err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				took := time.Since(start)
				if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "The body did not arrive whole, or in time.") {
					t.Fatalf("stalled body response: status=%d body=%s, want 400 timeout", resp.StatusCode, body)
				}
				if took != want {
					t.Fatalf("stalled body timed out after %v, want %v", took, want)
				}
			}

			checkTimeout(
				"POST /api/v1/session HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nX-UDNS-Request: web\r\nContent-Length: 100\r\n\r\n",
				5*time.Second,
			)
			checkTimeout(
				"POST /api/v1/tools/tlsa-from-pem HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer "+tok+"\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n",
				30*time.Second,
			)
			if xs.anonymous.total() != 0 || xs.bodies.total() != 0 {
				t.Fatalf("budgets leaked after synctest timeouts: anon=%d bodies=%d", xs.anonymous.total(), xs.bodies.total())
			}
		})
	})
}

func TestAudit061PerAccountBodyBudgetAcrossCredentials(t *testing.T) {
	t.Run("RateKeyDomainSeparation", func(t *testing.T) {
		for _, v := range []string{"", "viewer", "192.0.2.1"} {
			if accountKey(v) == credentialKey(v) {
				t.Fatalf("accountKey(%q) collided with credentialKey(%q)", v, v)
			}
		}
		v4 := addressKey(netip.MustParseAddr("192.0.2.1"))
		v6 := addressKey(netip.MustParseAddr("2001:db8:0:1::1"))
		for _, k := range []rateKey{accountKey("viewer"), credentialKey("viewer")} {
			if k == v4 || k == v6 {
				t.Fatal("account/credential key collided with address key")
			}
		}
		k1, k2 := accountKey("viewer"), accountKey(strings.ToLower("VIEWER"))
		if k1 != k2 {
			t.Fatal("accountKey must be deterministic")
		}
		if accountKey("viewer") == accountKey("admin") {
			t.Fatal("distinct accounts must produce distinct accountKeys")
		}
	})

	// Seven sessions belonging to one zone-less viewer account sending slow 128 KiB bodies
	// to POST /api/v1/tools/tlsa-from-pem from a single IP must share one aggregate 4 MiB cap
	// (rejecting excess with 503 overloaded), leaving 12 MiB free for concurrent admin writes.
	t.Run("SevenSessionsSingleViewerZeroZonesCappedAt4MiB", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)

		sessions := make([]string, 7)
		sessions[0] = x.signedIn("viewer", false, false)
		loginAddr := netip.MustParseAddr("192.0.2.50")
		for i := 1; i < len(sessions); i++ {
			s := must[auth.Session](t)(x.Auth.Login(t.Context(), "viewer", secretOf(newPassword), loginAddr))
			sessions[i] = s.Value.Reveal()
		}
		viewerKey := accountKey("viewer")

		// Wave 1: 32 slow 128 KiB streams distributed across the 7 sessions (4-5 per session,
		// each session well below 4 MiB and well below activeRequests=20) fill the exact 4 MiB cap.
		const wave1Count = (4 << 20) / maxTLSABody // 32
		releaseWave1 := make(chan struct{})
		wave1Entered := make([]chan struct{}, wave1Count)
		wave1Statuses := make([]int, wave1Count)
		var wave1WG sync.WaitGroup
		for i := range wave1Count {
			wave1Entered[i] = make(chan struct{})
			payload := make([]byte, maxTLSABody)
			for j := range payload {
				payload[j] = ' '
			}
			bb := &blockingBody{prefix: payload, entered: wave1Entered[i], release: releaseWave1, err: context.DeadlineExceeded}
			h := (&call{
				method:  post,
				path:    "/tools/tlsa-from-pem",
				session: sessions[i%len(sessions)],
				body:    "{}",
			}).request(t)
			h.Body = bb
			if i%2 == 0 {
				h.ContentLength = -1 // chunked stream without final chunk
			} else {
				h.ContentLength = maxTLSABody
			}
			wave1WG.Add(1)
			go func(idx int, req *http.Request) {
				defer wave1WG.Done()
				rec := httptest.NewRecorder()
				x.ServeHTTP(rec, req)
				wave1Statuses[idx] = rec.Code
			}(i, h)
		}
		for i, ch := range wave1Entered {
			select {
			case <-ch:
			case <-time.After(5 * time.Second):
				t.Fatalf("wave1 stream %d did not reach 128 KiB hold", i)
			}
		}

		if used, keys := x.bodies.keyUsage(viewerKey); used != 4<<20 || keys != 1 || x.bodies.total() != 4<<20 {
			t.Fatalf("after 7-session wave1: used=%d keys=%d total=%d, want 4MiB/1/4MiB", used, keys, x.bodies.total())
		}
		if free := x.bodies.limit - x.bodies.total(); free != 12<<20 {
			t.Fatalf("remaining global body budget = %d, want 12 MiB", free)
		}

		// Wave 2: 28 additional 128 KiB streams (4 per session; each session stays <= 9 in-flight/req/s)
		// must all fail with 503 overloaded from the body budget rather than advancing past 4 MiB.
		type wave2Result struct {
			status int
			body   []byte
		}
		const wave2Count = 7 * 4
		wave2Results := make([]wave2Result, wave2Count)
		var wave2WG sync.WaitGroup
		for i := range wave2Count {
			payload := strings.Repeat(" ", maxTLSABody)
			h := (&call{
				method:  post,
				path:    "/tools/tlsa-from-pem",
				session: sessions[i%len(sessions)],
				body:    payload,
			}).request(t)
			h.ContentLength = -1
			wave2WG.Add(1)
			go func(idx int, req *http.Request) {
				defer wave2WG.Done()
				rec := httptest.NewRecorder()
				x.ServeHTTP(rec, req)
				wave2Results[idx] = wave2Result{status: rec.Code, body: rec.Body.Bytes()}
			}(i, h)
		}
		wave2WG.Wait()
		for i, res := range wave2Results {
			var prob map[string]any
			_ = json.Unmarshal(res.body, &prob)
			if res.status != http.StatusServiceUnavailable || prob["code"] != "overloaded" ||
				prob["detail"] != "Too many requests are waiting. Try again in a few seconds." {
				t.Fatalf("wave2 stream %d: status=%d body=%s, want 503 overloaded from body budget", i, res.status, res.body)
			}
		}
		if used, keys := x.bodies.keyUsage(viewerKey); used != 4<<20 || keys != 1 || x.bodies.total() != 4<<20 {
			t.Fatalf("after wave2: used=%d keys=%d total=%d, want 4MiB/1/4MiB", used, keys, x.bodies.total())
		}

		// While the 7 viewer sessions hold their full 4 MiB quota, an administrator's large concurrent write succeeds.
		pad := strings.Repeat(" ", 900<<10)
		largeBatch := `{"changes":[{"op":"put","name":"adminok","type":"A","ttl":300,"records":["192.0.2.61"],"version":null}]` + pad + `}`
		adminReq := (&call{method: post, path: "/zones/example.com/batches", session: admin, body: largeBatch}).request(t)
		if st, body := x.serveRaw(adminReq); st != http.StatusOK {
			t.Fatalf("concurrent admin write while 7 viewer sessions capped at 4 MiB: status=%d body=%v, want 200", st, body)
		}

		close(releaseWave1)
		wave1WG.Wait()
		for i, st := range wave1Statuses {
			if st != http.StatusBadRequest {
				t.Fatalf("wave1 stream %d status=%d, want 400 after deadline", i, st)
			}
		}
		if _, keys := x.bodies.keyUsage(viewerKey); keys != 0 || x.bodies.total() != 0 {
			t.Fatalf("bodies leaked after wave1 cleanup: total=%d keys=%d", x.bodies.total(), keys)
		}

		// Per-credential rate limiting (20 req/s, specs/009) remains independent across sessions of the same account.
		x.clock = x.clock.Add(2 * time.Second)
		for i := range requestsPerSecond {
			if st, body := x.serveRaw((&call{method: get, path: "/me", session: sessions[0]}).request(t)); st != http.StatusOK {
				t.Fatalf("session[0] req %d: status=%d body=%v, want 200", i, st, body)
			}
		}
		if st, body := x.serveRaw((&call{method: get, path: "/me", session: sessions[0]}).request(t)); st != http.StatusTooManyRequests || body["code"] != "rate_limited" {
			t.Fatalf("session[0] 21st req: status=%d body=%v, want 429 rate_limited", st, body)
		}
		if st, body := x.serveRaw((&call{method: get, path: "/me", session: sessions[1]}).request(t)); st != http.StatusOK {
			t.Fatalf("session[1] of same account while session[0] rate-limited: status=%d body=%v, want 200", st, body)
		}
	})

	// A session and an API token of the same account share the single 4 MiB per-account body budget
	// while keeping their 20 req/s rate limits independent.
	t.Run("SessionAndTokenOfSameAccountShare4MiBQuota", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)

		mixedSess := x.signedIn("mixed", false, false)
		x.permit("mixed", "example.com", auth.Editor)
		_, mixedTok := x.addToken(mixedSess, auth.NewToken{
			Name:  "mixed-tok",
			Scope: auth.Scope{Role: auth.Editor, Zones: []dns.Name{mustName("example.com")}},
		})
		mixedKey := accountKey("mixed")

		// Hold 2 MiB via session + 2 MiB via API token = exact 4 MiB for account "mixed".
		release := make(chan struct{})
		entered := make([]chan struct{}, 4)
		var wg sync.WaitGroup
		for i := range 4 {
			entered[i] = make(chan struct{})
			payload := make([]byte, maxBody)
			for j := range payload {
				payload[j] = ' '
			}
			bb := &blockingBody{prefix: payload, entered: entered[i], release: release, err: context.DeadlineExceeded}
			c := call{method: post, path: "/zones/example.com/batches", body: "{}"}
			if i < 2 {
				c.session = mixedSess
			} else {
				c.token = mixedTok
			}
			h := c.request(t)
			h.Body = bb
			h.ContentLength = maxBody
			wg.Add(1)
			go func(req *http.Request) {
				defer wg.Done()
				x.ServeHTTP(httptest.NewRecorder(), req)
			}(h)
		}
		for i, ch := range entered {
			select {
			case <-ch:
			case <-time.After(3 * time.Second):
				t.Fatalf("mixed request %d did not reach 1 MiB hold", i)
			}
		}

		if used, keys := x.bodies.keyUsage(mixedKey); used != 4<<20 || keys != 1 || x.bodies.total() != 4<<20 {
			t.Fatalf("after mixed session+token hold: used=%d keys=%d total=%d, want 4MiB/1/4MiB", used, keys, x.bodies.total())
		}

		// Additional requests using either the session or the token (on /batches or /tools/tlsa-from-pem)
		// must be rejected with 503 overloaded.
		for _, tc := range []struct {
			name string
			c    call
		}{
			{"session_batches", call{method: post, path: "/zones/example.com/batches", session: mixedSess, body: strings.Repeat(" ", 64<<10)}},
			{"token_batches", call{method: post, path: "/zones/example.com/batches", token: mixedTok, body: strings.Repeat(" ", 64<<10)}},
			{"session_tlsa", call{method: post, path: "/tools/tlsa-from-pem", session: mixedSess, body: strings.Repeat(" ", 64<<10)}},
			{"token_tlsa", call{method: post, path: "/tools/tlsa-from-pem", token: mixedTok, body: strings.Repeat(" ", 64<<10)}},
		} {
			st, body := x.serveRaw(tc.c.request(t))
			if st != http.StatusServiceUnavailable || body["code"] != "overloaded" ||
				body["detail"] != "Too many requests are waiting. Try again in a few seconds." {
				t.Fatalf("%s beyond shared 4 MiB cap: status=%d body=%v, want 503 overloaded from body budget", tc.name, st, body)
			}
		}

		// Another account (admin) can still write cleanly.
		adminReq := (&call{
			method:  post,
			path:    "/zones/example.com/batches",
			session: admin,
			body: object{"changes": []any{
				object{"op": "put", "name": "mixedadmin", "type": "A", "ttl": 300, "records": []string{"192.0.2.62"}, "version": nil},
			}},
		}).request(t)
		if st, body := x.serveRaw(adminReq); st != http.StatusOK {
			t.Fatalf("admin write while mixed account at 4 MiB: status=%d body=%v, want 200", st, body)
		}

		close(release)
		wg.Wait()
		if _, keys := x.bodies.keyUsage(mixedKey); keys != 0 || x.bodies.total() != 0 {
			t.Fatalf("bodies leaked after mixed cleanup: total=%d keys=%d", x.bodies.total(), keys)
		}

		// Per-credential rate limit (20 req/s) remains separate between session and token of the same account.
		x.clock = x.clock.Add(2 * time.Second)
		for range requestsPerSecond {
			if st, body := x.serveRaw((&call{method: get, path: "/me", session: mixedSess}).request(t)); st != http.StatusOK {
				t.Fatalf("mixed session /me: status=%d body=%v, want 200", st, body)
			}
		}
		if st, body := x.serveRaw((&call{method: get, path: "/me", session: mixedSess}).request(t)); st != http.StatusTooManyRequests || body["code"] != "rate_limited" {
			t.Fatalf("mixed session 21st /me: status=%d body=%v, want 429 rate_limited", st, body)
		}
		if st, body := x.serveRaw((&call{method: get, path: "/me", token: mixedTok}).request(t)); st != http.StatusOK {
			t.Fatalf("mixed token /me while session rate-limited: status=%d body=%v, want 200", st, body)
		}
	})
}

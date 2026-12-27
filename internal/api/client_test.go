package api

import (
	"crypto/tls"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The three ways of specs/003, and everything that a client could write to pass for another one.
func TestClient(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("192.0.2.80/32")}
	for _, c := range []struct {
		name, peer string
		tls        bool
		header     string // "Name: value" in each line
		address    string
		secure     bool
	}{
		{"direct, without TLS", "198.51.100.7:99", false, "", "198.51.100.7", false},
		{"direct, with TLS", "198.51.100.7:99", true, "", "198.51.100.7", true},
		{"direct, IPv6", "[2001:db8::7]:99", true, "", "2001:db8::7", true},
		{"IPv4 in IPv6", "[::ffff:198.51.100.7]:99", false, "", "198.51.100.7", false},
		{"link-local", "[fe80::1%eth0]:99", false, "", "fe80::1", false},
		{"this machine", "127.0.0.1:99", false, "", "127.0.0.1", true},
		{"this machine, IPv6", "[::1]:99", false, "", "::1", true},
		{"no address", "@", false, "", "", false},

		{"forged by a client", "198.51.100.7:99", false, "X-Forwarded-For: 203.0.113.1\nX-Forwarded-Proto: https", "198.51.100.7", false},
		{"forged by a client with TLS", "198.51.100.7:99", true, "X-Forwarded-For: 127.0.0.1\nX-Forwarded-Proto: http", "198.51.100.7", true},
		{"proxy in this machine, not in the list", "127.0.0.1:99", false, "X-Forwarded-For: 203.0.113.1", "127.0.0.1", false},
		{"the same, with https", "127.0.0.1:99", false, "X-Forwarded-Proto: https", "127.0.0.1", false},
		{"the same, with another header", "127.0.0.1:99", false, "Forwarded: for=203.0.113.1", "127.0.0.1", false},
		{"the same, with Via", "127.0.0.1:99", false, "Via: 1.1 x", "127.0.0.1", false},

		{"proxy", "10.0.0.1:99", false, "X-Forwarded-For: 203.0.113.1\nX-Forwarded-Proto: https", "203.0.113.1", true},
		{"proxy, IPv4 in IPv6", "[::ffff:10.0.0.1]:99", false, "X-Forwarded-For: 203.0.113.1\nX-Forwarded-Proto: HTTPS", "203.0.113.1", true},
		{"proxy that received HTTP", "10.0.0.1:99", false, "X-Forwarded-For: 203.0.113.1\nX-Forwarded-Proto: http", "203.0.113.1", false},
		{"proxy with TLS that received HTTP", "10.0.0.1:99", true, "X-Forwarded-For: 203.0.113.1\nX-Forwarded-Proto: http", "203.0.113.1", false},
		{"proxy that does not say", "10.0.0.1:99", false, "X-Forwarded-For: 203.0.113.1", "203.0.113.1", false},
		{"proxy with TLS that does not say", "10.0.0.1:99", true, "X-Forwarded-For: 203.0.113.1", "203.0.113.1", true},
		{"one of the protocols is http", "10.0.0.1:99", false, "X-Forwarded-For: 203.0.113.1\nX-Forwarded-Proto: https, http", "203.0.113.1", false},
		{"an empty protocol", "10.0.0.1:99", false, "X-Forwarded-Proto: https\nX-Forwarded-Proto:", "10.0.0.1", false},
		{"proxy without addresses", "10.0.0.1:99", false, "X-Forwarded-Proto: https", "10.0.0.1", true},

		{"several proxies", "10.0.0.1:99", false, "X-Forwarded-For: 203.0.113.1, 10.0.0.3, 2001:db8:1::5, 192.0.2.80", "203.0.113.1", false},
		{"an address in front of the one of the client", "10.0.0.1:99", false, "X-Forwarded-For: 127.0.0.1, 203.0.113.1, 10.0.0.2", "203.0.113.1", false},
		{"a proxy of the list in front of the client", "10.0.0.1:99", false, "X-Forwarded-For: 10.0.0.9, 203.0.113.1", "203.0.113.1", false},
		{"in several lines", "10.0.0.1:99", false, "X-Forwarded-For: 127.0.0.1\nX-Forwarded-For: 203.0.113.1\nX-Forwarded-For: 10.0.0.2", "203.0.113.1", false},
		{"only proxies", "10.0.0.1:99", false, "X-Forwarded-For: 10.0.0.3, 10.0.0.2", "10.0.0.3", false},
		{"with ports", "10.0.0.1:99", false, "X-Forwarded-For: 203.0.113.1:5000, 10.0.0.2:1", "203.0.113.1", false},
		{"IPv6 with port", "10.0.0.1:99", false, "X-Forwarded-For: [2001:db8::9]:5000", "2001:db8::9", false},
		{"IPv6 in brackets", "10.0.0.1:99", false, "X-Forwarded-For: [2001:db8::9]", "2001:db8::9", false},

		{"not an address", "10.0.0.1:99", false, "X-Forwarded-For: 203.0.113.1, unknown", "10.0.0.1", false},
		{"not an address, after a proxy", "10.0.0.1:99", false, "X-Forwarded-For: 127.0.0.1, x, 10.0.0.2", "10.0.0.2", false},
		{"empty", "10.0.0.1:99", false, "X-Forwarded-For: 203.0.113.1,", "10.0.0.1", false},
		{"this machine, through a proxy", "10.0.0.1:99", false, "X-Forwarded-For: 127.0.0.1", "127.0.0.1", false},
	} {
		h := call{method: http.MethodGet, plain: true, remote: c.peer}
		r := h.request(t)
		if c.tls {
			r.TLS = &tls.ConnectionState{}
		}
		for line := range strings.Lines(c.header) {
			name, value, _ := strings.Cut(strings.TrimSpace(line), ":")
			r.Header.Add(name, strings.TrimSpace(value))
		}
		got := clientOf(r, proxies)
		address := ""
		if got.address.IsValid() {
			address = got.address.String()
		}
		if address != c.address || got.secure != c.secure {
			t.Errorf("%s: got %s %t, want %s %t", c.name, address, got.secure, c.address, c.secure)
		}
	}
}

// The three ways, with a whole login.
func TestSignInThroughEachWay(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	body := map[string]any{"username": "ana", "password": testPassword}
	proxied := func(protocol string) http.Header {
		return http.Header{"X-Forwarded-For": {"203.0.113.1"}, "X-Forwarded-Proto": {protocol}}
	}
	x.do(call{method: http.MethodPost, path: "/session", body: body}).want(200, "")
	x.do(call{method: http.MethodPost, path: "/session", body: body, plain: true}).want(403, "insecure_connection")
	x.do(call{method: http.MethodPost, path: "/session", body: body, plain: true, remote: "127.0.0.1:5"}).want(200, "")
	x.do(call{method: http.MethodPost, path: "/session", body: body, plain: true, remote: "10.1.1.1:5", header: proxied("https")}).want(200, "")
	x.do(call{method: http.MethodPost, path: "/session", body: body, plain: true, remote: "10.1.1.1:5", header: proxied("http")}).want(403, "insecure_connection")
	x.do(call{method: http.MethodPost, path: "/session", body: body, plain: true, header: proxied("https")}).want(403, "insecure_connection")
	x.SetTrustedProxies(nil)
	x.do(call{method: http.MethodPost, path: "/session", body: body, plain: true, remote: "10.1.1.1:5", header: proxied("https")}).want(403, "insecure_connection")
	log := x.logged()
	wantParts(t, log, `"client":"203.0.113.1"`, `"client":"127.0.0.1"`, `"client":"10.1.1.1"`)
}

func TestRateLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newRateLimiter(func() time.Time { return now })
	a, b := addressKey(netip.MustParseAddr("192.0.2.1")), addressKey(netip.MustParseAddr("192.0.2.2"))
	pass := func(k rateKey) {
		t.Helper()
		v := l.begin(k)
		if v.done == nil {
			t.Fatal("refused")
		}
		v.done()
	}
	for range 20 { // requests in a second
		pass(a)
		now = now.Add(10 * time.Millisecond)
	}
	for i := range 3 {
		if v := l.begin(a); v.done != nil || v.wait != 800*time.Millisecond || v.first != (i == 0) {
			t.Errorf("above the limit: %+v", v)
		}
	}
	pass(b)
	now = now.Add(800 * time.Millisecond) // a second after the first one: one more, and what was refused did not count
	pass(a)
	if l.begin(a).done != nil {
		t.Error("the interval is not the last second")
	}
	now = now.Add(-time.Hour)
	pass(a)

	// In progress.
	now = now.Add(2 * time.Hour)
	k := credentialKey("x")
	var done func()
	for range 20 { // at the same time
		done = l.begin(k).done
		now = now.Add(time.Second)
	}
	if v := l.begin(k); v.done != nil || v.wait != 0 || !v.first {
		t.Errorf("too many in progress: %+v", v)
	}
	done()
	pass(k)

	for i := range ratedClients + 10 {
		pass(credentialKey(time.Duration(i).String()))
	}
	if len(l.keys) != ratedClients || l.order.Len() != ratedClients || l.keys[a] != nil {
		t.Errorf("%d keys, %d in order", len(l.keys), l.order.Len())
	}
	same := func(a, b string) bool {
		return addressKey(netip.MustParseAddr(a)) == addressKey(netip.MustParseAddr(b))
	}
	if !same("2001:db8:0:1::1", "2001:db8:0:2::1") || same("2001:db8:0:1::1", "2001:db8:0:100::1") || same("192.0.2.1", "192.0.2.2") {
		t.Error("the keys of the addresses are wrong")
	}
}

// The limit is of each credential that is valid, and of the address for everything else.
func TestRateLimit(t *testing.T) {
	x := newTester(t)
	ana, bia := x.signedIn("ana", false, false), x.signedIn("bia", false, false)
	me := func(session string) call { return call{method: http.MethodGet, path: "/me", session: session} }
	for range requestsPerSecond {
		x.exchange(me(ana)).want(200, "")
	}
	if got := x.exchange(me(ana)).want(429, "rate_limited"); got.header.Get("Retry-After") != "1" {
		t.Errorf("Retry-After: %s", got.header.Get("Retry-After"))
	}
	x.exchange(me(ana)).want(429, "rate_limited")
	x.exchange(me(bia)).want(200, "")
	for i := range requestsPerSecond {
		if i%2 == 0 {
			x.exchange(call{method: http.MethodGet, path: "/nothing"}).want(404, "route_not_found")
		} else {
			x.exchange(call{method: http.MethodGet, path: "/me", token: "udns_wrong"}).want(401, "invalid_token")
		}
	}
	x.exchange(me("wrong")).want(429, "rate_limited")
	// A path that does not exist has no other answer, and leaves no more records.
	x.exchange(call{method: http.MethodGet, path: "/nothing"}).want(404, "route_not_found")
	elsewhere := me("wrong")
	elsewhere.remote = "192.0.2.77:1"
	x.exchange(elsewhere).want(401, "authentication_required")
	x.exchange(me(bia)).want(200, "")
	log := x.logged()
	if n := strings.Count(log, `"code":"rate_limited"`); n != 2 {
		t.Errorf("%d records of the limit, want one for each client", n)
	}
	if n := strings.Count(log, `"code":"route_not_found"`); n != requestsPerSecond/2 {
		t.Errorf("%d records of paths that do not exist", n)
	}
}

// What has no place in memory waits, and takes nothing from who has signed in.
func TestBodyMemory(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", false)
	ana := x.signedIn("bia", false, false)
	x.anonymous.limit = 10
	signIn := call{method: http.MethodPost, path: "/session", body: map[string]any{"username": "ana", "password": testPassword}}
	x.do(signIn).want(503, "overloaded")
	change := call{method: http.MethodPut, path: "/me/password", session: ana,
		body: map[string]any{"current_password": newPassword, "new_password": testPassword}}
	x.do(change).want(200, "")
	x.anonymous.limit = maxSignIn
	x.do(signIn).want(200, "")
	if x.anonymous.total() != 0 || x.bodies.total() != 0 {
		t.Error("the memory was not given back")
	}
	if _, anonKeys := x.anonymous.keyUsage(rateKey{}); anonKeys != 0 {
		t.Errorf("anonymous budget leaked %d keys", anonKeys)
	}
	if _, bodyKeys := x.bodies.keyUsage(rateKey{}); bodyKeys != 0 {
		t.Errorf("bodies budget leaked %d keys", bodyKeys)
	}
}

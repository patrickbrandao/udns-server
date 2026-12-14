package api

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// client is who made a request, told apart from the proxies on the way (specs/003).
type client struct {
	address netip.Addr // without zone, and never an IPv4 address inside an IPv6 one
	// secure: nobody on the way could read the request.
	secure bool
}

// forwardingHeaders say that a request came through something else, whatever they have.
var forwardingHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-Ip", "Via"}

// clientOf returns the client of a request. The headers of a proxy count only when the connection comes from a
// proxy of the list, and then X-Forwarded-For is read from its end: each proxy adds the address that it saw,
// and the first one that is not a proxy of the list is the client. What comes before it was written by the
// client, and may be anything. So is an entry that is not an address: the last proxy before it takes its place,
// which is never less than what is known.
//
// The connection is secure when it has TLS; when the proxy says that the one of the client has it; or when it
// comes from this machine, and not from a proxy that is not in the list.
func clientOf(r *http.Request, proxies []netip.Prefix) client {
	peer := addressOf(r.RemoteAddr)
	trusted := func(a netip.Addr) bool { return contains(proxies, a) }
	if !trusted(peer) {
		forwarded := slices.ContainsFunc(forwardingHeaders, func(name string) bool { return len(r.Header[name]) > 0 })
		return client{peer, r.TLS != nil || peer.IsLoopback() && !forwarded}
	}
	c := client{address: peer, secure: r.TLS != nil}
	if protocols := listOf(r.Header["X-Forwarded-Proto"]); len(protocols) > 0 {
		c.secure = !slices.ContainsFunc(protocols, func(p string) bool { return !strings.EqualFold(p, "https") })
	}
	hops := listOf(r.Header["X-Forwarded-For"])
	for _, hop := range slices.Backward(hops) {
		a := addressOf(hop)
		if !a.IsValid() {
			break
		}
		c.address = a
		if !trusted(a) {
			break
		}
	}
	return c
}

func contains(proxies []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(proxies, func(p netip.Prefix) bool { return p.Contains(a) })
}

// listOf joins the lines of a header whose value is a list.
func listOf(lines []string) []string {
	if len(lines) == 0 {
		return nil
	}
	items := strings.Split(strings.Join(lines, ","), ",")
	for i := range items {
		items[i] = strings.TrimSpace(items[i])
	}
	return items
}

// addressOf reads an address, with a port or without it. What it cannot read is the address that is not valid,
// which is in no prefix.
func addressOf(text string) netip.Addr {
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(text, "["), "]"))
	if err != nil {
		p, err := netip.ParseAddrPort(text)
		if err != nil {
			return netip.Addr{}
		}
		a = p.Addr()
	}
	return a.WithZone("").Unmap()
}

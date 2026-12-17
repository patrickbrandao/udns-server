package mcp

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// client identifies the caller address and whether the transport is encrypted (specs/003).
type client struct {
	address netip.Addr
	secure  bool
}

// forwardingHeaders indicate a request passed through a proxy, regardless of their values.
var forwardingHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-Ip", "Via"}

// clientOf returns the client of a request following the same trusted-proxy rules as internal/api (specs/003).
func clientOf(r *http.Request, proxies []netip.Prefix) client {
	peer := addressOf(r.RemoteAddr)
	trusted := func(a netip.Addr) bool { return contains(proxies, a) }
	if !trusted(peer) {
		forwarded := slices.ContainsFunc(forwardingHeaders, func(name string) bool { return len(r.Header[name]) > 0 })
		return client{address: peer, secure: r.TLS != nil || peer.IsLoopback() && !forwarded}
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

package api

import (
	"net/http"
	"testing"
)

func TestF11DDNSRequestIP(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)

	// Client IPv4 (192.0.2.1 from tester) substitutes "request-ip" for A record.
	x.do(call{
		method: put, path: "/zones/example.com/rrsets/home/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 60, "records": []string{"request-ip"}},
	}).want(200, "")
	got := x.do(call{method: get, path: "/zones/example.com/rrsets/home/A", session: admin}).want(200, "")
	recs := texts(got.body["records"])
	if len(recs) != 1 || recs[0] == "request-ip" || recs[0] == "" {
		t.Fatalf("expected resolved IPv4 address for request-ip, got %v", recs)
	}

	// Mismatched IP family (IPv4 client requesting AAAA with request-ip) returns 422.
	x.do(call{
		method: put, path: "/zones/example.com/rrsets/home/AAAA", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 60, "records": []string{"request-ip"}},
	}).want(422, "invalid_request")
}

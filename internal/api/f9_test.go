package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

type staticQueryLogReader struct {
	entries []ulog.QueryEntry
}

func (s staticQueryLogReader) ReadQueriesContext(_ context.Context, f ulog.QueryFilter) (ulog.QueryPage, error) {
	var filtered []ulog.QueryEntry
	for _, e := range s.entries {
		if f.Zone != "" && (e.Zone == nil || !strings.EqualFold(strings.TrimSuffix(*e.Zone, "."), f.Zone)) {
			continue
		}
		filtered = append(filtered, e)
	}
	limit := f.Limit
	if limit <= 0 || limit > len(filtered) {
		limit = len(filtered)
	}
	return ulog.QueryPage{Items: filtered[:limit]}, nil
}

func TestExportQueriesNDJSONAndCSV(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)
	editor := x.signedIn("editor", false, false)

	z1, z2 := "example.com", "other.example"
	v1 := "internal"
	t1 := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 23, 11, 0, 0, 0, time.UTC)
	x.QueryLog = staticQueryLogReader{entries: []ulog.QueryEntry{
		{Time: t2, Server: "ns1", Client: "203.0.113.9", Port: 50000, Transport: "udp", Zone: &z1, Name: "www.example.com", Type: "AAAA", Rcode: "NOERROR", Size: 78, DurationUS: 41, View: &v1},
		{Time: t1, Server: "ns1", Client: "198.51.100.2", Port: 51000, Transport: "dot", Zone: &z2, Name: "api.other.example", Type: "A", Rcode: "NXDOMAIN", Size: 64, DurationUS: 25},
	}}

	// Non-admin is forbidden.
	x.do(call{method: get, path: "/query-log/export", session: editor}).want(403, "forbidden")

	// Default NDJSON export.
	nd := x.do(call{method: get, path: "/query-log/export", session: admin}).want(200, "")
	if ct := nd.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-ndjson") {
		t.Fatalf("Content-Type = %q", ct)
	}
	lines := strings.Split(strings.TrimSpace(string(nd.raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("NDJSON lines = %d, want 2 (%q)", len(lines), nd.raw)
	}
	var row map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &row); err != nil {
		t.Fatalf("invalid NDJSON line: %v", err)
	}
	if row["name"] != "www.example.com" || row["type"] != "AAAA" {
		t.Fatalf("unexpected first NDJSON row: %v", row)
	}

	// CSV export with filters.
	cs := x.do(call{method: get, path: "/query-log/export?format=csv&zone=example.com&type=AAAA&rcode=NOERROR&transport=udp&since=2026-12-23T10:30:00Z&until=2026-12-23T12:00:00Z&limit=10", session: admin}).want(200, "")
	if ct := cs.header.Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("Content-Type = %q", ct)
	}
	recs, err := csv.NewReader(strings.NewReader(string(cs.raw))).ReadAll()
	if err != nil {
		t.Fatalf("csv parse: %v", err)
	}
	if len(recs) != 2 || recs[0][0] != "time" || recs[1][6] != "www.example.com" || recs[1][11] != "internal" {
		t.Fatalf("unexpected CSV rows: %v", recs)
	}

	// Invalid parameters return 400 malformed_request.
	for _, bad := range []string{
		"/query-log/export?format=xml",
		"/query-log/export?transport=quic",
		"/query-log/export?since=not-a-date",
		"/query-log/export?limit=0",
		"/query-log/export?limit=99999",
	} {
		x.do(call{method: get, path: bad, session: admin}).want(400, "malformed_request")
	}
}

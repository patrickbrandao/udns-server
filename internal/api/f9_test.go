package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"strconv"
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

func TestCSVSafe(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		// Formula injection triggers (CWE-1236).
		{in: "=cmd|'/ccalc'!a.example.com", want: "'=cmd|'/ccalc'!a.example.com"},
		{in: "+1+1.example.com", want: "'+1+1.example.com"},
		{in: "-1+1.example.com", want: "'-1+1.example.com"},
		{in: "@SUM(1+1).example.com", want: "'@SUM(1+1).example.com"},
		{in: "\t=1+1", want: "'\t=1+1"},
		{in: "\r=1+1", want: "'\r=1+1"},
		{in: "\n=1+1", want: "'\n=1+1"},
		{in: "\tplain", want: "'\tplain"},
		{in: "\rplain", want: "'\rplain"},
		{in: "\nplain", want: "'\nplain"},
		// Leading ASCII spaces before a trigger.
		{in: " =1+1", want: "' =1+1"},
		{in: "   +1+1", want: "'   +1+1"},
		{in: "  -1+1", want: "'  -1+1"},
		{in: " @SUM(1,1)", want: "' @SUM(1,1)"},
		{in: " \t=1+1", want: "' \t=1+1"},
		{in: " \r=1+1", want: "' \r=1+1"},
		{in: " \n=1+1", want: "' \n=1+1"},
		// Benign values remain untouched.
		{in: "", want: ""},
		{in: "www.example.com", want: "www.example.com"},
		{in: ".", want: "."},
		{in: "203.0.113.9", want: "203.0.113.9"},
		{in: "2001:db8::1", want: "2001:db8::1"},
		{in: "198.51.100.0/24", want: "198.51.100.0/24"},
		{in: "ns1", want: "ns1"},
		{in: "   ", want: "   "},
		{in: " normal", want: " normal"},
		{in: "'=already-quoted", want: "'=already-quoted"},
	}
	for _, tc := range cases {
		if got := csvSafe(tc.in); got != tc.want {
			t.Errorf("csvSafe(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestExportQueriesCSVFormulaInjection(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	base := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	normalZone := "example.com"
	normalView := "internal"
	normalECS := "198.51.100.0/24"
	evilZone := "-evil.example"
	evilView := "@evil-view"
	evilECS := "-198.51.100.0/24"

	entries := []ulog.QueryEntry{
		{Time: base.Add(-1 * time.Second), Server: "ns1", Client: "203.0.113.9", Port: 50001, Transport: "udp", Zone: &normalZone, Name: "=cmd|'/ccalc'!a.example.com", Type: "A", Rcode: "NXDOMAIN", Size: 64, DurationUS: 10},
		{Time: base.Add(-2 * time.Second), Server: "ns1", Client: "203.0.113.9", Port: 50002, Transport: "udp", Zone: &normalZone, Name: "+1+1.example.com", Type: "A", Rcode: "NXDOMAIN", Size: 64, DurationUS: 10},
		{Time: base.Add(-3 * time.Second), Server: "ns1", Client: "203.0.113.9", Port: 50003, Transport: "udp", Zone: &normalZone, Name: "-1+1.example.com", Type: "A", Rcode: "NXDOMAIN", Size: 64, DurationUS: 10},
		{Time: base.Add(-4 * time.Second), Server: "ns1", Client: "203.0.113.9", Port: 50004, Transport: "udp", Zone: &normalZone, Name: "@SUM(1+1).example.com", Type: "A", Rcode: "NXDOMAIN", Size: 64, DurationUS: 10},
		{Time: base.Add(-5 * time.Second), Server: "ns1", Client: "203.0.113.9", Port: 50005, Transport: "udp", Zone: &normalZone, Name: "\t=1+1", Type: "A", Rcode: "NXDOMAIN", Size: 64, DurationUS: 10},
		{Time: base.Add(-6 * time.Second), Server: "ns1", Client: "203.0.113.9", Port: 50006, Transport: "udp", Zone: &normalZone, Name: "\r=1+1", Type: "A", Rcode: "NXDOMAIN", Size: 64, DurationUS: 10},
		{Time: base.Add(-7 * time.Second), Server: "ns1", Client: "203.0.113.9", Port: 50007, Transport: "udp", Zone: &normalZone, Name: "\n=1+1", Type: "A", Rcode: "NXDOMAIN", Size: 64, DurationUS: 10},
		{Time: base.Add(-8 * time.Second), Server: "ns1", Client: "203.0.113.9", Port: 50008, Transport: "udp", Zone: &normalZone, Name: " =1+1.example.com", Type: "A", Rcode: "NXDOMAIN", Size: 64, DurationUS: 10},
		{Time: base.Add(-9 * time.Second), Server: "=server", Client: "+203.0.113.9", Port: 50009, Transport: "=udp", Zone: &evilZone, Name: "www.example.com", Type: "@TXT", Rcode: "+NOERROR", Size: 64, DurationUS: 10, View: &evilView, ECS: &evilECS},
		{Time: base.Add(-10 * time.Second), Server: "ns1", Client: "203.0.113.9", Port: 50010, Transport: "udp", Zone: &normalZone, Name: "www.example.com", Type: "AAAA", Rcode: "NOERROR", Size: 78, DurationUS: 41, View: &normalView, ECS: &normalECS},
	}
	x.QueryLog = staticQueryLogReader{entries: entries}

	// CSV export neutralizes formula triggers with a leading apostrophe.
	cs := x.do(call{method: get, path: "/query-log/export?format=csv", session: admin}).want(200, "")
	recs, err := csv.NewReader(strings.NewReader(string(cs.raw))).ReadAll()
	if err != nil {
		t.Fatalf("csv parse: %v", err)
	}
	if len(recs) != len(entries)+1 {
		t.Fatalf("CSV rows = %d, want %d", len(recs), len(entries)+1)
	}

	wantCSVNames := []string{
		"'=cmd|'/ccalc'!a.example.com",
		"'+1+1.example.com",
		"'-1+1.example.com",
		"'@sum(1+1).example.com",
		"'\t=1+1",
		"'\r=1+1",
		"'\n=1+1",
		"' =1+1.example.com",
		"www.example.com",
		"www.example.com",
	}
	for i, wantName := range wantCSVNames {
		if got := recs[i+1][6]; got != wantName {
			t.Errorf("CSV row %d name = %q, want %q", i, got, wantName)
		}
	}

	// Check every textual column on the all-trigger row (index 8 -> CSV row 9).
	evilRow := recs[9]
	if evilRow[1] != "'=server" ||
		evilRow[2] != "'+203.0.113.9" ||
		evilRow[4] != "'=udp" ||
		evilRow[5] != "'-evil.example" ||
		evilRow[7] != "'@TXT" ||
		evilRow[8] != "'+NOERROR" ||
		evilRow[11] != "'@evil-view" ||
		evilRow[12] != "'-198.51.100.0/24" {
		t.Fatalf("CSV evil row not neutralized across textual columns: %q", evilRow)
	}

	// Check the benign row (index 9 -> CSV row 10) is untouched.
	benignRow := recs[10]
	if benignRow[1] != "ns1" ||
		benignRow[2] != "203.0.113.9" ||
		benignRow[4] != "udp" ||
		benignRow[5] != "example.com" ||
		benignRow[6] != "www.example.com" ||
		benignRow[7] != "AAAA" ||
		benignRow[8] != "NOERROR" ||
		benignRow[11] != "internal" ||
		benignRow[12] != "198.51.100.0/24" {
		t.Fatalf("CSV benign row was altered: %q", benignRow)
	}

	// NDJSON export must preserve original raw values without any leading apostrophe.
	nd := x.do(call{method: get, path: "/query-log/export?format=ndjson", session: admin}).want(200, "")
	lines := strings.Split(strings.TrimSpace(string(nd.raw)), "\n")
	if len(lines) != len(entries) {
		t.Fatalf("NDJSON lines = %d, want %d", len(lines), len(entries))
	}
	wantRawNames := []string{
		"=cmd|'/ccalc'!a.example.com",
		"+1+1.example.com",
		"-1+1.example.com",
		"@sum(1+1).example.com",
		"\t=1+1",
		"\r=1+1",
		"\n=1+1",
		" =1+1.example.com",
		"www.example.com",
		"www.example.com",
	}
	for i, line := range lines {
		var row queryEntryView
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("NDJSON line %d unmarshal: %v", i, err)
		}
		if row.Name != wantRawNames[i] {
			t.Errorf("NDJSON row %d name = %q, want %q", i, row.Name, wantRawNames[i])
		}
		if i == 8 {
			if row.Server != "=server" ||
				row.Client != "+203.0.113.9" ||
				row.Transport != "=udp" ||
				row.Zone == nil || *row.Zone != "-evil.example" ||
				row.Type != "@TXT" ||
				row.Rcode != "+NOERROR" ||
				row.View == nil || *row.View != "@evil-view" ||
				row.ECS == nil || *row.ECS != "-198.51.100.0/24" {
				t.Fatalf("NDJSON evil row altered: %+v", row)
			}
		}
	}
}

type pagedQueryLogReader struct {
	pages [][]ulog.QueryEntry
	calls int
}

func (p *pagedQueryLogReader) ReadQueriesContext(_ context.Context, f ulog.QueryFilter) (ulog.QueryPage, error) {
	p.calls++
	idx := 0
	if f.Cursor != "" {
		n, err := strconv.Atoi(f.Cursor)
		if err != nil {
			return ulog.QueryPage{}, ulog.ErrInvalidCursor
		}
		idx = n
	}
	if idx < 0 || idx >= len(p.pages) {
		return ulog.QueryPage{}, nil
	}
	next := ""
	if idx+1 < len(p.pages) {
		next = strconv.Itoa(idx + 1)
	}
	return ulog.QueryPage{
		Items:      p.pages[idx],
		NextCursor: next,
	}, nil
}

func TestExportQueriesSinceStopsScan(t *testing.T) {
	since := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	zone := "example.com"
	mkEntry := func(ts time.Time, name, qtype string) ulog.QueryEntry {
		return ulog.QueryEntry{
			Time:       ts,
			Server:     "ns1",
			Client:     "203.0.113.9",
			Port:       53000,
			Transport:  "udp",
			Zone:       &zone,
			Name:       name,
			Type:       qtype,
			Rcode:      "NOERROR",
			Size:       64,
			DurationUS: 20,
		}
	}
	makeOldPages := func(count int, start time.Time) [][]ulog.QueryEntry {
		pages := make([][]ulog.QueryEntry, count)
		for i := range count {
			ts := start.Add(-time.Duration(i+1) * time.Hour)
			pages[i] = []ulog.QueryEntry{
				mkEntry(ts, "old.example.com", "A"),
				mkEntry(ts.Add(-time.Minute), "older.example.com", "A"),
			}
		}
		return pages
	}

	t.Run("stops_at_first_page_below_skew_and_preserves_jitter_entries", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)

		pages := [][]ulog.QueryEntry{
			{
				mkEntry(since.Add(10*time.Second), "newest.example.com", "A"),
				mkEntry(since.Add(-2*time.Second), "jitter-skip-1.example.com", "A"),
				mkEntry(since.Add(1*time.Second), "after-jitter-same-page.example.com", "A"),
				mkEntry(since, "exact-since.example.com", "A"),
				mkEntry(since.Add(-exportSinceSkew), "exact-skew-boundary.example.com", "A"),
			},
			{
				mkEntry(since.Add(500*time.Millisecond), "after-jitter-next-page.example.com", "A"),
				mkEntry(since.Add(-exportSinceSkew-time.Millisecond), "below-skew-cutoff.example.com", "A"),
				mkEntry(since.Add(-time.Minute), "ignored-after-cutoff.example.com", "A"),
			},
		}
		pages = append(pages, makeOldPages(50, since)...)
		reader := &pagedQueryLogReader{pages: pages}
		x.QueryLog = reader

		res := x.do(call{
			method:  get,
			path:    "/query-log/export?format=ndjson&since=" + since.Format(time.RFC3339) + "&limit=1000",
			session: admin,
		}).want(200, "")

		if reader.calls != 2 {
			t.Fatalf("ReadQueriesContext calls = %d, want 2 (must stop on first page below since-5s, not scan 50 old pages)", reader.calls)
		}
		lines := strings.Split(strings.TrimSpace(string(res.raw)), "\n")
		wantNames := []string{
			"newest.example.com",
			"after-jitter-same-page.example.com",
			"exact-since.example.com",
			"after-jitter-next-page.example.com",
		}
		if len(lines) != len(wantNames) {
			t.Fatalf("exported %d rows, want %d:\n%s", len(lines), len(wantNames), res.raw)
		}
		for i, wantName := range wantNames {
			var row queryEntryView
			if err := json.Unmarshal([]byte(lines[i]), &row); err != nil {
				t.Fatalf("unmarshal line %d: %v", i, err)
			}
			if row.Name != wantName {
				t.Errorf("row %d name = %q, want %q", i, row.Name, wantName)
			}
		}
	})

	t.Run("jitter_only_page_does_not_stop_prematurely", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)

		pages := [][]ulog.QueryEntry{
			{
				mkEntry(since.Add(-1*time.Second), "jitter-1.example.com", "A"),
				mkEntry(since.Add(-4*time.Second), "jitter-4.example.com", "A"),
				mkEntry(since.Add(-exportSinceSkew), "jitter-5.example.com", "A"),
			},
			{
				mkEntry(since.Add(100*time.Millisecond), "delayed-match.example.com", "A"),
				mkEntry(since.Add(-6*time.Second), "past-skew.example.com", "A"),
			},
		}
		pages = append(pages, makeOldPages(50, since)...)
		reader := &pagedQueryLogReader{pages: pages}
		x.QueryLog = reader

		res := x.do(call{
			method:  get,
			path:    "/query-log/export?format=ndjson&since=" + since.Format(time.RFC3339),
			session: admin,
		}).want(200, "")

		if reader.calls != 2 {
			t.Fatalf("ReadQueriesContext calls = %d, want 2", reader.calls)
		}
		lines := strings.Split(strings.TrimSpace(string(res.raw)), "\n")
		if len(lines) != 1 {
			t.Fatalf("exported %d rows, want 1:\n%s", len(lines), res.raw)
		}
		var row queryEntryView
		if err := json.Unmarshal([]byte(lines[0]), &row); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if row.Name != "delayed-match.example.com" {
			t.Fatalf("row name = %q, want %q", row.Name, "delayed-match.example.com")
		}
	})

	t.Run("stops_even_when_other_filters_exclude_old_entries", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)

		pages := [][]ulog.QueryEntry{
			{
				mkEntry(since.Add(5*time.Second), "match.example.com", "TXT"),
				mkEntry(since.Add(-10*time.Second), "non-matching-old.example.com", "A"),
			},
		}
		pages = append(pages, makeOldPages(50, since)...)
		reader := &pagedQueryLogReader{pages: pages}
		x.QueryLog = reader

		res := x.do(call{
			method:  get,
			path:    "/query-log/export?format=ndjson&since=" + since.Format(time.RFC3339) + "&type=TXT&limit=1000",
			session: admin,
		}).want(200, "")

		if reader.calls != 1 {
			t.Fatalf("ReadQueriesContext calls = %d, want 1 (must stop on old non-matching entry instead of scanning 50 old pages)", reader.calls)
		}
		lines := strings.Split(strings.TrimSpace(string(res.raw)), "\n")
		if len(lines) != 1 {
			t.Fatalf("exported %d rows, want 1:\n%s", len(lines), res.raw)
		}
		var row queryEntryView
		if err := json.Unmarshal([]byte(lines[0]), &row); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if row.Name != "match.example.com" || row.Type != "TXT" {
			t.Fatalf("unexpected row: %+v", row)
		}
	})
}

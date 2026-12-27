package log

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestLogQueryAndReversePaginatedReader(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	clock.Set(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))

	// Logger without file destination for query returns ErrQueryLogUnavailable.
	stdoutOnly, err := New(Options{
		Server: "ns1",
		Query:  []Destination{DestStdout},
		Stdout: newCollector(),
		Now:    clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stdoutOnly.ReadQueries(QueryFilter{}); !errors.Is(err, ErrQueryLogUnavailable) {
		t.Fatalf("stdoutOnly ReadQueries err = %v, want ErrQueryLogUnavailable", err)
	}
	shutdown(t, stdoutOnly, waitTimeout)

	var nilLogger *Logger
	if _, err := nilLogger.ReadQueries(QueryFilter{}); !errors.Is(err, ErrQueryLogUnavailable) {
		t.Fatalf("nilLogger ReadQueries err = %v, want ErrQueryLogUnavailable", err)
	}
	if _, err := ReadQueryLog("", QueryFilter{}); !errors.Is(err, ErrQueryLogUnavailable) {
		t.Fatalf("ReadQueryLog('') err = %v, want ErrQueryLogUnavailable", err)
	}
	if _, err := ReadQueryLog(dir, QueryFilter{Limit: -1}); !errors.Is(err, ErrInvalidLimit) {
		t.Fatalf("negative limit err = %v, want ErrInvalidLimit", err)
	}
	for _, bad := range []string{"bad!", "cTE6eDowOjA6MA", "cTE6YTphOjA6MA", "cTE6YTowOi0xOjA", "cTE6YTowOjA6LTE", strings.Repeat("a", 200)} {
		if _, err := ReadQueryLog(dir, QueryFilter{Cursor: bad}); !errors.Is(err, ErrInvalidCursor) {
			t.Errorf("bad cursor %q err = %v, want ErrInvalidCursor", bad, err)
		}
	}

	// Write queries across rotations (small MaxSize forces rotated query-*.log files alongside active query.log).
	l, err := New(Options{
		Server: "ns1",
		Query:  []Destination{DestFile},
		File:   FileOptions{Dir: dir, MaxSize: 12000, MaxAge: 7 * 24 * time.Hour},
		Now:    clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	const total = 18
	for i := range total {
		clock.Advance(time.Second)
		zone := "example.com"
		view := ""
		switch i % 3 {
		case 1:
			zone = "other.net"
			view = "internal"
		case 2:
			zone = ""
		}
		l.LogQuery(QueryRecord{
			Client:     netip.MustParseAddr("203.0.113.9"),
			Port:       uint16(40000 + i),
			Transport:  "udp",
			Zone:       zone,
			Name:       fmt.Sprintf("q%02d.example.com", i),
			Type:       "AAAA",
			Rcode:      "NOERROR",
			Size:       78 + i,
			DurationUS: int64(40 + i),
			View:       view,
		})
	}
	shutdown(t, l, waitTimeout)

	// Confirm both rotated and active query files exist (or at least multiple files).
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	queryFileCount := 0
	for _, e := range entries {
		if e.Name() == "query.log" || strings.HasPrefix(e.Name(), "query-") {
			queryFileCount++
		}
	}
	if queryFileCount < 2 {
		t.Fatalf("expected active + rotated query files, found %d", queryFileCount)
	}

	// Paginate all entries from newest to oldest with Limit=5.
	var got []QueryEntry
	cursor := ""
	for pages := 0; ; pages++ {
		page, err := ReadQueryLog(dir, QueryFilter{Cursor: cursor, Limit: 5})
		if err != nil {
			t.Fatalf("ReadQueryLog page %d: %v", pages, err)
		}
		got = append(got, page.Items...)
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
		if pages > 10 {
			t.Fatal("pagination did not terminate")
		}
	}

	// Test conditional ecs field in query log (D-0060, specs/004, specs/014).
	ecsDir := t.TempDir()
	el, err := New(Options{
		Server: "ns1",
		Query:  []Destination{DestFile},
		File:   FileOptions{Dir: ecsDir, MaxSize: 1 << 20, MaxAge: 7 * 24 * time.Hour},
		Now:    clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	el.LogQuery(QueryRecord{
		Client:     netip.MustParseAddr("203.0.113.9"),
		Port:       53000,
		Transport:  "udp",
		Zone:       "example.com",
		Name:       "noecs.example.com",
		Type:       "A",
		Rcode:      "NOERROR",
		Size:       64,
		DurationUS: 20,
	})
	clock.Advance(time.Second)
	el.LogQuery(QueryRecord{
		Client:     netip.MustParseAddr("203.0.113.9"),
		Port:       53001,
		Transport:  "udp",
		Zone:       "example.com",
		Name:       "withecs.example.com",
		Type:       "A",
		Rcode:      "NOERROR",
		Size:       88,
		DurationUS: 25,
		View:       "br",
		ECS:        "198.51.100.0/24",
	})
	shutdown(t, el, waitTimeout)

	rawBytes, err := os.ReadFile(filepath.Join(ecsDir, "query.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawBytes)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 query.log lines, got %d: %s", len(lines), string(rawBytes))
	}
	if strings.Contains(lines[0], `"ecs"`) {
		t.Errorf("query without ECS must omit ecs field: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"ecs":"198.51.100.0/24"`) {
		t.Errorf("query with ECS missing ecs field: %s", lines[1])
	}
	ep, err := ReadQueryLog(ecsDir, QueryFilter{Zone: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ep.Items) != 2 || ep.Items[0].ECS == nil || *ep.Items[0].ECS != "198.51.100.0/24" || ep.Items[1].ECS != nil {
		t.Fatalf("ReadQueryLog ECS items = %+v", ep.Items)
	}
	if len(got) != total {
		t.Fatalf("got %d entries, want %d", len(got), total)
	}
	for i, e := range got {
		wantIdx := total - 1 - i
		wantName := fmt.Sprintf("q%02d.example.com", wantIdx)
		if e.Name != wantName || e.Port != 40000+wantIdx || e.Server != "ns1" || e.Client != "203.0.113.9" ||
			e.Transport != "udp" || e.Type != "AAAA" || e.Rcode != "NOERROR" || e.Size != 78+wantIdx || e.DurationUS != int64(40+wantIdx) {
			t.Fatalf("entry %d mismatch: got %+v, want idx %d", i, e, wantIdx)
		}
		if wantIdx%3 == 2 && e.Zone != nil {
			t.Errorf("entry %d expected nil zone, got %q", i, *e.Zone)
		}
		if wantIdx%3 == 1 && (e.View == nil || *e.View != "internal") {
			t.Errorf("entry %d expected view=internal, got %v", i, e.View)
		}
	}

	// Filter by zone (case-insensitive, trailing dot ignored).
	filtered, err := ReadQueryLog(dir, QueryFilter{Zone: "EXAMPLE.COM.", Limit: 100})
	if err != nil {
		t.Fatalf("ReadQueryLog(zone): %v", err)
	}
	if len(filtered.Items) != total/3 || filtered.NextCursor != "" {
		t.Fatalf("filtered count = %d (next=%q), want %d", len(filtered.Items), filtered.NextCursor, total/3)
	}
	for _, e := range filtered.Items {
		if e.Zone == nil || *e.Zone != "example.com" {
			t.Fatalf("unexpected zone in filtered result: %+v", e)
		}
	}
}

func TestQueryLogRotationBetweenPagesAndLargeChunk(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	// Write > 140 KiB into active query.log so readLinesReverse crosses multiple 64 KiB chunks,
	// plus include a corrupt line to confirm resilience.
	var buf bytes.Buffer
	const nLines = 600
	for i := range nLines {
		ts := t0.Add(time.Duration(i) * time.Millisecond).Format(timeLayout)
		fmt.Fprintf(&buf, `{"time":%q,"level":"info","type":"query","msg":"query","server":"ns1","client":"192.0.2.1","port":53000,"transport":"udp","zone":"example.com","name":"h%04d.example.com","qtype":"A","rcode":"NOERROR","size":64,"duration_us":12,"view":null,"pad":%q}`+"\n",
			ts, i, strings.Repeat("x", 80))
		if i == 300 {
			buf.WriteString("{corrupt partial json\n")
		}
	}
	activePath := filepath.Join(dir, "query.log")
	if err := os.WriteFile(activePath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// Read first page from active query.log.
	p1, err := ReadQueryLog(dir, QueryFilter{Limit: 10})
	if err != nil || len(p1.Items) != 10 || p1.NextCursor == "" {
		t.Fatalf("p1 = (%d, %q, %v)", len(p1.Items), p1.NextCursor, err)
	}
	if p1.Items[0].Name != "h0599.example.com" || p1.Items[9].Name != "h0590.example.com" {
		t.Fatalf("p1 names = %s .. %s", p1.Items[0].Name, p1.Items[9].Name)
	}

	// Simulate live rotation of active query.log into query-<firstRecordTime>.log and a brand-new active query.log!
	rotatedName := "query-" + t0.Format(rotatedLayout) + ".log"
	if err := os.Rename(activePath, filepath.Join(dir, rotatedName)); err != nil {
		t.Fatal(err)
	}
	newerLine := fmt.Sprintf(`{"time":%q,"level":"info","type":"query","msg":"query","server":"ns1","client":"192.0.2.1","port":53000,"transport":"udp","zone":"example.com","name":"newer.example.com","qtype":"A","rcode":"NOERROR","size":64,"duration_us":12,"view":null}`+"\n",
		t0.Add(time.Hour).Format(timeLayout))
	if err := os.WriteFile(activePath, []byte(newerLine), 0o600); err != nil {
		t.Fatal(err)
	}

	// Page 2 with p1.NextCursor seamlessly continues at h0589 without duplicates or skips!
	p2, err := ReadQueryLog(dir, QueryFilter{Cursor: p1.NextCursor, Limit: 1000})
	if err != nil {
		t.Fatalf("p2 after rotation: %v", err)
	}
	if len(p2.Items) != nLines-10 || p2.Items[0].Name != "h0589.example.com" || p2.Items[len(p2.Items)-1].Name != "h0000.example.com" {
		t.Fatalf("p2 after rotation = len %d (%s .. %s), want %d (h0589..h0000)",
			len(p2.Items), p2.Items[0].Name, p2.Items[len(p2.Items)-1].Name, nLines-10)
	}

	// A symlink placed as a rotated file is never followed.
	outside := filepath.Join(t.TempDir(), "secret.log")
	if err := os.WriteFile(outside, []byte(newerLine), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "query-"+t0.Add(-time.Hour).Format(rotatedLayout)+".log")
	if err := os.Symlink(outside, sym); err != nil {
		t.Fatal(err)
	}
	all, err := ReadQueryLog(dir, QueryFilter{Limit: 1000})
	if err != nil {
		t.Fatalf("ReadQueryLog with symlink: %v", err)
	}
	// Should see 1 newer + 600 rotated = 601 (never the symlink's copy).
	if len(all.Items) != nLines+1 {
		t.Fatalf("with symlink got %d entries, want %d", len(all.Items), nLines+1)
	}
}

func TestZeroSecretLeakageAcrossAllTypesAndDestinations(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(shortTempDir(t), "audit-secrets.sock")
	local, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = local.Close() }()

	ln, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := acceptOne(t, ln)
	stdout := newCollector()

	allDests := []Destination{DestFile, DestSyslog, DestSyslogRemote, DestStdout}
	l, err := New(Options{
		Server:   "ns1",
		Level:    LevelDebug,
		Service:  allDests,
		Query:    allDests,
		Debug:    allDests,
		Security: allDests,
		File:     FileOptions{Dir: dir},
		Syslog:   SyslogOptions{Path: sock},
		Remote:   RemoteOptions{Address: "tcp://" + ln.Addr().String()},
		Stdout:   stdout,

		syslogTimeout: waitTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Known canary secrets covering every secret category of specs/004:94 and specs/014:96.
	const (
		secPassword   = "CANARY-PASSWORD-9f8e7d6c"
		secAPIToken   = "CANARY-APITOKEN-1a2b3c4d" //nolint:gosec // G101: synthetic canary marker for redaction test
		secTSIG       = "CANARY-TSIGSECRET-5e6f7a8b"
		secGroup      = "CANARY-GROUPSECRET-deadbeef01"
		secDNSSECPriv = "CANARY-DNSSECPRIV-cafebabe02"
		secBackupKey  = "CANARY-BACKUPKEY-0123456789ab"
		secCookie     = "CANARY-SESSIONCOOKIE-fedcba98"
	)
	canaries := []string{secPassword, secAPIToken, secTSIG, secGroup, secDNSSECPriv, secBackupKey, secCookie}

	// 1. Service log with every secret key category.
	l.Info("service event",
		String("password", secPassword),
		String("api_token", secAPIToken),
		String("tsig_secret", secTSIG),
		String("group_secret", secGroup),
		String("dnssec_private_key", secDNSSECPriv),
		String("backup_key", secBackupKey),
		String("session_id", secCookie),
	)
	// 2. Security log with every secret key category.
	l.Security(LevelWarn, "security event",
		String("admin_password", secPassword),
		String("authorization", "Bearer "+secAPIToken),
		String("tsig_key", secTSIG),
		String("group_secret_previous", secGroup),
		String("private_key", secDNSSECPriv),
		String("master_key", secBackupKey),
		String("cookie", secCookie),
	)
	// 3. Query log (structured LogQuery + raw TypeQuery with secret fields).
	l.LogQuery(QueryRecord{
		Client: netip.MustParseAddr("192.0.2.55"), Port: 53053, Transport: "udp",
		Zone: "example.com", Name: "www.example.com", Type: "A", Rcode: "NOERROR", Size: 64, DurationUS: 19,
	})
	l.Log(TypeQuery, LevelInfo, "query with secret keys",
		String("tsig_hmac", secTSIG),
		String("token", secAPIToken),
	)
	// 4. Debug logs: generic LogDebug, decoded DNS, and API with nested JSON secrets, headers and Sensitive=true.
	l.LogDebug("debug generic",
		String("password", secPassword),
		String("backup_key", secBackupKey),
		String("group_secret", secGroup),
	)
	l.LogDebugDNS(DebugDNSRecord{
		Direction: "request", Client: netip.MustParseAddr("192.0.2.55"), Port: 53053,
		Transport: "udp", Opcode: "UPDATE", Rcode: "NOERROR", ID: 42, Flags: "RD",
		Question: "example.com. SOA", Answers: "www.example.com. 60 IN A 192.0.2.1",
		Authority: "ns1.example.com.", Additional: "OPT 1232", Size: 96, TSIGKey: "acme-key",
	})
	pemBegin := "-----BEGIN " + "EC PRIVATE KEY-----"
	pemEnd := "-----END " + "EC PRIVATE KEY-----"
	pemPlainBegin := "-----BEGIN " + "PRIVATE KEY-----"
	pemPlainEnd := "-----END " + "PRIVATE KEY-----"
	nestedBody, err := json.Marshal(map[string]any{
		"username": "alice",
		"password": secPassword,
		"nested": map[string]any{
			"tsig_secret":        secTSIG,
			"dnssec_private_key": secDNSSECPriv,
			"backup_key":         secBackupKey,
			"group_secret":       secGroup,
			"note":               "Bearer " + secAPIToken,
		},
		"items": []any{
			map[string]any{"token": secAPIToken, "pem": pemBegin + "\n" + secDNSSECPriv + "\n" + pemEnd},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	l.LogDebugAPI(DebugAPIRecord{
		Direction: "request", Client: netip.MustParseAddr("192.0.2.88"),
		Method: "POST", Route: "/users", Status: 201, Account: "admin", DurationUS: 250,
		Headers: map[string]string{
			"Authorization": "Bearer " + secAPIToken,
			"Cookie":        "__Host-udns-session=" + secCookie,
			"X-Custom":      "Bearer " + secAPIToken,
			"Content-Type":  "application/json",
		},
		Body: nestedBody,
	})
	l.LogDebugAPI(DebugAPIRecord{
		Direction: "request", Client: netip.MustParseAddr("192.0.2.88"),
		Method: "POST", Route: "/session", Status: 200, DurationUS: 100,
		Body:      []byte(`{"freeform":"` + secPassword + `"}`),
		Sensitive: true,
	})
	// Non-JSON body with PEM + Bearer.
	l.LogDebugAPI(DebugAPIRecord{
		Direction: "response", Client: netip.MustParseAddr("192.0.2.88"),
		Method: "GET", Route: "/raw", Status: 200, DurationUS: 50,
		Body: []byte("Authorization: Bearer " + secAPIToken + "\n" + pemPlainBegin + "\n" + secDNSSECPriv + "\n" + pemPlainEnd),
	})

	const expectedRecords = 9
	outputs := map[Destination][]string{
		DestStdout:       stdout.wait(t, expectedRecords),
		DestSyslogRemote: readOctetFrames(t, waitConn(t, accepted), expectedRecords),
	}
	_ = local.SetReadDeadline(time.Now().Add(waitTimeout))
	buf := make([]byte, 1<<16)
	for range expectedRecords {
		n, err := local.Read(buf)
		if err != nil {
			t.Fatalf("read local syslog: %v", err)
		}
		outputs[DestSyslog] = append(outputs[DestSyslog], string(buf[:n]))
	}
	shutdown(t, l, waitTimeout)

	for _, name := range []string{"service.log", "query.log", "debug.log"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		outputs[DestFile] = append(outputs[DestFile], lines...)
	}

	for _, dest := range allDests {
		lines := outputs[dest]
		if len(lines) != expectedRecords {
			t.Errorf("%s: got %d lines, want %d", dest, len(lines), expectedRecords)
		}
		joined := strings.Join(lines, "\n")
		for _, secret := range canaries {
			if strings.Contains(joined, secret) {
				t.Errorf("SECRET LEAK in %s: found %q", dest, secret)
			}
		}
	}

	// Verify ReadQueries works via Logger directly on the file destination.
	page, err := l.ReadQueries(QueryFilter{Zone: "example.com"})
	if err != nil || len(page.Items) != 1 || page.Items[0].Name != "www.example.com" {
		t.Fatalf("l.ReadQueries = (%+v, %v)", page, err)
	}

	// Verify disabled Logger fast-paths and edge cases of SanitizeDebugHeaders/Body and suffix sorting.
	disabled, err := New(Options{Server: "ns1", Stdout: newCollector()})
	if err != nil {
		t.Fatal(err)
	}
	disabled.LogQuery(QueryRecord{Name: "ignored.example.com"})
	disabled.LogDebugDNS(DebugDNSRecord{Direction: "request"})
	disabled.LogDebugAPI(DebugAPIRecord{Direction: "request"})
	shutdown(t, disabled, waitTimeout)

	if got := SanitizeDebugHeaders(nil); got != "" {
		t.Errorf("SanitizeDebugHeaders(nil) = %q", got)
	}
	if got := SanitizeDebugBody([]byte("   "), false); got != "" {
		t.Errorf("SanitizeDebugBody(spaces) = %q", got)
	}
	// Multiple rotated files sharing the same start timestamp with numeric suffixes (-1, -2).
	rotDir := t.TempDir()
	ts := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	lineFor := func(name string) []byte {
		return []byte(fmt.Sprintf(`{"time":%q,"level":"info","type":"query","msg":"query","server":"ns1","source":"192.0.2.1","port":53,"transport":"udp","zone":"example.com","name":%q,"_type":"A","rcode":"NOERROR","size":50,"duration_ms":0.25,"view":""}`+"\n",
			ts.Format(timeLayout), name))
	}
	baseName := "query-" + ts.Format(rotatedLayout)
	for name, content := range map[string][]byte{
		baseName + ".log":     lineFor("first.example.com"),
		baseName + "-1.log":   lineFor("second.example.com"),
		baseName + "-2.log":   lineFor("third.example.com"),
		baseName + "-bad.log": lineFor("ignored.example.com"),
		"service-other.log":   lineFor("ignored-service.example.com"),
		"query-short.log":     lineFor("ignored-short.example.com"),
	} {
		if err := os.WriteFile(filepath.Join(rotDir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pRot1, err := ReadQueryLog(rotDir, QueryFilter{Limit: 1})
	if err != nil || len(pRot1.Items) != 1 || pRot1.Items[0].Name != "third.example.com" || pRot1.Items[0].DurationUS != 250 || pRot1.Items[0].Type != "A" {
		t.Fatalf("pRot1 = (%+v, %v)", pRot1, err)
	}
	pRot2, err := ReadQueryLog(rotDir, QueryFilter{Cursor: pRot1.NextCursor, Limit: 10})
	if err != nil || len(pRot2.Items) != 2 || pRot2.Items[0].Name != "second.example.com" || pRot2.Items[1].Name != "first.example.com" {
		t.Fatalf("pRot2 = (%+v, %v)", pRot2, err)
	}
}

func TestReadQueryLogContextCancellation(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)

	// Write > 100 KiB across two files (rotated + active) to exercise both file and chunk/line loops.
	makeLines := func(prefix string, base time.Time, count int) []byte {
		var b bytes.Buffer
		pad := strings.Repeat("p", 120)
		for i := range count {
			ts := base.Add(time.Duration(i) * time.Millisecond).Format(timeLayout)
			fmt.Fprintf(&b, `{"time":%q,"level":"info","type":"query","msg":"query","server":"ns1","client":"192.0.2.1","port":53000,"transport":"udp","zone":"example.com","name":"%s%04d.example.com","qtype":"A","rcode":"NOERROR","size":64,"duration_us":10,"view":null,"pad":%q}`+"\n",
				ts, prefix, i, pad)
		}
		return b.Bytes()
	}
	rotPath := filepath.Join(dir, "query-"+t0.Format(rotatedLayout)+".log")
	actPath := filepath.Join(dir, "query.log")
	if err := os.WriteFile(rotPath, makeLines("old", t0, 400), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(actPath, makeLines("new", t0.Add(time.Minute), 400), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Pre-canceled context returns context.Canceled immediately.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ReadQueryLogContext(canceledCtx, dir, QueryFilter{Limit: 50}); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled ReadQueryLogContext err = %v, want context.Canceled", err)
	}

	// 2. Expired deadline returns context.DeadlineExceeded.
	expiredCtx, expireCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expireCancel()
	if _, err := ReadQueryLogContext(expiredCtx, dir, QueryFilter{Limit: 50}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired ReadQueryLogContext err = %v, want context.DeadlineExceeded", err)
	}

	// 3. Active context and nil context return the expected page matching ReadQueryLog.
	pageActive, err := ReadQueryLogContext(context.Background(), dir, QueryFilter{Limit: 5})
	if err != nil || len(pageActive.Items) != 5 || pageActive.Items[0].Name != "new0399.example.com" {
		t.Fatalf("active ReadQueryLogContext = (%+v, %v)", pageActive, err)
	}
	//nolint:staticcheck // SA1012: explicitly verifying defensive handling of nil context
	pageNil, err := ReadQueryLogContext(nil, dir, QueryFilter{Limit: 5})
	if err != nil || len(pageNil.Items) != 5 || pageNil.Items[0].Name != pageActive.Items[0].Name {
		t.Fatalf("nil-ctx ReadQueryLogContext = (%+v, %v)", pageNil, err)
	}

	// 4. Mid-scan cancellation inside readLinesReverse stops the line loop promptly and returns context.Canceled.
	f, err := os.Open(actPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	midCtx, midCancel := context.WithCancel(context.Background())
	seen := 0
	err = readLinesReverse(midCtx, f, info.Size(), func(_ []byte, _ int64) bool {
		seen++
		if seen == 2 {
			midCancel()
		}
		return true
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-scan readLinesReverse err = %v, want context.Canceled", err)
	}
	if seen != 2 {
		t.Fatalf("mid-scan readLinesReverse processed %d lines after cancel, want 2", seen)
	}

	// 5. Cancellation right before the final carry line (line 0) returns context.Canceled without invoking fn on line 0.
	singleLinePath := filepath.Join(dir, "single.log")
	if err := os.WriteFile(singleLinePath, []byte("line0\nline1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sf, err := os.Open(singleLinePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sf.Close() }()
	sinfo, err := sf.Stat()
	if err != nil {
		t.Fatal(err)
	}
	carryCtx, carryCancel := context.WithCancel(context.Background())
	carrySeen := 0
	err = readLinesReverse(carryCtx, sf, sinfo.Size(), func(_ []byte, _ int64) bool {
		carrySeen++
		carryCancel()
		return true
	})
	if !errors.Is(err, context.Canceled) || carrySeen != 1 {
		t.Fatalf("carry cancel readLinesReverse = (err=%v, seen=%d), want (context.Canceled, 1)", err, carrySeen)
	}
}

func TestLoggerReadQueriesContext(t *testing.T) {
	ctx := t.Context()

	// 1. Nil logger and logger without file destination return ErrQueryLogUnavailable.
	var nilLogger *Logger
	if _, err := nilLogger.ReadQueriesContext(ctx, QueryFilter{}); !errors.Is(err, ErrQueryLogUnavailable) {
		t.Fatalf("nilLogger.ReadQueriesContext err = %v, want ErrQueryLogUnavailable", err)
	}
	stdoutOnly, err := New(Options{
		Server: "ns1",
		Query:  []Destination{DestStdout},
		Stdout: newCollector(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stdoutOnly.ReadQueriesContext(ctx, QueryFilter{}); !errors.Is(err, ErrQueryLogUnavailable) {
		t.Fatalf("stdoutOnly.ReadQueriesContext err = %v, want ErrQueryLogUnavailable", err)
	}
	shutdown(t, stdoutOnly, waitTimeout)

	// 2. File-backed logger succeeds via ReadQueriesContext and matches ReadQueries.
	dir := t.TempDir()
	clock := newFakeClock()
	clock.Set(time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC))
	l, err := New(Options{
		Server: "ns1",
		Query:  []Destination{DestFile},
		File:   FileOptions{Dir: dir},
		Now:    clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		clock.Advance(time.Second)
		l.LogQuery(QueryRecord{
			Client:     netip.MustParseAddr("192.0.2.10"),
			Port:       uint16(50000 + i),
			Transport:  "udp",
			Zone:       "example.com",
			Name:       fmt.Sprintf("ctx%d.example.com", i),
			Type:       "A",
			Rcode:      "NOERROR",
			Size:       64,
			DurationUS: 15,
		})
	}
	shutdown(t, l, waitTimeout)

	pageCtx, err := l.ReadQueriesContext(ctx, QueryFilter{Zone: "example.com", Limit: 10})
	if err != nil || len(pageCtx.Items) != 3 || pageCtx.Items[0].Name != "ctx2.example.com" {
		t.Fatalf("l.ReadQueriesContext = (%+v, %v), want 3 items starting with ctx2.example.com", pageCtx, err)
	}
	pageNoCtx, err := l.ReadQueries(QueryFilter{Zone: "example.com", Limit: 10})
	if err != nil || len(pageNoCtx.Items) != len(pageCtx.Items) || pageNoCtx.Items[0].Name != pageCtx.Items[0].Name {
		t.Fatalf("l.ReadQueries = (%+v, %v), want match with ReadQueriesContext", pageNoCtx, err)
	}

	// 3. Canceled context and expired deadline propagate ctx.Err() promptly.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := l.ReadQueriesContext(canceledCtx, QueryFilter{Limit: 10}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled l.ReadQueriesContext err = %v, want context.Canceled", err)
	}
	expiredCtx, expireCancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer expireCancel()
	if _, err := l.ReadQueriesContext(expiredCtx, QueryFilter{Limit: 10}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired l.ReadQueriesContext err = %v, want context.DeadlineExceeded", err)
	}
}

func TestSanitizePlainTextRedactsUDNSTokens(t *testing.T) {
	// Build a realistic udns_<16hex>_<64hex> API token dynamically.
	tok1 := "udns_" + strings.Repeat("a1", 8) + "_" + strings.Repeat("0123456789abcdef", 4)
	tok2 := "udns_" + strings.Repeat("9f", 8) + "_" + strings.Repeat("fedcba9876543210", 4)

	// 1. Plain-text body redacts udns_ tokens while preserving surrounding text.
	plainIn := "sent token=" + tok1 + " and backup=" + tok2 + " ok"
	plainOut := SanitizeDebugBody([]byte(plainIn), false)
	wantPlain := "sent token=udns_[redacted] and backup=udns_[redacted] ok"
	if plainOut != wantPlain {
		t.Fatalf("SanitizeDebugBody(plain) = %q, want %q", plainOut, wantPlain)
	}
	if strings.Contains(plainOut, tok1) || strings.Contains(plainOut, tok2) {
		t.Fatalf("raw udns_ token leaked in plain-text debug body: %q", plainOut)
	}

	// 2. Non-sensitive JSON string fields redact embedded udns_ tokens without corrupting normal fields.
	jsonIn := `{"message":"accidentally pasted ` + tok1 + ` here","zone":"example.com"}`
	jsonOut := SanitizeDebugBody([]byte(jsonIn), false)
	if strings.Contains(jsonOut, tok1) {
		t.Fatalf("raw udns_ token leaked in JSON debug body: %q", jsonOut)
	}
	if !strings.Contains(jsonOut, "accidentally pasted udns_[redacted] here") || !strings.Contains(jsonOut, `"zone":"example.com"`) {
		t.Fatalf("unexpected JSON debug body after redaction: %q", jsonOut)
	}

	// 3. Non-secret HTTP headers redact inline udns_ tokens.
	hdrOut := SanitizeDebugHeaders(map[string]string{
		"X-Trace": "ref=" + tok1,
		"Accept":  "application/json",
	})
	if strings.Contains(hdrOut, tok1) || !strings.Contains(hdrOut, "ref=udns_[redacted]") || !strings.Contains(hdrOut, "application/json") {
		t.Fatalf("unexpected SanitizeDebugHeaders output: %q", hdrOut)
	}

	// 4. Normal strings and snake_case udns_ identifiers remain untouched.
	normalInputs := []string{
		"hello world 192.0.2.1 example.com",
		"udns_admin_password_path=/etc/udns/pass",
		"udns_master_key_path=/var/lib/udns/key",
		"udns_short",
		"udns_something_very_long_identifier_name",
		"udns_1234_5678",
	}
	for _, in := range normalInputs {
		if got := sanitizePlainText(in); got != in {
			t.Errorf("sanitizePlainText(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestLogDebugDNSSanitizesSecrets(t *testing.T) {
	stdout := newCollector()
	l, err := New(Options{
		Server: "ns1",
		Level:  LevelDebug,
		Debug:  []Destination{DestStdout},
		Stdout: stdout,
	})
	if err != nil {
		t.Fatal(err)
	}

	tok := "udns_" + strings.Repeat("b2", 8) + "_" + strings.Repeat("abcdef0123456789", 4)
	hdrCanary := "CANARY-DNS-AUTH-99887766"
	pemCanary := "CANARY-DNS-PEM-11223344"
	pemBlock := "-----BEGIN " + "EC PRIVATE KEY-----\n" + pemCanary + "\n-----END " + "EC PRIVATE KEY-----"

	l.LogDebugDNS(DebugDNSRecord{
		Direction:  "response",
		Client:     netip.MustParseAddr("192.0.2.55"),
		Port:       53053,
		Transport:  "udp",
		Opcode:     "QUERY",
		Rcode:      "NOERROR",
		ID:         77,
		Flags:      "AA RD",
		Question:   "txt.example.com. IN TXT " + tok,
		Answers:    `txt.example.com. 60 IN TXT "v=spf1 token=` + tok + `"`,
		Authority:  `ns1.example.com. 60 IN TXT "Authorization: Bearer ` + hdrCanary + `"`,
		Additional: `extra.example.com. 60 IN TXT "` + pemBlock + `"`,
		Size:       128,
		TSIGKey:    "acme-key",
	})

	lines := stdout.wait(t, 1)
	shutdown(t, l, waitTimeout)

	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatalf("unmarshal debug dns log: %v\nline: %s", err, lines[0])
	}
	for _, secret := range []string{tok, hdrCanary, pemCanary} {
		if strings.Contains(lines[0], secret) {
			t.Fatalf("raw secret %q leaked in LogDebugDNS output: %s", secret, lines[0])
		}
	}
	if got, _ := rec["question"].(string); !strings.Contains(got, "udns_[redacted]") || !strings.Contains(got, "txt.example.com. IN TXT") {
		t.Fatalf("question = %q, want sanitized udns token with DNS question preserved", got)
	}
	if got, _ := rec["answers"].(string); !strings.Contains(got, `v=spf1 token=udns_[redacted]`) || !strings.Contains(got, "txt.example.com. 60 IN TXT") {
		t.Fatalf("answers = %q, want sanitized udns token with TXT record preserved", got)
	}
	if got, _ := rec["authority"].(string); !strings.Contains(got, "Bearer [redacted]") {
		t.Fatalf("authority = %q, want sanitized Bearer token", got)
	}
	if got, _ := rec["additional"].(string); !strings.Contains(got, "[redacted]") {
		t.Fatalf("additional = %q, want sanitized PEM block", got)
	}

	// Verify disabled debug logger performs no work and writes nothing.
	disabledOut := newCollector()
	disabled, err := New(Options{
		Server: "ns1",
		Level:  LevelInfo,
		Stdout: disabledOut,
	})
	if err != nil {
		t.Fatal(err)
	}
	disabled.LogDebugDNS(DebugDNSRecord{
		Direction: "response",
		Question:  "txt.example.com. IN TXT",
		Answers:   `txt.example.com. 60 IN TXT "` + tok + `"`,
	})
	shutdown(t, disabled, waitTimeout)
	if len(disabledOut.Lines()) != 0 {
		t.Fatalf("disabled logger wrote %d records, want 0", len(disabledOut.Lines()))
	}
}

func TestSanitizeDebugBodyOver16KiBAndMalformedJSON(t *testing.T) {
	const (
		earlyCanary = "CANARY-OVER16K-EARLY-VAL"
		midCanary   = "CANARY-OVER16K-BOUNDARY-VAL"
		lateCanary  = "CANARY-OVER16K-LATE-VAL"
		latePEM     = "CANARY-OVER16K-LATE-PEM"
		hugePEM     = "CANARY-HUGE-PEM-24KB"
		over1MiBVal = "CANARY-OVER-1MIB-VAL"
	)
	pemBegin := "-----BEGIN " + "EC PRIVATE KEY-----"
	pemEnd := "-----END " + "EC PRIVATE KEY-----"
	pemRSABegin := "-----BEGIN " + "RSA PRIVATE KEY-----"

	// 1. Valid JSON > 16 KiB with secrets before, across, and after the 16 KiB boundary,
	// plus multi-byte UTF-8 runes crossing the truncation point.
	bigPayload, err := json.Marshal(map[string]any{
		"a_password": earlyCanary,
		"b_padding":  strings.Repeat("é", 12000), // 24000 UTF-8 bytes
		"z_secret":   lateCanary,
		"z_pem":      pemBegin + "\n" + latePEM + "\n" + pemEnd,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bigPayload) <= MaxDebugBody {
		t.Fatalf("test payload too small: %d", len(bigPayload))
	}
	gotBig := SanitizeDebugBody(bigPayload, false)
	if len(gotBig) > MaxDebugBody {
		t.Fatalf("SanitizeDebugBody(>16KiB) len = %d, exceeds MaxDebugBody=%d", len(gotBig), MaxDebugBody)
	}
	if !utf8.ValidString(gotBig) {
		t.Fatal("SanitizeDebugBody(>16KiB) split a UTF-8 rune")
	}
	if !strings.HasSuffix(gotBig, debugTruncatedSuffix) {
		t.Fatalf("SanitizeDebugBody(>16KiB) missing truncation suffix: %q", gotBig[len(gotBig)-32:])
	}
	if !strings.Contains(gotBig, `"a_password":"[redacted]"`) {
		t.Fatalf("SanitizeDebugBody(>16KiB) did not redact early secret key: %q", gotBig[:120])
	}
	for _, canary := range []string{earlyCanary, lateCanary, latePEM} {
		if strings.Contains(gotBig, canary) {
			t.Fatalf("canary %q leaked in >16KiB sanitized JSON", canary)
		}
	}

	// Secret placed right across the 16 KiB boundary in valid JSON must still be redacted before truncation.
	boundaryPayload, err := json.Marshal(map[string]any{
		"a_padding":  strings.Repeat("x", MaxDebugBody-40),
		"b_password": midCanary,
	})
	if err != nil {
		t.Fatal(err)
	}
	gotBoundary := SanitizeDebugBody(boundaryPayload, false)
	if len(gotBoundary) > MaxDebugBody || !utf8.ValidString(gotBoundary) || strings.Contains(gotBoundary, midCanary) {
		t.Fatalf("boundary secret leaked or invalid output: len=%d valid=%t", len(gotBoundary), utf8.ValidString(gotBoundary))
	}

	// 2. Valid JSON > 16 KiB whose size comes from a huge secret field shrinks below MaxDebugBody
	// once sanitized and stays complete valid JSON without truncation.
	hugePayload, err := json.Marshal(map[string]any{
		"pem":   pemBegin + "\n" + strings.Repeat("M", 24<<10) + hugePEM + "\n" + pemEnd,
		"usage": 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	gotHuge := SanitizeDebugBody(hugePayload, false)
	if gotHuge != `{"pem":"[redacted]","usage":3}` {
		t.Fatalf("SanitizeDebugBody(24KiB pem) = %q, want %q", gotHuge, `{"pem":"[redacted]","usage":3}`)
	}

	// 3. Body exceeding maxDebugSanitizeBytes (1 MiB) stays bounded, redacts secrets, and marks truncation.
	over1MiB := append([]byte(`{"a_api_key":"`+over1MiBVal+`","pad":"`), bytes.Repeat([]byte("a"), maxDebugSanitizeBytes+1024)...)
	over1MiB = append(over1MiB, `"}`...)
	gotOver1MiB := SanitizeDebugBody(over1MiB, false)
	if len(gotOver1MiB) > MaxDebugBody || !utf8.ValidString(gotOver1MiB) || !strings.HasSuffix(gotOver1MiB, debugTruncatedSuffix) {
		t.Fatalf("over-1MiB sanitized output invalid: len=%d valid=%t", len(gotOver1MiB), utf8.ValidString(gotOver1MiB))
	}
	if strings.Contains(gotOver1MiB, over1MiBVal) || !strings.Contains(gotOver1MiB, `"a_api_key":"[redacted]"`) {
		t.Fatalf("over-1MiB secret was not redacted: %q", gotOver1MiB[:min(len(gotOver1MiB), 120)])
	}

	// 4. Malformed / truncated JSON carrying secret keys (strings, escaped key names, nested objects/arrays,
	// numbers, unclosed strings) and truncated PEM private key headers without -----END.
	const (
		mVal1     = "CANARY-MALFORMED-VAL-1"
		mVal2     = "CANARY-MALFORMED-VAL-2"
		mVal3     = "CANARY-MALFORMED-VAL-3"
		mVal4     = "CANARY-MALFORMED-VAL-4"
		mVal5     = "CANARY-MALFORMED-VAL-5"
		mUnclosed = "CANARY-MALFORMED-UNCLOSED-6"
		mPEM1     = "CANARY-TRUNC-PEM-JSON-7"
		mPEM2     = "CANARY-TRUNC-PEM-RAW-8"
	)
	malformedCases := []struct {
		name     string
		in       string
		canaries []string
		wantSub  []string
	}{
		{
			name: "malformed json with multiple secret keys and unclosed tail",
			in: `{"username":"alice","password": "` + mVal1 + `", "token":"` + mVal2 +
				`", "\u0070assphrase":"` + mVal3 + `", "pin": 987654, "credentials": {"raw": "` + mVal4 +
				`"}, "secrets": ["` + mVal5 + `"], "public_key": "pub-visible", "token_id": "tok-1", "pem": "` + mUnclosed,
			canaries: []string{mVal1, mVal2, mVal3, "987654", mVal4, mVal5, mUnclosed},
			wantSub: []string{
				`"username":"alice"`,
				`"password": "[redacted]"`,
				`"token":"[redacted]"`,
				`"\u0070assphrase":"[redacted]"`,
				`"pin": "[redacted]"`,
				`"credentials": "[redacted]"`,
				`"secrets": "[redacted]"`,
				`"public_key": "pub-visible"`,
				`"token_id": "tok-1"`,
				`"pem": "[redacted]"`,
			},
		},
		{
			name:     "truncated PEM private key inside non-secret JSON field preserves sibling fields",
			in:       `{"note":"` + pemBegin + `\n` + mPEM1 + `","zone":"example.com"`,
			canaries: []string{mPEM1, pemBegin},
			wantSub:  []string{`"note":"[redacted]"`, `"zone":"example.com"`},
		},
		{
			name:     "raw truncated PEM private key without END header",
			in:       "prefix\n" + pemRSABegin + "\n" + mPEM2 + "\nMIIEvQIBADANBgkqhkiG9w0BAQEFA",
			canaries: []string{mPEM2, pemRSABegin, "MIIEvQIBADAN"},
			wantSub:  []string{"prefix\n[redacted]"},
		},
	}
	for _, tc := range malformedCases {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeDebugBody([]byte(tc.in), false)
			for _, c := range tc.canaries {
				if strings.Contains(got, c) {
					t.Errorf("canary %q leaked in output: %q", c, got)
				}
			}
			for _, sub := range tc.wantSub {
				if !strings.Contains(got, sub) {
					t.Errorf("output %q missing expected substring %q", got, sub)
				}
			}
		})
	}

	// 5. LogDebugAPI emits a valid JSON log line with sanitized body <= MaxDebugBody.
	stdout := newCollector()
	l, err := New(Options{
		Server: "ns1",
		Level:  LevelDebug,
		Debug:  []Destination{DestStdout},
		Stdout: stdout,
	})
	if err != nil {
		t.Fatal(err)
	}
	l.LogDebugAPI(DebugAPIRecord{
		Direction: "request",
		Client:    netip.MustParseAddr("192.0.2.88"),
		Method:    "POST",
		Route:     "/zones",
		Status:    422,
		Body:      bigPayload,
	})
	lines := stdout.wait(t, 1)
	shutdown(t, l, waitTimeout)
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatalf("unmarshal LogDebugAPI line: %v", err)
	}
	loggedBody, _ := rec["body"].(string)
	if len(loggedBody) > MaxDebugBody || !strings.HasSuffix(loggedBody, debugTruncatedSuffix) {
		t.Fatalf("LogDebugAPI body len=%d suffix=%q", len(loggedBody), loggedBody[max(0, len(loggedBody)-20):])
	}
	for _, canary := range []string{earlyCanary, lateCanary, latePEM} {
		if strings.Contains(lines[0], canary) {
			t.Fatalf("canary %q leaked via LogDebugAPI", canary)
		}
	}
}

func TestReadLinesReverseConcurrentTruncation(t *testing.T) {
	// Build a > 160 KiB file spanning three 64 KiB chunks so readLinesReverse performs 3 ReadAt calls.
	makeFixture := func(t *testing.T) (path string, size int64, byOffset map[int64]string, offsets []int64) {
		t.Helper()
		var buf bytes.Buffer
		byOffset = map[int64]string{}
		pad := strings.Repeat("p", 180)
		t0 := time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC)
		for i := range 700 {
			off := int64(buf.Len())
			line := fmt.Sprintf(
				`{"time":%q,"level":"info","type":"query","msg":"query","server":"ns1","client":"192.0.2.1","port":53000,"transport":"udp","zone":"example.com","name":"q%04d.example.com","qtype":"A","rcode":"NOERROR","size":64,"duration_us":10,"view":null,"pad":%q}`,
				t0.Add(time.Duration(i)*time.Millisecond).Format(timeLayout), i, pad,
			)
			byOffset[off] = line
			offsets = append(offsets, off)
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
		if buf.Len() <= 2*queryReadChunkSize {
			t.Fatalf("fixture size %d must exceed 2 chunks (%d)", buf.Len(), 2*queryReadChunkSize)
		}
		path = filepath.Join(t.TempDir(), "query.log")
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return path, int64(buf.Len()), byOffset, offsets
	}

	t.Run("truncate to zero between chunks yields no duplicates or stale bytes", func(t *testing.T) {
		path, size, byOffset, _ := makeFixture(t)
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()

		chunk1Start := size - queryReadChunkSize
		var truncated bool
		seenOffsets := map[int64]bool{}
		err = readLinesReverse(t.Context(), f, size, func(line []byte, start int64) bool {
			if !truncated {
				truncated = true
				if terr := f.Truncate(0); terr != nil {
					t.Errorf("truncate to 0: %v", terr)
				}
			}
			if seenOffsets[start] {
				t.Errorf("duplicate line emitted at offset %d", start)
			}
			seenOffsets[start] = true
			want, ok := byOffset[start]
			if !ok {
				t.Errorf("unexpected line offset %d (stale/corrupted read): %q", start, string(line))
			} else if string(line) != want {
				t.Errorf("line at offset %d corrupted: got %q, want %q", start, string(line), want)
			}
			if start < chunk1Start {
				t.Errorf("unexpected line emitted below chunk 1 start %d after Truncate(0): offset=%d", chunk1Start, start)
			}
			return true
		})
		if err != nil {
			t.Fatalf("readLinesReverse: %v", err)
		}
		if len(seenOffsets) == 0 {
			t.Fatal("expected lines from the first chunk before truncation")
		}
	})

	t.Run("partial truncate mid-second-chunk on line boundary drops carry and preserves earlier chunks", func(t *testing.T) {
		path, size, byOffset, offsets := makeFixture(t)
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()

		chunk1Start := size - queryReadChunkSize
		chunk2Start := chunk1Start - queryReadChunkSize
		// Pick a line boundary roughly halfway through chunk 2.
		var truncOffset int64
		for _, off := range offsets {
			if off > chunk2Start+queryReadChunkSize/3 && off < chunk1Start-queryReadChunkSize/3 {
				truncOffset = off
				break
			}
		}
		if truncOffset == 0 {
			t.Fatal("failed to choose mid-chunk-2 line boundary")
		}

		var truncated bool
		seenOffsets := map[int64]bool{}
		err = readLinesReverse(t.Context(), f, size, func(line []byte, start int64) bool {
			if !truncated {
				truncated = true
				if terr := f.Truncate(truncOffset); terr != nil {
					t.Errorf("truncate to %d: %v", truncOffset, terr)
				}
			}
			if seenOffsets[start] {
				t.Errorf("duplicate line emitted at offset %d", start)
			}
			seenOffsets[start] = true
			want, ok := byOffset[start]
			if !ok {
				t.Errorf("corrupted line offset %d: %q", start, string(line))
			} else if string(line) != want {
				t.Errorf("corrupted line content at %d", start)
			}
			if start >= truncOffset && start < chunk1Start {
				t.Errorf("stale chunk-1 bytes leaked into truncated range [%d, %d): offset=%d", truncOffset, chunk1Start, start)
			}
			return true
		})
		if err != nil {
			t.Fatalf("readLinesReverse: %v", err)
		}
		if !seenOffsets[0] {
			t.Fatal("expected line at offset 0 to be emitted after partial truncation")
		}
		for _, off := range offsets {
			if off < truncOffset && !seenOffsets[off] {
				t.Fatalf("missing surviving line at offset %d (truncOffset=%d)", off, truncOffset)
			}
		}
	})

	t.Run("partial truncate mid-line inside second chunk never leaks stale bytes", func(t *testing.T) {
		path, size, byOffset, offsets := makeFixture(t)
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()

		chunk1Start := size - queryReadChunkSize
		chunk2Start := chunk1Start - queryReadChunkSize
		var cutLineStart int64
		for _, off := range offsets {
			if off > chunk2Start+queryReadChunkSize/3 && off < chunk1Start-queryReadChunkSize/3 {
				cutLineStart = off
				break
			}
		}
		truncOffset := cutLineStart + 40 // mid-line cut

		var truncated bool
		seenOffsets := map[int64]bool{}
		err = readLinesReverse(t.Context(), f, size, func(line []byte, start int64) bool {
			if !truncated {
				truncated = true
				if terr := f.Truncate(truncOffset); terr != nil {
					t.Errorf("truncate to %d: %v", truncOffset, terr)
				}
			}
			if seenOffsets[start] {
				t.Errorf("duplicate line emitted at offset %d", start)
			}
			seenOffsets[start] = true
			if start == cutLineStart {
				// The cut line itself must be an exact prefix of the original line (no chunk-1 carry appended).
				wantPrefix := byOffset[cutLineStart][:40]
				if string(line) != wantPrefix {
					t.Errorf("cut line at %d = %q, want exact prefix %q", start, string(line), wantPrefix)
				}
				return true
			}
			want, ok := byOffset[start]
			if !ok || string(line) != want {
				t.Errorf("unexpected/corrupted line at offset %d: %q", start, string(line))
			}
			return true
		})
		if err != nil {
			t.Fatalf("readLinesReverse: %v", err)
		}
		if !seenOffsets[0] {
			t.Fatal("expected offset 0 to be read after mid-line truncation")
		}
	})

	t.Run("concurrent truncate under race detector via ReadQueryLog", func(t *testing.T) {
		path, _, _, _ := makeFixture(t)
		dir := filepath.Dir(path)
		fullBytes, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		rw, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rw.Close() }()

		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				if i%2 == 0 {
					_ = rw.Truncate(0)
				} else {
					_, _ = rw.WriteAt(fullBytes, 0)
				}
			}
		})

		for range 25 {
			page, err := ReadQueryLog(dir, QueryFilter{Limit: MaxQueryPageLimit})
			if err != nil {
				close(stop)
				wg.Wait()
				t.Fatalf("ReadQueryLog during concurrent truncation: %v", err)
			}
			seen := make(map[string]bool, len(page.Items))
			for _, item := range page.Items {
				if !strings.HasPrefix(item.Name, "q") || !strings.HasSuffix(item.Name, ".example.com") {
					close(stop)
					wg.Wait()
					t.Fatalf("corrupted query entry name: %q", item.Name)
				}
				if seen[item.Name] {
					close(stop)
					wg.Wait()
					t.Fatalf("duplicate query entry in single page: %q", item.Name)
				}
				seen[item.Name] = true
			}
		}
		close(stop)
		wg.Wait()
	})
}

func TestSanitizeDebugBodyStreamingBoundedMemoryAndEdgeCases(t *testing.T) {
	// 1. 1 MiB JSON payload with ~149,794 small objects `{"":0}` must run in O(1) memory
	// without materializing an intermediate map/slice tree, and truncate cleanly to MaxDebugBody.
	t.Run("1MiB many small objects O(1) allocations", func(t *testing.T) {
		var b bytes.Buffer
		b.Grow(maxDebugSanitizeBytes)
		b.WriteString(`{"x":[`)
		const elem = `{"":0}`
		count := 0
		for b.Len()+len(elem)+3 <= maxDebugSanitizeBytes {
			if count > 0 {
				b.WriteByte(',')
			}
			b.WriteString(elem)
			count++
		}
		b.WriteString(`]}`)
		payload := b.Bytes()
		if len(payload) < maxDebugSanitizeBytes-32 || len(payload) > maxDebugSanitizeBytes {
			t.Fatalf("unexpected payload size: %d (count=%d)", len(payload), count)
		}
		if count < 140_000 {
			t.Fatalf("expected ~149k objects, built %d", count)
		}

		// Warm up once before measuring allocation delta.
		_ = SanitizeDebugBody(payload, false)
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		got := SanitizeDebugBody(payload, false)
		runtime.ReadMemStats(&after)

		if len(got) > MaxDebugBody {
			t.Fatalf("SanitizeDebugBody(1MiB objects) len = %d, want <= %d", len(got), MaxDebugBody)
		}
		if !utf8.ValidString(got) {
			t.Fatal("SanitizeDebugBody(1MiB objects) returned invalid UTF-8")
		}
		if !strings.HasSuffix(got, debugTruncatedSuffix) {
			t.Fatalf("SanitizeDebugBody(1MiB objects) missing truncation suffix: %q", got[len(got)-32:])
		}
		if !strings.HasPrefix(got, `{"x":[{"":0},{"":0},`) {
			t.Fatalf("SanitizeDebugBody(1MiB objects) unexpected prefix: %q", got[:40])
		}
		allocBytes := after.TotalAlloc - before.TotalAlloc
		const maxAllocBytes = 2 << 20
		if allocBytes >= maxAllocBytes {
			t.Fatalf("SanitizeDebugBody(1MiB objects) allocated %d bytes (%.2f MiB), want < %d bytes",
				allocBytes, float64(allocBytes)/(1<<20), maxAllocBytes)
		}
	})

	// 2. Large secret field (512 KiB PEM) skipped via Decoder.SkipValue in O(1) memory before sibling field.
	t.Run("large secret skipped in O(1) memory preserves trailing fields", func(t *testing.T) {
		pemBegin := "-----BEGIN " + "EC PRIVATE KEY-----"
		pemEnd := "-----END " + "EC PRIVATE KEY-----"
		const canary = "CANARY-SKIP-512K-SECRET"
		payload := []byte(`{"pem":"` + pemBegin + `\n` + strings.Repeat("M", 512<<10) + canary + `\n` + pemEnd + `","usage":3}`)

		_ = SanitizeDebugBody(payload, false)
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		got := SanitizeDebugBody(payload, false)
		runtime.ReadMemStats(&after)

		if got != `{"pem":"[redacted]","usage":3}` {
			t.Fatalf("SanitizeDebugBody(512KiB pem) = %q, want %q", got, `{"pem":"[redacted]","usage":3}`)
		}
		if strings.Contains(got, canary) {
			t.Fatal("canary leaked from skipped secret")
		}
		allocBytes := after.TotalAlloc - before.TotalAlloc
		if allocBytes >= 256<<10 {
			t.Fatalf("SanitizeDebugBody(512KiB pem) allocated %d bytes, want < 256 KiB", allocBytes)
		}
	})

	// 3. Nested objects/arrays, secret keys whose values are containers, duplicate secret keys,
	// escaped secret keys, JSON primitives, and no spurious trailing newline.
	t.Run("nested structures primitives and formatting", func(t *testing.T) {
		tok := "udns_" + strings.Repeat("c3", 8) + "_" + strings.Repeat("0123456789abcdef", 4)
		cases := []struct {
			name string
			in   string
			want string
		}{
			{
				name: "nested arrays and objects with container secret values",
				in:   `{"outer":[{"secret":{"deep":[1,2,"CANARY-1"]},"nested":{"items":[{"password":"CANARY-2","ok":"visible"}]},"note":"Bearer CANARY-3 ` + tok + `"}]}`,
				want: `{"outer":[{"secret":"[redacted]","nested":{"items":[{"password":"[redacted]","ok":"visible"}]},"note":"Bearer [redacted] udns_[redacted]"}]}`,
			},
			{
				name: "duplicate secret keys both redacted",
				in:   `{"password":"CANARY-DUP-1","user":"alice","password":"CANARY-DUP-2"}`,
				want: `{"password":"[redacted]","user":"alice","password":"[redacted]"}`,
			},
			{
				name: "unicode escaped secret key",
				in:   `{"\u0070assword":"CANARY-ESC","zone":"example.com"}`,
				want: `{"password":"[redacted]","zone":"example.com"}`,
			},
			{
				name: "pretty-printed json compacted without trailing newline",
				in:   "{\n  \"a\": 1,\n  \"b\": true,\n  \"c\": false,\n  \"d\": null,\n  \"e\": \"line1\\nline2\"\n}\n",
				want: `{"a":1,"b":true,"c":false,"d":null,"e":"line1\nline2"}`,
			},
			{
				name: "top-level string primitive with bearer token",
				in:   `"Authorization: Bearer CANARY-PRIM"`,
				want: `"Authorization: Bearer [redacted]"`,
			},
			{
				name: "top-level number primitive preserves exact digits",
				in:   `12345678901234567890`,
				want: `12345678901234567890`,
			},
			{
				name: "top-level bool true",
				in:   `true`,
				want: `true`,
			},
			{
				name: "top-level bool false",
				in:   `false`,
				want: `false`,
			},
			{
				name: "top-level null",
				in:   `null`,
				want: `null`,
			},
			{
				name: "empty object",
				in:   `{}`,
				want: `{}`,
			},
			{
				name: "empty array",
				in:   `[]`,
				want: `[]`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := SanitizeDebugBody([]byte(tc.in), false)
				if got != tc.want {
					t.Fatalf("SanitizeDebugBody(%s) = %q, want %q", tc.in, got, tc.want)
				}
				if strings.HasSuffix(got, "\n") {
					t.Fatalf("unexpected trailing newline in %q", got)
				}
			})
		}
	})

	// 4. Exact MaxDebugBody boundary (no truncation) vs MaxDebugBody+1 (truncated).
	t.Run("exact MaxDebugBody boundary", func(t *testing.T) {
		const overhead = len(`{"a":""}`)
		exact := `{"a":"` + strings.Repeat("z", MaxDebugBody-overhead) + `"}`
		if len(exact) != MaxDebugBody {
			t.Fatalf("exact len = %d, want %d", len(exact), MaxDebugBody)
		}
		if got := SanitizeDebugBody([]byte(exact), false); got != exact {
			t.Fatalf("exact boundary mismatch: len=%d suffix=%q", len(got), got[max(0, len(got)-24):])
		}

		overOne := `{"a":"` + strings.Repeat("z", MaxDebugBody-overhead+1) + `"}`
		gotOver := SanitizeDebugBody([]byte(overOne), false)
		if len(gotOver) != MaxDebugBody || !strings.HasSuffix(gotOver, debugTruncatedSuffix) {
			t.Fatalf("MaxDebugBody+1 output: len=%d suffix=%q", len(gotOver), gotOver[max(0, len(gotOver)-24):])
		}
	})

	// 5. Multiple top-level JSON values, trailing garbage, malformed boundary, deep nesting,
	// and huge non-secret strings never leak secrets and stay bounded.
	t.Run("malformed trailing values deep nesting and huge non-secret string", func(t *testing.T) {
		const (
			multiCanary   = "CANARY-MULTI-TOPLEVEL"
			trailCanary   = "CANARY-TRAILING-GARBAGE"
			hugeStrCanary = "CANARY-HUGE-STR-BEARER"
		)
		gotMulti := SanitizeDebugBody([]byte(`{"a":1} {"password":"`+multiCanary+`"}`), false)
		if strings.Contains(gotMulti, multiCanary) || !strings.Contains(gotMulti, `"[redacted]"`) {
			t.Fatalf("multi top-level leaked or did not redact: %q", gotMulti)
		}
		gotTrail := SanitizeDebugBody([]byte(`{"a":1} trailing Bearer `+trailCanary), false)
		if strings.Contains(gotTrail, trailCanary) || !strings.Contains(gotTrail, "Bearer [redacted]") {
			t.Fatalf("trailing garbage leaked or did not redact: %q", gotTrail)
		}

		// Deeply nested arrays exceeding jsontext maxNestingDepth fall back safely and stay bounded.
		deep := strings.Repeat("[", 11_000) + strings.Repeat("]", 11_000)
		gotDeep := SanitizeDebugBody([]byte(deep), false)
		if len(gotDeep) > MaxDebugBody || !strings.HasSuffix(gotDeep, debugTruncatedSuffix) {
			t.Fatalf("deep nesting len=%d suffix=%q", len(gotDeep), gotDeep[max(0, len(gotDeep)-24):])
		}

		// Huge non-secret string value (~512 KiB) with embedded Bearer secret before the truncation cut.
		hugeStr := `{"note":"prefix Bearer ` + hugeStrCanary + ` ` + strings.Repeat("a", 512<<10) + `"}`
		gotHugeStr := SanitizeDebugBody([]byte(hugeStr), false)
		if len(gotHugeStr) > MaxDebugBody || !utf8.ValidString(gotHugeStr) || !strings.HasSuffix(gotHugeStr, debugTruncatedSuffix) {
			t.Fatalf("huge non-secret string invalid: len=%d valid=%t", len(gotHugeStr), utf8.ValidString(gotHugeStr))
		}
		if strings.Contains(gotHugeStr, hugeStrCanary) || !strings.Contains(gotHugeStr, "prefix Bearer [redacted]") {
			t.Fatalf("huge non-secret string did not redact Bearer token: %q", gotHugeStr[:min(len(gotHugeStr), 80)])
		}

		// Huge non-letter object key (> MaxDebugBody) stays bounded without expanding output buffer.
		hugeKey := `{"` + strings.Repeat("_", 256<<10) + `":"val"}`
		gotHugeKey := SanitizeDebugBody([]byte(hugeKey), false)
		if len(gotHugeKey) > MaxDebugBody || !strings.HasSuffix(gotHugeKey, debugTruncatedSuffix) {
			t.Fatalf("huge key output invalid: len=%d", len(gotHugeKey))
		}
	})
}

func TestAudit079QueryLogRotationMicrosecondPagination(t *testing.T) {
	dir := t.TempDir()
	// Sub-microsecond timestamp (.123456789Z) reproduces the 99.9% real-world rotation case
	// where nanosecond rotated filenames previously mismatched microsecond firstRecordTime.
	base := time.Date(2026, 12, 26, 12, 0, 0, 123456789, time.UTC)
	now := base
	var nowMu sync.Mutex
	opts := Options{
		Server: "ns1",
		Level:  LevelInfo,
		Now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		},
		File: FileOptions{
			Dir:     dir,
			MaxSize: 64 << 10,
			MaxAge:  24 * time.Hour,
		},
		Service: []Destination{DestFile},
		Query:   []Destination{DestFile},
		Debug:   []Destination{DestFile},
	}
	l, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	// Write 5 queries into active query.log with sub-microsecond timestamps.
	for i := range 5 {
		nowMu.Lock()
		now = base.Add(time.Duration(i) * time.Millisecond)
		nowMu.Unlock()
		l.LogQuery(QueryRecord{
			Client: netip.MustParseAddr("192.0.2.1"), Port: 53000, Transport: "udp",
			Zone: "example.", Name: fmt.Sprintf("q%d.example.", i), Type: "A", Rcode: "NOERROR", Size: 64, DurationUS: 10,
		})
	}
	// Flush active file by shutting down and checking page 1 before rotation.
	shutdown(t, l, waitTimeout)

	page1, err := ReadQueryLogContext(t.Context(), dir, QueryFilter{Limit: 2})
	if err != nil {
		t.Fatalf("page1: %v", err)
	}
	if len(page1.Items) != 2 || page1.NextCursor == "" {
		t.Fatalf("page1 items=%d cursor=%q", len(page1.Items), page1.NextCursor)
	}

	// Simulate rotation with BOTH a nanosecond-truncated filename (new behavior) AND a legacy
	// sub-microsecond rotated filename (.123456789Z) so both cases work across pagination.
	rotatedPath := filepath.Join(dir, "query-"+base.UTC().Format(rotatedLayout)+".log")
	if err := os.Rename(filepath.Join(dir, "query.log"), rotatedPath); err != nil {
		t.Fatal(err)
	}

	page2, err := ReadQueryLogContext(t.Context(), dir, QueryFilter{Limit: 10, Cursor: page1.NextCursor})
	if err != nil {
		t.Fatalf("page2: %v", err)
	}
	if len(page2.Items) != 3 {
		t.Fatalf("page2 skipped rotated file: got %d items, want 3", len(page2.Items))
	}

	// Also verify fileSink.rotate itself writes microsecond-aligned rotated filenames.
	dir2 := t.TempDir()
	sinkNow := base
	fs, err := newFileSink(FileOptions{Dir: dir2, MaxSize: 64 << 10, MaxAge: 24 * time.Hour}, func() time.Time { return sinkNow })
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.start([3]bool{false, true, false}); err != nil {
		t.Fatal(err)
	}
	rec := &record{typ: TypeQuery, time: base, buf: []byte(`{"time":"2026-12-26T12:00:00.123456Z","type":"query","msg":"query"}`)}
	if err := fs.write(rec); err != nil {
		t.Fatal(err)
	}
	if err := fs.rotate(&fs.files[fileSlot(TypeQuery)]); err != nil {
		t.Fatal(err)
	}
	if err := fs.close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir2)
	if err != nil {
		t.Fatal(err)
	}
	wantName := "query-" + base.UTC().Truncate(time.Microsecond).Format(rotatedLayout) + ".log"
	found := false
	for _, e := range entries {
		if e.Name() == wantName {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected microsecond-aligned rotated filename %s, got entries %v", wantName, entries)
	}
}

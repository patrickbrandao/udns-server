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
	"strings"
	"testing"
	"time"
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

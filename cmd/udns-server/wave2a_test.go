package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestWave2AZoneMemOnlineAndOfflineDNSSEC(t *testing.T) {
	shortDir, err := os.MkdirTemp("", "udns-zmem-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
	seedZone(t, shortDir)

	// Enable DNSSEC (NSEC) on the seeded zone in SQLite so offline DB has DNSSEC metadata.
	st, err := store.Open(t.Context(), shortDir)
	if err != nil {
		t.Fatal(err)
	}
	signer := dnsserver.NewSigner(dnsserver.SignerOptions{Store: st})
	if err := signer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	zname, err := dns.ParseName(testZone + ".")
	if err != nil {
		t.Fatal(err)
	}
	curDNSSEC, err := st.DNSSEC(store.ZoneKey(zname))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.Change(t.Context(), store.DNSSECChange{
		Author: "test",
		Source: store.SourceCLI,
		Zone:   store.ZoneKey(zname),
		Base:   curDNSSEC.Version,
		Action: store.EnableDNSSEC,
		Denial: store.DenialNSEC,
	}); err != nil {
		t.Fatal(err)
	}
	if err := signer.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	cfgFile := filepath.Join(t.TempDir(), "udns.yaml")
	if err := os.WriteFile(cfgFile, []byte("data_dir: "+shortDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Offline mode (server stopped): even with --keys 0 --denial nsec3, reads db.SecureZone and detects NSEC DNSSEC!
	var out, errOut bytes.Buffer
	code := run([]string{"zone", "mem", "--config", cfgFile, "--keys", "0", "--denial", "nsec3", "--json", testZone}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("offline zone mem exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var offRes zoneMemResult
	if err := json.Unmarshal(out.Bytes(), &offRes); err != nil {
		t.Fatalf("decode offline zone mem JSON: %v", err)
	}
	if !offRes.Signed || offRes.Denial != "nsec" || offRes.Keys != 1 || offRes.DNSSECBytes <= 0 || offRes.TotalBytes != offRes.UnsignedBytes+offRes.DNSSECBytes {
		t.Fatalf("offline DNSSEC zone mem unexpected: %+v", offRes)
	}

	// 2. Online mode (server running with udns.sock): succeeds via POST /zone/mem without ErrInUse!
	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":       shortDir,
		"UDNS_LOG_SERVICE":    "stdout",
		"UDNS_DNS_RATE_LIMIT": "0",
	})
	e.dnsAddress = "127.0.0.1:0"
	_, done := startServe(t, e)
	defer stopServe(t, e, done)

	out.Reset()
	errOut.Reset()
	code = run([]string{"zone", "mem", "--config", cfgFile, "--json", testZone}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("online zone mem exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var onRes zoneMemResult
	if err := json.Unmarshal(out.Bytes(), &onRes); err != nil {
		t.Fatalf("decode online zone mem JSON: %v", err)
	}
	if !onRes.Signed || onRes.Denial != "nsec" || onRes.Keys != 1 || onRes.DNSSECBytes <= 0 || onRes.Zone != testZone {
		t.Fatalf("online zone mem unexpected: %+v", onRes)
	}
}

func TestWave2ASDNotifyWaitingAndFirstCopyDone(t *testing.T) {
	makeSock := func(t *testing.T) (string, *net.UnixConn) {
		t.Helper()
		dir, err := os.MkdirTemp("", "sdnw")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		sock := filepath.Join(dir, "notify.sock")
		conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return sock, conn
	}
	readNotify := func(t *testing.T, conn *net.UnixConn) string {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read sd_notify: %v", err)
		}
		return string(buf[:n])
	}

	t.Run("defers READY=1 until firstCopyDone", func(t *testing.T) {
		sock, conn := makeSock(t)
		s := &server{notifySocket: sock}
		s.health.SetWaiting(true)
		s.health.SetReady(true)

		// Startup finishes while Waiting=true -> emits STATUS, NOT READY=1.
		s.notifyReady()
		if got := readNotify(t, conn); got != "STATUS=Waiting for initial group copy" {
			t.Fatalf("waiting notify = %q, want STATUS=Waiting for initial group copy", got)
		}

		// Initial copy completes -> emits READY=1 once.
		s.firstCopyDone()
		if got := readNotify(t, conn); got != "READY=1" {
			t.Fatalf("firstCopyDone notify = %q, want READY=1", got)
		}

		// Subsequent notifyReady does not re-emit READY=1.
		s.notifyReady()
		s.notifyStopping()
		if got := readNotify(t, conn); got != "STOPPING=1" {
			t.Fatalf("stopping notify = %q, want STOPPING=1", got)
		}
	})

	t.Run("stopping suppresses late READY=1 from firstCopyDone", func(t *testing.T) {
		sock, conn := makeSock(t)
		s := &server{notifySocket: sock}
		s.health.SetWaiting(true)
		s.health.SetReady(true)

		s.notifyReady()
		if got := readNotify(t, conn); got != "STATUS=Waiting for initial group copy" {
			t.Fatalf("waiting notify = %q", got)
		}

		// Shutdown arrives before firstCopyDone -> STOPPING=1; late firstCopyDone must NOT emit READY=1.
		s.notifyStopping()
		if got := readNotify(t, conn); got != "STOPPING=1" {
			t.Fatalf("stopping notify = %q, want STOPPING=1", got)
		}
		s.firstCopyDone()
		_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		buf := make([]byte, 64)
		if n, err := conn.Read(buf); err == nil {
			t.Fatalf("unexpected notification after STOPPING=1: %q", string(buf[:n]))
		}
	})
}

func TestWave2AZoneExportOnlineLargeStream(t *testing.T) {
	shortDir, err := os.MkdirTemp("", "udns-exp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
	seedZone(t, shortDir)

	// Populate > 4.5 MiB of TXT records (exceeding maxLocalReply = 4 MiB).
	st, err := store.Open(t.Context(), shortDir)
	if err != nil {
		t.Fatal(err)
	}
	zname, err := dns.ParseName(testZone + ".")
	if err != nil {
		t.Fatal(err)
	}
	// Each TXT RRset has 40 records of ~500 bytes (~20 KiB); 240 RRsets = ~4.8 MiB exported BIND text.
	chunk := strings.Repeat("a", 240)
	txtRec := `"` + chunk + `" "` + chunk + `"`
	recs := make([]string, 40)
	for i := range recs {
		recs[i] = fmt.Sprintf(`"r%02d-%s" "%s"`, i, chunk[:230], chunk)
	}
	_ = txtRec
	const totalSets = 240
	for start := 0; start < totalSets; start += 20 {
		end := min(start+20, totalSets)
		items := make([]store.EditItem, 0, end-start)
		for i := start; i < end; i++ {
			owner, err := dns.ParseName(fmt.Sprintf("big-%03d.%s.", i, testZone))
			if err != nil {
				t.Fatal(err)
			}
			rr, err := dns.ParseRRset(owner, dns.TypeTXT, 300, recs, zname)
			if err != nil {
				t.Fatal(err)
			}
			items = append(items, store.EditItem{
				Key:   store.RRsetKey(zname, owner, dns.TypeTXT),
				Value: store.Value{RRset: &rr},
			})
		}
		if _, err := st.Commit(t.Context(), store.Edit{Author: "test", Source: store.SourceCLI, Items: items}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":       shortDir,
		"UDNS_LOG_SERVICE":    "stdout",
		"UDNS_DNS_RATE_LIMIT": "0",
	})
	e.dnsAddress = "127.0.0.1:0"
	_, done := startServe(t, e)
	defer stopServe(t, e, done)

	cfgFile := filepath.Join(t.TempDir(), "udns.yaml")
	if err := os.WriteFile(cfgFile, []byte("data_dir: "+shortDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Streaming stdout export exceeds maxLocalReply (4 MiB) without truncation.
	var out, errOut bytes.Buffer
	code := run([]string{"zone", "export", "--config", cfgFile, testZone}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("large online export exit=%d stderr=%q", code, errOut.String())
	}
	if out.Len() <= maxLocalReply {
		t.Fatalf("expected exported size > %d bytes, got %d", maxLocalReply, out.Len())
	}
	if !strings.Contains(out.String(), "big-000."+testZone+".") || !strings.Contains(out.String(), "big-239."+testZone+".") {
		t.Fatalf("large online export missing expected boundary RRsets (size=%d)", out.Len())
	}

	// 2. Streaming --output file export exceeds 4 MiB without truncation.
	outFile := filepath.Join(t.TempDir(), "large.zone")
	out.Reset()
	errOut.Reset()
	code = run([]string{"zone", "export", "--config", cfgFile, "--output", outFile, testZone}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("large online export --output exit=%d stderr=%q", code, errOut.String())
	}
	saved, err := os.ReadFile(outFile)
	if err != nil || len(saved) <= maxLocalReply || !strings.Contains(string(saved), "big-239."+testZone+".") {
		t.Fatalf("large --output file err=%v len=%d", err, len(saved))
	}

	// 3. --json export also reads full > 4 MiB response without maxLocalReply truncation.
	out.Reset()
	errOut.Reset()
	code = run([]string{"zone", "export", "--config", cfgFile, "--json", testZone}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("large online export --json exit=%d stderr=%q", code, errOut.String())
	}
	var jres zoneExportResult
	if err := json.Unmarshal(out.Bytes(), &jres); err != nil {
		t.Fatalf("decode large export JSON: %v", err)
	}
	if len(jres.Content) <= maxLocalReply || !strings.Contains(jres.Content, "big-239."+testZone+".") {
		t.Fatalf("large JSON content len=%d", len(jres.Content))
	}
}

func TestWave2ATSIGKeyLookupRefreshRules(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	seedZone(t, dir)
	st, err := store.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	am := auth.New(st, auth.Options{})
	defer am.Close()

	zname, _ := dns.ParseName(testZone + ".")
	if _, err := am.CreateFirstAdministrator(ctx, "admin", config.NewSecret("very long test password")); err != nil {
		t.Fatal(err)
	}

	putKey := func(id string, data api.TSIGKeyData) {
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{
				Key:     store.Key{Kind: store.KindTSIGKey, Zone: zname, Account: "admin", ID: id},
				Value:   store.Value{Data: raw},
				Private: store.Private(bytes.Repeat([]byte{0x42}, 32)),
			}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Valid granular rules key.
	putKey("0001", api.TSIGKeyData{
		Name:      "ddns",
		Algorithm: "hmac-sha256",
		Rules: []api.TSIGRuleData{
			{Pattern: "HOME.EXAMPLE.COM.", Types: []string{"A", "AAAA", "A"}},
			{Pattern: "*.dyn.example.com", Types: []string{"A"}},
		},
	})
	// Invalid keys that MUST fail closed (not loaded in LookupTSIGKey, still in knownNames).
	putKey("0002", api.TSIGKeyData{
		Name:      "bad-acme-rules",
		Algorithm: "hmac-sha256",
		ACMEOnly:  true,
		Rules:     []api.TSIGRuleData{{Pattern: "home.example.com", Types: []string{"TXT"}}},
	})
	putKey("0003", api.TSIGKeyData{
		Name:      "bad-empty-types",
		Algorithm: "hmac-sha256",
		Rules:     []api.TSIGRuleData{{Pattern: "home.example.com", Types: nil}},
	})
	putKey("0004", api.TSIGKeyData{
		Name:      "bad-outside",
		Algorithm: "hmac-sha256",
		Rules:     []api.TSIGRuleData{{Pattern: "home.other.example", Types: []string{"A"}}},
	})
	putKey("0005", api.TSIGKeyData{
		Name:      "bad-meta",
		Algorithm: "hmac-sha256",
		Rules:     []api.TSIGRuleData{{Pattern: "home.example.com", Types: []string{"ANY"}}},
	})

	lookup := newTSIGKeyLookup(st, am, nil, time.Now, nil)
	if err := lookup.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	validName, _ := dns.ParseName("ddns.example.com.")
	got, ok := lookup.LookupTSIGKey(validName)
	if !ok {
		t.Fatal("valid granular TSIG key not found")
	}
	if len(got.Rules) != 2 || got.Rules[0].Pattern != "home.example.com" || len(got.Rules[0].Types) != 2 || got.Rules[1].Pattern != "*.dyn.example.com" {
		t.Fatalf("unexpected parsed TSIGKey.Rules: %+v", got.Rules)
	}

	for _, bad := range []string{"bad-acme-rules.example.com.", "bad-empty-types.example.com.", "bad-outside.example.com.", "bad-meta.example.com."} {
		n, _ := dns.ParseName(bad)
		if _, ok := lookup.LookupTSIGKey(n); ok {
			t.Errorf("invalid TSIG key %s unexpectedly loaded (must fail closed)", bad)
		}
		if known, _ := lookup.HasLocalTSIGKey(n); !known {
			t.Errorf("invalid TSIG key %s missing from knownNames", bad)
		}
	}

	// C2-L2 (D-0034 / D-0067): unknown JSON fields (top-level and nested inside rules) MUST
	// fail closed (not active in LookupTSIGKey) while STILL recording the name in knownNames
	// so UpdateForwarding passthrough stays blocked.
	for _, rawCase := range []struct {
		id   string
		name string
		raw  string
	}{
		{
			id:   "0006",
			name: "future-top.example.com.",
			raw:  `{"name":"future-top","algorithm":"hmac-sha256","acme_only":false,"future_restriction":true}`,
		},
		{
			id:   "0007",
			name: "future-rule.example.com.",
			raw:  `{"name":"future-rule","algorithm":"hmac-sha256","rules":[{"pattern":"home.example.com","types":["A"],"future_rule_opt":1}]}`,
		},
	} {
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{
				Key:     store.Key{Kind: store.KindTSIGKey, Zone: zname, Account: "admin", ID: rawCase.id},
				Value:   store.Value{Data: []byte(rawCase.raw)},
				Private: store.Private(bytes.Repeat([]byte{0x55}, 32)),
			}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := lookup.Refresh(ctx); err != nil {
		t.Fatalf("Refresh after unknown-field keys: %v", err)
	}
	// Existing valid key still loaded.
	if _, ok := lookup.LookupTSIGKey(validName); !ok {
		t.Fatal("valid key disappeared after Refresh")
	}
	for _, fn := range []string{"future-top.example.com.", "future-rule.example.com."} {
		n, _ := dns.ParseName(fn)
		if _, ok := lookup.LookupTSIGKey(n); ok {
			t.Errorf("TSIG key %s with unknown JSON field unexpectedly loaded (must fail closed per D-0034)", fn)
		}
		if known, _ := lookup.HasLocalTSIGKey(n); !known {
			t.Errorf("TSIG key %s with unknown JSON field missing from knownNames (breaks D-0067 UpdateForwarding block)", fn)
		}
	}
}

func TestWave2AZoneActionTimeoutFlag(t *testing.T) {
	// Helper clamp verification.
	if zoneActionTimeout(0) != localTime || zoneActionTimeout(-5) != localTime {
		t.Fatalf("non-positive timeout should default to localTime")
	}
	if zoneActionTimeout(int64((20*time.Minute)/time.Millisecond)) != maxZoneActionTimeout {
		t.Fatalf("excessive timeout should clamp to maxZoneActionTimeout")
	}
	if zoneActionTimeout(2500) != 2500*time.Millisecond {
		t.Fatalf("normal timeout = %v, want 2.5s", zoneActionTimeout(2500))
	}

	// CLI flag validation rejects <= 0 and > maxZoneActionTimeout.
	for _, sub := range []string{"resync", "notify"} {
		for _, bad := range []string{"0s", "-1s", "20m"} {
			var out, errOut bytes.Buffer
			if code := run([]string{"zone", sub, "--timeout", bad, "example.com"}, &out, &errOut); code != exitUsage {
				t.Errorf("zone %s --timeout %s exit=%d, want %d", sub, bad, code, exitUsage)
			}
		}
	}

	// Live server accepts --timeout over udns.sock for zone notify.
	shortDir, err := os.MkdirTemp("", "udns-to-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
	seedZone(t, shortDir)

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":       shortDir,
		"UDNS_LOG_SERVICE":    "stdout",
		"UDNS_DNS_RATE_LIMIT": "0",
	})
	e.dnsAddress = "127.0.0.1:0"
	_, done := startServe(t, e)
	defer stopServe(t, e, done)

	cfgFile := filepath.Join(t.TempDir(), "udns.yaml")
	if err := os.WriteFile(cfgFile, []byte("data_dir: "+shortDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := run([]string{"zone", "notify", "--config", cfgFile, "--timeout", "2s", "--json", testZone}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("zone notify --timeout 2s exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var res zoneActionResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode notify result: %v", err)
	}
	if res.Error != "" || res.Zone != testZone {
		t.Fatalf("unexpected notify result: %+v", res)
	}

	// Shutdown cleanly (ensure no leak).
	_ = syscall.SIGTERM
	_ = context.Background()
}

func TestWave2AServeHelpListsAllReloadableKeys(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"serve", "--help"}, &out, &errOut); code != exitOK {
		t.Fatalf("serve --help exit=%d stderr=%q", code, errOut.String())
	}
	helpText := out.String()
	keys := config.ReloadableKeys()
	if len(keys) != 11 {
		t.Fatalf("expected 11 reloadable keys in config, got %d: %v", len(keys), keys)
	}
	for _, k := range keys {
		if !strings.Contains(helpText, k) {
			t.Errorf("serve --help missing SIGHUP-reloadable key %q:\n%s", k, helpText)
		}
	}
}

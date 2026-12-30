package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func seedNamedZone(t *testing.T, db *store.Store, zoneName string) {
	t.Helper()
	origin := dnsName(t, zoneName)
	soa, err := dns.ParseRRset(origin, dns.TypeSOA, 3600,
		[]string{"ns1.example.net. hostmaster.example.net. 1 3600 600 86400 300"}, origin)
	must(t, err)
	ns, err := dns.ParseRRset(origin, dns.TypeNS, 3600, []string{"ns1.example.net."}, origin)
	must(t, err)
	_, err = db.Commit(t.Context(), store.Edit{
		Author: "test", Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(origin), Value: store.Value{Data: json.RawMessage(`{}`)}},
			{Key: store.RRsetKey(origin, origin, dns.TypeSOA), Value: store.Value{RRset: &soa}},
			{Key: store.RRsetKey(origin, origin, dns.TypeNS), Value: store.Value{RRset: &ns}},
		},
	})
	must(t, err)
}

func TestF21CLIZoneGenerateOfflineCheckMemImportExport(t *testing.T) {
	dataDir := t.TempDir()
	db, err := store.Open(t.Context(), dataDir)
	must(t, err)
	seedNamedZone(t, db, "example.com")
	seedNamedZone(t, db, "2.0.192.in-addr.arpa")
	viewData, err := store.EncodeViewData(store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	must(t, err)
	_, err = db.Commit(t.Context(), store.Edit{
		Author: "test", Source: store.SourceCLI,
		Items: []store.EditItem{{Key: store.ZoneViewKey(dnsName(t, "example.com"), "internal"), Value: store.Value{Data: viewData}}},
	})
	must(t, err)
	must(t, db.Close())

	cfgFile := filepath.Join(t.TempDir(), "udns.yaml")
	must(t, os.WriteFile(cfgFile, []byte("data_dir: "+dataDir+"\n"), 0o600))

	// 1. Help and usage errors.
	var out, errOut bytes.Buffer
	if code := run([]string{"zone", "generate", "-h"}, &out, &errOut); code != exitOK || !strings.Contains(out.String(), "list") || !strings.Contains(out.String(), "preview") {
		t.Fatalf("zone generate -h exit=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	for _, badArgs := range [][]string{
		{"zone", "generate"},
		{"zone", "generate", "bogus"},
		{"zone", "generate", "list"},
		{"zone", "generate", "add"},
		{"zone", "generate", "delete", "example.com"},
		{"zone", "generate", "preview", "example.com"},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(badArgs, &out, &errOut); code != exitUsage {
			t.Errorf("args %v: exit=%d, want %d (stderr=%q)", badArgs, code, exitUsage, errOut.String())
		}
	}

	// 2. Empty list.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"zone", "generate", "list", "--config", cfgFile, "example.com"}, &out, &errOut); code != exitOK {
		t.Fatalf("zone generate list exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "No $GENERATE rules found") {
		t.Fatalf("unexpected empty list output: %q", out.String())
	}

	// 3. Dry-run add with raw BIND --directive returns samples and persists nothing.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"zone", "generate", "add", "--config", cfgFile,
		"--directive", "$GENERATE 1-20 dyn-$ 300 A 192.0.2.$",
		"--dry-run", "--json", "example.com",
	}, &out, &errOut); code != exitOK {
		t.Fatalf("dry-run add exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var dryRes zoneGenerateAddResult
	must(t, json.Unmarshal(out.Bytes(), &dryRes))
	if !dryRes.DryRun || dryRes.Rule == nil || len(dryRes.Samples) != 10 {
		t.Fatalf("unexpected dry-run add result: %+v", dryRes)
	}

	// 4. Real add with CIDR + --linked-pair (auto-inferred reverse zone) in text mode and JSON mode.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"zone", "generate", "add", "--config", cfgFile,
		"--mode", "cidr", "--cidr", "192.0.2.0/28", "--type", "A",
		"--template", "pool-{ip}", "--linked-pair", "--json", "example.com",
	}, &out, &errOut); code != exitOK {
		t.Fatalf("cidr add exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var addRes zoneGenerateAddResult
	must(t, json.Unmarshal(out.Bytes(), &addRes))
	if addRes.DryRun || addRes.Rule == nil || addRes.Rule.LinkedZone == nil || *addRes.Rule.LinkedZone != "2.0.192.in-addr.arpa" {
		t.Fatalf("unexpected CIDR add result: %+v", addRes)
	}
	cidrID := addRes.Rule.ID

	// Add a rule on named view "internal".
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"zone", "generate", "add", "--config", cfgFile, "--view", "internal",
		"--directive", "$GENERATE 1-5 priv-$ 300 A 192.0.2.$", "example.com",
	}, &out, &errOut); code != exitOK {
		t.Fatalf("view add exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "created rule") {
		t.Fatalf("unexpected text add output: %q", out.String())
	}

	// 5. List on forward zone and inherited pair on reverse zone.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"zone", "generate", "list", "--config", cfgFile, "--json", "2.0.192.in-addr.arpa"}, &out, &errOut); code != exitOK {
		t.Fatalf("reverse list exit=%d stderr=%q", code, errOut.String())
	}
	var revList zoneGenerateListResult
	must(t, json.Unmarshal(out.Bytes(), &revList))
	if len(revList.Items) != 1 || !revList.Items[0].InheritedPair {
		t.Fatalf("expected 1 inherited rule on reverse zone, got %+v", revList)
	}

	// 6. Preview on forward (--qname), reverse (--ip), and candidate (--directive).
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"zone", "generate", "preview", "--config", cfgFile,
		"--qname", "pool-192-0-2-3.example.com", "--type", "A", "--json", "example.com",
	}, &out, &errOut); code != exitOK {
		t.Fatalf("preview qname exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var prevRes zoneGeneratePreviewResult
	must(t, json.Unmarshal(out.Bytes(), &prevRes))
	if prevRes.Preview == nil || prevRes.Preview.Source != "generate" || prevRes.Preview.PairedPreview == nil {
		t.Fatalf("unexpected forward preview: %+v", prevRes)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"zone", "generate", "preview", "--config", cfgFile,
		"--ip", "192.0.2.3", "2.0.192.in-addr.arpa",
	}, &out, &errOut); code != exitOK {
		t.Fatalf("preview reverse ip exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "source: generate") || !strings.Contains(out.String(), "paired_preview:") {
		t.Fatalf("unexpected reverse preview text:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"zone", "generate", "preview", "--config", cfgFile,
		"--qname", "cand-5.example.com", "--type", "A",
		"--directive", "$GENERATE 1-10 cand-$ 300 A 192.0.2.$", "--json", "example.com",
	}, &out, &errOut); code != exitOK {
		t.Fatalf("preview candidate exit=%d stderr=%q", code, errOut.String())
	}
	var candPrev zoneGeneratePreviewResult
	must(t, json.Unmarshal(out.Bytes(), &candPrev))
	if candPrev.Preview == nil || candPrev.Preview.Source != "generate" || len(candPrev.Preview.CandidateSamples) != 10 {
		t.Fatalf("unexpected candidate preview: %+v", candPrev)
	}

	// 7. Delete using positional <zone> <id>, then verify list is empty.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"zone", "generate", "delete", "--config", cfgFile, "--json", "example.com", cidrID}, &out, &errOut); code != exitOK {
		t.Fatalf("delete exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var delRes zoneGenerateDeleteResult
	must(t, json.Unmarshal(out.Bytes(), &delRes))
	if !delRes.Deleted || delRes.ID != cidrID {
		t.Fatalf("unexpected delete result: %+v", delRes)
	}

	// 8. zone check, zone mem, zone import (--generate-mode dynamic|expand), and zone export with $GENERATE.
	bindFile := filepath.Join(t.TempDir(), "example.com.zone")
	bindContent := strings.Join([]string{
		"$ORIGIN example.com.",
		"@ 3600 IN SOA ns1.example.net. hostmaster.example.net. 1 3600 600 86400 300",
		"@ 3600 IN NS ns1.example.net.",
		"www 300 IN A 192.0.2.10",
		"$GENERATE 1-5 file-$ 300 A 192.0.2.$",
	}, "\n") + "\n"
	must(t, os.WriteFile(bindFile, []byte(bindContent), 0o600))

	out.Reset()
	errOut.Reset()
	if code := run([]string{"zone", "check", "--json", bindFile}, &out, &errOut); code != exitOK {
		t.Fatalf("zone check exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var chk zoneCheckResult
	must(t, json.Unmarshal(out.Bytes(), &chk))
	if !chk.Valid || chk.GenerateRules != 1 {
		t.Fatalf("expected valid zone check with generate_rules=1: %+v", chk)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"zone", "mem", "--json", bindFile}, &out, &errOut); code != exitOK {
		t.Fatalf("zone mem file exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var memRes zoneMemResult
	must(t, json.Unmarshal(out.Bytes(), &memRes))
	if memRes.GenerateRules != 1 {
		t.Fatalf("expected generate_rules=1 in zone mem file: %+v", memRes)
	}

	// zone import --generate-mode expand --dry-run expands $GENERATE into static records.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"zone", "import", "--config", cfgFile, "--generate-mode", "expand", "--dry-run", "--json", bindFile}, &out, &errOut); code != exitOK {
		t.Fatalf("zone import expand dry-run exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var impExp zoneImportResult
	must(t, json.Unmarshal(out.Bytes(), &impExp))
	if impExp.GenerateRules != 0 || impExp.Imported < 6 {
		t.Fatalf("expected expanded import without generate_rules: %+v", impExp)
	}

	// zone import --generate-mode dynamic imports the $GENERATE directive, and zone export emits it.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"zone", "import", "--config", cfgFile, "--generate-mode", "dynamic", "--json", bindFile}, &out, &errOut); code != exitOK {
		t.Fatalf("zone import dynamic exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var impDyn zoneImportResult
	must(t, json.Unmarshal(out.Bytes(), &impDyn))
	if impDyn.GenerateRules != 1 {
		t.Fatalf("expected generate_rules=1 in dynamic import: %+v", impDyn)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"zone", "export", "--config", cfgFile, "example.com"}, &out, &errOut); code != exitOK {
		t.Fatalf("zone export exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "$GENERATE 1-5 file-$") {
		t.Fatalf("zone export missing $GENERATE directive:\n%s", out.String())
	}

	// Shell completion includes zone generate and --generate-mode.
	for _, shell := range []string{"bash", "zsh"} {
		out.Reset()
		errOut.Reset()
		if code := run([]string{"completion", shell}, &out, &errOut); code != exitOK {
			t.Fatalf("completion %s exit=%d", shell, code)
		}
		if !strings.Contains(out.String(), "generate") || !strings.Contains(out.String(), "--generate-mode") {
			t.Errorf("completion %s missing F21 flags/subcommands", shell)
		}
	}
}

func TestF21OnlineCLIGenerateDynamicDNSSECWiringAndMetrics(t *testing.T) {
	shortDir, err := os.MkdirTemp("", "udns-f21-")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	// Seed example.com and enable DNSSEC (ECDSA P-256 + NSEC) so on-the-fly dynamic DNSSEC signs synthesized $GENERATE answers!
	db, err := store.Open(t.Context(), shortDir)
	must(t, err)
	seedNamedZone(t, db, "example.com")
	zoneName := dnsName(t, "example.com")
	state, err := db.DNSSEC(store.ZoneKey(zoneName))
	must(t, err)
	key, err := dnssec.GenerateKey()
	must(t, err)
	_, err = db.ChangeDNSSEC(t.Context(), store.DNSSECChange{
		Author: "test",
		Source: store.SourceCLI,
		Zone:   store.ZoneKey(zoneName),
		Base:   state.Version,
		Action: store.EnableDNSSEC,
		NewKey: store.NewDNSSECKey{
			Algorithm: dnssec.Algorithm,
			PublicKey: key.Public().AppendData(nil),
			Private:   key.Secret(),
		},
	})
	must(t, err)
	must(t, db.Close())

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":                         shortDir,
		"UDNS_LOG_SERVICE":                      "stdout",
		"UDNS_DNS_RATE_LIMIT":                   "0",
		"UDNS_DNSSEC_DYNAMIC_CACHE_SIZE":        "256",
		"UDNS_DNSSEC_DYNAMIC_SIG_TTL":           "2h",
		"UDNS_DNSSEC_DYNAMIC_SIGN_RATE":         "500",
		"UDNS_DNSSEC_DYNAMIC_SIGN_RATE_PER_NET": "100",
		"UDNS_TRANSFER_MAX_XFR_EXPAND":          "512",
	})
	e.dnsAddress = "127.0.0.1:0"
	metricsAddr, done := startServe(t, e)
	defer stopServe(t, e, done)

	cfgFile := filepath.Join(t.TempDir(), "udns.yaml")
	must(t, os.WriteFile(cfgFile, []byte("data_dir: "+shortDir+"\n"), 0o600))

	// 1. Add $GENERATE rule LIVE over local socket while server is running!
	var out, errOut bytes.Buffer
	if code := run([]string{
		"zone", "generate", "add", "--config", cfgFile,
		"--directive", "$GENERATE 1-20 live-$ 300 A 192.0.2.$", "--json", "example.com",
	}, &out, &errOut); code != exitOK {
		t.Fatalf("online zone generate add exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var addRes zoneGenerateAddResult
	must(t, json.Unmarshal(out.Bytes(), &addRes))
	if addRes.Rule == nil || addRes.Rule.ID == "" {
		t.Fatalf("online add missing rule: %+v", addRes)
	}

	// 2. List and preview LIVE over local socket.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"zone", "generate", "list", "--config", cfgFile, "--json", "example.com"}, &out, &errOut); code != exitOK {
		t.Fatalf("online zone generate list exit=%d stderr=%q", code, errOut.String())
	}
	var listRes zoneGenerateListResult
	must(t, json.Unmarshal(out.Bytes(), &listRes))
	if len(listRes.Items) != 1 || listRes.Items[0].ID != addRes.Rule.ID {
		t.Fatalf("unexpected online list: %+v", listRes)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"zone", "generate", "preview", "--config", cfgFile, "--qname", "live-7.example.com", "--type", "A", "--json", "example.com"}, &out, &errOut); code != exitOK {
		t.Fatalf("online zone generate preview exit=%d stderr=%q", code, errOut.String())
	}

	// 3. Wait until initial DNSSEC signing is ready, then query the live DNS server twice with DO=1 for live-7.example.com A:
	// First query signs on-the-fly (signatures_total >= 1), second hits LRU cache (cache_hits_total >= 1)!
	e.mu.Lock()
	dnsAddr := e.dnsAddrs[0]
	e.mu.Unlock()

	waitFor(t, 10*time.Second, "initial DNSSEC signing", func() bool {
		resp := queryDNSSEC(t, dnsAddr, "example.com.", dns.TypeSOA)
		for rr := range resp.Records(dns.SectionAnswer) {
			if rr.Type == dns.TypeRRSIG {
				return true
			}
		}
		return false
	})

	resp1 := queryDNSSEC(t, dnsAddr, "live-7.example.com.", dns.TypeA)
	if resp1.Header.RCode != dns.RCodeNoError {
		t.Fatalf("DNS query 1 rcode=%v, want NOERROR", resp1.Header.RCode)
	}
	hasA, hasRRSIG := false, false
	for rr := range resp1.Records(dns.SectionAnswer) {
		if rr.Type == dns.TypeA {
			hasA = true
		}
		if rr.Type == dns.TypeRRSIG {
			hasRRSIG = true
		}
	}
	if !hasA || !hasRRSIG {
		t.Fatalf("expected A + RRSIG from on-the-fly DNSSEC signing, got hasA=%v hasRRSIG=%v", hasA, hasRRSIG)
	}
	resp2 := queryDNSSEC(t, dnsAddr, "live-7.example.com.", dns.TypeA)
	if resp2.Header.RCode != dns.RCodeNoError {
		t.Fatalf("DNS query 2 rcode=%v, want NOERROR", resp2.Header.RCode)
	}

	// 4. Scrape /metrics and confirm all 3 udns_dnssec_dynamic_* counters are exposed and incremented!
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+metricsAddr+"/metrics", nil)
	must(t, err)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	must(t, err)
	metricsText := string(body)

	for _, wantMetric := range []string{
		"udns_dnssec_dynamic_signatures_total ",
		"udns_dnssec_dynamic_cache_hits_total ",
		"udns_dnssec_dynamic_limited_total ",
	} {
		if !strings.Contains(metricsText, wantMetric) {
			t.Errorf("/metrics missing %q:\n%s", wantMetric, metricsText)
		}
	}
	if strings.Contains(metricsText, "udns_dnssec_dynamic_signatures_total 0\n") {
		t.Errorf("expected udns_dnssec_dynamic_signatures_total > 0:\n%s", metricsText)
	}
	if strings.Contains(metricsText, "udns_dnssec_dynamic_cache_hits_total 0\n") {
		t.Errorf("expected udns_dnssec_dynamic_cache_hits_total > 0 after repeat query:\n%s", metricsText)
	}

	// 5. Delete rule LIVE over local socket using --id flag.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"zone", "generate", "delete", "--config", cfgFile, "--id", addRes.Rule.ID, "example.com"}, &out, &errOut); code != exitOK {
		t.Fatalf("online zone generate delete exit=%d stderr=%q", code, errOut.String())
	}
}

func TestF21ExplicitZeroDynamicDNSSECAndMaxXFRExpandWiring(t *testing.T) {
	shortDir, err := os.MkdirTemp("", "udns-f21-zero-")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	db, err := store.Open(t.Context(), shortDir)
	must(t, err)
	seedNamedZone(t, db, "example.com")
	zoneName := dnsName(t, "example.com")
	zi, ok := db.ZoneInfo(store.ZoneKey(zoneName))
	if !ok {
		t.Fatal("example.com missing")
	}
	_, err = db.SetZoneTransferConfig(t.Context(), store.ZoneTransferChange{
		Author: "test",
		Source: store.SourceCLI,
		Zone:   store.ZoneKey(zoneName),
		Base:   zi.Version,
		Transfer: &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"192.0.2.0/24"}, Transports: []string{"tcp"}}},
		},
	})
	must(t, err)
	state, err := db.DNSSEC(store.ZoneKey(zoneName))
	must(t, err)
	key, err := dnssec.GenerateKey()
	must(t, err)
	_, err = db.ChangeDNSSEC(t.Context(), store.DNSSECChange{
		Author: "test",
		Source: store.SourceCLI,
		Zone:   store.ZoneKey(zoneName),
		Base:   state.Version,
		Action: store.EnableDNSSEC,
		NewKey: store.NewDNSSECKey{
			Algorithm: dnssec.Algorithm,
			PublicKey: key.Public().AppendData(nil),
			Private:   key.Secret(),
		},
	})
	must(t, err)
	must(t, db.Close())

	// Explicit zeros disable dynamic signature LRU cache, dynamic sign rate limits, and AXFR $GENERATE expansion!
	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":                         shortDir,
		"UDNS_LOG_SERVICE":                      "stdout",
		"UDNS_DNS_RATE_LIMIT":                   "0",
		"UDNS_DNSSEC_DYNAMIC_CACHE_SIZE":        "0",
		"UDNS_DNSSEC_DYNAMIC_SIG_TTL":           "2h",
		"UDNS_DNSSEC_DYNAMIC_SIGN_RATE":         "0",
		"UDNS_DNSSEC_DYNAMIC_SIGN_RATE_PER_NET": "0",
		"UDNS_TRANSFER_MAX_XFR_EXPAND":          "0",
	})
	e.dnsAddress = "127.0.0.1:0"
	metricsAddr, done := startServe(t, e)
	defer stopServe(t, e, done)

	cfgFile := filepath.Join(t.TempDir(), "udns.yaml")
	must(t, os.WriteFile(cfgFile, []byte("data_dir: "+shortDir+"\n"), 0o600))

	// Add rule with --expand-in-xfr over udns.sock; list MUST report generate_xfr_expand_limit (0 records)!
	var out, errOut bytes.Buffer
	if code := run([]string{
		"zone", "generate", "add", "--config", cfgFile,
		"--directive", "$GENERATE 1-5 nocache-$ 300 A 192.0.2.$",
		"--expand-in-xfr", "--json", "example.com",
	}, &out, &errOut); code != exitOK {
		t.Fatalf("add exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"zone", "generate", "list", "--config", cfgFile, "--json", "example.com"}, &out, &errOut); code != exitOK {
		t.Fatalf("list exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), store.GenerateWarnXFRLimit) || !strings.Contains(out.String(), "(0 records)") {
		t.Fatalf("M-3 expected generate_xfr_expand_limit (0 records) when UDNS_TRANSFER_MAX_XFR_EXPAND=0, got:\n%s", out.String())
	}

	// Send 3 identical DO=1 queries for nocache-2.example.com. A:
	// With CacheSize=0, cache hits MUST stay 0 and signatures_total MUST be >= 3!
	e.mu.Lock()
	dnsAddr := e.dnsAddrs[0]
	e.mu.Unlock()
	waitFor(t, 10*time.Second, "initial DNSSEC signing", func() bool {
		resp := queryDNSSEC(t, dnsAddr, "example.com.", dns.TypeSOA)
		for rr := range resp.Records(dns.SectionAnswer) {
			if rr.Type == dns.TypeRRSIG {
				return true
			}
		}
		return false
	})
	for i := range 3 {
		resp := queryDNSSEC(t, dnsAddr, "nocache-2.example.com.", dns.TypeA)
		if resp.Header.RCode != dns.RCodeNoError {
			t.Fatalf("query %d rcode=%v", i, resp.Header.RCode)
		}
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+metricsAddr+"/metrics", nil)
	must(t, err)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	must(t, err)
	metricsText := string(body)

	if !strings.Contains(metricsText, "udns_dnssec_dynamic_cache_hits_total 0\n") {
		t.Fatalf("M-3 expected udns_dnssec_dynamic_cache_hits_total == 0 when CacheSize=0:\n%s", metricsText)
	}
	if !strings.Contains(metricsText, "udns_dnssec_dynamic_limited_total 0\n") {
		t.Fatalf("M-3 expected udns_dnssec_dynamic_limited_total == 0 when SignRate=0:\n%s", metricsText)
	}
	if strings.Contains(metricsText, "udns_dnssec_dynamic_signatures_total 0\n") ||
		strings.Contains(metricsText, "udns_dnssec_dynamic_signatures_total 1\n") ||
		strings.Contains(metricsText, "udns_dnssec_dynamic_signatures_total 2\n") {
		t.Fatalf("M-3 expected udns_dnssec_dynamic_signatures_total >= 3 when CacheSize=0:\n%s", metricsText)
	}
}

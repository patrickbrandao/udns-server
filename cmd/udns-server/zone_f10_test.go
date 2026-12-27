package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestAudit021CLIZoneImportExportOfflineAndOnline(t *testing.T) {
	t.Run("offline import and export preserve disabled and comment", func(t *testing.T) {
		dataDir := t.TempDir()
		seedZone(t, dataDir)
		cfgFile := filepath.Join(t.TempDir(), "udns.yaml")
		if err := os.WriteFile(cfgFile, []byte("data_dir: "+dataDir+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		zoneFile := filepath.Join(t.TempDir(), "import.zone")
		bind := strings.Join([]string{
			"$ORIGIN " + testZone + ".",
			"active 300 IN A 192.0.2.50 ; comment: live service",
			"paused 300 IN A 192.0.2.51 ; disabled comment: standby node",
		}, "\n") + "\n"
		if err := os.WriteFile(zoneFile, []byte(bind), 0o600); err != nil {
			t.Fatal(err)
		}

		// 1. Dry-run import validates without writing.
		var out, errOut bytes.Buffer
		code := run([]string{"zone", "import", "--config", cfgFile, "--dry-run", "--json", zoneFile}, &out, &errOut)
		if code != exitOK {
			t.Fatalf("dry-run exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
		}
		var dryRes zoneImportResult
		if err := json.Unmarshal(out.Bytes(), &dryRes); err != nil {
			t.Fatalf("decode dry-run JSON: %v", err)
		}
		if !dryRes.DryRun || dryRes.Imported != 2 || dryRes.Format != "bind" {
			t.Fatalf("unexpected dry-run result: %+v", dryRes)
		}

		// 2. Real offline import persists both records + metadata.
		out.Reset()
		errOut.Reset()
		code = run([]string{"zone", "import", "--config", cfgFile, zoneFile}, &out, &errOut)
		if code != exitOK {
			t.Fatalf("offline import exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
		}
		if !strings.Contains(out.String(), "imported 2 RRset(s)") {
			t.Fatalf("unexpected import output: %q", out.String())
		}

		// 3. Offline export to stdout round-trips ; disabled comment: ... and ; comment: ...
		out.Reset()
		errOut.Reset()
		code = run([]string{"zone", "export", "--config", cfgFile, testZone}, &out, &errOut)
		if code != exitOK {
			t.Fatalf("offline export exit=%d stderr=%q", code, errOut.String())
		}
		exported := out.String()
		if !strings.Contains(exported, "$ORIGIN "+testZone+".") ||
			!strings.Contains(exported, "; comment: live service") ||
			!strings.Contains(exported, "; disabled comment: standby node") {
			t.Fatalf("exported zone missing metadata:\n%s", exported)
		}

		// 4. Offline export to --output file and --json.
		outFile := filepath.Join(t.TempDir(), "exported.zone")
		out.Reset()
		errOut.Reset()
		code = run([]string{"zone", "export", "--config", cfgFile, "--output", outFile, "--json", testZone}, &out, &errOut)
		if code != exitOK {
			t.Fatalf("export --output exit=%d stderr=%q", code, errOut.String())
		}
		saved, err := os.ReadFile(outFile)
		if err != nil || !strings.Contains(string(saved), "192.0.2.50") {
			t.Fatalf("export --output file read err=%v content=%q", err, string(saved))
		}

		// 5. Overwrite import removes old non-apex records absent from new file.
		overwriteFile := filepath.Join(t.TempDir(), "overwrite.zone")
		if err := os.WriteFile(overwriteFile, []byte("$ORIGIN "+testZone+".\nonly 300 IN A 192.0.2.77\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errOut.Reset()
		code = run([]string{"zone", "import", "--config", cfgFile, "--overwrite", overwriteFile}, &out, &errOut)
		if code != exitOK {
			t.Fatalf("overwrite import exit=%d stderr=%q", code, errOut.String())
		}
		out.Reset()
		errOut.Reset()
		code = run([]string{"zone", "export", "--config", cfgFile, testZone}, &out, &errOut)
		if code != exitOK {
			t.Fatalf("export after overwrite exit=%d stderr=%q", code, errOut.String())
		}
		if strings.Contains(out.String(), "192.0.2.50") || !strings.Contains(out.String(), "192.0.2.77") {
			t.Fatalf("overwrite did not replace records:\n%s", out.String())
		}

		// 6. Unknown zone returns exitFailure.
		out.Reset()
		errOut.Reset()
		code = run([]string{"zone", "export", "--config", cfgFile, "missing.example"}, &out, &errOut)
		if code != exitFailure {
			t.Fatalf("export missing zone exit=%d, want %d", code, exitFailure)
		}
	})

	t.Run("online", func(t *testing.T) {
		shortDir, err := os.MkdirTemp("", "udns-f10-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
		e := newTestEnv(t, map[string]string{
			"UDNS_DATA_DIR":       shortDir,
			"UDNS_LOG_SERVICE":    "stdout",
			"UDNS_DNS_RATE_LIMIT": "0",
		})
		e.dnsAddress = "127.0.0.1:0"
		dataDir := shortDir
		seedZone(t, dataDir)
		_, done := startServe(t, e)
		defer stopServe(t, e, done)

		cfgFile := filepath.Join(t.TempDir(), "udns.yaml")
		if err := os.WriteFile(cfgFile, []byte("data_dir: "+dataDir+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		zoneFile := filepath.Join(t.TempDir(), "online.zone")
		bind := strings.Join([]string{
			"$ORIGIN " + testZone + ".",
			"live 300 IN A 192.0.2.60",
			"muted 300 IN A 192.0.2.61 ; disabled comment: offline host",
		}, "\n") + "\n"
		if err := os.WriteFile(zoneFile, []byte(bind), 0o600); err != nil {
			t.Fatal(err)
		}

		// Online import via udns.sock while server is running.
		var out, errOut bytes.Buffer
		code := run([]string{"zone", "import", "--config", cfgFile, zoneFile}, &out, &errOut)
		if code != exitOK {
			t.Fatalf("online zone import exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
		}

		// Live DNS answers live.example.com and returns NXDOMAIN for disabled muted.example.com!
		dnsAddr := e.dnsAddrs[0]
		if got := ask(t, "udp", dnsAddr, "live."+testZone); got != "NOERROR 192.0.2.60" {
			t.Fatalf("live DNS query got %q, want NOERROR 192.0.2.60", got)
		}
		if got := ask(t, "udp", dnsAddr, "muted."+testZone); got != "NXDOMAIN" {
			t.Fatalf("disabled DNS query got %q, want NXDOMAIN", got)
		}

		// Online export via udns.sock includes both live and muted with ; disabled comment:.
		out.Reset()
		errOut.Reset()
		code = run([]string{"zone", "export", "--config", cfgFile, testZone}, &out, &errOut)
		if code != exitOK {
			t.Fatalf("online zone export exit=%d stderr=%q", code, errOut.String())
		}
		if !strings.Contains(out.String(), "192.0.2.60") || !strings.Contains(out.String(), "; disabled comment: offline host") {
			t.Fatalf("online export missing expected lines:\n%s", out.String())
		}
	})

	t.Run("completion lists zone import and zone export", func(t *testing.T) {
		for _, shell := range []string{"bash", "zsh"} {
			var out, errOut bytes.Buffer
			if code := run([]string{"completion", shell}, &out, &errOut); code != exitOK {
				t.Fatalf("completion %s exit=%d stderr=%q", shell, code, errOut.String())
			}
			if !strings.Contains(out.String(), "import") || !strings.Contains(out.String(), "export") {
				t.Errorf("completion %s missing import/export", shell)
			}
		}
	})
}

func TestAudit021ServeExpiryTickerPurgesExpiredRRsets(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout", "UDNS_DNS_RATE_LIMIT": "0"})
	e.dnsAddress = "127.0.0.1:0"
	e.sys.expiryCheckInterval = 25 * time.Millisecond
	seedZone(t, e.vars["UDNS_DATA_DIR"])
	dbPtr := keepStore(e)
	_, done := startServe(t, e)
	defer stopServe(t, e, done)

	z, err := dns.ParseName(testZone + ".")
	if err != nil {
		t.Fatal(err)
	}
	tempName, err := dns.ParseName("ephemeral." + testZone + ".")
	if err != nil {
		t.Fatal(err)
	}
	rr, err := dns.ParseRRset(tempName, dns.TypeA, 60, []string{"192.0.2.222"}, z)
	if err != nil {
		t.Fatal(err)
	}
	// Commit an RRset that expired 1 second ago via CommitRRsets.
	expiredAt := time.Now().UTC().Add(-time.Second)
	if _, err := (*dbPtr).CommitRRsets(context.Background(), "admin", store.SourceAPI, false, []store.RRsetEdit{
		{
			EditItem: store.EditItem{Key: store.RRsetKey(z, tempName, dns.TypeA), Value: store.Value{RRset: &rr}},
			Meta:     &store.RRsetMetaPatch{SetExpiresAt: true, ExpiresAt: &expiredAt},
		},
	}, nil, nil); err != nil {
		t.Fatalf("CommitRRsets expired: %v", err)
	}

	// Wait for the background expiry ticker in serve.wait to purge it from DNS!
	dnsAddr := e.dnsAddrs[0]
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ask(t, "udp", dnsAddr, "ephemeral."+testZone) == "NXDOMAIN" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expired RRset ephemeral.%s was not purged by serve expiry ticker (still %q)",
		testZone, ask(t, "udp", dnsAddr, "ephemeral."+testZone))
}

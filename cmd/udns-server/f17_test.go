package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestF17CLIZoneCheck(t *testing.T) {
	dir := t.TempDir()
	validFile := filepath.Join(dir, "example.org.zone")
	validContent := `$ORIGIN example.org.
$TTL 300
@   IN SOA ns1.example.org. hostmaster.example.org. 2026122501 3600 600 86400 300
@   IN NS  ns1.example.org.
ns1 IN A   192.0.2.10
www IN A   192.0.2.20
www IN AAAA 2001:db8::20
`
	if err := os.WriteFile(validFile, []byte(validContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Valid text mode (inferred from $ORIGIN).
	var out, errOut bytes.Buffer
	code := run([]string{"zone", "check", validFile}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("zone check valid exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "example.org") || !strings.Contains(out.String(), "ok") {
		t.Errorf("unexpected stdout: %q", out.String())
	}

	// 2. Valid JSON mode.
	out.Reset()
	errOut.Reset()
	code = run([]string{"zone", "check", "--json", validFile}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("zone check --json exit=%d stderr=%q", code, errOut.String())
	}
	var res zoneCheckResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal zone check JSON: %v (%q)", err, out.String())
	}
	if !res.Valid || res.Zone != "example.org" || res.Format != "bind" || res.Records != 5 {
		t.Fatalf("unexpected zoneCheckResult: %+v", res)
	}

	// 3. Invalid zone (missing SOA) -> exitFailure.
	badFile := filepath.Join(dir, "broken.org.zone")
	badContent := `$ORIGIN broken.org.
www 300 IN A 192.0.2.99
`
	if err := os.WriteFile(badFile, []byte(badContent), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code = run([]string{"zone", "check", "--json", badFile}, &out, &errOut)
	if code != exitFailure {
		t.Fatalf("zone check invalid exit=%d, want %d (stdout=%q)", code, exitFailure, out.String())
	}
	var badRes zoneCheckResult
	if err := json.Unmarshal(out.Bytes(), &badRes); err != nil {
		t.Fatalf("unmarshal bad JSON: %v", err)
	}
	if badRes.Valid || len(badRes.Errors) == 0 {
		t.Fatalf("expected invalid result with errors, got %+v", badRes)
	}

	// 4. Missing file -> exitFailure; missing arg -> exitUsage.
	out.Reset()
	errOut.Reset()
	if c := run([]string{"zone", "check", filepath.Join(dir, "nope.zone")}, &out, &errOut); c != exitFailure {
		t.Fatalf("missing file exit=%d, want %d", c, exitFailure)
	}
	if c := run([]string{"zone", "check"}, &out, &errOut); c != exitUsage {
		t.Fatalf("missing arg exit=%d, want %d", c, exitUsage)
	}
}

func TestF17CLIZoneMemFileAndStore(t *testing.T) {
	dir := t.TempDir()
	zoneFile := filepath.Join(dir, "memtest.example.zone")
	content := `$TTL 300
@   IN SOA ns1.memtest.example. hostmaster.memtest.example. 1 3600 600 86400 300
@   IN NS  ns1.memtest.example.
ns1 IN A   192.0.2.1
www IN A   192.0.2.2
api IN AAAA 2001:db8::2
`
	if err := os.WriteFile(zoneFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Offline file mode (JSON + text).
	var out, errOut bytes.Buffer
	code := run([]string{"zone", "mem", "--denial", "nsec3", "--keys", "1", "--json", zoneFile}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("zone mem file exit=%d stderr=%q", code, errOut.String())
	}
	var fm zoneMemResult
	if err := json.Unmarshal(out.Bytes(), &fm); err != nil {
		t.Fatalf("unmarshal zone mem file JSON: %v", err)
	}
	if fm.Source != "file" || fm.Zone != "memtest.example" || fm.UnsignedBytes <= 0 || fm.DNSSECBytes <= 0 || fm.TotalBytes != fm.UnsignedBytes+fm.DNSSECBytes {
		t.Fatalf("unexpected file zoneMemResult: %+v", fm)
	}

	out.Reset()
	errOut.Reset()
	code = run([]string{"zone", "mem", "--denial", "nsec", zoneFile}, &out, &errOut)
	if code != exitOK || !strings.Contains(out.String(), "memtest.example") || !strings.Contains(out.String(), "total:") {
		t.Fatalf("zone mem text exit=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}

	// 2. Store mode: create a real zone in a local store and inspect via `zone mem --config`.
	dataDir := filepath.Join(dir, "data")
	st, err := store.Open(context.Background(), dataDir)
	if err != nil {
		t.Fatal(err)
	}
	zname, err := dns.ParseName("stored.example.")
	if err != nil {
		t.Fatal(err)
	}
	soaData, err := dns.ParseData(dns.TypeSOA, "ns1.stored.example. hostmaster.stored.example. 1 3600 600 86400 300", zname)
	if err != nil {
		t.Fatal(err)
	}
	nsData, err := dns.ParseData(dns.TypeNS, "ns1.stored.example.", zname)
	if err != nil {
		t.Fatal(err)
	}
	soaSet, err := dns.NewRRset(zname, dns.TypeSOA, 300, [][]byte{soaData})
	if err != nil {
		t.Fatal(err)
	}
	nsSet, err := dns.NewRRset(zname, dns.TypeNS, 300, [][]byte{nsData})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(context.Background(), store.Edit{
		Source: store.SourceCLI,
		Author: "test",
		Items: []store.EditItem{
			{Key: store.ZoneKey(zname), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{})}},
			{Key: store.RRsetKey(zname, zname, dns.TypeSOA), Value: store.Value{RRset: &soaSet}},
			{Key: store.RRsetKey(zname, zname, dns.TypeNS), Value: store.Value{RRset: &nsSet}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	cfgFile := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte("data_dir: "+dataDir+"\nsync:\n  new_group: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errOut.Reset()
	code = run([]string{"zone", "mem", "--config", cfgFile, "--json", "stored.example"}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("zone mem store exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var sm zoneMemResult
	if err := json.Unmarshal(out.Bytes(), &sm); err != nil {
		t.Fatalf("unmarshal store zoneMemResult: %v", err)
	}
	if sm.Source != "store" || sm.Zone != "stored.example" || sm.Records != 2 || sm.UnsignedBytes <= 0 {
		t.Fatalf("unexpected store zoneMemResult: %+v", sm)
	}

	// Missing zone in store -> exitFailure; invalid --denial -> exitUsage.
	out.Reset()
	errOut.Reset()
	if c := run([]string{"zone", "mem", "--config", cfgFile, "missing.example"}, &out, &errOut); c != exitFailure {
		t.Fatalf("missing zone exit=%d, want %d", c, exitFailure)
	}
	if c := run([]string{"zone", "mem", "--denial", "bogus", zoneFile}, &out, &errOut); c != exitUsage {
		t.Fatalf("invalid denial exit=%d, want %d", c, exitUsage)
	}
}

func TestF17CLICompletion(t *testing.T) {
	var out, errOut bytes.Buffer
	if c := run([]string{"completion", "bash"}, &out, &errOut); c != exitOK {
		t.Fatalf("completion bash exit=%d stderr=%q", c, errOut.String())
	}
	bash := out.String()
	if !strings.Contains(bash, "complete -F _udns_server udns-server") || !strings.Contains(bash, "zone") {
		t.Fatalf("unexpected bash completion output: %q", bash)
	}
	if strings.Contains(bash, "--for ") || strings.Contains(bash, "--for\"") {
		t.Fatalf("bash completion still references removed --for flag:\n%s", bash)
	}
	for _, want := range []string{
		`healthcheck)`,
		`--config --timeout --json -h --help`,
		`group:secret)`,
		`backup:restore)`,
		`--config --new-group --zone --force --json -h --help`,
		`query-log:on)`,
		`--config --zone --hours --json -h --help`,
		`debug:on)`,
		`--config --hours --json -h --help`,
		`debug:off|admin:reset-password|server:remove)`,
	} {
		if !strings.Contains(bash, want) {
			t.Errorf("bash completion missing %q", want)
		}
	}
	// Ensure debug:on, debug:off, admin:reset-password, server:remove do NOT advertise --zone.
	if idx := strings.Index(bash, "debug:on)"); idx < 0 || strings.Contains(bash[idx:], "--zone") {
		t.Errorf("bash completion unexpectedly mentions --zone in debug/admin/server section:\n%s", bash[max(idx, 0):])
	}
	// Ensure single-word commands (serve, status, healthcheck, version, licenses) are completed outside COMP_CWORD -eq 2.
	eq2End := strings.Index(bash, "    case \"${prev}\" in")
	if eq2End < 0 || strings.Contains(bash[:eq2End], "healthcheck)") || !strings.Contains(bash[eq2End:], "healthcheck)") {
		t.Errorf("bash completion must handle single-word commands (serve/status/healthcheck/version/licenses) for COMP_CWORD >= 3")
	}

	out.Reset()
	errOut.Reset()
	if c := run([]string{"completion", "zsh"}, &out, &errOut); c != exitOK {
		t.Fatalf("completion zsh exit=%d stderr=%q", c, errOut.String())
	}
	zsh := out.String()
	if !strings.Contains(zsh, "#compdef udns-server") || !strings.Contains(zsh, "compdef _udns_server udns-server") {
		t.Fatalf("unexpected zsh completion output: %q", zsh)
	}
	if strings.Contains(zsh, "--for[") || strings.Contains(zsh, "--for'") {
		t.Fatalf("zsh completion still references removed --for flag:\n%s", zsh)
	}
	for _, want := range []string{
		`'--hours[duration in hours (1..72)]:hours:'`,
		`'--new-group[restore all data into a fresh group]'`,
		`'--zone[zone to restore]:zone:'`,
		`'--force[overwrite existing data in data_dir]'`,
		`'--timeout[answer timeout]:duration:'`,
		`secret)`,
	} {
		if !strings.Contains(zsh, want) {
			t.Errorf("zsh completion missing %q", want)
		}
	}

	out.Reset()
	errOut.Reset()
	if c := run([]string{"completion", "fish"}, &out, &errOut); c != exitUsage {
		t.Fatalf("completion fish exit=%d, want %d", c, exitUsage)
	}
}

func TestF17SDNotify(t *testing.T) {
	// 1. Unset NOTIFY_SOCKET is a no-op.
	if err := sdNotify(func(string) (string, bool) { return "", false }, "READY=1"); err != nil {
		t.Fatalf("unset NOTIFY_SOCKET returned error: %v", err)
	}

	// 2. Invalid socket path fails cleanly.
	if err := sdNotify(func(string) (string, bool) { return "relative.sock", true }, "READY=1"); err == nil {
		t.Fatal("expected error for relative NOTIFY_SOCKET")
	}

	// 3. Real unixgram socket receives READY=1 and STOPPING=1.
	dir, err := os.MkdirTemp("", "sdn")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "notify.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	lookup := func(k string) (string, bool) {
		if k == "NOTIFY_SOCKET" {
			return sock, true
		}
		return "", false
	}
	for _, want := range []string{"READY=1", "STOPPING=1"} {
		if err := sdNotify(lookup, want); err != nil {
			t.Fatalf("sdNotify(%q): %v", want, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read unixgram: %v", err)
		}
		if got := string(buf[:n]); got != want {
			t.Fatalf("received %q, want %q", got, want)
		}
	}
}

func TestF17BuildDNSTAPTLSConfig(t *testing.T) {
	// Empty or non-TLS returns nil, nil.
	if tc, err := buildDNSTAPTLSConfig(config.DNSTAP{Network: "tcp", Address: "127.0.0.1:6000"}); err != nil || tc != nil {
		t.Fatalf("non-tls = (%v, %v), want (nil, nil)", tc, err)
	}

	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-dnstap"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	tc, err := buildDNSTAPTLSConfig(config.DNSTAP{
		Network:     "tls",
		Address:     "127.0.0.1:6000",
		TLSCAFile:   certPath,
		TLSCertFile: certPath,
		TLSKeyFile:  keyPath,
	})
	if err != nil || tc == nil || tc.RootCAs == nil || len(tc.Certificates) != 1 {
		t.Fatalf("buildDNSTAPTLSConfig valid = (%+v, %v)", tc, err)
	}
	if _, err := buildDNSTAPTLSConfig(config.DNSTAP{Network: "tls", TLSCAFile: filepath.Join(dir, "missing.pem")}); err == nil {
		t.Fatal("expected error for missing CA file")
	}
	// C4-L4: non-regular files (directories) and oversized (>1 MiB) PEM files must be rejected.
	if _, err := buildDNSTAPTLSConfig(config.DNSTAP{Network: "tls", TLSCAFile: dir}); err == nil {
		t.Fatal("expected error for directory as CA file")
	}
	bigPath := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(bigPath, make([]byte, maxDNSTAPPEMBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildDNSTAPTLSConfig(config.DNSTAP{Network: "tls", TLSCAFile: bigPath}); err == nil {
		t.Fatal("expected error for oversized CA file")
	}
	if _, err := buildDNSTAPTLSConfig(config.DNSTAP{Network: "tls", TLSCertFile: bigPath, TLSKeyFile: keyPath}); err == nil {
		t.Fatal("expected error for oversized cert file")
	}
	if _, err := buildDNSTAPTLSConfig(config.DNSTAP{Network: "tls", TLSCertFile: certPath, TLSKeyFile: bigPath}); err == nil {
		t.Fatal("expected error for oversized key file")
	}
}

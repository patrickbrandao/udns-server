package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

type dsEntry struct {
	Tag        uint16 `json:"key_tag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
}

type bindKeyBundle struct {
	Zone        string    `json:"zone"`
	AlgName     string    `json:"alg_name"`
	AlgNum      uint8     `json:"alg_num"`
	KeyTag      uint16    `json:"key_tag"`
	PrivateText string    `json:"private_text"`
	PublicText  string    `json:"public_text"`
	DS          []dsEntry `json:"ds"`
}

// toolExec runs an external BIND / Unbound binary. Overridden in unit tests.
var toolExec = func(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: fixed BIND/Unbound validator binaries
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// unboundRunner starts a local Unbound validating resolver. Overridden in unit tests.
var unboundRunner = startLocalUnbound

// generateBindKey invokes real BIND 9 `dnssec-keygen` (v1.3) and `dnssec-dsfromkey` (SHA-256 + SHA-384)
// for a single zone + algorithm and returns the key pair and expected DS records.
func generateBindKey(ctx context.Context, dir, zone, algName string, algNum uint8, rsaBits int) (bindKeyBundle, error) {
	sub := filepath.Join(dir, zone)
	if err := os.MkdirAll(sub, 0o700); err != nil {
		return bindKeyBundle{}, err
	}
	args := []string{"-K", sub, "-a", algName, "-f", "KSK"}
	if rsaBits > 0 {
		args = append(args, "-b", strconv.Itoa(rsaBits))
	}
	args = append(args, zone)

	out, err := toolExec(ctx, "dnssec-keygen", args...)
	if err != nil {
		return bindKeyBundle{}, fmt.Errorf("dnssec-keygen %s (%s): %w\n%s", zone, algName, err, out)
	}
	baseName := lastNonEmptyLine(out)
	if baseName == "" {
		return bindKeyBundle{}, fmt.Errorf("dnssec-keygen %s returned empty key name", zone)
	}
	keyPath := filepath.Join(sub, baseName+".key")
	privPath := filepath.Join(sub, baseName+".private")

	pubRaw, err := os.ReadFile(keyPath) //nolint:gosec // G304: generated in temp dir
	if err != nil {
		return bindKeyBundle{}, fmt.Errorf("read %s: %w", keyPath, err)
	}
	privRaw, err := os.ReadFile(privPath) //nolint:gosec // G304: generated in temp dir
	if err != nil {
		return bindKeyBundle{}, fmt.Errorf("read %s: %w", privPath, err)
	}

	var ds []dsEntry
	for _, digestAlg := range []string{"SHA-256", "SHA-384"} {
		dsOut, derr := toolExec(ctx, "dnssec-dsfromkey", "-a", digestAlg, keyPath)
		if derr != nil {
			return bindKeyBundle{}, fmt.Errorf("dnssec-dsfromkey %s %s: %w\n%s", zone, digestAlg, derr, dsOut)
		}
		parsed, perr := parseDSFromKeyOutput(dsOut)
		if perr != nil || len(parsed) == 0 {
			return bindKeyBundle{}, fmt.Errorf("parse dnssec-dsfromkey %s %s: err=%w out=%q", zone, digestAlg, perr, dsOut)
		}
		ds = append(ds, parsed...)
	}
	if len(ds) < 2 {
		return bindKeyBundle{}, fmt.Errorf("expected >= 2 DS records for %s, got %d", zone, len(ds))
	}
	return bindKeyBundle{
		Zone:        zone,
		AlgName:     algName,
		AlgNum:      algNum,
		KeyTag:      ds[0].Tag,
		PrivateText: string(privRaw),
		PublicText:  string(pubRaw),
		DS:          ds,
	}, nil
}

func lastNonEmptyLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		t := strings.TrimSpace(lines[i])
		if t != "" {
			return t
		}
	}
	return ""
}

// parseDSFromKeyOutput parses BIND `dnssec-dsfromkey` output lines:
// `<zone>. IN DS <tag> <alg> <digestType> <HEX...>`
func parseDSFromKeyOutput(out string) ([]dsEntry, error) {
	var entries []dsEntry
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		dsIdx := slices.Index(fields, "DS")
		if dsIdx < 0 || dsIdx+4 >= len(fields) {
			continue
		}
		tag64, err := strconv.ParseUint(fields[dsIdx+1], 10, 16)
		if err != nil {
			return nil, fmt.Errorf("parse DS tag %q: %w", fields[dsIdx+1], err)
		}
		alg64, err := strconv.ParseUint(fields[dsIdx+2], 10, 8)
		if err != nil {
			return nil, fmt.Errorf("parse DS alg %q: %w", fields[dsIdx+2], err)
		}
		dt64, err := strconv.ParseUint(fields[dsIdx+3], 10, 8)
		if err != nil {
			return nil, fmt.Errorf("parse DS digest type %q: %w", fields[dsIdx+3], err)
		}
		digest := strings.ToLower(strings.Join(fields[dsIdx+4:], ""))
		entries = append(entries, dsEntry{
			Tag:        uint16(tag64),
			Algorithm:  uint8(alg64),
			DigestType: uint8(dt64),
			Digest:     digest,
		})
	}
	if len(entries) == 0 {
		return nil, errors.New("no DS records found in dnssec-dsfromkey output")
	}
	return entries, nil
}

// validateDNSSECAnchors validates every zone in anchors against every DNS node in nodes using
// BOTH NLnet Labs Unbound (validating resolver checking AD=1) and BIND 9 `delv +vtrace`
// (positive www A, negative NXDOMAIN, and negative NODATA).
func validateDNSSECAnchors(ctx context.Context, nodes []string, anchors map[string][]dsEntry, wantWWW map[string]string, out io.Writer) error {
	if len(nodes) == 0 || len(anchors) == 0 {
		return errors.New("validateDNSSECAnchors requires non-empty nodes and anchors")
	}
	zones := make([]string, 0, len(anchors))
	for z, ds := range anchors {
		if len(ds) == 0 {
			return fmt.Errorf("zone %s has no DS trust anchors", z)
		}
		zones = append(zones, z)
	}
	slices.Sort(zones)

	tmpDir, err := os.MkdirTemp("", "keys-val-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	anchorFiles := make(map[string]string, len(zones))
	for _, z := range zones {
		p := filepath.Join(tmpDir, z+".anchors")
		if err := os.WriteFile(p, []byte(formatDelvAnchors(z+".", anchors[z])), 0o600); err != nil {
			return err
		}
		anchorFiles[z] = p
	}

	unboundChecks := 0
	delvChecks := 0
	for nIdx, nodeAddr := range nodes {
		nodeDir := filepath.Join(tmpDir, fmt.Sprintf("node-%d", nIdx))
		if err := os.MkdirAll(nodeDir, 0o700); err != nil {
			return err
		}
		ubAddr, stopUB, err := unboundRunner(ctx, nodeDir, nodeAddr, anchors)
		if err != nil {
			return fmt.Errorf("start unbound for %s: %w", nodeAddr, err)
		}
		ubErr := func() error {
			defer stopUB()
			qid := uint16(0x6100)
			for _, z := range zones {
				fqdn := z + "."
				ip := wantWWW[z]
				cases := []struct {
					qname    string
					qtype    dns.Type
					wantRC   dns.RCode
					wantVal  string
					wantNone bool
				}{
					{"www." + fqdn, dns.TypeA, dns.RCodeNoError, ip, false},
					{"nonexistent." + fqdn, dns.TypeA, dns.RCodeNXDomain, "", true},
					{"www." + fqdn, dns.TypeTXT, dns.RCodeNoError, "", true},
				}
				for _, uc := range cases {
					qid++
					if err := assertUnboundValidated(ctx, ubAddr, qid, uc.qname, uc.qtype, uc.wantRC, uc.wantVal, uc.wantNone); err != nil {
						return fmt.Errorf("unbound node=%s zone=%s %s %s: %w", nodeAddr, z, uc.qname, uc.qtype, err)
					}
					unboundChecks++
				}
			}
			return nil
		}()
		if ubErr != nil {
			return ubErr
		}

		for _, z := range zones {
			fqdn := z + "."
			ip := wantWWW[z]
			cases := []delvCase{
				{qname: "www." + fqdn, qtype: "A", wantValue: ip},
				{qname: "nonexistent." + fqdn, qtype: "A", wantNXDomain: true},
				{qname: "www." + fqdn, qtype: "TXT", wantNoData: true},
			}
			for _, tc := range cases {
				if err := runDelvCase(ctx, nodeAddr, anchorFiles[z], fqdn, tc); err != nil {
					return fmt.Errorf("delv node=%s zone=%s %s %s: %w", nodeAddr, z, tc.qname, tc.qtype, err)
				}
				delvChecks++
			}
		}
	}

	_, _ = fmt.Fprintf(out, "keys [validate-dnssec]: passed (%d unbound + %d delv proofs across %d zones x %d nodes)\n",
		unboundChecks, delvChecks, len(zones), len(nodes))
	return nil
}

func formatDelvAnchors(zoneFQDN string, ds []dsEntry) string {
	var b strings.Builder
	b.WriteString("trust-anchors {\n")
	for _, d := range ds {
		fmt.Fprintf(&b, "  %q static-ds %d %d %d %q;\n", zoneFQDN, d.Tag, d.Algorithm, d.DigestType, d.Digest)
	}
	b.WriteString("};\n")
	return b.String()
}

type delvCase struct {
	qname        string
	qtype        string
	wantValue    string
	wantNXDomain bool
	wantNoData   bool
}

func runDelvCase(ctx context.Context, dnsAddr, anchorFile, zoneFQDN string, tc delvCase) error {
	host, port, err := net.SplitHostPort(dnsAddr)
	if err != nil {
		return err
	}
	said, err := toolExec(ctx, "delv", "@"+host, "-p", port, "-a", anchorFile, "+root="+zoneFQDN, "+vtrace", "-q", tc.qname, "-t", tc.qtype)
	if err != nil {
		return fmt.Errorf("delv failed: %w\n%s", err, said)
	}
	return judgeDelvOutput(said, tc)
}

func judgeDelvOutput(said string, tc delvCase) error {
	if !strings.Contains(said, "fully validated") || strings.Contains(said, "; unsigned answer") {
		return fmt.Errorf("answer not DNSSEC-validated:\n%s", said)
	}
	switch {
	case tc.wantNXDomain:
		if !strings.Contains(said, ";-$NXDOMAIN") {
			return fmt.Errorf("expected validated NXDOMAIN, got:\n%s", said)
		}
	case tc.wantNoData:
		if !strings.Contains(said, ";-$NXRRSET") {
			return fmt.Errorf("expected validated NODATA (;-$NXRRSET), got:\n%s", said)
		}
	default:
		if strings.Contains(said, ";-$NXDOMAIN") || strings.Contains(said, ";-$NXRRSET") {
			return fmt.Errorf("expected positive record %q, got negative proof:\n%s", tc.wantValue, said)
		}
		if tc.wantValue != "" && !strings.Contains(said, tc.wantValue) {
			return fmt.Errorf("validated output missing %q:\n%s", tc.wantValue, said)
		}
	}
	return nil
}

func formatUnboundConfig(port int, dnsAddr string, anchors map[string][]dsEntry) string {
	var b strings.Builder
	fmt.Fprintf(&b, `server:
  interface: 127.0.0.1@%d
  do-daemonize: no
  use-syslog: no
  logfile: ""
  username: ""
  chroot: ""
  directory: ""
  pidfile: ""
  num-threads: 1
  do-ip6: no
  do-not-query-localhost: no
  module-config: "validator iterator"
  val-log-level: 2
  hide-trustanchor: yes
  trust-anchor-signaling: no
  root-key-sentinel: no
  msg-cache-size: 4m
  rrset-cache-size: 8m
  local-zone: "test." nodefault
`, port)
	zones := make([]string, 0, len(anchors))
	for z := range anchors {
		zones = append(zones, z)
	}
	slices.Sort(zones)
	for _, z := range zones {
		fqdn := z + "."
		fmt.Fprintf(&b, "  local-zone: %q nodefault\n", fqdn)
		for _, d := range anchors[z] {
			fmt.Fprintf(&b, "  trust-anchor: \"%s DS %d %d %d %s\"\n", fqdn, d.Tag, d.Algorithm, d.DigestType, d.Digest)
		}
	}
	b.WriteString("remote-control:\n  control-enable: no\n")
	stubAddr := strings.ReplaceAll(dnsAddr, ":", "@")
	for _, z := range zones {
		fmt.Fprintf(&b, "stub-zone:\n  name: %q\n  stub-addr: %s\n", z+".", stubAddr)
	}
	return b.String()
}

func pickFreePort(ctx context.Context) (int, error) {
	var (
		lc      net.ListenConfig
		lastErr error
	)
	for range 64 {
		pc, err := lc.ListenPacket(ctx, "udp", "127.0.0.1:0")
		if err != nil {
			lastErr = err
			continue
		}
		ua, ok := pc.LocalAddr().(*net.UDPAddr)
		if !ok {
			_ = pc.Close()
			return 0, errors.New("expected *net.UDPAddr")
		}
		ln, err := lc.Listen(ctx, "tcp", ua.String())
		if err != nil {
			_ = pc.Close()
			lastErr = err
			continue
		}
		_ = ln.Close()
		_ = pc.Close()
		return ua.Port, nil
	}
	return 0, fmt.Errorf("no port free on UDP and TCP: %w", lastErr)
}

func startLocalUnbound(ctx context.Context, dir, dnsAddr string, anchors map[string][]dsEntry) (string, func(), error) {
	host, portStr, err := net.SplitHostPort(dnsAddr)
	if err != nil {
		return "", nil, fmt.Errorf("split dnsAddr %q: %w", dnsAddr, err)
	}
	if net.ParseIP(host) == nil {
		var r net.Resolver
		ips, rerr := r.LookupHost(ctx, host)
		if rerr != nil || len(ips) == 0 {
			return "", nil, fmt.Errorf("resolve stub host %q: %w", host, rerr)
		}
		dnsAddr = net.JoinHostPort(ips[0], portStr)
	}

	var lastLogs string
	for attempt := range 5 {
		port, err := pickFreePort(ctx)
		if err != nil {
			return "", nil, err
		}
		cfgPath := filepath.Join(dir, fmt.Sprintf("unbound-%d.conf", attempt))
		if err := os.WriteFile(cfgPath, []byte(formatUnboundConfig(port, dnsAddr, anchors)), 0o600); err != nil {
			return "", nil, err
		}
		ubCtx, cancel := context.WithCancel(ctx)
		cmd := exec.CommandContext(ubCtx, "unbound", "-d", "-c", cfgPath) //nolint:gosec // G204: fixed unbound binary
		var logs bytes.Buffer
		cmd.Stdout = &logs
		cmd.Stderr = &logs
		if err := cmd.Start(); err != nil {
			cancel()
			return "", nil, fmt.Errorf("start unbound: %w", err)
		}
		exited := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(exited)
		}()
		stop := func() {
			cancel()
			<-exited
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		probe, _ := buildDNSQuery(1, "localhost.", dns.TypeA, false)
		deadline := time.Now().Add(8 * time.Second)
		earlyExit := false
		for time.Now().Before(deadline) {
			qctx, qcancel := context.WithTimeout(ctx, 500*time.Millisecond)
			_, err := exchangeDNS(qctx, "udp", addr, probe)
			qcancel()
			if err == nil {
				return addr, stop, nil
			}
			select {
			case <-exited:
				earlyExit = true
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
				stop()
				return "", nil, ctx.Err()
			}
			if earlyExit {
				break
			}
		}
		cancel()
		<-exited
		lastLogs = logs.String()
		lower := strings.ToLower(lastLogs)
		if !strings.Contains(lower, "address already in use") && !strings.Contains(lower, "bind") {
			break
		}
	}
	return "", nil, fmt.Errorf("unbound did not start:\n%s", lastLogs)
}

func assertUnboundValidated(ctx context.Context, ubAddr string, id uint16, qname string, qtype dns.Type, wantRC dns.RCode, wantVal string, wantNone bool) error {
	wire, err := buildDNSQueryWithHeader(dns.Header{ID: id, RecursionDesired: true, AuthenticData: true}, qname, qtype, true)
	if err != nil {
		return err
	}
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rep, err := exchangeDNS(qctx, "udp", ubAddr, wire)
	if err != nil {
		return err
	}
	if rep.Header.Truncated {
		rep, err = exchangeDNS(qctx, "tcp", ubAddr, wire)
		if err != nil {
			return err
		}
	}
	if rep.Header.RCode != wantRC {
		return fmt.Errorf("rcode=%s (want %s)", rep.Header.RCode, wantRC)
	}
	if !rep.Header.AuthenticData {
		return fmt.Errorf("AD=0 (not DNSSEC-validated by unbound; rcode=%s)", rep.Header.RCode)
	}
	vals, _ := extractAnswerValues(&rep, qtype)
	if wantNone {
		if len(vals) != 0 {
			return fmt.Errorf("expected empty answer, got %v", vals)
		}
		return nil
	}
	if !slices.Contains(vals, wantVal) {
		return fmt.Errorf("values=%v (want %q)", vals, wantVal)
	}
	return nil
}

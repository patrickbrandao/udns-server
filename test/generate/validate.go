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

// toolExec runs an external BIND / Unbound binary. Overridden in unit tests.
var toolExec = func(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: fixed BIND/Unbound binaries
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// unboundRunner starts a local Unbound validating resolver. Overridden in unit tests.
var unboundRunner = startLocalUnbound

// bindRecord represents one expanded RR parsed from `named-checkzone -D`.
type bindRecord struct {
	Owner string // lowercase FQDN with trailing dot
	TTL   uint32
	Type  dns.Type
	Data  string // canonical presentation RDATA
}

// runBindCheckzone runs real BIND 9 `named-checkzone -D` on zoneContent and returns all
// non-apex-SOA/NS expanded records in canonical form.
func runBindCheckzone(ctx context.Context, zone string, zoneContent string) ([]bindRecord, error) {
	tmpDir, err := os.MkdirTemp("", "gen-bind-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	zFile := filepath.Join(tmpDir, "zone.db")
	if err := os.WriteFile(zFile, []byte(zoneContent), 0o600); err != nil {
		return nil, err
	}
	fqdn := strings.TrimSuffix(strings.ToLower(zone), ".") + "."
	out, err := toolExec(ctx, "named-checkzone", "-D", fqdn, zFile)
	if err != nil {
		return nil, fmt.Errorf("named-checkzone -D %s failed: %w\n%s", fqdn, err, out)
	}
	return parseCheckzoneDump(fqdn, out)
}

// parseCheckzoneDump parses the canonical RR lines produced by `named-checkzone -D`.
func parseCheckzoneDump(zoneFQDN, out string) ([]bindRecord, error) {
	origin, err := dns.ParseName(zoneFQDN)
	if err != nil {
		return nil, err
	}
	var records []bindRecord
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "zone ") || line == "OK" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		// Canonical named-checkzone -D format: <owner> <ttl> IN <type> <rdata...>
		if !strings.EqualFold(fields[2], "IN") {
			continue
		}
		owner, err := dns.ParseName(fields[0])
		if err != nil {
			return nil, fmt.Errorf("parse owner %q in line %q: %w", fields[0], line, err)
		}
		ttl64, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("parse ttl %q in line %q: %w", fields[1], line, err)
		}
		typ, err := dns.ParseType(strings.ToUpper(fields[3]))
		if err != nil {
			return nil, fmt.Errorf("parse type %q in line %q: %w", fields[3], line, err)
		}
		if owner.Equal(origin) && (typ == dns.TypeSOA || typ == dns.TypeNS) {
			continue
		}
		// Extract the exact rdata substring after the 4th field so quoted TXT spaces are preserved.
		rdataText := extractRDataAfterType(line, fields[3])
		wireData, err := dns.ParseData(typ, rdataText, origin)
		if err != nil {
			return nil, fmt.Errorf("parse rdata %q (%s) in line %q: %w", rdataText, typ, line, err)
		}
		canon := string(dns.AppendData(nil, typ, wireData))
		records = append(records, bindRecord{
			Owner: owner.Lower().String(),
			TTL:   uint32(ttl64),
			Type:  typ,
			Data:  canon,
		})
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("named-checkzone -D produced 0 non-apex records:\n%s", out)
	}
	return records, nil
}

func extractRDataAfterType(line, typStr string) string {
	// Skip 4 whitespace-delimited tokens: owner, ttl, class, type.
	i := 0
	n := len(line)
	for tok := range 4 {
		for i < n && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		start := i
		for i < n && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		if tok == 3 && !strings.EqualFold(line[start:i], typStr) {
			break
		}
	}
	return strings.TrimSpace(line[i:])
}

// runBindDNSSECVerify serializes AXFR records into a text zone file (dropping the closing SOA)
// and verifies every signature and NSEC chain using real BIND 9 `dnssec-verify -z`.
func runBindDNSSECVerify(ctx context.Context, zone string, records []dns.Record) error {
	if len(records) < 2 {
		return fmt.Errorf("AXFR %s has too few records (%d)", zone, len(records))
	}
	// Drop the terminating SOA record from AXFR stream.
	body := records
	if body[len(body)-1].Type == dns.TypeSOA {
		body = body[:len(body)-1]
	}
	var buf strings.Builder
	for _, rr := range body {
		fmt.Fprintf(&buf, "%s %d IN %s %s\n",
			rr.Name.String(), rr.TTL, rr.Type.String(), string(dns.AppendData(nil, rr.Type, rr.Data)))
	}
	tmpDir, err := os.MkdirTemp("", "gen-verify-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	zFile := filepath.Join(tmpDir, "axfr.zone")
	if err := os.WriteFile(zFile, []byte(buf.String()), 0o600); err != nil {
		return err
	}
	fqdn := strings.TrimSuffix(strings.ToLower(zone), ".") + "."
	out, err := toolExec(ctx, "dnssec-verify", "-z", "-o", fqdn, zFile)
	if err != nil {
		return fmt.Errorf("dnssec-verify %s failed: %w\n%s", fqdn, err, out)
	}
	return nil
}

// dnssecCheckCase describes one positive or negative query validated independently by BOTH
// NLnet Labs Unbound (AD=1) and BIND 9 `delv +vtrace`.
type dnssecCheckCase struct {
	Label        string
	Zone         string // zone name without trailing dot
	QName        string // FQDN with trailing dot
	QType        dns.Type
	WantValue    string // exact expected canonical RDATA for positive answers
	WantNXDomain bool
	WantNoData   bool
}

// validateDNSSECCases validates every case in cases against EVERY DNS node in nodes using both
// NLnet Labs Unbound (AD=1) and BIND 9 `delv +vtrace`.
func validateDNSSECCases(ctx context.Context, label string, nodes []string, anchors map[string][]dsEntry, cases []dnssecCheckCase, out io.Writer) error {
	if len(nodes) == 0 || len(anchors) == 0 || len(cases) == 0 {
		return errors.New("validateDNSSECCases requires non-empty nodes, anchors, and cases")
	}
	zones := make([]string, 0, len(anchors))
	for z, ds := range anchors {
		if len(ds) == 0 {
			return fmt.Errorf("zone %s has no DS trust anchors", z)
		}
		zones = append(zones, z)
	}
	slices.Sort(zones)

	tmpDir, err := os.MkdirTemp("", "gen-val-*")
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
			qid := uint16(0x7100)
			for _, tc := range cases {
				qid++
				wantRC := dns.RCodeNoError
				wantNone := false
				if tc.WantNXDomain {
					wantRC = dns.RCodeNXDomain
					wantNone = true
				} else if tc.WantNoData {
					wantNone = true
				}
				if err := assertUnboundValidated(ctx, ubAddr, qid, tc.QName, tc.QType, wantRC, tc.WantValue, wantNone); err != nil {
					return fmt.Errorf("unbound [%s] node=%s case=%s (%s %s): %w",
						label, nodeAddr, tc.Label, tc.QName, tc.QType, err)
				}
				unboundChecks++
			}
			return nil
		}()
		if ubErr != nil {
			return ubErr
		}

		for _, tc := range cases {
			af := anchorFiles[tc.Zone]
			if af == "" {
				return fmt.Errorf("missing anchor file for zone %s", tc.Zone)
			}
			if err := runDelvCase(ctx, nodeAddr, af, tc.Zone+".", tc); err != nil {
				return fmt.Errorf("delv [%s] node=%s case=%s (%s %s): %w",
					label, nodeAddr, tc.Label, tc.QName, tc.QType, err)
			}
			delvChecks++
		}
	}

	_, _ = fmt.Fprintf(out, "generate [%s]: passed (%d unbound AD=1 + %d delv +vtrace proofs across %d nodes)\n",
		label, unboundChecks, delvChecks, len(nodes))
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

func runDelvCase(ctx context.Context, dnsAddr, anchorFile, zoneFQDN string, tc dnssecCheckCase) error {
	host, port, err := net.SplitHostPort(dnsAddr)
	if err != nil {
		return err
	}
	said, err := toolExec(ctx, "delv", "@"+host, "-p", port, "-a", anchorFile, "+root="+zoneFQDN, "+vtrace", "-q", tc.QName, "-t", tc.QType.String())
	if err != nil {
		return fmt.Errorf("delv failed: %w\n%s", err, said)
	}
	return judgeDelvOutput(said, tc)
}

func judgeDelvOutput(said string, tc dnssecCheckCase) error {
	if !strings.Contains(said, "fully validated") || strings.Contains(said, "; unsigned answer") {
		return fmt.Errorf("answer not DNSSEC-validated:\n%s", said)
	}
	switch {
	case tc.WantNXDomain:
		if !strings.Contains(said, ";-$NXDOMAIN") {
			return fmt.Errorf("expected validated NXDOMAIN, got:\n%s", said)
		}
	case tc.WantNoData:
		if !strings.Contains(said, ";-$NXRRSET") {
			return fmt.Errorf("expected validated NODATA (;-$NXRRSET), got:\n%s", said)
		}
	default:
		if strings.Contains(said, ";-$NXDOMAIN") || strings.Contains(said, ";-$NXRRSET") {
			return fmt.Errorf("expected positive record %q, got negative proof:\n%s", tc.WantValue, said)
		}
		if tc.WantValue != "" && !strings.Contains(strings.ToLower(said), strings.ToLower(tc.WantValue)) {
			return fmt.Errorf("validated output missing %q:\n%s", tc.WantValue, said)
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
  harden-dnssec-stripped: yes
  val-permissive-mode: no
  val-log-level: 2
  hide-trustanchor: yes
  trust-anchor-signaling: no
  root-key-sentinel: no
  msg-cache-size: 4m
  rrset-cache-size: 8m
`, port)
	// Override Unbound's built-in AS112 / RFC 5737 / RFC 3849 / RFC 2606 default local zones
	// so every stub-zone query reaches udns-server directly.
	noDefaultSet := map[string]bool{
		"test.":                     true,
		"example.":                  true,
		"example.com.":              true,
		"2.0.192.in-addr.arpa.":     true,
		"100.51.198.in-addr.arpa.":  true,
		"113.0.203.in-addr.arpa.":   true,
		"8.b.d.0.1.0.0.2.ip6.arpa.": true,
	}
	zones := make([]string, 0, len(anchors))
	for z := range anchors {
		zones = append(zones, z)
		noDefaultSet[z+"."] = true
	}
	slices.Sort(zones)
	noDefaults := make([]string, 0, len(noDefaultSet))
	for nd := range noDefaultSet {
		noDefaults = append(noDefaults, nd)
	}
	slices.Sort(noDefaults)
	for _, nd := range noDefaults {
		fmt.Fprintf(&b, "  local-zone: %q nodefault\n", nd)
	}
	for _, z := range zones {
		fqdn := z + "."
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
	for _, v := range vals {
		if strings.EqualFold(v, wantVal) {
			return nil
		}
	}
	return fmt.Errorf("values=%v (want %q)", vals, wantVal)
}

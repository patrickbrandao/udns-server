package main

import (
	"bytes"
	"context"
	"encoding/json"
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

// toolExec runs an external validator binary (delv, unbound). Replaceable in unit tests.
var toolExec = func(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: fixed validator binaries (delv, unbound)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// unboundRunner starts a local unbound validating resolver and returns its listen address plus stop func.
var unboundRunner = startLocalUnbound

// validateDNSSECOptions configures independent delv + unbound cryptographic validation across P2P nodes.
type validateDNSSECOptions struct {
	nodes       []string
	anchorsPath string
	wantWWW     string
	detached    string // optional detached+materialized zone name with its own www A value
	detachedWWW string
	delvZones   []string // subset of signed zones for detailed delv +vtrace proofs (defaults to representative NSEC3+NSEC)
}

func expectedSPF(zone string) string {
	return fmt.Sprintf(`"v=spf1 include:_spf.%s ~all"`, zone)
}

func expectedDMARC(zone string) string {
	return fmt.Sprintf(`"v=DMARC1; p=none; rua=mailto:dmarc@%s; literal={{zone}}; fqdn=%s."`, zone, zone)
}

func expectedMX(zone string) string {
	return fmt.Sprintf("10 mail.%s.", zone)
}

// validateDNSSEC verifies ALL signed zones in anchorsPath against EVERY node in opts.nodes using both
// NLnet Labs unbound (validating resolver with AD=1) and BIND 9 delv (+vtrace fully validated).
func validateDNSSEC(ctx context.Context, opts validateDNSSECOptions, out io.Writer) error {
	if len(opts.nodes) == 0 || opts.anchorsPath == "" || opts.wantWWW == "" {
		return errors.New("validate-dnssec requires -nodes, -anchors, and -want-www")
	}
	raw, err := os.ReadFile(opts.anchorsPath)
	if err != nil {
		return fmt.Errorf("read anchors %s: %w", opts.anchorsPath, err)
	}
	var anchors anchorsFile
	if err := json.Unmarshal(raw, &anchors); err != nil {
		return fmt.Errorf("parse anchors %s: %w", opts.anchorsPath, err)
	}
	if len(anchors.Zones) == 0 {
		return errors.New("anchors file contains no signed zones")
	}

	zones := make([]string, 0, len(anchors.Zones))
	for z := range anchors.Zones {
		if len(anchors.Zones[z]) == 0 {
			return fmt.Errorf("anchors file missing DS for zone %s", z)
		}
		zones = append(zones, z)
	}
	slices.Sort(zones)

	delvZones := opts.delvZones
	if len(delvZones) == 0 {
		// Validate first two, middle, and last two (covering both NSEC3 and NSEC signed zones plus detached zone).
		pick := map[string]bool{}
		for _, idx := range []int{0, 1, len(zones) / 2, len(zones) - 2, len(zones) - 1} {
			if idx >= 0 && idx < len(zones) {
				pick[zones[idx]] = true
			}
		}
		if opts.detached != "" && len(anchors.Zones[opts.detached]) > 0 {
			pick[opts.detached] = true
		}
		for z := range pick {
			delvZones = append(delvZones, z)
		}
		slices.Sort(delvZones)
	}

	tmpDir, err := os.MkdirTemp("", "groups-val-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	// Pre-write delv anchor files once.
	anchorFiles := make(map[string]string, len(delvZones))
	for _, z := range delvZones {
		p := filepath.Join(tmpDir, z+".anchors")
		if err := os.WriteFile(p, []byte(formatDelvAnchors(z+".", anchors.Zones[z])), 0o600); err != nil {
			return err
		}
		anchorFiles[z] = p
	}

	unboundChecks := 0
	delvChecks := 0
	for nIdx, nodeAddr := range opts.nodes {
		nodeDir := filepath.Join(tmpDir, fmt.Sprintf("node-%d", nIdx))
		if err := os.MkdirAll(nodeDir, 0o700); err != nil {
			return err
		}
		ubAddr, stopUnbound, err := unboundRunner(ctx, nodeDir, nodeAddr, anchors.Zones)
		if err != nil {
			return fmt.Errorf("start unbound for %s: %w", nodeAddr, err)
		}

		// 1. Unbound validates ALL signed zones on this P2P node (positive records + NXDOMAIN + NODATA).
		ubErr := func() error {
			defer stopUnbound()
			qid := uint16(0x5000)
			for _, z := range zones {
				fqdn := z + "."
				wwwVal := opts.wantWWW
				if z == opts.detached && opts.detachedWWW != "" {
					wwwVal = opts.detachedWWW
				}
				cases := []struct {
					qname    string
					qtype    dns.Type
					wantRC   dns.RCode
					wantVal  string
					wantNone bool
				}{
					{"www." + fqdn, dns.TypeA, dns.RCodeNoError, wwwVal, false},
					{fqdn, dns.TypeMX, dns.RCodeNoError, expectedMX(z), false},
					{"blog." + fqdn, dns.TypeCNAME, dns.RCodeNoError, "proxy.cdn.example.", false},
					{fqdn, dns.TypeTXT, dns.RCodeNoError, expectedSPF(z), false},
					{"_dmarc." + fqdn, dns.TypeTXT, dns.RCodeNoError, expectedDMARC(z), false},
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

		// 2. BIND 9 delv validates representative signed zones (NSEC3 + NSEC + detached) with +vtrace.
		for _, z := range delvZones {
			fqdn := z + "."
			wwwVal := opts.wantWWW
			if z == opts.detached && opts.detachedWWW != "" {
				wwwVal = opts.detachedWWW
			}
			cases := []delvCase{
				{qname: "www." + fqdn, qtype: "A", wantValue: wwwVal},
				{qname: fqdn, qtype: "MX", wantValue: expectedMX(z)},
				{qname: "blog." + fqdn, qtype: "CNAME", wantValue: "proxy.cdn.example."},
				{qname: fqdn, qtype: "TXT", wantValue: expectedSPF(z)},
				{qname: "_dmarc." + fqdn, qtype: "TXT", wantValue: expectedDMARC(z)},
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

	_, _ = fmt.Fprintf(out, "groups [validate-dnssec]: passed (%d unbound + %d delv DNSSEC proofs across %d signed zones x %d P2P nodes, www=%s)\n",
		unboundChecks, delvChecks, len(zones), len(opts.nodes), opts.wantWWW)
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
	// Resolve hostname to IP if needed since delv @server accepts IPs or hostnames.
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
	// Resolve hostnames (like "ns1:2053") to IPv4 literals since unbound stub-addr requires an IP address!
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

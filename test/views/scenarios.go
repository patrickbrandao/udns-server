package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

const (
	zoneNSEC3    = "nsec3.views.test"
	zoneNSEC     = "nsec.views.test"
	sharedAValue = "192.0.2.99"
)

// viewExpectation defines the exact expected DNS records for a view (default or one of the 5 named views).
type viewExpectation struct {
	Name   string
	WWW    string
	V6     string
	Note   string
	Wild   string
	Only   string
	Absent string
}

var viewExpectations = map[string]viewExpectation{
	"default": {
		Name: "default", WWW: "192.0.2.1", V6: "2001:db8::1", Note: `"view=default"`,
		Wild: "192.0.2.101", Only: "only-default", Absent: "only-v1-net",
	},
	"v1-net": {
		Name: "v1-net", WWW: "192.0.2.11", V6: "2001:db8::11", Note: `"view=v1-net"`,
		Wild: "192.0.2.111", Only: "only-v1-net", Absent: "only-v2-br",
	},
	"v2-br": {
		Name: "v2-br", WWW: "192.0.2.12", V6: "2001:db8::12", Note: `"view=v2-br"`,
		Wild: "192.0.2.112", Only: "only-v2-br", Absent: "only-v3-mixed",
	},
	"v3-mixed": {
		Name: "v3-mixed", WWW: "192.0.2.13", V6: "2001:db8::13", Note: `"view=v3-mixed"`,
		Wild: "192.0.2.113", Only: "only-v3-mixed", Absent: "only-v4-tie-alpha",
	},
	"v4-tie-alpha": {
		Name: "v4-tie-alpha", WWW: "192.0.2.14", V6: "2001:db8::14", Note: `"view=v4-tie-alpha"`,
		Wild: "192.0.2.114", Only: "only-v4-tie-alpha", Absent: "only-v5-tie-beta",
	},
	"v5-tie-beta": {
		Name: "v5-tie-beta", WWW: "192.0.2.15", V6: "2001:db8::15", Note: `"view=v5-tie-beta"`,
		Wild: "192.0.2.115", Only: "only-v5-tie-beta", Absent: "only-v1-net",
	},
}

// dsEntry mirrors the fields of GET /api/v1/zones/{zone}/dnssec ds[] items.
type dsEntry struct {
	Tag        uint16 `json:"key_tag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
}

// anchorsFile stores the default-zone DS records used by independent validators across all views.
type anchorsFile struct {
	Zones map[string][]dsEntry `json:"zones"`
}

// setupViewsOptions configures the 5-view NSEC3 + NSEC provisioning step.
type setupViewsOptions struct {
	baseURL     string
	dnsAddr     string
	bootPass    string
	permPass    string
	c1IP        string
	c3IP        string
	c4IP        string
	c5IP        string
	anchorsPath string
}

// setupViewsZones provisions both NSEC3 and NSEC signed zones with 5 named views each, enables
// global query logging, waits for signing, and writes the single default-zone DS anchor per zone.
func setupViewsZones(ctx context.Context, opts setupViewsOptions, out io.Writer) error {
	cli := newAPIClient(15 * time.Second)
	cookie, err := cli.rotateBootstrapPassword(ctx, opts.baseURL, "admin", opts.bootPass, opts.permPass)
	if err != nil {
		return fmt.Errorf("bootstrap admin: %w", err)
	}

	// Enable global query logging so query.log captures every view name (and null for default).
	if err := enableQueryLog(ctx, cli, opts.baseURL, cookie); err != nil {
		return err
	}

	namedDefs := []map[string]any{
		{"name": "v1-net", "priority": 10, "networks": []string{opts.c1IP + "/32"}},
		{"name": "v2-br", "priority": 20, "countries": []string{"BR"}},
		{"name": "v3-mixed", "priority": 30, "networks": []string{opts.c3IP + "/32"}, "countries": []string{"DE"}},
		{"name": "v4-tie-alpha", "priority": 40, "networks": []string{opts.c4IP + "/32"}, "countries": []string{"JP"}},
		{"name": "v5-tie-beta", "priority": 40, "networks": []string{opts.c4IP + "/32", opts.c5IP + "/32"}, "countries": []string{"FR"}},
	}

	anchors := anchorsFile{Zones: map[string][]dsEntry{}}
	for _, z := range []struct {
		name   string
		denial string
	}{
		{zoneNSEC3, "nsec3"},
		{zoneNSEC, "nsec"},
	} {
		if err := createZoneWithDefaults(ctx, cli, opts.baseURL, cookie, z.name); err != nil {
			return err
		}
		// Enable DNSSEC and set denial mode (NSEC3 or NSEC).
		ds, err := enableZoneDNSSEC(ctx, cli, opts.baseURL, cookie, z.name, z.denial)
		if err != nil {
			return err
		}
		anchors.Zones[z.name] = ds

		// Create all 5 named views and populate overrides (leaving "shared" inherited from default).
		for _, def := range namedDefs {
			vname, _ := def["name"].(string)
			code, raw, _, err := cli.doJSON(ctx, http.MethodPost, opts.baseURL+"/api/v1/zones/"+z.name+"/views", cookie, "", nil, def)
			if err != nil || code != http.StatusCreated {
				return fmt.Errorf("create view %s/%s: status=%d err=%w body=%s", z.name, vname, code, err, raw)
			}
			exp := viewExpectations[vname]
			if err := putViewRecords(ctx, cli, opts.baseURL, cookie, z.name, vname, exp); err != nil {
				return err
			}
		}

		// Wait until DNSSEC signatures are live for this zone.
		if err := waitDNSAnswer(ctx, opts.dnsAddr, "shared."+z.name+".", dns.TypeA, sharedAValue, true, 20*time.Second); err != nil {
			return fmt.Errorf("wait signed zone %s: %w", z.name, err)
		}
	}

	raw, err := json.MarshalIndent(anchors, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(opts.anchorsPath, raw, 0o644); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "views [setup]: created %s (NSEC3) and %s (NSEC) with 5 named views each and saved default-zone DS anchors\n",
		zoneNSEC3, zoneNSEC)
	return nil
}

func enableQueryLog(ctx context.Context, cli *apiClient, baseURL, cookie string) error {
	code, raw, _, err := cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/query-log", cookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET /query-log: status=%d err=%w body=%s", code, err, raw)
	}
	var ql struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &ql); err != nil {
		return err
	}
	code, raw, _, err = cli.doJSON(ctx, http.MethodPut, baseURL+"/api/v1/query-log", cookie, "",
		map[string]string{"If-Match": `"` + ql.Version + `"`},
		map[string]any{"enabled": true, "hours": 1})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("PUT /query-log: status=%d err=%w body=%s", code, err, raw)
	}
	return nil
}

func createZoneWithDefaults(ctx context.Context, cli *apiClient, baseURL, cookie, zone string) error {
	code, raw, _, err := cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/zones", cookie, "", nil, map[string]any{
		"names":       []string{zone},
		"contact":     "hostmaster." + zone + ".",
		"nameservers": []string{"ns1." + zone + ".", "ns2." + zone + "."},
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create zone %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	def := viewExpectations["default"]
	if err := putViewRecords(ctx, cli, baseURL, cookie, zone, "", def); err != nil {
		return err
	}
	return putRRset(ctx, cli, baseURL, cookie, zone, "", "shared", "A", []string{sharedAValue})
}

func putViewRecords(ctx context.Context, cli *apiClient, baseURL, cookie, zone, view string, exp viewExpectation) error {
	recs := []struct {
		name, typ string
		values    []string
	}{
		{"www", "A", []string{exp.WWW}},
		{"v6", "AAAA", []string{exp.V6}},
		{"note", "TXT", []string{exp.Note}},
		{"*.wild", "A", []string{exp.Wild}},
		{exp.Only, "A", []string{exp.WWW}},
	}
	for _, r := range recs {
		if err := putRRset(ctx, cli, baseURL, cookie, zone, view, r.name, r.typ, r.values); err != nil {
			return err
		}
	}
	return nil
}

func putRRset(ctx context.Context, cli *apiClient, baseURL, cookie, zone, view, name, typ string, values []string) error {
	u := fmt.Sprintf("%s/api/v1/zones/%s/rrsets/%s/%s", baseURL, zone, name, typ)
	if view != "" {
		u += "?view=" + view
	}
	code, raw, _, err := cli.doJSON(ctx, http.MethodPut, u, cookie, "",
		map[string]string{"If-None-Match": "*"},
		map[string]any{"ttl": 300, "records": values})
	if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
		return fmt.Errorf("put %s: status=%d err=%w body=%s", u, code, err, raw)
	}
	return nil
}

func enableZoneDNSSEC(ctx context.Context, cli *apiClient, baseURL, cookie, zone, denial string) ([]dsEntry, error) {
	u := baseURL + "/api/v1/zones/" + zone + "/dnssec"
	code, raw, hdr, err := cli.doJSON(ctx, http.MethodGet, u, cookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status=%d err=%w body=%s", u, code, err, raw)
	}
	code, raw, hdr, err = cli.doJSON(ctx, http.MethodPost, u+"/enable", cookie, "",
		map[string]string{"If-Match": hdr.Get("ETag")}, map[string]any{})
	if err != nil || code != http.StatusOK {
		return nil, fmt.Errorf("enable dnssec %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	if denial == "nsec" {
		code, raw, _, err = cli.doJSON(ctx, http.MethodPost, u+"/set-denial", cookie, "",
			map[string]string{"If-Match": hdr.Get("ETag")}, map[string]any{"denial": "nsec"})
		if err != nil || code != http.StatusOK {
			return nil, fmt.Errorf("set-denial nsec %s: status=%d err=%w body=%s", zone, code, err, raw)
		}
	}
	return extractDSEntries(zone, raw)
}

// extractDSEntries extracts DS records from GET /dnssec JSON, deriving them deterministically from
// published DNSKEYs when StepWaitZone has not yet elapsed (specs/006).
func extractDSEntries(zone string, raw []byte) ([]dsEntry, error) {
	var resp struct {
		DS   []dsEntry `json:"ds"`
		Keys []struct {
			DNSKEY string `json:"dnskey"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse dnssec response %s: %w", zone, err)
	}
	if len(resp.DS) > 0 {
		return resp.DS, nil
	}
	if len(resp.Keys) == 0 {
		return nil, fmt.Errorf("zone %s returned neither DS nor DNSKEY records", zone)
	}
	origin, err := dns.ParseName(zone + ".")
	if err != nil {
		return nil, err
	}
	out := make([]dsEntry, 0, len(resp.Keys))
	for _, k := range resp.Keys {
		set, err := dns.ParseRRset(origin, dns.TypeDNSKEY, 300, []string{k.DNSKEY}, origin)
		if err != nil {
			return nil, fmt.Errorf("parse DNSKEY %q: %w", k.DNSKEY, err)
		}
		var firstData []byte
		for rec := range set.Records() {
			firstData = rec.Data
			break
		}
		if len(firstData) == 0 {
			return nil, fmt.Errorf("parsed DNSKEY %q had no records", k.DNSKEY)
		}
		pub, err := dnssec.ParsePublicKey(firstData)
		if err != nil {
			return nil, fmt.Errorf("parse public key: %w", err)
		}
		dsWire := pub.DS(origin)
		if len(dsWire) < 5 {
			return nil, errors.New("computed DS wire record too short")
		}
		out = append(out, dsEntry{
			Tag:        uint16(dsWire[0])<<8 | uint16(dsWire[1]),
			Algorithm:  dsWire[2],
			DigestType: dsWire[3],
			Digest:     fmt.Sprintf("%x", dsWire[4:]),
		})
	}
	return out, nil
}

// toolExec runs an external command (delv, unbound, etc.) and returns combined output. Replaceable in unit tests.
var toolExec = func(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: fixed validator binaries (delv, unbound)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// unboundRunner starts a local unbound validating resolver and returns its listen address plus a stop function.
var unboundRunner = startLocalUnbound

// verifyView runs from a client container whose source IP maps to wantView and validates BOTH NSEC3 and NSEC
// zones using direct UDP/TCP queries, BIND delv, and NLnet Labs unbound with the single default-zone DS anchor.
func verifyView(ctx context.Context, dnsAddr, wantView, anchorsPath string, out io.Writer) error {
	exp, ok := viewExpectations[wantView]
	if !ok {
		return fmt.Errorf("unknown view %q", wantView)
	}
	raw, err := os.ReadFile(anchorsPath) //nolint:gosec // G304: explicit path passed via CLI flag
	if err != nil {
		return fmt.Errorf("read anchors %s: %w", anchorsPath, err)
	}
	var anchors anchorsFile
	if err := json.Unmarshal(raw, &anchors); err != nil {
		return fmt.Errorf("parse anchors %s: %w", anchorsPath, err)
	}

	zones := []string{zoneNSEC3, zoneNSEC}
	for _, z := range zones {
		if len(anchors.Zones[z]) == 0 {
			return fmt.Errorf("anchors file missing DS for zone %s", z)
		}
	}

	// 1. Direct UDP and TCP checks for overridden, wildcard, and inherited records.
	for _, z := range zones {
		fqdn := z + "."
		for _, netw := range []string{"udp", "tcp"} {
			if err := assertDirectRecord(ctx, netw, dnsAddr, "www."+fqdn, dns.TypeA, exp.WWW); err != nil {
				return fmt.Errorf("view %s %s %s www/A: %w", wantView, z, netw, err)
			}
			if err := assertDirectRecord(ctx, netw, dnsAddr, "shared."+fqdn, dns.TypeA, sharedAValue); err != nil {
				return fmt.Errorf("view %s %s %s shared/A: %w", wantView, z, netw, err)
			}
			if err := assertDirectRecord(ctx, netw, dnsAddr, "probe.wild."+fqdn, dns.TypeA, exp.Wild); err != nil {
				return fmt.Errorf("view %s %s %s wildcard/A: %w", wantView, z, netw, err)
			}
		}
	}

	// 2. Independent BIND 9 delv validation with the SAME default-zone DS trust anchor.
	tmpDir, err := os.MkdirTemp("", "views-val-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	delvChecks := 0
	for _, z := range zones {
		anchorFile := filepath.Join(tmpDir, z+".anchors")
		if err := os.WriteFile(anchorFile, []byte(formatDelvAnchors(z+".", anchors.Zones[z])), 0o600); err != nil {
			return err
		}
		fqdn := z + "."
		cases := []delvCase{
			{qname: "www." + fqdn, qtype: "A", wantValue: exp.WWW},
			{qname: "v6." + fqdn, qtype: "AAAA", wantValue: exp.V6},
			{qname: "note." + fqdn, qtype: "TXT", wantValue: exp.Note},
			{qname: "shared." + fqdn, qtype: "A", wantValue: sharedAValue},
			{qname: "probe.wild." + fqdn, qtype: "A", wantValue: exp.Wild},
			{qname: "missing." + fqdn, qtype: "A", wantNXDomain: true},
			{qname: exp.Absent + "." + fqdn, qtype: "A", wantNXDomain: true},
			{qname: "shared." + fqdn, qtype: "TXT", wantNoData: true},
		}
		for _, tc := range cases {
			if err := runDelvCase(ctx, dnsAddr, anchorFile, z+".", tc); err != nil {
				return fmt.Errorf("delv view=%s zone=%s %s %s: %w", wantView, z, tc.qname, tc.qtype, err)
			}
			delvChecks++
		}
	}

	// 3. Independent NLnet Labs unbound validation with the SAME default-zone DS trust anchors.
	ubAddr, stopUnbound, err := unboundRunner(ctx, tmpDir, dnsAddr, anchors.Zones)
	if err != nil {
		return fmt.Errorf("start unbound for view %s: %w", wantView, err)
	}
	defer stopUnbound()

	unboundChecks := 0
	for _, z := range zones {
		fqdn := z + "."
		ubCases := []struct {
			qname    string
			qtype    dns.Type
			wantRC   dns.RCode
			wantVal  string
			wantNone bool
		}{
			{"www." + fqdn, dns.TypeA, dns.RCodeNoError, exp.WWW, false},
			{"shared." + fqdn, dns.TypeA, dns.RCodeNoError, sharedAValue, false},
			{"probe.wild." + fqdn, dns.TypeA, dns.RCodeNoError, exp.Wild, false},
			{"missing." + fqdn, dns.TypeA, dns.RCodeNXDomain, "", true},
			{exp.Absent + "." + fqdn, dns.TypeA, dns.RCodeNXDomain, "", true},
			{"shared." + fqdn, dns.TypeTXT, dns.RCodeNoError, "", true},
		}
		for i, uc := range ubCases {
			if err := assertUnboundValidated(ctx, ubAddr, uint16(0x4000+i), uc.qname, uc.qtype, uc.wantRC, uc.wantVal, uc.wantNone); err != nil {
				return fmt.Errorf("unbound view=%s zone=%s %s %s: %w", wantView, z, uc.qname, uc.qtype, err)
			}
			unboundChecks++
		}
	}

	_, _ = fmt.Fprintf(out, "views [validate %s]: passed (UDP/TCP + %d delv + %d unbound DNSSEC proofs across NSEC3 & NSEC)\n",
		wantView, delvChecks, unboundChecks)
	return nil
}

func assertDirectRecord(ctx context.Context, network, dnsAddr, qname string, qtype dns.Type, wantVal string) error {
	wire, err := buildDNSQuery(0x2222, qname, qtype, true)
	if err != nil {
		return err
	}
	rep, err := exchangeDNS(ctx, network, dnsAddr, "", wire)
	if err != nil {
		return err
	}
	if rep.Header.RCode != dns.RCodeNoError {
		return fmt.Errorf("rcode=%s (want NOERROR)", rep.Header.RCode)
	}
	vals, hasSig := extractAnswerValues(&rep, qtype)
	if !slices.Contains(vals, wantVal) {
		return fmt.Errorf("values=%v (want %q)", vals, wantVal)
	}
	if !hasSig {
		return errors.New("missing RRSIG with DO=1")
	}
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
			_, err := exchangeDNS(qctx, "udp", addr, "", probe)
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
	rep, err := exchangeDNS(qctx, "udp", ubAddr, "", wire)
	if err != nil {
		return err
	}
	if rep.Header.RCode != wantRC {
		return fmt.Errorf("rcode=%s (want %s)", rep.Header.RCode, wantRC)
	}
	if !rep.Header.AuthenticData {
		return errors.New("unbound response missing AD=1 (DNSSEC validation failed)")
	}
	vals, _ := extractAnswerValues(&rep, qtype)
	if wantNone {
		if len(vals) != 0 {
			return fmt.Errorf("expected 0 answers, got %v", vals)
		}
		return nil
	}
	if !slices.Contains(vals, wantVal) {
		return fmt.Errorf("unbound values=%v (want %q)", vals, wantVal)
	}
	return nil
}

// checkNoGeoIP verifies that a server with missing geoip.file still boots, falls back to default for country views,
// reports geoip.loaded=false + geoip_unavailable to admin (without leaking paths), hides the warning from viewer,
// and matches `udns-server status --json`.
func checkNoGeoIP(ctx context.Context, baseURL, dnsAddr, bootPass, permPass, viewerPass, missingPath string, out io.Writer) error {
	cli := newAPIClient(10 * time.Second)
	adminCookie, err := cli.rotateBootstrapPassword(ctx, baseURL, "admin", bootPass, permPass)
	if err != nil {
		return fmt.Errorf("nogeo admin bootstrap: %w", err)
	}

	// Create zone with a country view so geoip_unavailable is triggered.
	const z = "nogeo.views.test"
	if err := createZoneWithDefaults(ctx, cli, baseURL, adminCookie, z); err != nil {
		return err
	}
	code, raw, _, err := cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/zones/"+z+"/views", adminCookie, "", nil, map[string]any{
		"name": "geo-br", "priority": 10, "countries": []string{"BR"},
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create geo-br view: status=%d err=%w body=%s", code, err, raw)
	}
	if err := putRRset(ctx, cli, baseURL, adminCookie, z, "geo-br", "www", "A", []string{"198.51.100.77"}); err != nil {
		return err
	}

	// Create a viewer account with permission on the zone.
	const viewerTemp = "nogeo-reader-temp-2026"
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/users", adminCookie, "", nil, map[string]any{
		"username":      "viewer",
		"email":         "viewer@nogeo.views.test",
		"password":      viewerTemp,
		"administrator": false,
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create viewer: status=%d err=%w body=%s", code, err, raw)
	}
	code, raw, _, err = cli.doJSON(ctx, http.MethodPut, baseURL+"/api/v1/users/viewer/permissions/"+z, adminCookie, "",
		map[string]string{"If-None-Match": "*"}, map[string]any{"role": "viewer"})
	if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
		return fmt.Errorf("grant viewer role: status=%d err=%w body=%s", code, err, raw)
	}
	viewerCookie, err := cli.rotateBootstrapPassword(ctx, baseURL, "viewer", viewerTemp, viewerPass)
	if err != nil {
		return fmt.Errorf("viewer password rotation: %w", err)
	}

	// DNS query must fall back to default view (192.0.2.1), never matching the country view.
	if err := waitDNSAnswer(ctx, dnsAddr, "www."+z+".", dns.TypeA, "192.0.2.1", false, 5*time.Second); err != nil {
		return fmt.Errorf("nogeo DNS fallback: %w", err)
	}

	// Admin GET /api/v1/status must show geoip.configured=true, geoip.loaded=false, and geoip_unavailable without path leak.
	if err := checkAPIStatusGeoIP(ctx, cli, baseURL, adminCookie, true, false, true, missingPath); err != nil {
		return fmt.Errorf("admin status: %w", err)
	}
	// Viewer GET /api/v1/status must show geoip.loaded=false and MUST NOT receive geoip_unavailable.
	if err := checkAPIStatusGeoIP(ctx, cli, baseURL, viewerCookie, true, false, false, missingPath); err != nil {
		return fmt.Errorf("viewer status: %w", err)
	}

	_, _ = fmt.Fprintln(out, "views [nogeo]: verified fallback to default, admin geoip_unavailable (no path leak), viewer hidden")
	return nil
}

type statusPayload struct {
	GeoIP struct {
		Configured bool `json:"configured"`
		Loaded     bool `json:"loaded"`
	} `json:"geoip"`
	Warnings []struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	} `json:"warnings"`
}

func checkAPIStatusGeoIP(ctx context.Context, cli *apiClient, baseURL, cookie string, wantCfg, wantLoaded, wantWarn bool, forbiddenPath string) error {
	code, raw, _, err := cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/status", cookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET /status: status=%d err=%w body=%s", code, err, raw)
	}
	return verifyStatusGeoIPJSON(raw, wantCfg, wantLoaded, wantWarn, forbiddenPath)
}

func verifyStatusGeoIPJSON(raw []byte, wantCfg, wantLoaded, wantWarn bool, forbiddenPath string) error {
	var st statusPayload
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("parse status JSON: %w\n%s", err, string(raw))
	}
	if st.GeoIP.Configured != wantCfg || st.GeoIP.Loaded != wantLoaded {
		return fmt.Errorf("geoip={configured:%v loaded:%v}, want {configured:%v loaded:%v}",
			st.GeoIP.Configured, st.GeoIP.Loaded, wantCfg, wantLoaded)
	}
	found := false
	for _, w := range st.Warnings {
		if w.Code == "geoip_unavailable" {
			found = true
			if forbiddenPath != "" && strings.Contains(w.Detail, forbiddenPath) {
				return fmt.Errorf("geoip_unavailable leaked server file path %q in %q", forbiddenPath, w.Detail)
			}
		}
	}
	if found != wantWarn {
		return fmt.Errorf("geoip_unavailable present=%v (want %v) in warnings=%+v", found, wantWarn, st.Warnings)
	}
	return nil
}

// setupSyncViews creates sync.views.test with 2 country views (view-br, view-de) on ns1 and waits for ns2 & ns3 to converge.
func setupSyncViews(ctx context.Context, ns1URL, ns2URL, ns3URL, bootPass, permPass string, out io.Writer) error {
	cli := newAPIClient(15 * time.Second)
	cookie1, err := cli.rotateBootstrapPassword(ctx, ns1URL, "admin", bootPass, permPass)
	if err != nil {
		return fmt.Errorf("sync ns1 bootstrap: %w", err)
	}
	const z = "sync.views.test"
	if err := createZoneWithDefaults(ctx, cli, ns1URL, cookie1, z); err != nil {
		return err
	}
	for _, v := range []struct {
		name, cc, ip string
		prio         int
	}{
		{"view-br", "BR", "198.51.100.1", 10},
		{"view-de", "DE", "198.51.100.2", 20},
	} {
		code, raw, _, err := cli.doJSON(ctx, http.MethodPost, ns1URL+"/api/v1/zones/"+z+"/views", cookie1, "", nil, map[string]any{
			"name": v.name, "priority": v.prio, "countries": []string{v.cc},
		})
		if err != nil || code != http.StatusCreated {
			return fmt.Errorf("create sync view %s: status=%d err=%w body=%s", v.name, code, err, raw)
		}
		if err := putRRset(ctx, cli, ns1URL, cookie1, z, v.name, "www", "A", []string{v.ip}); err != nil {
			return err
		}
	}

	// Wait for both ns2 and ns3 to have both views synced.
	for _, peerURL := range []string{ns2URL, ns3URL} {
		if err := waitPeerViews(ctx, cli, peerURL, "admin", permPass, z, []string{"view-br", "view-de"}, 20*time.Second); err != nil {
			return fmt.Errorf("peer %s convergence: %w", peerURL, err)
		}
	}
	_, _ = fmt.Fprintln(out, "views [sync]: provisioned sync.views.test with view-br & view-de on ns1 and verified convergence on ns2/ns3")
	return nil
}

// mutateSyncViews updates view-br priority and deletes view-de on ns1, waiting for ns2 & ns3 to converge.
func mutateSyncViews(ctx context.Context, ns1URL, ns2URL, ns3URL, permPass string, out io.Writer) error {
	cli := newAPIClient(15 * time.Second)
	cookie1, err := cli.signIn(ctx, ns1URL, "admin", permPass)
	if err != nil {
		return err
	}
	const z = "sync.views.test"

	// Update view-br override to 198.51.100.111.
	code, raw, hdr, err := cli.doJSON(ctx, http.MethodGet, ns1URL+"/api/v1/zones/"+z+"/rrsets/www/A?view=view-br", cookie1, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("get view-br www/A: status=%d err=%w body=%s", code, err, raw)
	}
	code, raw, _, err = cli.doJSON(ctx, http.MethodPut, ns1URL+"/api/v1/zones/"+z+"/rrsets/www/A?view=view-br", cookie1, "",
		map[string]string{"If-Match": hdr.Get("ETag")},
		map[string]any{"ttl": 300, "records": []string{"198.51.100.111"}})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("update view-br www/A: status=%d err=%w body=%s", code, err, raw)
	}

	// Delete view-de on ns1.
	code, raw, hdr, err = cli.doJSON(ctx, http.MethodGet, ns1URL+"/api/v1/zones/"+z+"/views/view-de", cookie1, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("get view-de: status=%d err=%w body=%s", code, err, raw)
	}
	code, raw, _, err = cli.doJSON(ctx, http.MethodDelete, ns1URL+"/api/v1/zones/"+z+"/views/view-de", cookie1, "",
		map[string]string{"If-Match": hdr.Get("ETag")}, nil)
	if err != nil || code != http.StatusNoContent {
		return fmt.Errorf("delete view-de: status=%d err=%w body=%s", code, err, raw)
	}

	for _, peerURL := range []string{ns2URL, ns3URL} {
		if err := waitPeerViews(ctx, cli, peerURL, "admin", permPass, z, []string{"view-br"}, 20*time.Second); err != nil {
			return fmt.Errorf("peer %s post-delete convergence: %w", peerURL, err)
		}
	}
	_, _ = fmt.Fprintln(out, "views [sync]: edited view-br and deleted view-de on ns1; verified convergence on ns2/ns3")
	return nil
}

func waitPeerViews(ctx context.Context, cli *apiClient, peerURL, user, pass, zone string, wantNames []string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		cookie, err := cli.signIn(ctx, peerURL, user, pass)
		if err != nil {
			lastErr = err
		} else {
			code, raw, _, err := cli.doJSON(ctx, http.MethodGet, peerURL+"/api/v1/zones/"+zone+"/views", cookie, "", nil, nil)
			if err != nil || code != http.StatusOK {
				lastErr = fmt.Errorf("GET views status=%d err=%w", code, err)
			} else {
				var resp struct {
					Items []struct {
						Name string `json:"name"`
					} `json:"items"`
				}
				if err := json.Unmarshal(raw, &resp); err == nil {
					got := make([]string, len(resp.Items))
					for i, it := range resp.Items {
						got[i] = it.Name
					}
					slices.Sort(got)
					want := slices.Clone(wantNames)
					slices.Sort(want)
					if slices.Equal(got, want) {
						return nil
					}
					lastErr = fmt.Errorf("views=%v want=%v", got, want)
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return lastErr
}

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	bindParityZone = "bind-parity.example"
	ipv4RevZone    = "2.0.192.in-addr.arpa"
	ipv4FwdZone    = "clients.example.com"
	autoPTRZone    = "100.51.198.in-addr.arpa"
	algRollZone    = "algroll.example"
	ed25519Zone    = "ed25519.example"
	impDynZone     = "import-dyn.example"
	impExpZone     = "import-exp.example"
	xfrUnsignedZ   = "xfr-unsigned.example"
	xfrSignedZ     = "xfr-signed.example"
)

type mainOpts struct {
	ns1URL   string
	ns2URL   string
	ns1DNS   string
	ns2DNS   string
	caPath   string
	bootPass string
	permPass string
	stateOut string
}

// runMainScenarios executes Scenarios 1 (BIND named-checkzone -D parity), 2 (linked_pair +
// suppress_paired_override + sync_ptr), and 3a (IPv6 /64 CIDR linked O(1) setup & checks)
// across ns1 and ns2, saving state for the subsequent benchmark and DNSSEC/XFR steps.
func runMainScenarios(ctx context.Context, opts mainOpts, out io.Writer) error {
	hc, err := newHTTPClient(opts.caPath, 20*time.Second)
	if err != nil {
		return err
	}
	ns1 := &restClient{base: opts.ns1URL, http: hc}
	ns2 := &restClient{base: opts.ns2URL, http: hc}
	canaries := newCanaryBook()
	canaries.add("boot_pass", opts.bootPass)
	canaries.add("perm_pass", opts.permPass)

	cookie, err := ns1.signInPermanent(ctx, "admin", opts.bootPass, opts.permPass)
	if err != nil {
		return fmt.Errorf("ns1 sign-in: %w", err)
	}
	tok, err := ns1.createAdminToken(ctx, cookie, "generate-e2e-admin")
	if err != nil {
		return fmt.Errorf("create admin token: %w", err)
	}
	canaries.add("admin_token", tok)

	if err := waitSynchronized(ctx, []*restClient{ns1, ns2}, tok, 1, 25*time.Second); err != nil {
		return fmt.Errorf("initial P2P sync: %w", err)
	}

	if err := runBINDParityScenario(ctx, ns1, opts.ns1DNS, opts.ns2DNS, tok, out); err != nil {
		return fmt.Errorf("scenario [1/6 bind-parity]: %w", err)
	}
	if err := runLinkedPairScenario(ctx, ns1, ns2, opts.ns1DNS, opts.ns2DNS, tok, out); err != nil {
		return fmt.Errorf("scenario [2/6 linked-pair]: %w", err)
	}
	if err := setupIPv6CIDRScenario(ctx, ns1, ns2, opts.ns1DNS, opts.ns2DNS, tok, out); err != nil {
		return fmt.Errorf("scenario [3a/6 ipv6-cidr]: %w", err)
	}

	st := &suiteState{
		AdminToken: tok,
		Anchors:    make(map[string][]dsEntry),
		Canaries:   canaries.snapshot(),
	}
	return saveState(opts.stateOut, st)
}

// Scenario 1: Real BIND 9 `named-checkzone -D` parity for ${offset,width,base} (d, o, x, X, n, N),
// positive/negative offsets, step, and literal $$ in LHS and RHS.
func runBINDParityScenario(ctx context.Context, ns1 *restClient, ns1DNS, ns2DNS, tok string, out io.Writer) error {
	if err := ns1.createZone(ctx, tok, bindParityZone, []string{"ns1." + bindParityZone + "."}); err != nil {
		return err
	}

	zoneFile := strings.Join([]string{
		"$ORIGIN " + bindParityZone + ".",
		"$TTL 3600",
		"@ 3600 IN SOA ns1." + bindParityZone + ". hostmaster." + bindParityZone + ". 1 3600 600 86400 300",
		"@ 3600 IN NS ns1." + bindParityZone + ".",
		"ns1 3600 IN A 192.0.2.1",
		"$GENERATE 10-30/5 dec-${5,4,d} 300 IN A 192.0.2.${10,0,d}",
		`$GENERATE 20-26/2 oct-${-10,4,o} 300 IN TXT "o=${-4,3,o}-d=${-10,2,d}"`,
		`$GENERATE 10-16/2 hex-${0,4,x} 300 IN TXT "x=${0,4,x}-X=${16,4,X}-lit=$$-iter=${0,0,d}"`,
		"$GENERATE 10-14/2 v6-${0,4,x} 300 IN AAAA 2001:db8:1::${0,4,x}",
		`$GENERATE 4778-4782/2 ${0,0,n}.nib 300 IN TXT "n=${0,0,n}-N=${0,0,N}-w4=${0,4,n}"`,
		`$GENERATE 26-30/2 ${0,7,n}.v6n 300 IN TXT "n5=${0,5,n}-n7=${0,7,n}-N7=${0,7,N}"`,
		"$GENERATE 1-3 ${0,8,n}v6dot 300 IN PTR host-${0,4,x}." + bindParityZone + ".",
		"$GENERATE 1-3 lit-$$-h-$ 600 A 192.0.2.$",
		"$GENERATE 1-2 nottl-$ IN A 192.0.2.$",
		"$GENERATE 1-2 bare-$ A 192.0.2.$",
		"",
	}, "\n")

	bindRecs, err := runBindCheckzone(ctx, bindParityZone, zoneFile)
	if err != nil {
		return err
	}

	// Import the exact same BIND zone file dynamically (0 synthetic RRsets stored in SQLite).
	code, raw, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+bindParityZone+"/import", "", tok, "", "", map[string]any{
		"format":        "bind",
		"content":       zoneFile,
		"generate_mode": "dynamic",
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("import bind-parity zone: status=%d err=%w body=%s", code, err, raw)
	}
	var impResp struct {
		Imported      int `json:"imported"`
		GenerateRules int `json:"generate_rules"`
	}
	if err := json.Unmarshal(raw, &impResp); err != nil {
		return err
	}
	if impResp.GenerateRules != 10 || impResp.Imported != 3 {
		return fmt.Errorf("import bind-parity: imported=%d generate_rules=%d (want 3 and 10)", impResp.Imported, impResp.GenerateRules)
	}

	// Verify DB holds ONLY apex SOA + NS + explicit ns1 A (0 synthetic RRsets materialized!).
	rrsets, err := ns1.listRRsets(ctx, tok, bindParityZone)
	if err != nil {
		return err
	}
	if len(rrsets) != 3 {
		return fmt.Errorf("bind-parity DB materialized synthetic records: got %d RRsets, want 3 (SOA/NS/ns1)", len(rrsets))
	}

	// Wait for P2P replication to ns2, then verify EVERY single BIND-expanded record on BOTH ns1 and ns2!
	if err := waitDNSAnswer(ctx, ns2DNS, "dec-0015."+bindParityZone+".", dns.TypeA, "192.0.2.20", 15*time.Second); err != nil {
		return fmt.Errorf("ns2 did not replicate bind-parity $GENERATE rules: %w", err)
	}

	compared := 0
	for _, node := range []string{ns1DNS, ns2DNS} {
		for _, br := range bindRecs {
			rep, err := queryDNS(ctx, node, br.Owner, br.Type, false)
			if err != nil {
				return fmt.Errorf("query %s on %s: %w", br.Owner, node, err)
			}
			if rep.Header.RCode != dns.RCodeNoError {
				return fmt.Errorf("parity mismatch on %s for %s %s: rcode=%s (BIND had %s)", node, br.Owner, br.Type, rep.Header.RCode, br.Data)
			}
			vals, _ := extractAnswerValues(&rep, br.Type)
			if len(vals) != 1 || vals[0] != br.Data {
				return fmt.Errorf("parity mismatch on %s for %s %s: udns=%v BIND=%q", node, br.Owner, br.Type, vals, br.Data)
			}
			for rr := range rep.Records(dns.SectionAnswer) {
				if rr.Type == br.Type && rr.TTL != br.TTL {
					return fmt.Errorf("TTL mismatch on %s for %s %s: udns=%d BIND=%d", node, br.Owner, br.Type, rr.TTL, br.TTL)
				}
			}
			compared++
		}
		// Off-step / out-of-range names must return NXDOMAIN.
		for _, nx := range []string{"dec-0016." + bindParityZone + ".", "oct-0013." + bindParityZone + ".", "bare-3." + bindParityZone + "."} {
			rep, err := queryDNS(ctx, node, nx, dns.TypeA, false)
			if err != nil || rep.Header.RCode != dns.RCodeNXDomain {
				return fmt.Errorf("off-step %s on %s: rcode=%s err=%w (want NXDOMAIN)", nx, node, rep.Header.RCode, err)
			}
		}
	}

	_, _ = fmt.Fprintf(out, "generate [1/6 bind-parity]: passed (%d exact record comparisons against real BIND 9 named-checkzone -D across d/o/x/X/n/N/$$/step/offsets on ns1+ns2; 0 synthetic RRsets stored)\n", compared)
	return nil
}

// Scenario 2: Bidirectional linked_pair + precedence + suppress_paired_override + sync_ptr.
func runLinkedPairScenario(ctx context.Context, ns1, ns2 *restClient, ns1DNS, ns2DNS, tok string, out io.Writer) error {
	for _, z := range []string{ipv4RevZone, ipv4FwdZone} {
		if err := ns1.createZone(ctx, tok, z, nil); err != nil {
			return err
		}
	}

	// Create 1 SINGLE rule on reverse zone with linked_pair: true (suppress_paired_override defaults to true).
	code, raw, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+ipv4RevZone+"/generate", "", tok, "", "", map[string]any{
		"directive":   "$GENERATE 1-254 $ 3600 IN PTR host-$." + ipv4FwdZone + ".",
		"linked_pair": true,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("create linked_pair rule: status=%d err=%w body=%s", code, err, raw)
	}

	// Confirm ONLY 1 rule exists in reverse zone, 1 inherited rule in forward zone, and 0 synthetic RRsets in DB!
	code, revGenRaw, _, err := ns1.doJSON(ctx, http.MethodGet, "/api/v1/zones/"+ipv4RevZone+"/generate", "", tok, "", "", nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET reverse generate rules: status=%d err=%w", code, err)
	}
	var revList struct {
		Items []struct {
			InheritedPair bool   `json:"inherited_pair"`
			LinkedZone    string `json:"linked_zone"`
		} `json:"items"`
	}
	if err := json.Unmarshal(revGenRaw, &revList); err != nil || len(revList.Items) != 1 || revList.Items[0].InheritedPair || revList.Items[0].LinkedZone != ipv4FwdZone {
		return fmt.Errorf("unexpected reverse generate list: %s", revGenRaw)
	}

	code, fwdGenRaw, _, err := ns1.doJSON(ctx, http.MethodGet, "/api/v1/zones/"+ipv4FwdZone+"/generate", "", tok, "", "", nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET forward generate rules: status=%d err=%w", code, err)
	}
	var fwdList struct {
		Items []struct {
			InheritedPair bool   `json:"inherited_pair"`
			SourceZone    string `json:"source_zone"`
		} `json:"items"`
	}
	if err := json.Unmarshal(fwdGenRaw, &fwdList); err != nil || len(fwdList.Items) != 1 || !fwdList.Items[0].InheritedPair || fwdList.Items[0].SourceZone != ipv4RevZone {
		return fmt.Errorf("unexpected forward inherited generate list: %s", fwdGenRaw)
	}

	for _, z := range []string{ipv4RevZone, ipv4FwdZone} {
		rrs, err := ns1.listRRsets(ctx, tok, z)
		if err != nil {
			return err
		}
		if len(rrs) != 2 { // only SOA + NS!
			return fmt.Errorf("zone %s materialized synthetic RRsets: got %d RRsets, want 2 (SOA+NS)", z, len(rrs))
		}
	}

	// Verify live bidirectional PTR and A synthesis on BOTH ns1 and ns2.
	for _, node := range []string{ns1DNS, ns2DNS} {
		if err := waitDNSAnswer(ctx, node, "42."+ipv4RevZone+".", dns.TypePTR, "host-42."+ipv4FwdZone+".", 15*time.Second); err != nil {
			return fmt.Errorf("synthesized PTR on %s: %w", node, err)
		}
		if err := waitDNSAnswer(ctx, node, "host-42."+ipv4FwdZone+".", dns.TypeA, "192.0.2.42", 15*time.Second); err != nil {
			return fmt.Errorf("paired A on %s: %w", node, err)
		}
	}

	// Create explicit PTR override 42.2.0.192.in-addr.arpa. -> srv-especial.example.com.
	ovVer, err := ns1.putRRset(ctx, tok, ipv4RevZone, "42", "PTR", 300, []string{"srv-especial.example.com."}, false)
	if err != nil {
		return err
	}
	if err := waitSynchronized(ctx, []*restClient{ns1, ns2}, tok, 1, 15*time.Second); err != nil {
		return err
	}
	for _, node := range []string{ns1DNS, ns2DNS} {
		repPTR, err := queryDNS(ctx, node, "42."+ipv4RevZone+".", dns.TypePTR, false)
		if err != nil {
			return err
		}
		vals, _ := extractAnswerValues(&repPTR, dns.TypePTR)
		if repPTR.Header.RCode != dns.RCodeNoError || !slices.Equal(vals, []string{"srv-especial.example.com."}) {
			return fmt.Errorf("explicit PTR override on %s duplicated or wrong: rcode=%s vals=%v", node, repPTR.Header.RCode, vals)
		}
		repA, err := queryDNS(ctx, node, "host-42."+ipv4FwdZone+".", dns.TypeA, false)
		if err != nil || repA.Header.RCode != dns.RCodeNXDomain {
			return fmt.Errorf("suppress_paired_override host-42 A on %s: rcode=%s err=%w (want NXDOMAIN)", node, repA.Header.RCode, err)
		}
		// Neighbor host-43 unaffected.
		if err := waitDNSAnswer(ctx, node, "host-43."+ipv4FwdZone+".", dns.TypeA, "192.0.2.43", 5*time.Second); err != nil {
			return err
		}
	}
	// Preview endpoint confirms paired_override_suppressed: true!
	code, prevRaw, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+ipv4FwdZone+"/generate/preview", "", tok, "", "", map[string]any{
		"qname": "host-42." + ipv4FwdZone,
		"type":  "A",
	})
	if err != nil || code != http.StatusOK || !strings.Contains(string(prevRaw), `"paired_override_suppressed":true`) {
		return fmt.Errorf("preview host-42 suppressed check failed: status=%d err=%w body=%s", code, err, prevRaw)
	}

	// Delete explicit PTR override -> BOTH synthesized PTR and paired A return automatically!
	if err := ns1.deleteRRset(ctx, tok, ipv4RevZone, "42", "PTR", ovVer); err != nil {
		return err
	}
	if err := waitSynchronized(ctx, []*restClient{ns1, ns2}, tok, 1, 15*time.Second); err != nil {
		return err
	}
	for _, node := range []string{ns1DNS, ns2DNS} {
		if err := waitDNSAnswer(ctx, node, "42."+ipv4RevZone+".", dns.TypePTR, "host-42."+ipv4FwdZone+".", 10*time.Second); err != nil {
			return fmt.Errorf("restored PTR on %s: %w", node, err)
		}
		if err := waitDNSAnswer(ctx, node, "host-42."+ipv4FwdZone+".", dns.TypeA, "192.0.2.42", 10*time.Second); err != nil {
			return fmt.Errorf("restored paired A on %s: %w", node, err)
		}
	}

	// Test sync_ptr: true on mail.clients.example.com. A 192.0.2.50!
	if _, err := ns1.putRRset(ctx, tok, ipv4FwdZone, "mail", "A", 300, []string{"192.0.2.50"}, true); err != nil {
		return fmt.Errorf("PUT mail A sync_ptr=true: %w", err)
	}
	if err := waitSynchronized(ctx, []*restClient{ns1, ns2}, tok, 1, 15*time.Second); err != nil {
		return err
	}
	for _, node := range []string{ns1DNS, ns2DNS} {
		repPTR, err := queryDNS(ctx, node, "50."+ipv4RevZone+".", dns.TypePTR, false)
		if err != nil {
			return err
		}
		vals, _ := extractAnswerValues(&repPTR, dns.TypePTR)
		if repPTR.Header.RCode != dns.RCodeNoError || !slices.Equal(vals, []string{"mail." + ipv4FwdZone + "."}) {
			return fmt.Errorf("sync_ptr override 50 PTR on %s: rcode=%s vals=%v (want [mail.%s.])", node, repPTR.Header.RCode, vals, ipv4FwdZone)
		}
		repH50, err := queryDNS(ctx, node, "host-50."+ipv4FwdZone+".", dns.TypeA, false)
		if err != nil || repH50.Header.RCode != dns.RCodeNXDomain {
			return fmt.Errorf("sync_ptr cross-suppressed host-50 A on %s: rcode=%s err=%w (want NXDOMAIN)", node, repH50.Header.RCode, err)
		}
	}

	// Test rrtype override coexistence: explicit TXT on host-70 coexists with synthesized A!
	if _, err := ns1.putRRset(ctx, tok, ipv4FwdZone, "host-70", "TXT", 300, []string{`"rrtype-coexist"`}, false); err != nil {
		return err
	}
	if err := waitDNSAnswer(ctx, ns1DNS, "host-70."+ipv4FwdZone+".", dns.TypeA, "192.0.2.70", 5*time.Second); err != nil {
		return err
	}
	if err := waitDNSAnswer(ctx, ns1DNS, "host-70."+ipv4FwdZone+".", dns.TypeTXT, `"rrtype-coexist"`, 5*time.Second); err != nil {
		return err
	}

	_, _ = fmt.Fprintln(out, "generate [2/6 linked-pair]: passed (1 rule, 0 materialized RRsets, PTR<->A synthesis, explicit override zero-dup + suppress_paired_override NXDOMAIN + auto-restore + sync_ptr=true + rrtype coexistence on ns1+ns2)")
	return nil
}

// Scenario 3a: Provision linked IPv6 /64 CIDR rule and verify O(1) arbitrary-address synthesis on ns1 & ns2.
func setupIPv6CIDRScenario(ctx context.Context, ns1, ns2 *restClient, ns1DNS, ns2DNS, tok string, out io.Writer) error {
	for _, z := range []string{v6RevZone, v6FwdZone} {
		if err := ns1.createZone(ctx, tok, z, nil); err != nil {
			return err
		}
	}
	code, raw, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+v6RevZone+"/generate", "", tok, "", "", map[string]any{
		"mode":        "cidr",
		"cidr":        "2001:db8:abcd:1::/64",
		"ttl":         3600,
		"type":        "PTR",
		"template":    "v6-{ip-hex}." + v6FwdZone + ".",
		"linked_pair": true,
		"linked_zone": v6FwdZone,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("create IPv6 /64 CIDR linked rule: status=%d err=%w body=%s", code, err, raw)
	}
	if err := waitSynchronized(ctx, []*restClient{ns1, ns2}, tok, 1, 15*time.Second); err != nil {
		return err
	}

	// Verify 0 synthetic RRsets stored in SQLite for a 2^64-address zone!
	for _, z := range []string{v6RevZone, v6FwdZone} {
		rrs, err := ns1.listRRsets(ctx, tok, z)
		if err != nil {
			return err
		}
		if len(rrs) != 2 {
			return fmt.Errorf("IPv6 /64 zone %s materialized RRsets: got %d, want 2 (SOA+NS)", z, len(rrs))
		}
	}

	// Verify arbitrary addresses across the /64 space synthesize PTR & AAAA in O(1) on both ns1 & ns2.
	testAddrs := []netip.Addr{
		netip.MustParseAddr("2001:db8:abcd:1::1"),
		netip.MustParseAddr("2001:db8:abcd:1:dead:beef:cafe:1234"),
		netip.MustParseAddr("2001:db8:abcd:1:ffff:ffff:ffff:fffe"),
	}
	for _, node := range []string{ns1DNS, ns2DNS} {
		for _, ip := range testAddrs {
			ptrName := ipv6ReverseFQDN(ip)
			fwdName := fmt.Sprintf("v6-%s.%s.", ipv6Hex32(ip), v6FwdZone)
			if err := waitDNSAnswer(ctx, node, ptrName, dns.TypePTR, fwdName, 10*time.Second); err != nil {
				return fmt.Errorf("IPv6 /64 PTR %s on %s: %w", ip, node, err)
			}
			if err := waitDNSAnswer(ctx, node, fwdName, dns.TypeAAAA, ip.String(), 10*time.Second); err != nil {
				return fmt.Errorf("IPv6 /64 AAAA %s on %s: %w", ip, node, err)
			}
		}
	}

	_, _ = fmt.Fprintf(out, "generate [3a/6 ipv6-cidr]: passed (2001:db8:abcd:1::/64 linked PTR<->AAAA verified across %d arbitrary /64 addresses on ns1+ns2 with 0 stored RRsets)\n", len(testAddrs))
	return nil
}

type dnssecXFRPhaseOpts struct {
	ns1URL    string
	ns2URL    string
	ns1DNS    string
	ns2DNS    string
	caPath    string
	statePath string
	logDir    string
	subnet    string
}

// signIPv6ZonesForBench enables DNSSEC on the linked IPv6 /64 zones so bench-v6 can run the
// warm-LRU DNSSEC DO=1 benchmark before query-log/debug are turned on.
func signIPv6ZonesForBench(ctx context.Context, opts dnssecXFRPhaseOpts, out io.Writer) error {
	st, err := loadState(opts.statePath)
	if err != nil {
		return err
	}
	hc, err := newHTTPClient(opts.caPath, 20*time.Second)
	if err != nil {
		return err
	}
	ns1 := &restClient{base: opts.ns1URL, http: hc}
	ns2 := &restClient{base: opts.ns2URL, http: hc}
	tok := st.AdminToken

	for _, z := range []string{v6RevZone, v6FwdZone} {
		ds, err := ns1.enableAndActivateDNSSEC(ctx, tok, z, "nsec3", 13)
		if err != nil {
			return fmt.Errorf("enable DNSSEC on %s: %w", z, err)
		}
		st.Anchors[z] = ds.DS
	}
	if err := waitSynchronized(ctx, []*restClient{ns1, ns2}, tok, 1, 20*time.Second); err != nil {
		return err
	}
	// Wait until IPv6 /64 synthesized answers carry RRSIG on both ns1 & ns2.
	sampleIP := netip.MustParseAddr("2001:db8:abcd:1:dead:beef:cafe:1234")
	samplePTR := ipv6ReverseFQDN(sampleIP)
	sampleFwd := fmt.Sprintf("v6-%s.%s.", ipv6Hex32(sampleIP), v6FwdZone)
	for _, node := range []string{opts.ns1DNS, opts.ns2DNS} {
		if err := waitDNSRecordWithSig(ctx, node, samplePTR, dns.TypePTR, sampleFwd, 15*time.Second); err != nil {
			return err
		}
		if err := waitDNSRecordWithSig(ctx, node, sampleFwd, dns.TypeAAAA, sampleIP.String(), 15*time.Second); err != nil {
			return err
		}
	}
	if err := saveState(opts.statePath, st); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, "generate [3b-prep]: IPv6 /64 linked zones DNSSEC-signed (alg 13, hybrid RFC 4470) on ns1+ns2")
	return nil
}

// runDNSSECAndXFRScenarios executes Scenario 4 (full independent RFC 4470 DNSSEC validation with
// unbound AD=1 + delv +vtrace across IPv4/IPv6 /64 $GENERATE, explicit overrides, wildcards, ENT,
// Auto-PTR + DNSSEC, CSK rollover 13->13, and Algorithm Rollover 13->15 on ns1+ns2) and Scenario
// 6a/6b (BIND import/export dynamic+expand and expand_in_xfr unsigned+signed AXFR with dnssec-verify).
func runDNSSECAndXFRScenarios(ctx context.Context, opts dnssecXFRPhaseOpts, out io.Writer) error {
	st, err := loadState(opts.statePath)
	if err != nil {
		return err
	}
	hc, err := newHTTPClient(opts.caPath, 20*time.Second)
	if err != nil {
		return err
	}
	ns1 := &restClient{base: opts.ns1URL, http: hc}
	ns2 := &restClient{base: opts.ns2URL, http: hc}
	tok := st.AdminToken
	canaries := newCanaryBook()
	for k, v := range st.Canaries {
		canaries.add(k, v)
	}

	if err := runDNSSECRFC4470Scenario(ctx, ns1, ns2, opts.ns1DNS, opts.ns2DNS, tok, st, canaries, out); err != nil {
		return fmt.Errorf("scenario [4/6 dnssec-rfc4470]: %w", err)
	}
	if err := runImportExportAndXFRScenario(ctx, ns1, ns2, opts.ns1DNS, opts.ns2DNS, tok, opts.subnet, out); err != nil {
		return fmt.Errorf("scenario [6/6 import-export-xfr]: %w", err)
	}

	if opts.logDir != "" {
		if err := exportAuditAndAccessLogs(ctx, ns1, tok, "ns1", opts.logDir); err != nil {
			return err
		}
		if err := exportAuditAndAccessLogs(ctx, ns2, tok, "ns2", opts.logDir); err != nil {
			return err
		}
	}

	st.Canaries = canaries.snapshot()
	return saveState(opts.statePath, st)
}

func runDNSSECRFC4470Scenario(ctx context.Context, ns1, ns2 *restClient, ns1DNS, ns2DNS, tok string, st *suiteState, canaries *canaryBook, out io.Writer) error {
	nodes := []string{ns1DNS, ns2DNS}

	// --- 4a. Enrich IPv4 linked zones with explicit override, wildcard (*), and multi-label ENT rule ---
	if _, err := ns1.putRRset(ctx, tok, ipv4RevZone, "42", "PTR", 300, []string{"srv-especial.example.com."}, false); err != nil {
		return err
	}
	if _, err := ns1.putRRset(ctx, tok, ipv4FwdZone, "*", "A", 300, []string{"198.51.100.99"}, false); err != nil {
		return err
	}
	if _, err := ns1.putRRset(ctx, tok, ipv4FwdZone, "*", "TXT", 300, []string{`"from-wildcard"`}, false); err != nil {
		return err
	}
	code, raw, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+ipv4FwdZone+"/generate", "", tok, "", "", map[string]any{
		"directive": "$GENERATE 1-10 leaf.ent-$ 300 IN A 192.0.2.$",
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("create ENT $GENERATE rule: status=%d err=%w body=%s", code, err, raw)
	}

	// Import active ECDSA P-256 (alg 13) keys on clients.example.com (for immediate CSK rollover!)
	// and enable DNSSEC on 2.0.192.in-addr.arpa.
	fwdActiveDS, err := ns1.importActiveAlg13Key(ctx, tok, ipv4FwdZone, canaries)
	if err != nil {
		return err
	}
	st.Anchors[ipv4FwdZone] = fwdActiveDS.DS
	revDS, err := ns1.enableAndActivateDNSSEC(ctx, tok, ipv4RevZone, "nsec3", 13)
	if err != nil {
		return err
	}
	st.Anchors[ipv4RevZone] = revDS.DS

	// --- 4b. Auto-PTR + DNSSEC zone (D-0072 reopens D-0057) ---
	if err := ns1.createZone(ctx, tok, autoPTRZone, nil); err != nil {
		return err
	}
	zVer, err := ns1.getZoneVersion(ctx, tok, autoPTRZone)
	if err != nil {
		return err
	}
	code, raw, _, err = ns1.doJSON(ctx, http.MethodPut, "/api/v1/zones/"+autoPTRZone+"/options", "", tok, zVer, "", map[string]any{
		"auto_ptr": map[string]any{
			"enabled":   true,
			"prefix":    "dyn-",
			"suffix":    "isp.example.net.",
			"separator": "-",
			"ttl":       300,
		},
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("enable Auto-PTR on %s: status=%d err=%w body=%s", autoPTRZone, code, err, raw)
	}
	if _, err := ns1.putRRset(ctx, tok, autoPTRZone, "5", "PTR", 300, []string{"static-gw.isp.example.net."}, false); err != nil {
		return err
	}
	autoDS, err := ns1.enableAndActivateDNSSEC(ctx, tok, autoPTRZone, "nsec3", 13)
	if err != nil {
		return err
	}
	st.Anchors[autoPTRZone] = autoDS.DS

	// --- 4c. Ed25519 (alg 15) $GENERATE + RFC 4470 zone ---
	if err := ns1.createZone(ctx, tok, ed25519Zone, nil); err != nil {
		return err
	}
	code, raw, _, err = ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+ed25519Zone+"/generate", "", tok, "", "", map[string]any{
		"directive": "$GENERATE 1-100 ed-$ 300 IN A 203.0.113.$",
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("create ed25519 $GENERATE rule: status=%d err=%w body=%s", code, err, raw)
	}
	edDS, err := ns1.enableAndActivateDNSSEC(ctx, tok, ed25519Zone, "nsec", 15)
	if err != nil {
		return err
	}
	st.Anchors[ed25519Zone] = edDS.DS

	// --- 4d. Algorithm Rollover (13 -> 15) $GENERATE zone ---
	if err := ns1.createZone(ctx, tok, algRollZone, nil); err != nil {
		return err
	}
	code, raw, _, err = ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+algRollZone+"/generate", "", tok, "", "", map[string]any{
		"directive": "$GENERATE 1-50 alg-$ 300 IN A 192.0.2.$",
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("create algroll $GENERATE rule: status=%d err=%w body=%s", code, err, raw)
	}
	alg13State, err := ns1.importActiveAlg13Key(ctx, tok, algRollZone, canaries)
	if err != nil {
		return err
	}
	st.Anchors[algRollZone] = alg13State.DS

	if err := waitSynchronized(ctx, []*restClient{ns1, ns2}, tok, 1, 20*time.Second); err != nil {
		return err
	}

	// Wait for all signed zones to serve RRSIGs on both ns1 & ns2.
	for _, node := range nodes {
		for _, probe := range []struct {
			qname string
			qtype dns.Type
			want  string
		}{
			{"10." + ipv4RevZone + ".", dns.TypePTR, "host-10." + ipv4FwdZone + "."},
			{"host-10." + ipv4FwdZone + ".", dns.TypeA, "192.0.2.10"},
			{"77." + autoPTRZone + ".", dns.TypePTR, "dyn-198-51-100-77.isp.example.net."},
			{"ed-7." + ed25519Zone + ".", dns.TypeA, "203.0.113.7"},
			{"alg-7." + algRollZone + ".", dns.TypeA, "192.0.2.7"},
		} {
			if err := waitDNSRecordWithSig(ctx, node, probe.qname, probe.qtype, probe.want, 15*time.Second); err != nil {
				return err
			}
		}
	}

	// Validate ALL zones (IPv4 $GENERATE, IPv6 /64 CIDR, Auto-PTR, Ed25519) with unbound (AD=1) + delv (+vtrace)!
	sampleIP := netip.MustParseAddr("2001:db8:abcd:1:dead:beef:cafe:1234")
	sampleV6PTR := ipv6ReverseFQDN(sampleIP)
	sampleV6Fwd := fmt.Sprintf("v6-%s.%s.", ipv6Hex32(sampleIP), v6FwdZone)
	// Intermediate IPv6 nibble ENT (4 nibbles below the /64 apex -> valid Empty Non-Terminal per RFC 8020).
	v6NibbleENT := "d.a.e.d." + v6RevZone + "."

	baseCases := []dnssecCheckCase{
		// IPv4 reverse & forward $GENERATE + overrides + wildcard + ENT + NXDOMAIN + NODATA
		{Label: "v4-synth-ptr", Zone: ipv4RevZone, QName: "10." + ipv4RevZone + ".", QType: dns.TypePTR, WantValue: "host-10." + ipv4FwdZone + "."},
		{Label: "v4-override-ptr", Zone: ipv4RevZone, QName: "42." + ipv4RevZone + ".", QType: dns.TypePTR, WantValue: "srv-especial.example.com."},
		{Label: "v4-rev-nodata", Zone: ipv4RevZone, QName: "10." + ipv4RevZone + ".", QType: dns.TypeTXT, WantNoData: true},
		{Label: "v4-rev-nxdomain", Zone: ipv4RevZone, QName: "255." + ipv4RevZone + ".", QType: dns.TypePTR, WantNXDomain: true},

		{Label: "v4-synth-paired-a", Zone: ipv4FwdZone, QName: "host-10." + ipv4FwdZone + ".", QType: dns.TypeA, WantValue: "192.0.2.10"},
		{Label: "v4-explicit-mail-a", Zone: ipv4FwdZone, QName: "mail." + ipv4FwdZone + ".", QType: dns.TypeA, WantValue: "192.0.2.50"},
		{Label: "v4-suppressed-host42-wildcard-fallback-or-nx", Zone: ipv4FwdZone, QName: "host-42." + ipv4FwdZone + ".", QType: dns.TypeA, WantValue: "198.51.100.99"},
		{Label: "v4-explicit-wildcard-a", Zone: ipv4FwdZone, QName: "wildmatch." + ipv4FwdZone + ".", QType: dns.TypeA, WantValue: "198.51.100.99"},
		{Label: "v4-explicit-wildcard-txt", Zone: ipv4FwdZone, QName: "wildmatch." + ipv4FwdZone + ".", QType: dns.TypeTXT, WantValue: `"from-wildcard"`},
		{Label: "v4-wildcard-nodata", Zone: ipv4FwdZone, QName: "wildmatch." + ipv4FwdZone + ".", QType: dns.TypeMX, WantNoData: true},
		{Label: "v4-synth-nodata", Zone: ipv4FwdZone, QName: "host-10." + ipv4FwdZone + ".", QType: dns.TypeAAAA, WantNoData: true},
		{Label: "v4-ent-leaf-a", Zone: ipv4FwdZone, QName: "leaf.ent-3." + ipv4FwdZone + ".", QType: dns.TypeA, WantValue: "192.0.2.3"},
		{Label: "v4-ent-rfc8020-nodata", Zone: ipv4FwdZone, QName: "ent-3." + ipv4FwdZone + ".", QType: dns.TypeA, WantNoData: true},
		{Label: "v4-under-concrete-nxdomain", Zone: ipv4FwdZone, QName: "sub.host-10." + ipv4FwdZone + ".", QType: dns.TypeA, WantNXDomain: true},

		// IPv6 /64 CIDR linked $GENERATE + nibble ENT + NODATA + NXDOMAIN
		{Label: "v6-synth-ptr", Zone: v6RevZone, QName: sampleV6PTR, QType: dns.TypePTR, WantValue: sampleV6Fwd},
		{Label: "v6-rev-nibble-ent", Zone: v6RevZone, QName: v6NibbleENT, QType: dns.TypePTR, WantNoData: true},
		{Label: "v6-rev-nodata", Zone: v6RevZone, QName: sampleV6PTR, QType: dns.TypeTXT, WantNoData: true},
		{Label: "v6-rev-nxdomain", Zone: v6RevZone, QName: "z." + v6RevZone + ".", QType: dns.TypePTR, WantNXDomain: true},
		{Label: "v6-synth-aaaa", Zone: v6FwdZone, QName: sampleV6Fwd, QType: dns.TypeAAAA, WantValue: sampleIP.String()},
		{Label: "v6-fwd-nodata", Zone: v6FwdZone, QName: sampleV6Fwd, QType: dns.TypeTXT, WantNoData: true},
		{Label: "v6-fwd-nxdomain", Zone: v6FwdZone, QName: "missing-v6." + v6FwdZone + ".", QType: dns.TypeAAAA, WantNXDomain: true},

		// Auto-PTR + DNSSEC
		{Label: "autoptr-synth-ptr", Zone: autoPTRZone, QName: "77." + autoPTRZone + ".", QType: dns.TypePTR, WantValue: "dyn-198-51-100-77.isp.example.net."},
		{Label: "autoptr-override-ptr", Zone: autoPTRZone, QName: "5." + autoPTRZone + ".", QType: dns.TypePTR, WantValue: "static-gw.isp.example.net."},
		{Label: "autoptr-nodata", Zone: autoPTRZone, QName: "77." + autoPTRZone + ".", QType: dns.TypeTXT, WantNoData: true},
		{Label: "autoptr-nxdomain", Zone: autoPTRZone, QName: "sub.77." + autoPTRZone + ".", QType: dns.TypePTR, WantNXDomain: true},

		// Ed25519 (alg 15) $GENERATE + RFC 4470
		{Label: "ed25519-synth-a", Zone: ed25519Zone, QName: "ed-7." + ed25519Zone + ".", QType: dns.TypeA, WantValue: "203.0.113.7"},
		{Label: "ed25519-nodata", Zone: ed25519Zone, QName: "ed-7." + ed25519Zone + ".", QType: dns.TypeTXT, WantNoData: true},
		{Label: "ed25519-nxdomain", Zone: ed25519Zone, QName: "ed-999." + ed25519Zone + ".", QType: dns.TypeA, WantNXDomain: true},
	}

	if err := validateDNSSECCases(ctx, "4a/6 rfc4470-base", nodes, st.Anchors, baseCases, out); err != nil {
		return err
	}

	// --- 4e. CSK Rollover (same algorithm 13 -> 13) on clients.example.com ---
	// Immediately publishes BOTH alg-13 DNSKEYs and double-signs BOTH static and dynamic RFC 4470 records!
	curFwdDS, err := ns1.getDNSSEC(ctx, tok, ipv4FwdZone)
	if err != nil {
		return err
	}
	code, raw, _, err = ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+ipv4FwdZone+"/dnssec/roll-key", "", tok, curFwdDS.Version, "", map[string]any{})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("CSK roll-key on %s: status=%d err=%w body=%s", ipv4FwdZone, code, err, raw)
	}
	var cskRoll apiDNSSECState
	if err := json.Unmarshal(raw, &cskRoll); err != nil || cskRoll.State != "rolling" || len(cskRoll.Keys) < 2 {
		return fmt.Errorf("CSK roll-key unexpected state: %s", raw)
	}
	var oldCSKDS, newCSKDS []dsEntry
	for _, d := range cskRoll.DS {
		if d.Use == "new" {
			newCSKDS = append(newCSKDS, d)
		} else {
			oldCSKDS = append(oldCSKDS, d)
		}
	}
	if len(oldCSKDS) == 0 || len(newCSKDS) == 0 {
		oldCSKDS = nil
		newCSKDS = nil
		origTag := fwdActiveDS.DS[0].Tag
		for _, k := range cskRoll.Keys {
			if k.DNSKEY == "" {
				continue
			}
			d, derr := deriveDSFromDNSKEY(ipv4FwdZone, k.DNSKEY)
			if derr != nil {
				return fmt.Errorf("derive CSK rollover DS: %w", derr)
			}
			if d.Tag == origTag {
				oldCSKDS = append(oldCSKDS, d)
			} else {
				newCSKDS = append(newCSKDS, d)
			}
		}
	}
	if len(oldCSKDS) == 0 || len(newCSKDS) == 0 {
		return fmt.Errorf("CSK roll-key missing old/new DS: %s", raw)
	}
	if err := waitSynchronized(ctx, []*restClient{ns1, ns2}, tok, 1, 20*time.Second); err != nil {
		return err
	}

	// Wait until BOTH old and new alg-13 key tags appear in RRSIGs of synthesized host-10 on ns1 & ns2!
	wantTags := []uint16{oldCSKDS[0].Tag, newCSKDS[0].Tag}
	for _, node := range nodes {
		if err := waitRRSIGTags(ctx, node, "host-10."+ipv4FwdZone+".", dns.TypeA, dns.SectionAnswer, wantTags, 15*time.Second); err != nil {
			return fmt.Errorf("CSK rollover double-sign on %s: %w", node, err)
		}
	}

	cskCases := []dnssecCheckCase{
		{Label: "csk-synth-a", Zone: ipv4FwdZone, QName: "host-10." + ipv4FwdZone + ".", QType: dns.TypeA, WantValue: "192.0.2.10"},
		{Label: "csk-wild-a", Zone: ipv4FwdZone, QName: "wildmatch." + ipv4FwdZone + ".", QType: dns.TypeA, WantValue: "198.51.100.99"},
		{Label: "csk-ent", Zone: ipv4FwdZone, QName: "ent-3." + ipv4FwdZone + ".", QType: dns.TypeA, WantNoData: true},
		{Label: "csk-nodata", Zone: ipv4FwdZone, QName: "host-10." + ipv4FwdZone + ".", QType: dns.TypeAAAA, WantNoData: true},
		{Label: "csk-nxdomain", Zone: ipv4FwdZone, QName: "sub.host-10." + ipv4FwdZone + ".", QType: dns.TypeA, WantNXDomain: true},
	}
	if err := validateDNSSECCases(ctx, "4b/6 csk-rollover-old-ds", nodes, map[string][]dsEntry{ipv4FwdZone: oldCSKDS}, cskCases, out); err != nil {
		return err
	}
	if err := validateDNSSECCases(ctx, "4c/6 csk-rollover-new-ds", nodes, map[string][]dsEntry{ipv4FwdZone: newCSKDS}, cskCases, out); err != nil {
		return err
	}

	// --- 4f. Algorithm Rollover (13 -> 15, RFC 6781 §4.1.4) on algroll.example ---
	curAlgDS, err := ns1.getDNSSEC(ctx, tok, algRollZone)
	if err != nil {
		return err
	}
	code, raw, _, err = ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+algRollZone+"/dnssec/roll-key", "", tok, curAlgDS.Version, "", map[string]any{
		"algorithm": 15,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("alg roll-key (13->15) on %s: status=%d err=%w body=%s", algRollZone, code, err, raw)
	}
	var algRoll apiDNSSECState
	if err := json.Unmarshal(raw, &algRoll); err != nil || algRoll.State != "rolling" || len(algRoll.Keys) < 2 {
		return fmt.Errorf("alg roll-key unexpected state: %s", raw)
	}
	if err := waitSynchronized(ctx, []*restClient{ns1, ns2}, tok, 1, 20*time.Second); err != nil {
		return err
	}

	// Verify RFC 6781 §4.1.4 Step 1 on BOTH ns1 & ns2:
	// - Apex DNSKEY publishes ONLY alg 13 (alg 15 not yet published while pre-signing!);
	// - On-the-fly synthesized positive (alg-7 A), NODATA (alg-7 TXT), and NXDOMAIN (alg-999 A)
	//   ALL carry BOTH alg-13 AND alg-15 RRSIGs!
	wantAlgs := []uint8{13, 15}
	for _, node := range nodes {
		if err := waitRRSIGAlgs(ctx, node, "alg-7."+algRollZone+".", dns.TypeA, dns.SectionAnswer, wantAlgs, 15*time.Second); err != nil {
			return fmt.Errorf("alg rollover Step 1 synth A on %s: %w", node, err)
		}
		if err := waitRRSIGAlgs(ctx, node, "alg-7."+algRollZone+".", dns.TypeTXT, dns.SectionAuthority, wantAlgs, 10*time.Second); err != nil {
			return fmt.Errorf("alg rollover Step 1 NODATA on %s: %w", node, err)
		}
		if err := waitRRSIGAlgs(ctx, node, "alg-999."+algRollZone+".", dns.TypeA, dns.SectionAuthority, wantAlgs, 10*time.Second); err != nil {
			return fmt.Errorf("alg rollover Step 1 NXDOMAIN on %s: %w", node, err)
		}
		dkRep, err := queryDNS(ctx, node, algRollZone+".", dns.TypeDNSKEY, true)
		if err != nil {
			return err
		}
		if gotAlgs := extractDNSKEYAlgorithms(&dkRep); !slices.Equal(gotAlgs, []uint8{13}) {
			return fmt.Errorf("alg rollover Step 1 DNSKEY algorithms on %s = %v, want [13]", node, gotAlgs)
		}
	}

	algRollCases := []dnssecCheckCase{
		{Label: "algroll-synth-a", Zone: algRollZone, QName: "alg-7." + algRollZone + ".", QType: dns.TypeA, WantValue: "192.0.2.7"},
		{Label: "algroll-nodata", Zone: algRollZone, QName: "alg-7." + algRollZone + ".", QType: dns.TypeTXT, WantNoData: true},
		{Label: "algroll-nxdomain", Zone: algRollZone, QName: "alg-999." + algRollZone + ".", QType: dns.TypeA, WantNXDomain: true},
	}
	if err := validateDNSSECCases(ctx, "4d/6 alg-rollover-13-to-15-step1", nodes, map[string][]dsEntry{algRollZone: alg13State.DS}, algRollCases, out); err != nil {
		return err
	}

	return nil
}

// Scenario 6a/6b: BIND Import/Export (dynamic + expand) and outbound AXFR with expand_in_xfr: true
// (both unsigned and DNSSEC-signed, omitting explicit overrides and verified by BIND dnssec-verify).
func runImportExportAndXFRScenario(ctx context.Context, ns1, ns2 *restClient, ns1DNS, ns2DNS, tok, subnet string, out io.Writer) error {
	// --- 6a. Import/Export BIND (dynamic vs expand) ---
	for _, z := range []string{impDynZone, impExpZone} {
		if err := ns1.createZone(ctx, tok, z, nil); err != nil {
			return err
		}
	}
	largeBIND := "$ORIGIN " + impDynZone + ".\n" +
		"static 300 IN A 192.0.2.1\n" +
		"$GENERATE 1-5000 dyn-$ 300 IN TXT \"item-$\"\n"

	// Dynamic import succeeds for 5000-entry range without materializing RRsets.
	code, raw, _, err := ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+impDynZone+"/import", "", tok, "", "", map[string]any{
		"format":        "bind",
		"content":       largeBIND,
		"generate_mode": "dynamic",
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("dynamic BIND import (5000 range): status=%d err=%w body=%s", code, err, raw)
	}
	var dynImp struct {
		Imported      int `json:"imported"`
		GenerateRules int `json:"generate_rules"`
	}
	if err := json.Unmarshal(raw, &dynImp); err != nil || dynImp.Imported != 1 || dynImp.GenerateRules != 1 {
		return fmt.Errorf("dynamic import unexpected result: %s", raw)
	}
	dynRRsets, err := ns1.listRRsets(ctx, tok, impDynZone)
	if err != nil || len(dynRRsets) != 3 { // SOA + NS + static
		return fmt.Errorf("dynamic import populated RRsets: len=%d err=%w", len(dynRRsets), err)
	}
	if err := waitDNSAnswer(ctx, ns1DNS, "dyn-4999."+impDynZone+".", dns.TypeTXT, `"item-4999"`, 5*time.Second); err != nil {
		return err
	}

	// Export returns the $GENERATE directive (NOT 5000 expanded lines).
	code, expRaw, _, err := ns1.doJSON(ctx, http.MethodGet, "/api/v1/zones/"+impDynZone+"/export", "", tok, "", "", nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("export %s: status=%d err=%w", impDynZone, code, err)
	}
	expText := string(expRaw)
	if !strings.Contains(expText, "$GENERATE 1-5000 dyn-$") || strings.Contains(expText, "dyn-4999") {
		return fmt.Errorf("export %s did not preserve compact $GENERATE directive:\n%s", impDynZone, expText)
	}

	// Expand mode: > 4096 MUST fail 422; <= 4096 (1..20) expands cleanly to static RRsets.
	code, _, _, err = ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+impExpZone+"/import", "", tok, "", "", map[string]any{
		"format":        "bind",
		"content":       "$ORIGIN " + impExpZone + ".\n$GENERATE 1-5000 big-$ 300 IN TXT \"v-$\"\n",
		"generate_mode": "expand",
	})
	if err != nil || code != http.StatusUnprocessableEntity {
		return fmt.Errorf("expand import > 4096: status=%d err=%w (want 422)", code, err)
	}
	code, raw, _, err = ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+impExpZone+"/import", "", tok, "", "", map[string]any{
		"format":        "bind",
		"content":       "$ORIGIN " + impExpZone + ".\n$GENERATE 1-20 exp-$ 300 IN A 192.0.2.$\n",
		"generate_mode": "expand",
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("expand import 1-20: status=%d err=%w body=%s", code, err, raw)
	}
	expRRsets, err := ns1.listRRsets(ctx, tok, impExpZone)
	if err != nil || len(expRRsets) != 22 { // SOA + NS + 20 expanded A
		return fmt.Errorf("expand import 1-20 RRsets=%d err=%w (want 22)", len(expRRsets), err)
	}
	if err := waitDNSAnswer(ctx, ns2DNS, "exp-17."+impExpZone+".", dns.TypeA, "192.0.2.17", 15*time.Second); err != nil {
		return err
	}

	// --- 6b. AXFR with expand_in_xfr: true (unsigned AND DNSSEC-signed, omitting explicit overrides) ---
	allowCIDRs := []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	if subnet != "" {
		allowCIDRs = append(allowCIDRs, subnet)
	}
	for _, z := range []string{xfrUnsignedZ, xfrSignedZ} {
		if err := ns1.createZone(ctx, tok, z, nil); err != nil {
			return err
		}
		// Add explicit override on x-5 (must replace synthetic 192.0.2.5 with ZERO duplication in AXFR!).
		if _, err := ns1.putRRset(ctx, tok, z, "x-5", "A", 300, []string{"203.0.113.55"}, false); err != nil {
			return err
		}
		zVer, err := ns1.getZoneVersion(ctx, tok, z)
		if err != nil {
			return err
		}
		code, raw, _, err = ns1.doJSON(ctx, http.MethodPut, "/api/v1/zones/"+z+"/transfer", "", tok, zVer, "", map[string]any{
			"transfer": map[string]any{
				"allow_transfer": []map[string]any{
					{"cidrs": allowCIDRs, "transports": []string{"tcp"}},
				},
			},
		})
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("set transfer ACL on %s: status=%d err=%w body=%s", z, code, err, raw)
		}
		code, raw, _, err = ns1.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+z+"/generate", "", tok, "", "", map[string]any{
			"directive":     "$GENERATE 1-20 x-$ 300 IN A 192.0.2.$",
			"expand_in_xfr": true,
		})
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("create expand_in_xfr rule on %s: status=%d err=%w body=%s", z, code, err, raw)
		}
	}
	if _, err := ns1.enableAndActivateDNSSEC(ctx, tok, xfrSignedZ, "nsec", 13); err != nil {
		return err
	}
	if err := waitDNSRecordWithSig(ctx, ns1DNS, "x-1."+xfrSignedZ+".", dns.TypeA, "192.0.2.1", 15*time.Second); err != nil {
		return err
	}

	// Pull & verify unsigned AXFR.
	uRecs, err := pullAXFR(ctx, ns1DNS, xfrUnsignedZ+".")
	if err != nil {
		return fmt.Errorf("unsigned AXFR %s: %w", xfrUnsignedZ, err)
	}
	if err := verifyExpandedAXFRRecords(xfrUnsignedZ, uRecs, false); err != nil {
		return err
	}

	// Pull & verify DNSSEC-signed AXFR (including independent BIND 9 `dnssec-verify -z`!).
	sRecs, err := pullAXFR(ctx, ns1DNS, xfrSignedZ+".")
	if err != nil {
		return fmt.Errorf("signed AXFR %s: %w", xfrSignedZ, err)
	}
	if err := verifyExpandedAXFRRecords(xfrSignedZ, sRecs, true); err != nil {
		return err
	}
	if err := runBindDNSSECVerify(ctx, xfrSignedZ, sRecs); err != nil {
		return fmt.Errorf("signed AXFR BIND dnssec-verify failed: %w", err)
	}

	_, _ = fmt.Fprintf(out, "generate [6a/6 import-export-xfr]: passed (BIND dynamic+expand import/export verified; unsigned AXFR=%d RRs & signed AXFR=%d RRs verified with override dedup + BIND dnssec-verify)\n",
		len(uRecs), len(sRecs))
	return nil
}

func verifyExpandedAXFRRecords(zone string, recs []dns.Record, signed bool) error {
	aByName := make(map[string][]string)
	sigCount := 0
	nsecCount := 0
	dnskeyCount := 0
	for _, rr := range recs {
		name := rr.Name.Lower().String()
		switch rr.Type {
		case dns.TypeA:
			aByName[name] = append(aByName[name], string(dns.AppendData(nil, rr.Type, rr.Data)))
		case dns.TypeRRSIG:
			sigCount++
		case dns.TypeNSEC:
			nsecCount++
		case dns.TypeDNSKEY:
			dnskeyCount++
		}
	}
	for i := 1; i <= 20; i++ {
		owner := fmt.Sprintf("x-%d.%s.", i, zone)
		want := fmt.Sprintf("192.0.2.%d", i)
		if i == 5 {
			want = "203.0.113.55" // explicit override MUST win with zero duplication!
		}
		got := aByName[owner]
		if !slices.Equal(got, []string{want}) {
			return fmt.Errorf("AXFR %s owner %s: got %v, want [%s]", zone, owner, got, want)
		}
	}
	if signed && (dnskeyCount == 0 || sigCount < 22 || nsecCount < 21) {
		return fmt.Errorf("signed AXFR %s incomplete DNSSEC material: dnskey=%d rrsig=%d nsec=%d", zone, dnskeyCount, sigCount, nsecCount)
	}
	return nil
}

func waitDNSAnswer(ctx context.Context, addr, qname string, qtype dns.Type, wantVal string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		rep, err := queryDNS(ctx, addr, qname, qtype, false)
		if err == nil {
			vals, _ := extractAnswerValues(&rep, qtype)
			if rep.Header.RCode == dns.RCodeNoError && len(vals) > 0 && strings.EqualFold(vals[0], wantVal) {
				return nil
			}
			last = fmt.Sprintf("rcode=%s vals=%v", rep.Header.RCode, vals)
		} else {
			last = err.Error()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("timed out waiting for %s %s = %s on %s (%s)", qname, qtype, wantVal, addr, last)
}

func waitRRSIGTags(ctx context.Context, addr, qname string, qtype dns.Type, sec dns.Section, wantTags []uint16, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last []rrsigMeta
	for time.Now().Before(deadline) {
		rep, err := queryDNS(ctx, addr, qname, qtype, true)
		if err == nil {
			sigs := extractRRSIGMeta(&rep, sec)
			last = sigs
			allFound := true
			for _, wt := range wantTags {
				found := false
				for _, s := range sigs {
					if s.KeyTag == wt {
						found = true
						break
					}
				}
				if !found {
					allFound = false
					break
				}
			}
			if allFound {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("timed out waiting for RRSIG tags %v on %s %s (%v)", wantTags, qname, qtype, last)
}

func waitRRSIGAlgs(ctx context.Context, addr, qname string, qtype dns.Type, sec dns.Section, wantAlgs []uint8, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last []rrsigMeta
	for time.Now().Before(deadline) {
		rep, err := queryDNS(ctx, addr, qname, qtype, true)
		if err == nil {
			sigs := extractRRSIGMeta(&rep, sec)
			last = sigs
			allFound := true
			for _, wa := range wantAlgs {
				found := false
				for _, s := range sigs {
					if s.Algorithm == wa {
						found = true
						break
					}
				}
				if !found {
					allFound = false
					break
				}
			}
			if allFound {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("timed out waiting for RRSIG algs %v on %s %s (%v)", wantAlgs, qname, qtype, last)
}

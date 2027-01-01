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
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type nodeEndpoint struct {
	Name       string `json:"name"`
	Container  string `json:"container"`
	HTTPSURL   string `json:"https_url"`
	DNSAddr    string `json:"dns_addr"`
	MetricsURL string `json:"metrics_url"`
	IP         string `json:"ip"`
}

type suiteConfig struct {
	Nodes          []nodeEndpoint `json:"nodes"`
	StrictNode     nodeEndpoint   `json:"strict_node"`
	ACMEControlURL string         `json:"acme_control_url"`
	DNSControlURL  string         `json:"dns_control_url"`
	CAPath         string         `json:"ca_path"`
	CAKeyPath      string         `json:"ca_key_path"`
	UDNSBin        string         `json:"udns_bin"`
	BootPass       string         `json:"boot_pass"`
	PermPass       string         `json:"perm_pass"`
	StrictBootPass string         `json:"strict_boot_pass"`
	StrictPermPass string         `json:"strict_perm_pass"`
	EABHMAC        string         `json:"eab_hmac"`
	StateOut       string         `json:"state_out"`
	ExportDir      string         `json:"export_dir"`
}

type scenarioCtx struct {
	cfg               suiteConfig
	hc                *http.Client
	plainHC           *http.Client
	nodes             []*restClient
	strict            *restClient
	cookie            string
	adminTok          string
	strictTok         string
	canaries          map[string]string
	dockerFn          func(ctx context.Context, args ...string) (string, error)
	postElectionGrace time.Duration
	out               io.Writer
}

func defaultDockerCmd(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // G204: test harness docker control
	raw, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(raw)), err
}

func (s *scenarioCtx) addCanary(k, v string) {
	if len(v) >= 8 {
		s.canaries[k] = v
	}
}

func (s *scenarioCtx) getACMEStats(ctx context.Context) (acmeMockStats, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.ACMEControlURL+"/control/stats", nil)
	if err != nil {
		return acmeMockStats{}, err
	}
	resp, err := s.plainHC.Do(req)
	if err != nil {
		return acmeMockStats{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var st acmeMockStats
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return acmeMockStats{}, err
	}
	return st, nil
}

func (s *scenarioCtx) setARIImmediate(ctx context.Context, immediate bool) error {
	b, err := json.Marshal(map[string]bool{"immediate": immediate})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.ACMEControlURL+"/control/ari-immediate", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.plainHC.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("set ARI immediate=%t: status=%d", immediate, resp.StatusCode)
	}
	return nil
}

func (s *scenarioCtx) setDelegation(ctx context.Context, zone string, nsNames []string, targetIP string) error {
	b, err := json.Marshal(zoneDelegation{Zone: zone, NSNames: nsNames, TargetIP: targetIP})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.DNSControlURL+"/control/delegate", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.plainHC.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("set delegation %s: status=%d", zone, resp.StatusCode)
	}
	return nil
}

func (s *scenarioCtx) refreshNodePorts(ctx context.Context, idx int) error {
	cname := s.cfg.Nodes[idx].Container
	portOf := func(spec string) (string, error) {
		outStr, err := s.dockerFn(ctx, "port", cname, spec)
		if err != nil {
			return "", fmt.Errorf("docker port %s %s: %w (%s)", cname, spec, err, outStr)
		}
		line, _, _ := strings.Cut(strings.TrimSpace(outStr), "\n")
		line = strings.TrimSpace(line)
		if line == "" {
			return "", fmt.Errorf("empty docker port for %s %s", cname, spec)
		}
		return line, nil
	}
	httpsAddr, err := portOf("2443/tcp")
	if err != nil {
		return err
	}
	dnsAddr, err := portOf("53/udp")
	if err != nil {
		return err
	}
	metAddr, err := portOf("2055/tcp")
	if err != nil {
		return err
	}
	s.cfg.Nodes[idx].HTTPSURL = "https://" + httpsAddr
	s.cfg.Nodes[idx].DNSAddr = dnsAddr
	s.cfg.Nodes[idx].MetricsURL = "http://" + metAddr
	s.nodes[idx].base = s.cfg.Nodes[idx].HTTPSURL
	return nil
}

func (s *scenarioCtx) refreshStrictPorts(ctx context.Context) error {
	cname := s.cfg.StrictNode.Container
	portOf := func(spec string) (string, error) {
		outStr, err := s.dockerFn(ctx, "port", cname, spec)
		if err != nil {
			return "", fmt.Errorf("docker port %s %s: %w (%s)", cname, spec, err, outStr)
		}
		line, _, _ := strings.Cut(strings.TrimSpace(outStr), "\n")
		line = strings.TrimSpace(line)
		if line == "" {
			return "", fmt.Errorf("empty docker port for %s %s", cname, spec)
		}
		return line, nil
	}
	httpsAddr, err := portOf("2443/tcp")
	if err != nil {
		return err
	}
	metAddr, err := portOf("2055/tcp")
	if err != nil {
		return err
	}
	s.cfg.StrictNode.HTTPSURL = "https://" + httpsAddr
	s.cfg.StrictNode.MetricsURL = "http://" + metAddr
	if s.strict != nil {
		s.strict.base = s.cfg.StrictNode.HTTPSURL
	}
	return nil
}

func (s *scenarioCtx) waitNodesConnected(ctx context.Context, idxs []int, wantPeers int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		okAll := true
		for _, idx := range idxs {
			code, raw, _, err := s.nodes[idx].doReq(ctx, http.MethodGet, "/api/v1/status", "", s.adminTok, nil, nil)
			if err != nil || code != http.StatusOK {
				okAll = false
				last = fmt.Sprintf("ns%d status=%d err=%v", idx+1, code, err)
				break
			}
			var st struct {
				State          string `json:"state"`
				PeersConnected int    `json:"peers_connected"`
			}
			_ = json.Unmarshal(raw, &st)
			if (st.State != "synchronized" && st.State != "partial") || st.PeersConnected < wantPeers {
				okAll = false
				last = fmt.Sprintf("ns%d state=%s conn=%d/%d", idx+1, st.State, st.PeersConnected, wantPeers)
				break
			}
		}
		if okAll {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("nodes did not reach %d connected peers: %s", wantPeers, last)
}

func (s *scenarioCtx) waitNodesSynced(ctx context.Context, idxs []int, wantPeers int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		okAll := true
		for _, idx := range idxs {
			code, raw, _, err := s.nodes[idx].doReq(ctx, http.MethodGet, "/api/v1/status", "", s.adminTok, nil, nil)
			if err != nil || code != http.StatusOK {
				okAll = false
				last = fmt.Sprintf("ns%d status=%d err=%v", idx+1, code, err)
				break
			}
			var st struct {
				State          string `json:"state"`
				PeersConnected int    `json:"peers_connected"`
				PendingBatches int    `json:"pending_batches"`
			}
			_ = json.Unmarshal(raw, &st)
			if st.State != "synchronized" || st.PeersConnected < wantPeers || st.PendingBatches != 0 {
				okAll = false
				last = fmt.Sprintf("ns%d state=%s conn=%d/%d pending=%d", idx+1, st.State, st.PeersConnected, wantPeers, st.PendingBatches)
				break
			}
		}
		if okAll {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("cluster did not synchronize: %s", last)
}

func runAllMainScenarios(ctx context.Context, cfg suiteConfig, out io.Writer) error {
	hc, err := newHTTPClient(cfg.CAPath, 30*time.Second)
	if err != nil {
		return err
	}
	s := &scenarioCtx{
		cfg:      cfg,
		hc:       hc,
		plainHC:  &http.Client{Timeout: 10 * time.Second},
		nodes:    make([]*restClient, len(cfg.Nodes)),
		canaries: make(map[string]string),
		dockerFn: defaultDockerCmd,
		out:      out,
	}
	for i, n := range cfg.Nodes {
		s.nodes[i] = &restClient{base: n.HTTPSURL, http: hc}
	}
	if cfg.StrictNode.HTTPSURL != "" {
		s.strict = &restClient{base: cfg.StrictNode.HTTPSURL, http: hc}
	}

	s.addCanary("boot_pass", cfg.BootPass)
	s.addCanary("perm_pass", cfg.PermPass)
	s.addCanary("strict_boot_pass", cfg.StrictBootPass)
	s.addCanary("strict_perm_pass", cfg.StrictPermPass)
	s.addCanary("eab_hmac", cfg.EABHMAC)

	// Sign in on ns1 and create global admin token.
	cookie, err := s.nodes[0].signInPermanent(ctx, "admin", cfg.BootPass, cfg.PermPass)
	if err != nil {
		return err
	}
	s.cookie = cookie
	adminTok, err := s.nodes[0].createToken(ctx, cookie, map[string]any{
		"name": "zc-admin", "role": "administrator", "zones": nil, "acme_only": false, "acme_name": nil, "expires_at": nil,
	})
	if err != nil {
		return err
	}
	s.adminTok = adminTok
	s.addCanary("admin_token", adminTok)

	if err := s.waitNodesSynced(ctx, []int{0, 1, 2}, 2, 30*time.Second); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, "zonecerts: 3-node P2P v5 cluster ready and synchronized")

	// Scenario 1: Full ACME issuance (DNSSEC, 2 simultaneous TXTs + external TXT preserved + cleanup,
	// EAB HS256, ACME profile, ARI RFC 9773, keyChange, revokeCert reissue:true, PQC ML-DSA, per-record cert).
	if err := s.runScenario1ACMEFull(ctx); err != nil {
		return fmt.Errorf("scenario 1 (acme-full): %w", err)
	}

	// Scenario 2: Delegation pre-check (iterative with root_hints_file vs resolvers) & CAA (ZeroSSL sectigo.com) with 0 CA calls.
	if err := s.runScenario2DelegationAndCAA(ctx); err != nil {
		return fmt.Errorf("scenario 2 (delegation-caa): %w", err)
	}

	// Scenario 4: Manual upload (short & 1+ year), rotate_on_renew false vs true, atomic binding,
	// PQC key vault + CSR + seed/expanded/both export, history & retention (90d/5y/30y).
	if err := s.runScenario4ManualRotateVaultAndRetention(ctx); err != nil {
		return fmt.Errorf("scenario 4 (manual-vault-retention): %w", err)
	}

	// Scenario 5: Multi-tenant matrix & BOTH modes of configurable controls (keys.* & mcp.zone_certificates_private_key).
	if err := s.runScenario5MultiTenantAndPolicies(ctx); err != nil {
		return fmt.Errorf("scenario 5 (multitenant-policies): %w", err)
	}

	// Scenario 6: Real CLI `udns-server cert pull` (--once, 304, --reload-cmd, 0600/0644, SHA256SUMS, --watch).
	if err := s.runScenario6CertPullCLI(ctx); err != nil {
		return fmt.Errorf("scenario 6 (cert-pull-cli): %w", err)
	}

	// Scenario 3a: Cluster automatic periodic rendezvous hashing election (no POST /renew!),
	// quorum (require_quorum=true), P2P v5 replication, and downloads on ANY node with ETag/304 + SHA256SUMS.
	// Runs after Scenarios 1, 2, 4, 5, 6 so all 3 nodes keep running uninterrupted into their first 5m tick.
	if err := s.runScenario3ClusterAndQuorum(ctx); err != nil {
		return fmt.Errorf("scenario 3 (cluster-quorum): %w", err)
	}

	// Export audit logs, access logs, zone history, and /metrics for Scenario 7 zero-leak scan.
	if cfg.ExportDir != "" {
		if err := s.exportArtifactsForLeakScan(ctx); err != nil {
			return fmt.Errorf("export artifacts for leak scan: %w", err)
		}
	}
	if cfg.StateOut != "" {
		if err := saveState(cfg.StateOut, &suiteState{Canaries: s.canaries}); err != nil {
			return err
		}
	}
	return nil
}

// Scenario 1: [zone, *.zone] (2 simultaneous TXTs + external TXT preserved + cleanup) in DNSSEC zone
// + EAB HS256 + ACME profile + ARI RFC 9773 + keyChange + revokeCert (reissue:true) + PQC ML-DSA + per-record cert.
func (s *scenarioCtx) runScenario1ACMEFull(ctx context.Context) error {
	const zone = "acme.zctest"
	const pqcZone = "pqc.zctest"
	nsList := []string{"ns1.acme.zctest.", "ns2.acme.zctest.", "ns3.acme.zctest."}

	if err := s.nodes[0].createZone(ctx, s.adminTok, zone, nsList, false); err != nil {
		return err
	}
	// Enable DNSSEC on acme.zctest and wait for live RRSIG answers with DO=1.
	code, raw, hdr, err := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/dnssec", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET dnssec %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/dnssec/enable", "", s.adminTok, map[string]string{
		"If-Match": hdr.Get("ETag"),
	}, map[string]any{"algorithm": 13})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("enable dnssec %s: status=%d err=%w body=%s", zone, code, err, raw)
	}

	// Pre-seed an external TXT on _acme-challenge.acme.zctest that MUST survive ACME challenge add & cleanup!
	const extTXT = "external-acme-keep-me"
	if err := s.nodes[0].putRRset(ctx, s.adminTok, zone, "_acme-challenge", "TXT", 60, []string{`"` + extTXT + `"`}, nil); err != nil {
		return err
	}
	// Wait until ns1 serves _acme-challenge.acme.zctest with DNSSEC RRSIG (DO=1).
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		vals, hasRRSIG, qerr := queryTXTWireDO(ctx, s.cfg.Nodes[0].DNSAddr, "_acme-challenge."+zone+".")
		if qerr == nil && hasRRSIG && slices.Contains(vals, extTXT) {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	// Configure default [zone, *.zone] cert with profile acme-eab (EAB HS256 + ACME profile "classic" + ARI).
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/certificate/config", "", s.adminTok, nil, map[string]any{
		"enabled":          true,
		"dns01_enabled":    true,
		"profile":          "acme-eab",
		"acme_profile":     "classic",
		"include_apex":     true,
		"include_wildcard": true,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("configure cert %s: status=%d err=%w body=%s", zone, code, err, raw)
	}

	// Trigger issuance -> exercises EAB HS256, ACME profile "classic", 2 simultaneous TXTs in DNSSEC zone + cleanup.
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/certificate/renew", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("renew %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	var certRes struct {
		Status         string   `json:"status"`
		CurrentVersion uint64   `json:"current_version"`
		KeyVersion     uint64   `json:"key_version"`
		SANs           []string `json:"sans"`
	}
	if err := json.Unmarshal(raw, &certRes); err != nil || certRes.Status != "active" || certRes.CurrentVersion != 1 {
		return fmt.Errorf("unexpected cert state after issuance on %s: %s", zone, raw)
	}
	if !slices.Contains(certRes.SANs, zone) || !slices.Contains(certRes.SANs, "*."+zone) {
		return fmt.Errorf("expected [%s, *.%s] SANs, got %v", zone, zone, certRes.SANs)
	}

	// Verify external TXT was preserved AND both ACME challenge TXTs were cleaned up, with DNSSEC RRSIG intact!
	vals, hasRRSIG, err := queryTXTWireDO(ctx, s.cfg.Nodes[0].DNSAddr, "_acme-challenge."+zone+".")
	if err != nil || !hasRRSIG || len(vals) != 1 || vals[0] != extTXT {
		return fmt.Errorf("post-issuance _acme-challenge.%s DNS check failed: vals=%v hasRRSIG=%t err=%w (want exact [%q] with RRSIG)", zone, vals, hasRRSIG, err, extTXT)
	}

	// Create per-record certificate via RRsetMeta auto_certificate: true on mail.acme.zctest!
	if err := s.nodes[0].putRRset(ctx, s.adminTok, zone, "mail", "A", 300, []string{"198.51.100.50"}, map[string]any{
		"auto_certificate":    true,
		"certificate_profile": "acme-eab",
	}); err != nil {
		return err
	}
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/certificates/mail."+zone+"/renew", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("renew record cert mail.%s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	var recCert struct {
		Status string   `json:"status"`
		SANs   []string `json:"sans"`
	}
	if err := json.Unmarshal(raw, &recCert); err != nil || recCert.Status != "active" || !slices.Equal(recCert.SANs, []string{"mail." + zone}) {
		return fmt.Errorf("unexpected record cert mail.%s state: %s", zone, raw)
	}

	// ARI RFC 9773 proof:
	//  a) On standalone N=1 node (ns-strict, where HasQuorum is always true at t=0ms), issue ari.zctest,
	//     enable immediate ARI window on mock ACME, and restart ns-strict so startup ReconcileAll
	//     deterministically fetches GET https://acme.zonecerts.test:8443/ari/<certID> (198.51.100.10,
	//     passing production anti-SSRF), persists ari_window, and auto-renews v1 -> v2 with replaces!
	//  b) Also renew acme.zctest on the 3-node cluster to prove replaces on cluster renewal too.
	if s.strict != nil {
		const ariZone = "ari.zctest"
		sCookie, serr := s.strict.signInPermanent(ctx, "admin", s.cfg.StrictBootPass, s.cfg.StrictPermPass)
		if serr != nil {
			return fmt.Errorf("strict sign-in for ARI: %w", serr)
		}
		sTok, serr := s.strict.createToken(ctx, sCookie, map[string]any{
			"name": "strict-ari-admin", "role": "administrator", "zones": nil, "acme_only": false, "acme_name": nil, "expires_at": nil,
		})
		if serr != nil {
			return serr
		}
		s.strictTok = sTok
		s.addCanary("strict_ari_tok", sTok)
		if err := s.strict.createZone(ctx, sTok, ariZone, []string{"ns-strict." + ariZone + "."}, false); err != nil {
			return err
		}
		if c, r, _, e := s.strict.doReq(ctx, http.MethodPut, "/api/v1/zones/"+ariZone+"/certificate/config", "", sTok, nil, map[string]any{
			"enabled": true, "profile": "acme-eab", "include_apex": true, "include_wildcard": false,
		}); e != nil || c != http.StatusOK {
			return fmt.Errorf("configure ARI zone %s: status=%d err=%w body=%s", ariZone, c, e, r)
		}
		if c, r, _, e := s.strict.doReq(ctx, http.MethodPost, "/api/v1/zones/"+ariZone+"/certificate/renew", "", sTok, nil, nil); e != nil || c != http.StatusOK {
			return fmt.Errorf("issue initial ARI cert %s: status=%d err=%w body=%s", ariZone, c, e, r)
		}
		if err := s.setARIImmediate(ctx, true); err != nil {
			return err
		}
		if outStr, rerr := s.dockerFn(ctx, "restart", s.cfg.StrictNode.Container); rerr != nil {
			return fmt.Errorf("restart strict node for deterministic ARI startup reconcile: %w (%s)", rerr, outStr)
		}
		if err := s.refreshStrictPorts(ctx); err != nil {
			return err
		}
		ariDone := false
		deadline = time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			st, gerr := s.getACMEStats(ctx)
			if gerr == nil && st.ARICalls >= 1 && len(st.ReplacesSeen) >= 1 {
				ariDone = true
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		_ = s.setARIImmediate(ctx, false)
		if !ariDone {
			st, _ := s.getACMEStats(ctx)
			return fmt.Errorf("ARI RFC 9773 check did not observe ari_calls>=1 and replaces>=1 after startup reconcile: stats=%+v", st)
		}
		// Wait for restarted strict node to finish booting HTTP API cleanly AND verify ARI promoted cert to v2+!
		ariPromoted := false
		var lastARIBody string
		deadline = time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if c, r, _, gerr := s.strict.doReq(ctx, http.MethodGet, "/api/v1/zones/"+ariZone+"/certificate", "", sTok, nil, nil); gerr == nil && c == http.StatusOK {
				lastARIBody = string(r)
				var ariCert struct {
					Status         string `json:"status"`
					CurrentVersion uint64 `json:"current_version"`
				}
				if json.Unmarshal(r, &ariCert) == nil && ariCert.Status == "active" && ariCert.CurrentVersion >= 2 {
					ariPromoted = true
					break
				}
			}
			time.Sleep(150 * time.Millisecond)
		}
		if !ariPromoted {
			return fmt.Errorf("ARI RFC 9773 auto-renewal on %s did not promote certificate to active current_version>=2: body=%s", ariZone, lastARIBody)
		}
	}

	// keyChange (RFC 8555 §7.3.5) on shared ACME account acme-eab.
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/keys/zone-certificates/accounts/acme-eab/roll-key", "", s.adminTok, nil, map[string]any{
		"algorithm": "ecdsa-p384",
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("roll ACME account key acme-eab: status=%d err=%w body=%s", code, err, raw)
	}

	// revokeCert (RFC 8555 §7.6) with reason=keyCompromise & reissue=true -> forces key rotation v1 -> v2!
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/certificate", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET cert before revoke: status=%d err=%w", code, err)
	}
	var beforeRev struct {
		CurrentVersion uint64 `json:"current_version"`
		KeyVersion     uint64 `json:"key_version"`
	}
	_ = json.Unmarshal(raw, &beforeRev)

	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/certificate/revoke", "", s.adminTok, nil, map[string]any{
		"reason":  "keyCompromise",
		"reissue": true,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("revokeCert reissue=true on %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	var afterRev struct {
		Status         string `json:"status"`
		CurrentVersion uint64 `json:"current_version"`
		KeyVersion     uint64 `json:"key_version"`
	}
	if err := json.Unmarshal(raw, &afterRev); err != nil || afterRev.Status != "active" ||
		afterRev.CurrentVersion <= beforeRev.CurrentVersion || afterRev.KeyVersion <= beforeRev.KeyVersion {
		return fmt.Errorf("revokeCert(keyCompromise, reissue=true) did not rotate key/cert: before=%+v after=%s", beforeRev, raw)
	}

	// PQC ML-DSA RFC 9881 + RFC 9964 account & leaf issuance!
	if err := s.nodes[0].createZone(ctx, s.adminTok, pqcZone, []string{"ns1.pqc.zctest."}, false); err != nil {
		return err
	}
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPut, "/api/v1/zones/"+pqcZone+"/certificate/config", "", s.adminTok, nil, map[string]any{
		"enabled":          true,
		"profile":          "acme-pqc",
		"key_algorithm":    "ml-dsa-65",
		"include_apex":     true,
		"include_wildcard": true,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("configure PQC cert %s: status=%d err=%w body=%s", pqcZone, code, err, raw)
	}
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+pqcZone+"/certificate/renew", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("renew PQC cert %s: status=%d err=%w body=%s", pqcZone, code, err, raw)
	}
	code, pqcKeyRaw, _, err := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+pqcZone+"/certificate/files/privkey.pem", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("download PQC privkey.pem: status=%d err=%w", code, err)
	}
	s.addCanary("pqc_cert_privkey", string(pqcKeyRaw))
	parsedPQC, err := cert.ParseAsymmetricPrivateKey(pqcKeyRaw, nil)
	if err != nil || parsedPQC.Algorithm != cert.AlgMLDSA65 {
		return fmt.Errorf("PQC privkey.pem parse/alg mismatch: alg=%v err=%w", parsedPQC, err)
	}
	code, pqcCertRaw, _, err := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+pqcZone+"/certificate/files/cert.pem", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("download PQC cert.pem: status=%d err=%w", code, err)
	}
	if err := assertCertMatchesPrivateKey(string(pqcCertRaw), string(pqcKeyRaw)); err != nil {
		return fmt.Errorf("PQC cert.pem / privkey.pem PublicKeysMatch failed: %w", err)
	}
	// Verify _acme-challenge.pqc.zctest TXT records were completely cleaned up after issuance!
	pqcVals, _, pqcDNSErr := queryTXTWireDO(ctx, s.cfg.Nodes[0].DNSAddr, "_acme-challenge."+pqcZone+".")
	if pqcDNSErr == nil && len(pqcVals) > 0 {
		return fmt.Errorf("post-issuance _acme-challenge.%s was not cleaned up: vals=%v", pqcZone, pqcVals)
	}
	if pqcDNSErr != nil && !strings.Contains(strings.ToUpper(pqcDNSErr.Error()), "NXDOMAIN") {
		return fmt.Errorf("post-issuance _acme-challenge.%s unexpected DNS error: %w", pqcZone, pqcDNSErr)
	}

	stats, err := s.getACMEStats(ctx)
	if err != nil {
		return err
	}
	acmePairCount := stats.SimultaneousTXTSetsByFQDN["_acme-challenge."+zone+"."]
	pqcPairCount := stats.SimultaneousTXTSetsByFQDN["_acme-challenge."+pqcZone+"."]
	if stats.EABVerifiedCalls < 1 || stats.DNSSECVerified < 2 || stats.SimultaneousTXTPairs < 2 ||
		acmePairCount < 3 || pqcPairCount < 2 ||
		!slices.Contains(stats.ProfilesSeen, "classic") || stats.ARICalls < 1 || len(stats.ReplacesSeen) < 1 ||
		stats.KeyChangeCalls < 1 || stats.RevokeCalls < 1 || !slices.Contains(stats.RevocationReasons, "1") ||
		stats.PQCAccountCalls < 1 || stats.PQCLeafCertsIssued < 1 {
		return fmt.Errorf("ACME mock stats missing required Scenario 1 proofs (acmePairCount=%d pqcPairCount=%d): %+v", acmePairCount, pqcPairCount, stats)
	}

	_, _ = fmt.Fprintf(s.out, "zonecerts [1/7 acme-full]: passed (DNSSEC RRSIG verified=%d, simultaneous 2-TXT pairs=%d [acme=%d TXTs, pqc=%d TXTs], ext TXT preserved+cleaned, pqc TXT cleaned+PublicKeysMatch, EAB=%d, profile=classic, ARI=%d replaces=%d v2+, keyChange=%d, revoke=%d reasons=%v, PQC ML-DSA acct=%d leaf=%d, mail.%s active)\n",
		stats.DNSSECVerified, stats.SimultaneousTXTPairs, acmePairCount, pqcPairCount, stats.EABVerifiedCalls, stats.ARICalls, len(stats.ReplacesSeen),
		stats.KeyChangeCalls, stats.RevokeCalls, stats.RevocationReasons, stats.PQCAccountCalls, stats.PQCLeafCertsIssued, zone)
	return nil
}

// Scenario 2: Delegation pre-check (iterative with root_hints_file vs resolvers) & CAA (ZeroSSL sectigo.com) with 0 CA calls.
func (s *scenarioCtx) runScenario2DelegationAndCAA(ctx context.Context) error {
	const iterZone = "iter.zctest"
	const resZone = "res.zctest"

	// 2a. Iterative mode (root_hints_file -> 198.51.100.11:53): blocked before delegation with 0 CA calls!
	if err := s.nodes[0].createZone(ctx, s.adminTok, iterZone, []string{"ns1." + iterZone + "."}, false); err != nil {
		return err
	}
	code, raw, _, err := s.nodes[0].doReq(ctx, http.MethodPut, "/api/v1/zones/"+iterZone+"/certificate/config", "", s.adminTok, nil, map[string]any{
		"enabled":          true,
		"profile":          "acme-iter",
		"include_apex":     true,
		"include_wildcard": false,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("configure %s: status=%d err=%w body=%s", iterZone, code, err, raw)
	}
	// Renew before delegation -> MUST fail/record waiting_delegation with ZERO CA calls!
	_, _, _, _ = s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+iterZone+"/certificate/renew", "", s.adminTok, nil, nil)
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+iterZone+"/certificate", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET %s cert: status=%d err=%w", iterZone, code, err)
	}
	var stIter struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(raw, &stIter)
	if stIter.Status != "waiting_delegation" {
		return fmt.Errorf("iterative pre-delegation %s status=%q, want waiting_delegation (%s)", iterZone, stIter.Status, raw)
	}
	statsBefore, err := s.getACMEStats(ctx)
	if err != nil {
		return err
	}
	if statsBefore.OrdersByDomain[iterZone] != 0 {
		return fmt.Errorf("CA was contacted for undelegated %s (%d orders, want 0)", iterZone, statsBefore.OrdersByDomain[iterZone])
	}

	// Publish NS delegation + glue A in dns-mock pointing to ns1 (198.51.100.21:53) -> iterative check now succeeds!
	if err := s.setDelegation(ctx, iterZone, []string{"ns1." + iterZone + "."}, s.cfg.Nodes[0].IP); err != nil {
		return err
	}
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+iterZone+"/certificate/renew", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"active"`) {
		return fmt.Errorf("iterative post-delegation renew %s failed: status=%d err=%w body=%s", iterZone, code, err, raw)
	}

	// 2b. Resolvers mode (198.51.100.11:53) + CAA incompatible (ZeroSSL sectigo.com) with 0 CA calls!
	if err := s.nodes[0].createZone(ctx, s.adminTok, resZone, []string{"ns1." + resZone + "."}, false); err != nil {
		return err
	}
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPut, "/api/v1/zones/"+resZone+"/certificate/config", "", s.adminTok, nil, map[string]any{
		"enabled":          true,
		"profile":          "acme-resolvers",
		"include_apex":     true,
		"include_wildcard": true,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("configure %s: status=%d err=%w body=%s", resZone, code, err, raw)
	}
	// Before delegation -> waiting_delegation + 0 CA calls.
	_, _, _, _ = s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+resZone+"/certificate/renew", "", s.adminTok, nil, nil)
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+resZone+"/certificate", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"waiting_delegation"`) {
		return fmt.Errorf("resolvers pre-delegation %s want waiting_delegation: status=%d body=%s", resZone, code, raw)
	}
	statsRes, err := s.getACMEStats(ctx)
	if err != nil {
		return err
	}
	if statsRes.OrdersByDomain[resZone] != 0 {
		return fmt.Errorf("CA was contacted for undelegated %s (%d orders, want 0)", resZone, statsRes.OrdersByDomain[resZone])
	}

	// Publish delegation AND incompatible CAA (only letsencrypt.org, blocking ZeroSSL sectigo.com) -> caa_blocked + 0 CA calls!
	if err := s.setDelegation(ctx, resZone, []string{"ns1." + resZone + "."}, s.cfg.Nodes[0].IP); err != nil {
		return err
	}
	if err := s.nodes[0].putRRset(ctx, s.adminTok, resZone, "@", "CAA", 300, []string{
		`0 issue "letsencrypt.org"`,
		`0 issuewild "letsencrypt.org"`,
	}, nil); err != nil {
		return err
	}
	_, _, _, _ = s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+resZone+"/certificate/renew", "", s.adminTok, nil, nil)
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+resZone+"/certificate", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"caa_blocked"`) || !strings.Contains(string(raw), "sectigo.com") {
		return fmt.Errorf("CAA mismatch on %s want caa_blocked mentioning sectigo.com: status=%d body=%s", resZone, code, raw)
	}
	statsCAA, err := s.getACMEStats(ctx)
	if err != nil {
		return err
	}
	if statsCAA.OrdersByDomain[resZone] != 0 {
		return fmt.Errorf("CA was contacted despite caa_blocked on %s (%d orders, want 0)", resZone, statsCAA.OrdersByDomain[resZone])
	}

	// Fix CAA to allow sectigo.com -> renew succeeds via resolvers delegation mode!
	code, rRaw, rHdr, err := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+resZone+"/rrsets/@/CAA", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET CAA %s: status=%d body=%s", resZone, code, rRaw)
	}
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPut, "/api/v1/zones/"+resZone+"/rrsets/@/CAA", "", s.adminTok, map[string]string{
		"If-Match": rHdr.Get("ETag"),
	}, map[string]any{
		"ttl":     300,
		"records": []string{`0 issue "sectigo.com"`, `0 issuewild "sectigo.com"`},
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("update CAA %s: status=%d err=%w body=%s", resZone, code, err, raw)
	}
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+resZone+"/certificate/renew", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"active"`) {
		return fmt.Errorf("post-CAA-fix renew %s failed: status=%d err=%w body=%s", resZone, code, err, raw)
	}

	_, _ = fmt.Fprintln(s.out, "zonecerts [2/7 delegation-caa]: passed (iterative root_hints_file + resolvers mode both blocked with waiting_delegation & 0 CA calls -> active after delegation; CAA ZeroSSL sectigo.com blocked with 0 CA calls -> active after CAA fix)")
	return nil
}

func (s *scenarioCtx) findElectedNodeIndex(ctx context.Context, zone, certID string) (int, error) {
	code, raw, _, err := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/servers", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK {
		return 0, fmt.Errorf("list servers: status=%d err=%w body=%s", code, err, raw)
	}
	var resp struct {
		Items []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return 0, err
	}
	idByName := make(map[string]store.ServerID, len(resp.Items))
	var allIDs []store.ServerID
	for _, it := range resp.Items {
		sid, perr := store.ParseServerID(it.ID)
		if perr != nil {
			continue
		}
		idByName[strings.ToLower(it.Name)] = sid
		allIDs = append(allIDs, sid)
	}
	zName, err := dns.ParseName(zone)
	if err != nil {
		return 0, err
	}
	if len(allIDs) == 0 {
		return 0, errors.New("no server IDs found in /api/v1/servers")
	}
	leader := cert.ElectZoneCertServer(zName, certID, allIDs[0], allIDs[1:])
	for i, n := range s.cfg.Nodes {
		for sName, sid := range idByName {
			if sid == leader && strings.HasPrefix(sName, n.Name+".") {
				return i, nil
			}
		}
	}
	return 0, fmt.Errorf("could not map elected leader %s to configured nodes", leader)
}

// Scenario 3: 3-node P2P v5 cluster automatic periodic rendezvous hashing election (NO POST /renew!),
// quorum enforcement (409 cluster_quorum_not_met on 1/3, 200 on 2/3), replication to all 3 nodes,
// and immediate download of all 5 files + SHA256SUMS + ETag/304 on ANY node (including non-elected).
func (s *scenarioCtx) runScenario3ClusterAndQuorum(ctx context.Context) error {
	const zone = "acme.zctest"
	const electZone = "elect.zctest"
	if err := s.waitNodesSynced(ctx, []int{0, 1, 2}, 2, 25*time.Second); err != nil {
		return err
	}

	// 3a-1. Automatic periodic rendezvous hashing election proof WITHOUT calling POST .../renew (force=true):
	// Create elect.zctest with auto_certificate: true (default_profile: acme-eab) and let the 3-node
	// cluster's real periodic reconciliation tick elect the single rendezvous leader!
	const issPrefix = `udns_zone_certificate_issuance_total{profile="acme-eab",result="success"}`
	beforeIss := make([]float64, len(s.nodes))
	for i := range s.nodes {
		mText, merr := fetchMetricsText(ctx, s.plainHC, s.cfg.Nodes[i].MetricsURL)
		if merr != nil {
			return fmt.Errorf("read pre-election metrics on ns%d: %w", i+1, merr)
		}
		beforeIss[i] = parseMetricCounter(mText, issPrefix)
	}
	beforeStats, err := s.getACMEStats(ctx)
	if err != nil {
		return err
	}
	if beforeStats.OrdersByDomain[electZone] != 0 {
		return fmt.Errorf("expected 0 pre-existing orders for %s, got %d", electZone, beforeStats.OrdersByDomain[electZone])
	}
	if err := s.nodes[0].createZone(ctx, s.adminTok, electZone, []string{"ns1." + electZone + ".", "ns2." + electZone + ".", "ns3." + electZone + "."}, true); err != nil {
		return err
	}
	if err := s.waitNodesSynced(ctx, []int{0, 1, 2}, 2, 20*time.Second); err != nil {
		return fmt.Errorf("sync %s across cluster before auto-election: %w", electZone, err)
	}
	autoElectedIdx, err := s.findElectedNodeIndex(ctx, electZone, "default")
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(s.out, "zonecerts [3a/7 cluster-quorum]: waiting for automatic periodic rendezvous issuance of %s (elected=ns%d, no POST /renew)...\n",
		electZone, autoElectedIdx+1)

	autoIssued := false
	autoDeadline := time.Now().Add(6 * time.Minute)
	for time.Now().Before(autoDeadline) {
		c, raw, _, gerr := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+electZone+"/certificate", "", s.adminTok, nil, nil)
		if gerr == nil && c == http.StatusOK {
			var st struct {
				Status         string `json:"status"`
				CurrentVersion uint64 `json:"current_version"`
			}
			if json.Unmarshal(raw, &st) == nil && st.Status == "active" && st.CurrentVersion >= 1 {
				autoIssued = true
				break
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	if !autoIssued {
		return fmt.Errorf("automatic periodic reconciliation did not issue %s within 6m (elected=ns%d)", electZone, autoElectedIdx+1)
	}
	// Wait for P2P replication + grace period so any slightly staggered peer tick also runs and proves 0 duplicate orders!
	if err := s.waitNodesSynced(ctx, []int{0, 1, 2}, 2, 20*time.Second); err != nil {
		return fmt.Errorf("sync %s after automatic issuance: %w", electZone, err)
	}
	grace := s.postElectionGrace
	if grace <= 0 {
		grace = 6 * time.Second
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(grace):
	}
	for i, cl := range s.nodes {
		c, raw, _, gerr := cl.doReq(ctx, http.MethodGet, "/api/v1/zones/"+electZone+"/certificate", "", s.adminTok, nil, nil)
		if gerr != nil || c != http.StatusOK {
			return fmt.Errorf("ns%d GET %s certificate after auto-issuance: status=%d err=%w body=%s", i+1, electZone, c, gerr, raw)
		}
		var st struct {
			Status         string `json:"status"`
			CurrentVersion uint64 `json:"current_version"`
		}
		if json.Unmarshal(raw, &st) != nil || st.Status != "active" || st.CurrentVersion != 1 {
			return fmt.Errorf("ns%d unexpected %s certificate state: %s", i+1, electZone, raw)
		}
	}
	afterStats, err := s.getACMEStats(ctx)
	if err != nil {
		return err
	}
	if got := afterStats.OrdersByDomain[electZone]; got != 1 {
		return fmt.Errorf("automatic rendezvous issuance for %s opened %d ACME orders, want exactly 1 (zero duplicates)", electZone, got)
	}
	if gotW := afterStats.OrdersByDomain["*."+electZone]; gotW != 1 {
		return fmt.Errorf("automatic rendezvous issuance for *.%s opened %d ACME orders, want exactly 1", electZone, gotW)
	}
	for i := range s.nodes {
		mText, merr := fetchMetricsText(ctx, s.plainHC, s.cfg.Nodes[i].MetricsURL)
		if merr != nil {
			return fmt.Errorf("read post-election metrics on ns%d: %w", i+1, merr)
		}
		delta := parseMetricCounter(mText, issPrefix) - beforeIss[i]
		wantDelta := float64(0)
		if i == autoElectedIdx {
			wantDelta = 1
		}
		if delta != wantDelta {
			return fmt.Errorf("rendezvous issuance mismatch on ns%d (elected=ns%d): issuance_total delta=%.0f, want %.0f", i+1, autoElectedIdx+1, delta, wantDelta)
		}
	}
	autoNonElected := (autoElectedIdx + 1) % len(s.nodes)
	if c, bunRaw, _, gerr := s.nodes[autoNonElected].doReq(ctx, http.MethodGet, "/api/v1/zones/"+electZone+"/certificate/bundle", "", s.adminTok, nil, nil); gerr != nil || c != http.StatusOK {
		return fmt.Errorf("non-elected ns%d GET %s bundle: status=%d err=%w body=%s", autoNonElected+1, electZone, c, gerr, bunRaw)
	} else {
		var eb struct {
			PrivateKey  string `json:"private_key"`
			Certificate string `json:"certificate"`
		}
		_ = json.Unmarshal(bunRaw, &eb)
		s.addCanary("elect_privkey", eb.PrivateKey)
		if err := assertCertMatchesPrivateKey(eb.Certificate, eb.PrivateKey); err != nil {
			return fmt.Errorf("non-elected ns%d %s cert/key mismatch: %w", autoNonElected+1, electZone, err)
		}
	}

	electedIdx, err := s.findElectedNodeIndex(ctx, zone, "default")
	if err != nil {
		return err
	}
	nonElectedIdx := (electedIdx + 1) % len(s.nodes)

	// Verify all 5 PEM files + SHA256SUMS + /bundle + ETag/304 on EVERY node (especially non-elected!).
	files := []string{"privkey.pem", "pubkey.pem", "cert.pem", "chain.pem", "fullchain.pem"}
	var refETag string
	for idx, cl := range s.nodes {
		code, sumsRaw, hdr, err := cl.doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/certificate/files/SHA256SUMS", "", s.adminTok, nil, nil)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("node ns%d GET SHA256SUMS: status=%d err=%w body=%s", idx+1, code, err, sumsRaw)
		}
		etag := hdr.Get("ETag")
		if etag == "" {
			return fmt.Errorf("node ns%d missing ETag on SHA256SUMS", idx+1)
		}
		if refETag == "" {
			refETag = etag
		} else if etag != refETag {
			return fmt.Errorf("node ns%d ETag=%q differs from reference %q (P2P v5 divergence)", idx+1, etag, refETag)
		}
		sumsText := string(sumsRaw)
		for _, fn := range files {
			fc, fraw, fhdr, ferr := cl.doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/certificate/files/"+fn, "", s.adminTok, nil, nil)
			if ferr != nil || fc != http.StatusOK || len(fraw) == 0 {
				return fmt.Errorf("node ns%d GET %s: status=%d err=%w", idx+1, fn, fc, ferr)
			}
			if fn == "privkey.pem" {
				s.addCanary(fmt.Sprintf("acme_privkey_ns%d", idx+1), string(fraw))
				if !strings.Contains(fhdr.Get("Cache-Control"), "no-store") {
					return fmt.Errorf("node ns%d privkey.pem missing Cache-Control: no-store", idx+1)
				}
			}
			wantLine := sha256Hex(fraw) + "  " + fn
			if !strings.Contains(sumsText, wantLine) {
				return fmt.Errorf("node ns%d SHA256SUMS missing %q (got:\n%s)", idx+1, wantLine, sumsText)
			}
		}
	}
	// Prove ETag / If-None-Match -> 304 Not Modified on non-elected node!
	code, _, _, err := s.nodes[nonElectedIdx].doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/certificate/bundle", "", s.adminTok, map[string]string{
		"If-None-Match": refETag,
	}, nil)
	if err != nil || code != http.StatusNotModified {
		return fmt.Errorf("non-elected ns%d bundle If-None-Match=%s: got status=%d err=%w (want 304)", nonElectedIdx+1, refETag, code, err)
	}

	// Quorum enforcement proof (require_quorum: true on 3-node cluster):
	// Stop ns2 and ns3 -> ns1 is 1/3 (no quorum!). Renew MUST be refused while downloads STILL succeed!
	for _, idx := range []int{1, 2} {
		if outStr, serr := s.dockerFn(ctx, "stop", s.cfg.Nodes[idx].Container); serr != nil {
			return fmt.Errorf("stop %s for quorum test: %w (%s)", s.cfg.Nodes[idx].Container, serr, outStr)
		}
	}
	// Wait until ns1 observes peers_connected == 0.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		c, raw, _, gerr := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/status", "", s.adminTok, nil, nil)
		if gerr == nil && c == http.StatusOK && strings.Contains(string(raw), `"peers_connected":0`) {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	// Renew without quorum MUST fail with 409 Conflict + cluster_quorum_not_met!
	qCode, qRaw, _, qErr := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/certificate/renew", "", s.adminTok, nil, nil)
	if qErr != nil || qCode != http.StatusConflict || !strings.Contains(string(qRaw), "cluster_quorum_not_met") {
		return fmt.Errorf("ns1 renew without quorum (1/3) want 409 cluster_quorum_not_met: status=%d err=%w body=%s", qCode, qErr, qRaw)
	}
	// Download on isolated ns1 MUST STILL succeed (D-0010)!
	dCode, _, _, dErr := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/certificate/bundle", "", s.adminTok, nil, nil)
	if dErr != nil || dCode != http.StatusOK {
		return fmt.Errorf("isolated ns1 bundle download failed: status=%d err=%w", dCode, dErr)
	}

	// Start ns2 back (2/3 -> quorum restored while ns3 stays down!) -> renew MUST succeed!
	if outStr, serr := s.dockerFn(ctx, "start", s.cfg.Nodes[1].Container); serr != nil {
		return fmt.Errorf("start %s to restore quorum: %w (%s)", s.cfg.Nodes[1].Container, serr, outStr)
	}
	if err := s.refreshNodePorts(ctx, 1); err != nil {
		return err
	}
	if err := s.waitNodesConnected(ctx, []int{0, 1}, 1, 25*time.Second); err != nil {
		return fmt.Errorf("wait ns1+ns2 quorum reconnect: %w", err)
	}
	// Give ns1+ns2 a brief moment to finish catch-up so ns2 counts as synced in QuorumInfo.
	time.Sleep(500 * time.Millisecond)
	qOKCode, qOKRaw, _, qOKErr := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/certificate/renew", "", s.adminTok, nil, nil)
	if qOKErr != nil || qOKCode != http.StatusOK {
		return fmt.Errorf("ns1 renew after 2/3 quorum restored failed: status=%d err=%w body=%s", qOKCode, qOKErr, qOKRaw)
	}

	// Start ns3 back and restore full 3-node sync!
	if outStr, serr := s.dockerFn(ctx, "start", s.cfg.Nodes[2].Container); serr != nil {
		return fmt.Errorf("start %s: %w (%s)", s.cfg.Nodes[2].Container, serr, outStr)
	}
	if err := s.refreshNodePorts(ctx, 2); err != nil {
		return err
	}
	if err := s.waitNodesSynced(ctx, []int{0, 1, 2}, 2, 25*time.Second); err != nil {
		return fmt.Errorf("wait 3-node cluster recovery: %w", err)
	}

	_, _ = fmt.Fprintf(s.out, "zonecerts [3a/7 cluster-quorum]: passed (auto-reconcile %s elected=ns%d with exactly 1 ACME order & 0 duplicates across peers, acme.zctest elected=ns%d, P2P v5 bundle+privkey replicated to all 3 nodes, non-elected ns%d ETag/304 + 5-file SHA256SUMS verified, 1/3 no-quorum refused %d cluster_quorum_not_met while downloads stayed 200, 2/3 quorum restored renew=200)\n",
		electZone, autoElectedIdx+1, electedIdx+1, nonElectedIdx+1, qCode)
	return nil
}

// Scenario 4: Manual upload (1+ year & short), rotate_on_renew false vs true with atomic binding,
// PQC key vault (7 algorithms) + CSR + seed/expanded/both export, history + retention (90d/5y/30y).
func (s *scenarioCtx) runScenario4ManualRotateVaultAndRetention(ctx context.Context) error {
	const manualZone = "manual.zctest"
	const rotZone = "rot.zctest"

	for _, z := range []string{manualZone, rotZone} {
		if err := s.nodes[0].createZone(ctx, s.adminTok, z, []string{"ns1." + z + "."}, false); err != nil {
			return err
		}
	}

	// 4a. Manual upload: 400-day (1+ year) cert matched automatically against vault key + 7-day cert with imported key!
	code, raw, _, err := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+manualZone+"/keys", "", s.adminTok, nil, map[string]any{
		"key_id": "vault-ec", "algorithm": "ecdsa-p384", "usage": "tls",
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create vault-ec: status=%d err=%w body=%s", code, err, raw)
	}
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+manualZone+"/keys/vault-ec/csr", "", s.adminTok, nil, map[string]any{
		"common_name": manualZone, "sans": []string{manualZone, "*." + manualZone},
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("generate CSR for vault-ec: status=%d err=%w body=%s", code, err, raw)
	}
	var csrResp struct {
		CSRPEM string `json:"csr_pem"`
	}
	_ = json.Unmarshal(raw, &csrResp)
	longCertChain, err := signCSRWithValidity(s.cfg.CAPath, s.cfg.CAKeyPath, csrResp.CSRPEM, 400*24*time.Hour)
	if err != nil {
		return fmt.Errorf("sign 400-day CSR: %w", err)
	}
	// Upload WITHOUT private_key_pem -> server MUST auto-match vault-ec!
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPut, "/api/v1/zones/"+manualZone+"/certificate/upload", "", s.adminTok, nil, map[string]any{
		"cert_pem": longCertChain,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("upload 400-day manual cert: status=%d err=%w body=%s", code, err, raw)
	}
	var up1 struct {
		KeyID          string `json:"key_id"`
		CurrentVersion uint64 `json:"current_version"`
		Mode           string `json:"mode"`
	}
	if err := json.Unmarshal(raw, &up1); err != nil || up1.KeyID != "vault-ec" || up1.CurrentVersion != 1 || up1.Mode != "manual" {
		return fmt.Errorf("400-day manual upload unexpected result: %s", raw)
	}

	// Upload short-lived (7-day) cert WITH external private key -> imports key & becomes v2!
	shortCertPEM, shortKeyPEM, err := makeSignedPairWithCA(s.cfg.CAPath, s.cfg.CAKeyPath, []string{manualZone, "*." + manualZone}, 7*24*time.Hour)
	if err != nil {
		return err
	}
	s.addCanary("manual_short_key", shortKeyPEM)
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPut, "/api/v1/zones/"+manualZone+"/certificate/upload", "", s.adminTok, nil, map[string]any{
		"cert_pem":        shortCertPEM,
		"private_key_pem": shortKeyPEM,
		"key_id":          "imported-short",
	})
	if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"current_version":2`) {
		return fmt.Errorf("upload 7-day manual cert with key failed: status=%d err=%w body=%s", code, err, raw)
	}

	// 4b. rotate_on_renew: false (reuses key v1) vs true (creates v2 atomically bound cert+key) + history download!
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPut, "/api/v1/zones/"+rotZone+"/certificate/config", "", s.adminTok, nil, map[string]any{
		"enabled": true, "profile": "acme-eab", "rotate_on_renew": false, "include_apex": true, "include_wildcard": true,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("configure %s rotate=false: status=%d err=%w body=%s", rotZone, code, err, raw)
	}
	renewAndRead := func() (certVer, keyVer uint64, err error) {
		c, r, _, e := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+rotZone+"/certificate/renew", "", s.adminTok, nil, nil)
		if e != nil || c != http.StatusOK {
			return 0, 0, fmt.Errorf("renew %s: status=%d err=%w body=%s", rotZone, c, e, r)
		}
		var v struct {
			CurrentVersion uint64 `json:"current_version"`
			KeyVersion     uint64 `json:"key_version"`
		}
		_ = json.Unmarshal(r, &v)
		return v.CurrentVersion, v.KeyVersion, nil
	}
	cv1, kv1, err := renewAndRead()
	if err != nil || cv1 != 1 || kv1 != 1 {
		return fmt.Errorf("rot v1 unexpected: cv=%d kv=%d err=%w", cv1, kv1, err)
	}
	cv2, kv2, err := renewAndRead()
	if err != nil || cv2 != 2 || kv2 != 1 {
		return fmt.Errorf("rotate_on_renew=false MUST reuse key v1: got cv=%d kv=%d err=%w", cv2, kv2, err)
	}
	// Enable rotate_on_renew=true -> renew creates key v2 + cert v3 atomically!
	code, raw, _, err = s.nodes[0].doReq(ctx, http.MethodPut, "/api/v1/zones/"+rotZone+"/certificate/config", "", s.adminTok, nil, map[string]any{
		"enabled": true, "profile": "acme-eab", "rotate_on_renew": true, "include_apex": true, "include_wildcard": true,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("configure %s rotate=true: status=%d err=%w body=%s", rotZone, code, err, raw)
	}
	cv3, kv3, err := renewAndRead()
	if err != nil || cv3 != 3 || kv3 != 2 {
		return fmt.Errorf("rotate_on_renew=true MUST advance to cv=3 kv=2: got cv=%d kv=%d err=%w", cv3, kv3, err)
	}
	// Verify atomic binding of downloaded /bundle (cert public key == private key public key) AND historical v1 download!
	code, bunRaw, _, err := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+rotZone+"/certificate/bundle", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET %s bundle: status=%d err=%w", rotZone, code, err)
	}
	var bun struct {
		PrivateKey  string `json:"private_key"`
		Certificate string `json:"certificate"`
		KeyVersion  uint64 `json:"key_version"`
		CertVersion uint64 `json:"cert_version"`
	}
	_ = json.Unmarshal(bunRaw, &bun)
	s.addCanary("rot_v3_privkey", bun.PrivateKey)
	if err := assertCertMatchesPrivateKey(bun.Certificate, bun.PrivateKey); err != nil {
		return fmt.Errorf("atomic binding check failed on %s v3: %w", rotZone, err)
	}
	// List history (all 3 versions) and download v1 with its original v1 private key!
	code, hRaw, _, err := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+rotZone+"/certificate/history", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK || !strings.Contains(string(hRaw), `"total_count":3`) {
		return fmt.Errorf("GET %s history want 3 versions: status=%d body=%s", rotZone, code, hRaw)
	}
	code, v1Raw, _, err := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+rotZone+"/certificate/history/1?include_private=true", "", s.adminTok, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET %s history/1: status=%d err=%w body=%s", rotZone, code, err, v1Raw)
	}
	var v1 struct {
		PrivateKey  string `json:"private_key"`
		Certificate string `json:"certificate"`
		KeyVersion  uint64 `json:"key_version"`
	}
	_ = json.Unmarshal(v1Raw, &v1)
	s.addCanary("rot_v1_privkey", v1.PrivateKey)
	if v1.KeyVersion != 1 || v1.PrivateKey == bun.PrivateKey {
		return fmt.Errorf("history/1 expected distinct key v1 (got kv=%d)", v1.KeyVersion)
	}
	if err := assertCertMatchesPrivateKey(v1.Certificate, v1.PrivateKey); err != nil {
		return fmt.Errorf("history/1 cert/key binding mismatch: %w", err)
	}

	// 4c. PQC & full asymmetric vault: ml-dsa-65, slh-dsa-sha2-128f, ml-kem-768, Composite ML-DSA, rsa-4096, ecdsa-p384, ed448 + CSR + seed/expanded/both!
	vaultAlgs := []struct {
		id      string
		alg     string
		canSign bool
	}{
		{"k-mldsa65", "ml-dsa-65", true},
		{"k-slhdsa", "slh-dsa-sha2-128f", true},
		{"k-mlkem768", "ml-kem-768", false},
		{"k-comp", "mldsa65-ecdsa-p384-sha512", true},
		{"k-rsa4096", "rsa-4096", true},
		{"k-ecdsa384", "ecdsa-p384", true},
		{"k-ed448", "ed448", true},
	}
	for _, va := range vaultAlgs {
		c, r, _, e := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+manualZone+"/keys", "", s.adminTok, nil, map[string]any{
			"key_id": va.id, "algorithm": va.alg, "usage": "tls",
		})
		if e != nil || c != http.StatusCreated {
			return fmt.Errorf("vault create %s (%s): status=%d err=%w body=%s", va.id, va.alg, c, e, r)
		}
		csrCode, csrRaw, _, csrErr := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+manualZone+"/keys/"+va.id+"/csr", "", s.adminTok, nil, map[string]any{
			"common_name": manualZone, "sans": []string{manualZone},
		})
		if va.canSign {
			if csrErr != nil || csrCode != http.StatusOK {
				return fmt.Errorf("vault CSR %s (%s) failed: status=%d err=%w body=%s", va.id, va.alg, csrCode, csrErr, csrRaw)
			}
			var cr struct {
				CSRPEM string `json:"csr_pem"`
			}
			_ = json.Unmarshal(csrRaw, &cr)
			if _, verr := cert.VerifyAsymmetricCSR([]byte(cr.CSRPEM)); verr != nil {
				return fmt.Errorf("vault CSR %s (%s) verification failed: %w", va.id, va.alg, verr)
			}
		} else if csrErr != nil || csrCode != http.StatusUnprocessableEntity {
			return fmt.Errorf("non-signing key %s (%s) should refuse CSR with 422, got status=%d err=%w body=%s", va.id, va.alg, csrCode, csrErr, csrRaw)
		}
	}
	// Export ml-dsa-65 in all 3 RFC 9881 PKCS#8 encodings: seed, expanded, both!
	pqcDERByFmt := make(map[string][]byte, 3)
	pqcPEMByFmt := make(map[string]string, 3)
	for _, fmtName := range []string{"seed", "expanded", "both"} {
		c, r, _, e := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+manualZone+"/keys/k-mldsa65/versions/1/private?pqc_format="+fmtName, "", s.adminTok, nil, nil)
		if e != nil || c != http.StatusOK {
			return fmt.Errorf("export k-mldsa65 pqc_format=%s: status=%d err=%w body=%s", fmtName, c, e, r)
		}
		var pv struct {
			PrivateKeyPEM string `json:"private_key_pem"`
		}
		_ = json.Unmarshal(r, &pv)
		s.addCanary("mldsa65_"+fmtName, pv.PrivateKeyPEM)
		blk, _ := pem.Decode([]byte(pv.PrivateKeyPEM))
		if blk == nil || len(blk.Bytes) == 0 {
			return fmt.Errorf("exported ml-dsa-65 (%s) returned invalid PEM", fmtName)
		}
		if pk, perr := cert.ParseAsymmetricPrivateKey([]byte(pv.PrivateKeyPEM), nil); perr != nil || pk.Algorithm != cert.AlgMLDSA65 {
			return fmt.Errorf("parse exported ml-dsa-65 (%s) failed: err=%w", fmtName, perr)
		}
		pqcDERByFmt[fmtName] = blk.Bytes
		pqcPEMByFmt[fmtName] = pv.PrivateKeyPEM
	}
	seedDER, expDER, bothDER := pqcDERByFmt["seed"], pqcDERByFmt["expanded"], pqcDERByFmt["both"]
	if bytes.Equal(seedDER, expDER) || bytes.Equal(seedDER, bothDER) || bytes.Equal(expDER, bothDER) ||
		pqcPEMByFmt["seed"] == pqcPEMByFmt["expanded"] || pqcPEMByFmt["seed"] == pqcPEMByFmt["both"] || pqcPEMByFmt["expanded"] == pqcPEMByFmt["both"] {
		return fmt.Errorf("ml-dsa-65 pqc_format=seed|expanded|both returned non-distinct encodings (lens: seed=%d expanded=%d both=%d)", len(seedDER), len(expDER), len(bothDER))
	}
	if len(seedDER) < 40 || len(seedDER) >= 128 || len(expDER) <= 4000 || len(bothDER) <= len(expDER)+30 || len(seedDER) >= len(expDER) || len(expDER) >= len(bothDER) {
		return fmt.Errorf("ml-dsa-65 RFC 9881 DER sizes out of expected bounds: seed=%dB expanded=%dB both=%dB", len(seedDER), len(expDER), len(bothDER))
	}

	// 4d. Retention proof (90d / 5y / 30y) with simulated clock + absolute protection of official version & referenced keys!
	if err := verifyCertificateRetentionSimulatedClock(ctx); err != nil {
		return fmt.Errorf("retention simulated-clock proof: %w", err)
	}

	_, _ = fmt.Fprintln(s.out, "zonecerts [4/7 manual-vault-retention]: passed (manual 400d vault-match + 7d imported-key, rotate_on_renew false->v1 reuse vs true->v2 atomic binding, history v1..v3, 7 PQC/classical vault algs + PKCS#10 CSR + seed/expanded/both, 90d/5y/30y retention + official/referenced protection)")
	return nil
}

// verifyCertificateRetentionSimulatedClock proves specs/025 §7 retention rules (90d, 5y default, 30y max)
// using a real SQLite store.Store:
//   - historical cert v1 & unreferenced retired key v1 older than retention.certificates are purged;
//   - historical cert v2 within retention.certificates AND retired key v2 (even with ReplacedAt > retention!)
//     referenced by cert v2 are BOTH retained;
//   - official active cert v3 and official key v3 (even 31 years old) are NEVER purged!
func verifyCertificateRetentionSimulatedClock(ctx context.Context) error {
	for _, tc := range []struct {
		name      string
		retention time.Duration
	}{
		{"90d", 90 * 24 * time.Hour},
		{"5y", 5 * 365 * 24 * time.Hour},
		{"30y", 30 * 365 * 24 * time.Hour},
	} {
		dir, err := os.MkdirTemp("", "udns-zc-ret-*")
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		expiredAt := now.Add(-(tc.retention + 48*time.Hour))
		retainedAt := now.Add(-(tc.retention - 48*time.Hour))
		ancientAt := now.Add(-31 * 365 * 24 * time.Hour)

		st, err := store.Open(ctx, dir)
		if err != nil {
			_ = os.RemoveAll(dir)
			return err
		}
		cleanup := func() {
			_ = st.Close()
			_ = os.RemoveAll(dir)
		}

		z, _ := dns.ParseName("ret.zctest.")
		soaR, _ := dns.ParseData(dns.TypeSOA, "ns1.ret.zctest. hostmaster.ret.zctest. 1 3600 600 86400 300", z)
		nsR, _ := dns.ParseData(dns.TypeNS, "ns1.ret.zctest.", z)
		soaSet, _ := dns.NewRRset(z, dns.TypeSOA, 3600, [][]byte{soaR})
		nsSet, _ := dns.NewRRset(z, dns.TypeNS, 3600, [][]byte{nsR})
		if _, err := st.Commit(ctx, store.Edit{
			Author: "ret-test", Source: store.SourceServer,
			Items: []store.EditItem{
				{Key: store.Key{Kind: store.KindZone, Zone: z}, Value: store.Value{Data: []byte(`{"name":"ret.zctest"}`)}},
				{Key: store.Key{Kind: store.KindRRset, Zone: z, Name: z, Type: dns.TypeSOA}, Value: store.Value{RRset: &soaSet}},
				{Key: store.Key{Kind: store.KindRRset, Zone: z, Name: z, Type: dns.TypeNS}, Value: store.Value{RRset: &nsSet}},
			},
		}); err != nil {
			cleanup()
			return err
		}
		k1Item, err := store.ManagedKeyVersionEditItem(z, "default", 1, store.ManagedKeyVersionData{
			Algorithm: "ecdsa-p384", Status: store.ManagedKeyStatusRetired,
			CreatedAt: &expiredAt, ReplacedAt: &expiredAt,
		}, &store.ManagedKeyVersionPrivate{PKCS8PEM: []byte("dummy-k1")}, store.Version{})
		if err != nil {
			cleanup()
			return err
		}
		k2Item, err := store.ManagedKeyVersionEditItem(z, "default", 2, store.ManagedKeyVersionData{
			Algorithm: "ecdsa-p384", Status: store.ManagedKeyStatusRetired,
			CreatedAt: &expiredAt, ReplacedAt: &expiredAt,
		}, &store.ManagedKeyVersionPrivate{PKCS8PEM: []byte("dummy-k2")}, store.Version{})
		if err != nil {
			cleanup()
			return err
		}
		k3Item, err := store.ManagedKeyVersionEditItem(z, "default", 3, store.ManagedKeyVersionData{
			Algorithm: "ecdsa-p384", Status: store.ManagedKeyStatusActive,
			CreatedAt: &ancientAt,
		}, &store.ManagedKeyVersionPrivate{PKCS8PEM: []byte("dummy-k3")}, store.Version{})
		if err != nil {
			cleanup()
			return err
		}
		mkItem, err := store.ManagedKeyEditItem(z, "default", store.ManagedKeyData{
			Algorithm: "ecdsa-p384", CurrentVersion: 3, CreatedAt: &ancientAt,
		}, store.Version{})
		if err != nil {
			cleanup()
			return err
		}
		c1Item, err := store.ZoneCertificateVersionEditItem(z, "default", 1, store.ZoneCertificateVersionData{
			KeyID: "default", KeyVersion: 1, KeyAlgorithm: "ecdsa-p384",
			IssuedAt: &expiredAt, ReplacedAt: &expiredAt,
		}, store.Version{})
		if err != nil {
			cleanup()
			return err
		}
		c2Item, err := store.ZoneCertificateVersionEditItem(z, "default", 2, store.ZoneCertificateVersionData{
			KeyID: "default", KeyVersion: 2, KeyAlgorithm: "ecdsa-p384",
			IssuedAt: &retainedAt, ReplacedAt: &retainedAt,
		}, store.Version{})
		if err != nil {
			cleanup()
			return err
		}
		c3Item, err := store.ZoneCertificateVersionEditItem(z, "default", 3, store.ZoneCertificateVersionData{
			KeyID: "default", KeyVersion: 3, KeyAlgorithm: "ecdsa-p384",
			IssuedAt: &ancientAt,
		}, store.Version{})
		if err != nil {
			cleanup()
			return err
		}
		certItem, err := store.ZoneCertificateEditItem(z, "default", store.ZoneCertificateData{
			Scope: store.ZoneCertScopeZone, Mode: store.ZoneCertModeACME, Enabled: true,
			Status: store.ZoneCertStatusActive, KeyID: "default", KeyVersion: 3, CurrentVersion: 3,
		}, store.Version{})
		if err != nil {
			cleanup()
			return err
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "ret-test", Source: store.SourceServer,
			Items: []store.EditItem{mkItem, k1Item, k2Item, k3Item, certItem, c1Item, c2Item, c3Item},
		}); err != nil {
			cleanup()
			return err
		}

		if _, err := st.Purge(ctx, store.RetentionOptions{Certificates: tc.retention}); err != nil {
			cleanup()
			return err
		}
		// Expired cert v1 and now-unreferenced retired key v1 MUST be purged.
		if _, err := st.GetZoneCertificateVersion(ctx, z, "default", 1); !errors.Is(err, store.ErrNotFound) {
			cleanup()
			return fmt.Errorf("retention %s: expired cert v1 was not purged (err=%w)", tc.name, err)
		}
		if _, err := st.GetManagedKeyVersion(ctx, z, "default", 1); !errors.Is(err, store.ErrNotFound) {
			cleanup()
			return fmt.Errorf("retention %s: unreferenced expired key v1 was not purged (err=%w)", tc.name, err)
		}
		// Retained cert v2 AND retired key v2 still referenced by cert v2 MUST survive.
		if _, err := st.GetZoneCertificateVersion(ctx, z, "default", 2); err != nil {
			cleanup()
			return fmt.Errorf("retention %s: within-window cert v2 was purged: %w", tc.name, err)
		}
		if _, err := st.GetManagedKeyVersion(ctx, z, "default", 2); err != nil {
			cleanup()
			return fmt.Errorf("retention %s: referenced key v2 was purged while cert v2 still retained: %w", tc.name, err)
		}
		// Official active cert v3 and official key v3 (31y old!) MUST NEVER be purged.
		if _, err := st.GetZoneCertificateVersion(ctx, z, "default", 3); err != nil {
			cleanup()
			return fmt.Errorf("retention %s: official cert v3 was purged: %w", tc.name, err)
		}
		if _, err := st.GetManagedKeyVersion(ctx, z, "default", 3); err != nil {
			cleanup()
			return fmt.Errorf("retention %s: official key v3 was purged: %w", tc.name, err)
		}
		cleanup()
	}
	return nil
}

// Scenario 5: Multi-tenant matrix (record_rules self-service, @default view_access_denied, viewer
// download_zone_certificates + certificates allowlist, acme_only 403) & BOTH modes of configurable
// controls (keys.require_reauth_for_download, keys.require_encrypted_export,
// keys.zone_cert_require_special_capability, mcp.zone_certificates_private_key).
func (s *scenarioCtx) runScenario5MultiTenantAndPolicies(ctx context.Context) error {
	const zone = "acme.zctest"

	// 5a. Multi-tenant matrix on ns1 (default simple controls: false/false/false, MCP private=true):
	//  - Editor restricted by record_rules to mail.acme.zctest: self-service works on mail.acme.zctest,
	//    refused (403/404) on default (*.acme.zctest) and other.acme.zctest!
	mkUser := func(cl *restClient, adminCookie, user string) (string, error) {
		initP := "InitMT-2026-Alpha!99"
		permP := "PermMT-2026-Omega!99"
		s.addCanary("pass_"+user+"_init", initP)
		s.addCanary("pass_"+user+"_perm", permP)
		c, r, _, e := cl.doReq(ctx, http.MethodPost, "/api/v1/users", adminCookie, "", nil, map[string]any{
			"username": user, "email": user + "@zctest", "administrator": false, "password": initP,
		})
		if e != nil || c != http.StatusCreated {
			return "", fmt.Errorf("create user %s: status=%d err=%w body=%s", user, c, e, r)
		}
		return cl.signInPermanent(ctx, user, initP, permP)
	}

	rrCookie, err := mkUser(s.nodes[0], s.cookie, "zc-rreditor")
	if err != nil {
		return err
	}
	code, raw, _, err := s.nodes[0].doReq(ctx, http.MethodPut, "/api/v1/users/zc-rreditor/permissions/"+zone, s.cookie, "", map[string]string{"If-None-Match": "*"}, map[string]any{
		"role": "editor",
		"record_rules": []map[string]any{
			{"pattern": "mail." + zone, "types": []string{"A", "AAAA", "TXT"}},
			{"pattern": "smtp." + zone, "types": []string{"A", "AAAA", "TXT"}},
		},
	})
	if err != nil || (code != http.StatusOK && code != http.StatusCreated) {
		return fmt.Errorf("grant record_rules: status=%d err=%w body=%s", code, err, raw)
	}
	rrTok, err := s.nodes[0].createToken(ctx, rrCookie, map[string]any{
		"name": "rr-mail-tok", "role": "editor", "zones": []string{zone}, "acme_only": false, "acme_name": nil, "expires_at": nil,
	})
	if err != nil {
		return err
	}
	s.addCanary("rr_tok", rrTok)

	// Allowed: download & REST renew mail.acme.zctest, plus REST create & renew smtp.acme.zctest!
	if c, r, _, e := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/certificates/mail."+zone+"/bundle", "", rrTok, nil, nil); e != nil || c != http.StatusOK {
		return fmt.Errorf("record_rules editor download mail.%s failed: status=%d err=%w body=%s", zone, c, e, r)
	}
	if c, r, _, e := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/certificates/mail."+zone+"/renew", "", rrTok, nil, nil); e != nil || c != http.StatusOK || !strings.Contains(string(r), `"active"`) {
		return fmt.Errorf("record_rules editor renew mail.%s failed: status=%d err=%w body=%s", zone, c, e, r)
	}
	if err := s.nodes[0].putRRset(ctx, rrTok, zone, "smtp", "A", 300, []string{"198.51.100.51"}, nil); err != nil {
		return fmt.Errorf("record_rules editor PUT smtp.%s A: %w", zone, err)
	}
	if c, r, _, e := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/certificates", "", rrTok, nil, map[string]any{
		"record_name": "smtp." + zone, "enabled": true, "profile": "acme-eab",
	}); e != nil || c != http.StatusCreated {
		return fmt.Errorf("record_rules editor REST create smtp.%s cert failed: status=%d err=%w body=%s", zone, c, e, r)
	}
	if c, r, _, e := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/certificates/smtp."+zone+"/renew", "", rrTok, nil, nil); e != nil || c != http.StatusOK || !strings.Contains(string(r), `"active"`) {
		return fmt.Errorf("record_rules editor REST renew smtp.%s cert failed: status=%d err=%w body=%s", zone, c, e, r)
	}
	// Refused: download wildcard default or create other.acme.zctest!
	if c, r, _, e := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/certificate/bundle", "", rrTok, nil, nil); e != nil || (c != http.StatusForbidden && c != http.StatusNotFound) {
		return fmt.Errorf("record_rules editor accessed wildcard default cert: status=%d err=%w body=%s", c, e, r)
	}
	if c, r, _, e := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/certificates", "", rrTok, nil, map[string]any{
		"record_name": "other." + zone, "enabled": true, "profile": "acme-eab",
	}); e != nil || (c != http.StatusForbidden && c != http.StatusNotFound) {
		return fmt.Errorf("record_rules editor created other.%s cert: status=%d err=%w body=%s", zone, c, e, r)
	}

	//  - Editor without @default view access -> 403 view_access_denied!
	if c, r, _, e := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/views", s.cookie, "", nil, map[string]any{
		"name": "internal", "priority": 10, "networks": []string{"10.0.0.0/8"},
	}); e != nil || c != http.StatusCreated {
		return fmt.Errorf("create internal view on %s: status=%d err=%w body=%s", zone, c, e, r)
	}
	veCookie, err := mkUser(s.nodes[0], s.cookie, "zc-viewonly")
	if err != nil {
		return err
	}
	if c, r, _, e := s.nodes[0].doReq(ctx, http.MethodPut, "/api/v1/users/zc-viewonly/permissions/"+zone, s.cookie, "", map[string]string{"If-None-Match": "*"}, map[string]any{
		"role": "none", "views_mode": "explicit",
		"views": []map[string]any{
			{"view": "@default", "role": "none"},
			{"view": "internal", "role": "editor"},
		},
	}); e != nil || (c != http.StatusOK && c != http.StatusCreated) {
		return fmt.Errorf("grant viewonly perm: status=%d err=%w body=%s", c, e, r)
	}
	if c, r, _, e := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/certificate", veCookie, "", nil, nil); e != nil || c != http.StatusForbidden || !strings.Contains(string(r), "view_access_denied") {
		return fmt.Errorf("no-@default editor GET certificate want 403 view_access_denied: status=%d err=%w body=%s", c, e, r)
	}

	//  - Token viewer with download_zone_certificates: true + certificates: ["default"]:
	dlViewerTok, err := s.nodes[0].createToken(ctx, s.cookie, map[string]any{
		"name":                       "zc-viewer-dl",
		"role":                       "viewer",
		"zones":                      []string{zone},
		"download_zone_certificates": true,
		"certificates":               []string{"default"},
		"acme_only":                  false,
		"acme_name":                  nil,
		"expires_at":                 nil,
	})
	if err != nil {
		return err
	}
	s.addCanary("dl_viewer_tok", dlViewerTok)
	if c, r, _, e := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/certificate/bundle", "", dlViewerTok, nil, nil); e != nil || c != http.StatusOK {
		return fmt.Errorf("viewer download_zone_certificates failed on default: status=%d err=%w body=%s", c, e, r)
	}
	if c, _, _, e := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/certificates/mail."+zone+"/bundle", "", dlViewerTok, nil, nil); e != nil || c != http.StatusForbidden {
		return fmt.Errorf("viewer download_zone_certificates accessed unallowed mail.%s: status=%d err=%w", zone, c, e)
	}
	if c, _, _, e := s.nodes[0].doReq(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/rrsets/forbidden/A", "", dlViewerTok, map[string]string{"If-None-Match": "*"}, map[string]any{
		"ttl": 60, "records": []string{"198.51.100.99"},
	}); e != nil || c != http.StatusForbidden {
		return fmt.Errorf("viewer download_zone_certificates edited DNS: status=%d err=%w", c, e)
	}
	if c, _, _, e := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/tsig-keys", "", dlViewerTok, nil, nil); e != nil || c != http.StatusForbidden {
		return fmt.Errorf("viewer download_zone_certificates read TSIG keys: status=%d err=%w", c, e)
	}
	if c, _, _, e := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/dnssec/keys/0000000000000001/export", "", dlViewerTok, nil, map[string]any{
		"format": "pkcs8_pem",
	}); e != nil || c != http.StatusForbidden {
		return fmt.Errorf("viewer download_zone_certificates exported DNSSEC key: status=%d err=%w", c, e)
	}

	//  - Token acme_only -> 403 on zone certificate endpoints!
	acmeTok, err := s.nodes[0].createToken(ctx, s.cookie, map[string]any{
		"name": "zc-acme-only", "role": "editor", "zones": []string{zone}, "acme_only": true, "acme_name": "app." + zone, "expires_at": nil,
	})
	if err != nil {
		return err
	}
	s.addCanary("acme_only_tok", acmeTok)
	if c, _, _, e := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/certificate/bundle", "", acmeTok, nil, nil); e != nil || c != http.StatusForbidden {
		return fmt.Errorf("acme_only accessed zone certificate bundle: status=%d err=%w", c, e)
	}

	//  - Default simple controls on ns1: web session downloads privkey.pem WITHOUT reauth and WITHOUT passphrase,
	//    regular admin token downloads WITHOUT download_zone_certificates, manages TSIG WITHOUT manage_keys
	//    (keys.require_special_token_capability=false), and MCP allows download_zone_certificate_bundle!
	if c, rawP, _, e := s.nodes[0].doReq(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/certificate/files/privkey.pem", s.cookie, "", nil, nil); e != nil || c != http.StatusOK || !strings.Contains(string(rawP), "BEGIN PRIVATE KEY") {
		return fmt.Errorf("ns1 default web download without reauth/passphrase failed: status=%d err=%w", c, e)
	}
	if c, tRaw, _, e := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/tsig-keys", "", s.adminTok, nil, map[string]any{
		"name": "zc-relaxed-cap", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
	}); e != nil || c != http.StatusCreated {
		return fmt.Errorf("ns1 keys.require_special_token_capability=false TSIG create without manage_keys failed: status=%d err=%w body=%s", c, e, tRaw)
	} else {
		var tr struct {
			Secret string `json:"secret"`
		}
		if json.Unmarshal(tRaw, &tr) == nil && tr.Secret != "" {
			s.addCanary("ns1_tsig_secret", tr.Secret)
		}
	}
	if c, _, mcpRaw, e := s.nodes[0].mcpCall(ctx, s.adminTok, "tools/call", map[string]any{
		"name": "download_zone_certificate_bundle", "arguments": map[string]any{"zone": zone},
	}); e != nil || c != http.StatusOK || !strings.Contains(mcpRaw, "BEGIN PRIVATE KEY") {
		return fmt.Errorf("ns1 default MCP private key download failed: status=%d err=%w raw=%s", c, e, mcpRaw)
	}

	// 5b. Strict-policy container (ns-strict: require_reauth=true, require_encrypted=true,
	//     zone_cert_require_special_capability=true, mcp.zone_certificates_private_key=false)!
	if s.strict != nil {
		const sZone = "strict.zctest"
		// Password was already changed from StrictBootPass to StrictPermPass during Scenario 1 ARI sign-in.
		sCookie, err := s.strict.signInPermanent(ctx, "admin", s.cfg.StrictPermPass, s.cfg.StrictPermPass)
		if err != nil {
			return fmt.Errorf("ns-strict sign-in: %w", err)
		}
		sAdminNoCap, err := s.strict.createToken(ctx, sCookie, map[string]any{
			"name": "strict-admin-nocap", "role": "administrator", "zones": nil, "acme_only": false, "acme_name": nil, "expires_at": nil,
		})
		if err != nil {
			return err
		}
		sAdminWithCap, err := s.strict.createToken(ctx, sCookie, map[string]any{
			"name": "strict-admin-cap", "role": "administrator", "zones": nil, "download_zone_certificates": true, "acme_only": false, "acme_name": nil, "expires_at": nil,
		})
		if err != nil {
			return err
		}
		sAdminManageKeys, err := s.strict.createToken(ctx, sCookie, map[string]any{
			"name": "strict-admin-mkeys", "role": "administrator", "zones": nil, "manage_keys": true, "acme_only": false, "acme_name": nil, "expires_at": nil,
		})
		if err != nil {
			return err
		}
		if s.strictTok == "" {
			s.strictTok = sAdminNoCap
		}
		s.addCanary("strict_tok_nocap", sAdminNoCap)
		s.addCanary("strict_tok_cap", sAdminWithCap)
		s.addCanary("strict_tok_mkeys", sAdminManageKeys)

		if err := s.strict.createZone(ctx, sAdminNoCap, sZone, []string{"ns-strict." + sZone + "."}, false); err != nil {
			return err
		}
		sCertPEM, sKeyPEM, err := makeSignedPairWithCA(s.cfg.CAPath, s.cfg.CAKeyPath, []string{sZone, "*." + sZone}, 365*24*time.Hour)
		if err != nil {
			return err
		}
		s.addCanary("strict_cert_key", sKeyPEM)
		if c, r, _, e := s.strict.doReq(ctx, http.MethodPut, "/api/v1/zones/"+sZone+"/certificate/upload", "", sAdminNoCap, nil, map[string]any{
			"cert_pem": sCertPEM, "private_key_pem": sKeyPEM,
		}); e != nil || c != http.StatusOK {
			return fmt.Errorf("ns-strict upload cert: status=%d err=%w body=%s", c, e, r)
		}

		// Control 1: keys.require_reauth_for_download=true -> web session gets 403 reauth_required before /session/reauthenticate!
		const expPass = "StrictExportPass-2026!"
		s.addCanary("strict_export_pass", expPass)
		if c, r, _, e := s.strict.doReq(ctx, http.MethodGet, "/api/v1/zones/"+sZone+"/certificate/files/privkey.pem", sCookie, "", map[string]string{
			"X-UDNS-Export-Passphrase": expPass,
		}, nil); e != nil || c != http.StatusForbidden || !strings.Contains(string(r), "reauth_required") {
			return fmt.Errorf("ns-strict before reauth want 403 reauth_required: status=%d err=%w body=%s", c, e, r)
		}
		if c, r, _, e := s.strict.doReq(ctx, http.MethodPost, "/api/v1/session/reauthenticate", sCookie, "", nil, map[string]string{
			"password": s.cfg.StrictPermPass,
		}); e != nil || c != http.StatusOK {
			return fmt.Errorf("ns-strict reauthenticate: status=%d err=%w body=%s", c, e, r)
		}
		// Control 2: keys.require_encrypted_export=true -> missing passphrase fails 422, valid passphrase returns ENCRYPTED PRIVATE KEY!
		if c, r, _, e := s.strict.doReq(ctx, http.MethodGet, "/api/v1/zones/"+sZone+"/certificate/files/privkey.pem", sCookie, "", nil, nil); e != nil || c != http.StatusUnprocessableEntity {
			return fmt.Errorf("ns-strict without passphrase want 422: status=%d err=%w body=%s", c, e, r)
		}
		c, encKeyRaw, _, e := s.strict.doReq(ctx, http.MethodGet, "/api/v1/zones/"+sZone+"/certificate/files/privkey.pem", sCookie, "", map[string]string{
			"X-UDNS-Export-Passphrase": expPass,
		}, nil)
		if e != nil || c != http.StatusOK || !strings.Contains(string(encKeyRaw), "BEGIN ENCRYPTED PRIVATE KEY") {
			return fmt.Errorf("ns-strict encrypted download failed: status=%d err=%w body=%s", c, e, encKeyRaw)
		}
		if _, perr := cert.ParseAsymmetricPrivateKey(encKeyRaw, []byte(expPass)); perr != nil {
			return fmt.Errorf("decrypt strict encrypted privkey.pem failed: %w", perr)
		}

		// Control 3: keys.zone_cert_require_special_capability=true -> admin token WITHOUT download_zone_certificates gets 403, WITH gets 200!
		if c, _, _, e := s.strict.doReq(ctx, http.MethodGet, "/api/v1/zones/"+sZone+"/certificate/files/privkey.pem", "", sAdminNoCap, map[string]string{
			"X-UDNS-Export-Passphrase": expPass,
		}, nil); e != nil || c != http.StatusForbidden {
			return fmt.Errorf("ns-strict admin token without download_zone_certificates want 403: status=%d err=%w", c, e)
		}
		if c, r, _, e := s.strict.doReq(ctx, http.MethodGet, "/api/v1/zones/"+sZone+"/certificate/files/privkey.pem", "", sAdminWithCap, map[string]string{
			"X-UDNS-Export-Passphrase": expPass,
		}, nil); e != nil || c != http.StatusOK || !strings.Contains(string(r), "BEGIN ENCRYPTED PRIVATE KEY") {
			return fmt.Errorf("ns-strict admin token WITH download_zone_certificates failed: status=%d err=%w", c, e)
		}

		// Control 4: keys.require_special_token_capability=true -> admin token WITHOUT manage_keys gets 403 on TSIG create, WITH manage_keys gets 201!
		if c, r, _, e := s.strict.doReq(ctx, http.MethodPost, "/api/v1/zones/"+sZone+"/tsig-keys", "", sAdminNoCap, nil, map[string]any{
			"name": "zc-strict-denied", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
		}); e != nil || c != http.StatusForbidden {
			return fmt.Errorf("ns-strict keys.require_special_token_capability=true without manage_keys want 403: status=%d err=%w body=%s", c, e, r)
		}
		if c, tRaw, _, e := s.strict.doReq(ctx, http.MethodPost, "/api/v1/zones/"+sZone+"/tsig-keys", "", sAdminManageKeys, nil, map[string]any{
			"name": "zc-strict-allowed", "algorithm": "hmac-sha256", "acme_only": false, "acme_name": nil, "expires_at": nil,
		}); e != nil || c != http.StatusCreated {
			return fmt.Errorf("ns-strict keys.require_special_token_capability=true WITH manage_keys want 201: status=%d err=%w body=%s", c, e, tRaw)
		} else {
			var tr struct {
				Secret string `json:"secret"`
			}
			if json.Unmarshal(tRaw, &tr) == nil && tr.Secret != "" {
				s.addCanary("strict_tsig_secret", tr.Secret)
			}
		}

		// Control 5: mcp.zone_certificates_private_key=false -> download_zone_certificate_bundle hidden & forbidden!
		if c, _, listRaw, e := s.strict.mcpCall(ctx, sAdminWithCap, "tools/list", map[string]any{}); e != nil || c != http.StatusOK || strings.Contains(listRaw, "download_zone_certificate_bundle") {
			return fmt.Errorf("ns-strict MCP tools/list leaked download_zone_certificate_bundle: status=%d err=%w", c, e)
		}
		if c, _, callRaw, e := s.strict.mcpCall(ctx, sAdminWithCap, "tools/call", map[string]any{
			"name": "download_zone_certificate_bundle", "arguments": map[string]any{"zone": sZone},
		}); e != nil || c != http.StatusOK || !strings.Contains(callRaw, "forbidden") {
			return fmt.Errorf("ns-strict MCP download_zone_certificate_bundle want forbidden: status=%d err=%w raw=%s", c, e, callRaw)
		}
	}

	_, _ = fmt.Fprintln(s.out, "zonecerts [5/7 multitenant-policies]: passed (record_rules mail+smtp REST create/renew/download vs *.zone 403, no-@default 403 view_access_denied, viewer download_zone_certificates+certificates allowlist, acme_only 403, and BOTH relaxed & strict modes of all 5 keys.*/mcp.* controls)")
	return nil
}

// Scenario 6: Real CLI `udns-server cert pull` (--once, 0600/0644, SHA256SUMS, --reload-cmd only on change,
// 304 on 2nd run, and --watch detecting live renewal!).
func (s *scenarioCtx) runScenario6CertPullCLI(ctx context.Context) error {
	if s.cfg.UDNSBin == "" {
		return errors.New("UDNSBin path is required for Scenario 6 cert pull CLI")
	}
	const zone = "acme.zctest"
	pullDir, err := os.MkdirTemp("", "udns-cert-pull-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(pullDir) }()

	reloadMarker := filepath.Join(pullDir, "reloads.log")
	reloadCmd := fmt.Sprintf("echo reload >> %q", reloadMarker)

	runPullOnce := func() (string, error) {
		cmd := exec.CommandContext(ctx, s.cfg.UDNSBin, "cert", "pull", //nolint:gosec // G204: real repository binary
			"--once",
			"--url", s.cfg.Nodes[0].HTTPSURL,
			"--token", s.adminTok,
			"--zone", zone,
			"--out", pullDir,
			"--ca-file", s.cfg.CAPath,
			"--reload-cmd", reloadCmd,
			"--json",
		)
		raw, err := cmd.CombinedOutput()
		return string(raw), err
	}

	// 1st pull: updated, 0600 privkey.pem, 0644 publics, SHA256SUMS verified, reload-cmd ran once!
	out1, err := runPullOnce()
	if err != nil || !strings.Contains(out1, `"updated"`) {
		return fmt.Errorf("cert pull --once (1st): err=%w out=%s", err, out1)
	}
	stPriv, err := os.Stat(filepath.Join(pullDir, "privkey.pem"))
	if err != nil || stPriv.Mode().Perm() != 0o600 {
		return fmt.Errorf("privkey.pem mode=%v (want 0600), err=%w", stPriv, err)
	}
	sumsBytes, err := os.ReadFile(filepath.Join(pullDir, "SHA256SUMS")) //nolint:gosec // G304: temp pull dir
	if err != nil {
		return err
	}
	for _, fn := range []string{"pubkey.pem", "cert.pem", "chain.pem", "fullchain.pem", "SHA256SUMS"} {
		fi, serr := os.Stat(filepath.Join(pullDir, fn))
		if serr != nil || fi.Mode().Perm() != 0o644 {
			return fmt.Errorf("%s mode=%v (want 0644), err=%w", fn, fi, serr)
		}
		if fn != "SHA256SUMS" {
			fBytes, _ := os.ReadFile(filepath.Join(pullDir, fn)) //nolint:gosec // G304: temp pull dir
			if !strings.Contains(string(sumsBytes), sha256Hex(fBytes)+"  "+fn) {
				return fmt.Errorf("SHA256SUMS mismatch for %s", fn)
			}
		}
	}
	countReloads := func() int {
		b, _ := os.ReadFile(reloadMarker) //nolint:gosec // G304: temp pull dir
		return strings.Count(string(b), "reload")
	}
	if n := countReloads(); n != 1 {
		return fmt.Errorf("reload count after 1st pull = %d, want 1", n)
	}

	// 2nd pull: 304 Not Modified, reload-cmd MUST NOT run again!
	out2, err := runPullOnce()
	if err != nil || !strings.Contains(out2, `"not_modified"`) {
		return fmt.Errorf("cert pull --once (2nd, 304): err=%w out=%s", err, out2)
	}
	if n := countReloads(); n != 1 {
		return fmt.Errorf("reload count after 304 pull = %d, want 1 (unchanged)", n)
	}

	// --watch mode: start watching every 250ms, trigger live renewal on server, verify watch pulls & reloads!
	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()
	watchCmd := exec.CommandContext(watchCtx, s.cfg.UDNSBin, "cert", "pull", //nolint:gosec // G204: real repository binary
		"--watch",
		"--interval", "250ms",
		"--url", s.cfg.Nodes[0].HTTPSURL,
		"--token", s.adminTok,
		"--zone", zone,
		"--out", pullDir,
		"--ca-file", s.cfg.CAPath,
		"--reload-cmd", reloadCmd,
		"--json",
	)
	var watchOut bytes.Buffer
	watchCmd.Stdout = &watchOut
	watchCmd.Stderr = &watchOut
	if err := watchCmd.Start(); err != nil {
		return fmt.Errorf("start cert pull --watch: %w", err)
	}
	// Let 1 initial 304 tick happen, then trigger a live renewal on ns1!
	time.Sleep(400 * time.Millisecond)
	if n := countReloads(); n != 1 {
		cancelWatch()
		_ = watchCmd.Wait()
		return fmt.Errorf("--watch reloaded before renewal (count=%d, want 1)", n)
	}
	if c, r, _, e := s.nodes[0].doReq(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/certificate/renew", "", s.adminTok, nil, nil); e != nil || c != http.StatusOK {
		cancelWatch()
		_ = watchCmd.Wait()
		return fmt.Errorf("renew %s during --watch: status=%d err=%w body=%s", zone, c, e, r)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if countReloads() >= 2 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	cancelWatch()
	_ = watchCmd.Wait()
	if n := countReloads(); n != 2 {
		return fmt.Errorf("--watch reload count = %d, want 2 (out=%s)", n, watchOut.String())
	}

	_, _ = fmt.Fprintln(s.out, "zonecerts [6/7 cert-pull-cli]: passed (udns-server cert pull --once 0600/0644 + SHA256SUMS + reload=1, 2nd run 304 no-reload, --watch detected live renewal + reload=2)")
	return nil
}

func (s *scenarioCtx) exportArtifactsForLeakScan(ctx context.Context) error {
	if err := os.MkdirAll(s.cfg.ExportDir, 0o700); err != nil {
		return err
	}
	writeFile := func(name string, data []byte) error {
		return os.WriteFile(filepath.Join(s.cfg.ExportDir, name), data, 0o600)
	}
	for i, cl := range s.nodes {
		for _, ep := range []struct {
			file, path string
		}{
			{fmt.Sprintf("audit-ns%d.json", i+1), "/api/v1/audit?limit=1000"},
			{fmt.Sprintf("access-ns%d.json", i+1), "/api/v1/access-log?limit=1000"},
			{fmt.Sprintf("history-acme-ns%d.json", i+1), "/api/v1/zones/acme.zctest/history?limit=1000"},
			{fmt.Sprintf("history-rot-ns%d.json", i+1), "/api/v1/zones/rot.zctest/history?limit=1000"},
			{fmt.Sprintf("history-manual-ns%d.json", i+1), "/api/v1/zones/manual.zctest/history?limit=1000"},
			{fmt.Sprintf("history-pqc-ns%d.json", i+1), "/api/v1/zones/pqc.zctest/history?limit=1000"},
			{fmt.Sprintf("history-elect-ns%d.json", i+1), "/api/v1/zones/elect.zctest/history?limit=1000"},
		} {
			code, raw, _, err := cl.doReq(ctx, http.MethodGet, ep.path, "", s.adminTok, nil, nil)
			if err != nil || code != http.StatusOK {
				return fmt.Errorf("ns%d export %s: status=%d err=%w body=%s", i+1, ep.path, code, err, raw)
			}
			if err := writeFile(ep.file, raw); err != nil {
				return err
			}
		}
		mText, err := fetchMetricsText(ctx, s.plainHC, s.cfg.Nodes[i].MetricsURL)
		if err != nil {
			return fmt.Errorf("ns%d fetch /metrics: %w", i+1, err)
		}
		if err := writeFile(fmt.Sprintf("metrics-ns%d.txt", i+1), []byte(mText)); err != nil {
			return err
		}
		// Verify F23 Prometheus metrics are exposed on ns1!
		if i == 0 {
			for _, wantMetric := range []string{
				"udns_zone_certificates_total",
				"udns_zone_certificate_expiry_seconds",
				"udns_zone_certificate_issuance_total",
				"udns_zone_certificate_delegation_checks_total",
				"udns_zone_certificate_downloads_total",
			} {
				if !strings.Contains(mText, wantMetric) {
					return fmt.Errorf("ns1 /metrics missing F23 metric %q", wantMetric)
				}
			}
		}
	}
	if s.strict != nil {
		if s.strictTok == "" {
			return errors.New("ns-strict token unavailable for leak-scan artifact export")
		}
		for _, ep := range []struct {
			file, path string
		}{
			{"audit-strict.json", "/api/v1/audit?limit=1000"},
			{"access-strict.json", "/api/v1/access-log?limit=1000"},
			{"history-ari-strict.json", "/api/v1/zones/ari.zctest/history?limit=1000"},
			{"history-strict-strict.json", "/api/v1/zones/strict.zctest/history?limit=1000"},
		} {
			code, raw, _, err := s.strict.doReq(ctx, http.MethodGet, ep.path, "", s.strictTok, nil, nil)
			if err != nil || code != http.StatusOK {
				return fmt.Errorf("strict export %s: status=%d err=%w body=%s", ep.path, code, err, raw)
			}
			if err := writeFile(ep.file, raw); err != nil {
				return err
			}
		}
		mText, err := fetchMetricsText(ctx, s.plainHC, s.cfg.StrictNode.MetricsURL)
		if err != nil {
			return fmt.Errorf("strict fetch /metrics: %w", err)
		}
		if err := writeFile("metrics-strict.txt", []byte(mText)); err != nil {
			return err
		}
	}
	return nil
}

func signCSRWithValidity(caCertPath, caKeyPath, csrPEM string, validity time.Duration) (string, error) {
	caCertRaw, err := os.ReadFile(caCertPath) //nolint:gosec // G304: test CA
	if err != nil {
		return "", err
	}
	caKeyRaw, err := os.ReadFile(caKeyPath) //nolint:gosec // G304: test CA key
	if err != nil {
		return "", err
	}
	cb, _ := pem.Decode(caCertRaw)
	caCert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return "", err
	}
	kb, _ := pem.Decode(caKeyRaw)
	caKey, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return "", err
	}
	csrb, _ := pem.Decode([]byte(csrPEM))
	if csrb == nil {
		return "", errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(csrb.Bytes)
	if err != nil {
		return "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        csr.Subject,
		DNSNames:       csr.DNSNames,
		NotBefore:      now.Add(-time.Minute),
		NotAfter:       now.Add(validity),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		AuthorityKeyId: caCert.SubjectKeyId,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) + string(caCertRaw), nil
}

func makeSignedPairWithCA(caCertPath, caKeyPath string, sans []string, validity time.Duration) (certChainPEM, keyPEM string, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: sans[0]},
		DNSNames: sans,
	}, k)
	if err != nil {
		return "", "", err
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	chain, err := signCSRWithValidity(caCertPath, caKeyPath, csrPEM, validity)
	if err != nil {
		return "", "", err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", "", err
	}
	return chain, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})), nil
}

func assertCertMatchesPrivateKey(certPEM, privKeyPEM string) error {
	cb, _ := pem.Decode([]byte(certPEM))
	if cb == nil {
		return errors.New("decode certificate PEM failed")
	}
	certSPKI, err := cert.ExtractCertSPKIDER(cb.Bytes)
	if err != nil {
		return err
	}
	ak, err := cert.ParseAsymmetricPrivateKey([]byte(privKeyPEM), nil)
	if err != nil {
		return err
	}
	defer ak.Clear()
	if !cert.PublicKeysMatch(certSPKI, ak.SPKIDER()) {
		return errors.New("certificate public key does not match private key")
	}
	return nil
}

// Keep net/url import used in URL helpers if needed.
var _ = url.QueryEscape

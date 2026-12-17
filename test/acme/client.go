package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const sessionCookieName = "__Host-udns-session"

type acmeCredentials struct {
	Zone       string `json:"zone"`
	APIDomain  string `json:"api_domain"`
	TSIGDomain string `json:"tsig_domain"`
	APIToken   string `json:"api_token"`
	TSIGKey    string `json:"tsig_key"`
	TSIGSecret string `json:"tsig_secret"` // base64
	AdminToken string `json:"admin_token"`
}

// generateTestPKI writes a test CA plus TLS leaf certificates for udns-server (ns1, ns2) and
// Pebble (pebble), plus a pebble-config.json pointing to the Pebble certificate.
func generateTestPKI(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: bind-mounted into test containers
		return err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	caSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "udns-acme-test-ca"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0o644); err != nil { //nolint:gosec // G306: public test CA certificate
		return err
	}

	writeLeaf := func(prefix, cn string, dnsNames []string, ips []string) error {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return err
		}
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-1 * time.Hour),
			NotAfter:              time.Now().Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			DNSNames:              dnsNames,
		}
		for _, s := range ips {
			if ip := net.ParseIP(s); ip != nil {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			return err
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return err
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		if err := os.WriteFile(filepath.Join(dir, prefix+".crt"), certPEM, 0o644); err != nil { //nolint:gosec // G306: test cert
			return err
		}
		return os.WriteFile(filepath.Join(dir, prefix+".key"), keyPEM, 0o644) //nolint:gosec // G306: ephemeral test key read by container user 10001
	}

	if err := writeLeaf("server", "udns-server", []string{"ns1", "ns2", "localhost"}, []string{"127.0.0.1"}); err != nil {
		return err
	}
	if err := writeLeaf("pebble", "pebble", []string{"pebble", "localhost"}, []string{"127.0.0.1"}); err != nil {
		return err
	}

	pebbleCfg := map[string]any{
		"pebble": map[string]any{
			"listenAddress":                  "0.0.0.0:14000",
			"managementListenAddress":        "0.0.0.0:15000",
			"certificate":                    "/pki/pebble.crt",
			"privateKey":                     "/pki/pebble.key",
			"httpPort":                       5002,
			"tlsPort":                        5001,
			"ocspResponderURL":               "",
			"externalAccountBindingRequired": false,
			"retryAfter": map[string]int{
				"authz": 1,
				"order": 1,
			},
			"keyAlgorithm": "ecdsa",
		},
	}
	cfgBytes, err := json.MarshalIndent(pebbleCfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "pebble-config.json"), cfgBytes, 0o644) //nolint:gosec // G306: mounted read-only into Pebble container
}

func newHTTPClientWithCA(caFile string, timeout time.Duration) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile) //nolint:gosec // G304: test harness reads CA file path from CLI flag
		if err != nil {
			return nil, fmt.Errorf("read CA %s: %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("invalid CA PEM in %s", caFile)
		}
		tlsCfg.RootCAs = pool
	} else {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // G402: only used when caFile is omitted in unit tests
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}, nil
}

func doJSONReq(ctx context.Context, hc *http.Client, method, urlStr, cookie, token, ifMatch, ifNoneMatch string, body any) (int, []byte, http.Header, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, urlStr, r) //nolint:gosec // G704: test harness calls configured test server URLs
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch {
	case token != "":
		req.Header.Set("Authorization", "Bearer "+token)
	case cookie != "":
		req.Header.Set("Cookie", sessionCookieName+"="+cookie)
		if method != http.MethodGet {
			req.Header.Set("X-UDNS-Request", "web")
		}
	case method != http.MethodGet:
		req.Header.Set("X-UDNS-Request", "web")
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	resp, err := hc.Do(req) //nolint:gosec // G704: test harness calls configured test server URLs
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, resp.Header, err
	}
	return resp.StatusCode, raw, resp.Header, nil
}

func queryDNSTXT(ctx context.Context, addr, qname string) (dns.RCode, []string, error) {
	name, err := dns.ParseName(qname)
	if err != nil {
		return 0, nil, err
	}
	var buf [512]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: 0xac1e})
	if err := b.AddQuestion(dns.Question{Name: name, Type: dns.TypeTXT, Class: dns.ClassIN}); err != nil {
		return 0, nil, err
	}
	wire, err := b.Finish()
	if err != nil {
		return 0, nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(wire); err != nil {
		return 0, nil, err
	}
	var resp [4096]byte
	n, err := conn.Read(resp[:])
	if err != nil {
		return 0, nil, err
	}
	var msg dns.Message
	if err := msg.Unpack(resp[:n]); err != nil {
		return 0, nil, err
	}
	var vals []string
	for rec := range msg.Records(dns.SectionAnswer) {
		if rec.Type == dns.TypeTXT {
			vals = append(vals, string(dns.AppendData(nil, dns.TypeTXT, rec.Data)))
		}
	}
	slices.Sort(vals)
	return msg.Header.RCode, vals, nil
}

func waitForDNSValue(ctx context.Context, addr, fqdn, wantQuoted string, wantPresent bool, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		rc, vals, err := queryDNSTXT(ctx, addr, fqdn)
		if err == nil {
			if wantPresent {
				if rc == dns.RCodeNoError && slices.Contains(vals, wantQuoted) {
					return nil
				}
			} else {
				if rc == dns.RCodeNXDomain || (rc == dns.RCodeNoError && !slices.Contains(vals, wantQuoted)) {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return fmt.Errorf("DNS TXT %s (wantPresent=%v val=%s) did not converge on %s within %s", fqdn, wantPresent, wantQuoted, addr, timeout)
}

// setupACME provisions zone acme.example on ns1, waits for sync to ns2, and creates:
//   - an acme_only API token scoped to api.acme.example
//   - an acme_only TSIG key (hmac-sha256) scoped to tsig.acme.example
func setupACME(ctx context.Context, ns1URL, ns2URL, ns2DNS, caFile, user, pass, outFile string) error {
	hc, err := newHTTPClientWithCA(caFile, 15*time.Second)
	if err != nil {
		return err
	}
	code, raw, hdr, err := doJSONReq(ctx, hc, http.MethodPost, ns1URL+"/api/v1/session", "", "", "", "", map[string]string{
		"username": user,
		"password": pass,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("sign in on ns1: status=%d err=%w body=%s", code, err, string(raw))
	}
	var cookie string
	for _, sc := range hdr.Values("Set-Cookie") {
		if strings.HasPrefix(sc, sessionCookieName+"=") {
			cookie = strings.TrimPrefix(sc, sessionCookieName+"=")
			cookie, _, _ = strings.Cut(cookie, ";")
			break
		}
	}
	if cookie == "" {
		return errors.New("sign in on ns1: missing session cookie")
	}
	var acct struct {
		MustChangePassword bool `json:"must_change_password"`
	}
	if json.Unmarshal(raw, &acct) == nil && acct.MustChangePassword {
		pCode, pRaw, _, pErr := doJSONReq(ctx, hc, http.MethodPut, ns1URL+"/api/v1/me/password", cookie, "", "", "", map[string]string{
			"current_password": pass,
			"new_password":     pass + "-perm",
		})
		if pErr != nil || pCode != http.StatusOK {
			return fmt.Errorf("change temporary password on ns1: status=%d err=%w body=%s", pCode, pErr, string(pRaw))
		}
	}

	const (
		zone       = "acme.example"
		apiDomain  = "api.acme.example"
		tsigDomain = "tsig.acme.example"
	)

	// Wait until ns1 and ns2 are synchronized.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		c1, r1, _, e1 := doJSONReq(ctx, hc, http.MethodGet, ns1URL+"/api/v1/status", cookie, "", "", "", nil)
		if e1 == nil && c1 == http.StatusOK {
			var st struct {
				State          string `json:"state"`
				PeersConnected int    `json:"peers_connected"`
			}
			if json.Unmarshal(r1, &st) == nil && st.State == "synchronized" && st.PeersConnected >= 1 {
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}

	// Create zone on ns1.
	code, raw, _, err = doJSONReq(ctx, hc, http.MethodPost, ns1URL+"/api/v1/zones", cookie, "", "", "", map[string]any{
		"names":       []string{zone},
		"nameservers": []string{"ns1.acme.example.", "ns2.acme.example."},
		"contact":     "hostmaster.acme.example.",
	})
	if err != nil || (code != http.StatusCreated && code != http.StatusConflict) {
		return fmt.Errorf("create zone %s: status=%d err=%w body=%s", zone, code, err, string(raw))
	}

	// Create seed A records for api.acme.example and tsig.acme.example.
	for _, sub := range []string{"api", "tsig"} {
		u := fmt.Sprintf("%s/api/v1/zones/%s/rrsets/%s/A", ns1URL, zone, sub)
		code, raw, _, err = doJSONReq(ctx, hc, http.MethodPut, u, cookie, "", "", "*", map[string]any{
			"ttl":     60,
			"records": []string{"192.0.2.10"},
		})
		if err != nil || (code != http.StatusOK && code != http.StatusCreated) {
			return fmt.Errorf("create A %s.%s: status=%d err=%w body=%s", sub, zone, code, err, string(raw))
		}
	}

	// Create admin token (for checking sync state on ns2).
	code, raw, _, err = doJSONReq(ctx, hc, http.MethodPost, ns1URL+"/api/v1/tokens", cookie, "", "", "", map[string]any{
		"name":       "acme-e2e-admin",
		"role":       "administrator",
		"zones":      nil,
		"acme_only":  false,
		"acme_name":  nil,
		"expires_at": nil,
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create admin token: status=%d err=%w body=%s", code, err, string(raw))
	}
	var adminTokResp struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &adminTokResp); err != nil || adminTokResp.Secret == "" {
		return fmt.Errorf("decode admin token: %w", err)
	}

	// Create acme_only API token scoped to api.acme.example.
	code, raw, _, err = doJSONReq(ctx, hc, http.MethodPost, ns1URL+"/api/v1/tokens", cookie, "", "", "", map[string]any{
		"name":       "certbot-api",
		"role":       "editor",
		"zones":      []string{zone},
		"acme_only":  true,
		"acme_name":  apiDomain,
		"expires_at": nil,
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create acme_only API token: status=%d err=%w body=%s", code, err, string(raw))
	}
	var apiTokResp struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &apiTokResp); err != nil || apiTokResp.Secret == "" {
		return fmt.Errorf("decode acme_only API token: %w", err)
	}

	// Create acme_only TSIG key scoped to tsig.acme.example.
	code, raw, _, err = doJSONReq(ctx, hc, http.MethodPost, ns1URL+"/api/v1/zones/"+zone+"/tsig-keys", cookie, "", "", "", map[string]any{
		"name":       "lego-tsig",
		"algorithm":  "hmac-sha256",
		"acme_only":  true,
		"acme_name":  tsigDomain,
		"expires_at": nil,
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create acme_only TSIG key: status=%d err=%w body=%s", code, err, string(raw))
	}
	var tsigResp struct {
		TSIGKey struct {
			KeyName string `json:"key_name"`
		} `json:"tsig_key"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &tsigResp); err != nil || tsigResp.Secret == "" {
		return fmt.Errorf("decode TSIG key: %w (%s)", err, string(raw))
	}

	// Confirm ns2 is synchronized and has received the zone and keys.
	deadline = time.Now().Add(20 * time.Second)
	synced := false
	for time.Now().Before(deadline) {
		c2, r2, _, e2 := doJSONReq(ctx, hc, http.MethodGet, ns2URL+"/api/v1/status", "", adminTokResp.Secret, "", "", nil)
		if e2 == nil && c2 == http.StatusOK {
			var st struct {
				State          string `json:"state"`
				PendingBatches uint64 `json:"pending_batches"`
			}
			if json.Unmarshal(r2, &st) == nil && st.State == "synchronized" && st.PendingBatches == 0 {
				synced = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !synced {
		return errors.New("ns2 did not synchronize provisioned zone and credentials")
	}
	// Verify ns2 answers DNS queries for the new zone.
	if rc, _, err := queryDNSTXT(ctx, ns2DNS, "api."+zone+"."); err != nil || rc != dns.RCodeNoError {
		return fmt.Errorf("ns2 DNS check for api.%s failed: rc=%v err=%w", zone, rc, err)
	}

	creds := acmeCredentials{
		Zone:       zone,
		APIDomain:  apiDomain,
		TSIGDomain: tsigDomain,
		APIToken:   apiTokResp.Secret,
		TSIGKey:    tsigResp.TSIGKey.KeyName + ".",
		TSIGSecret: tsigResp.Secret,
		AdminToken: adminTokResp.Secret,
	}
	outBytes, err := json.MarshalIndent(creds, "", "  ") //nolint:gosec // G117: ephemeral test credentials written 0600 inside temp dir
	if err != nil {
		return err
	}
	return os.WriteFile(outFile, outBytes, 0o600)
}

// runCertbotHook implements both Certbot's --manual-auth-hook (add=true) and --manual-cleanup-hook
// (add=false) using the restricted acme_only HTTP API token against ns1, and waiting for DNS
// visibility on ns2 before returning to Certbot.
func runCertbotHook(ctx context.Context, add bool, apiURL, ns2DNS, caFile, zone, token, domain, validation string) error {
	if domain == "" || validation == "" {
		return errors.New("CERTBOT_DOMAIN and CERTBOT_VALIDATION are required")
	}
	hc, err := newHTTPClientWithCA(caFile, 15*time.Second)
	if err != nil {
		return err
	}
	relName := "_acme-challenge"
	if domain != zone {
		sub := strings.TrimSuffix(domain, "."+zone)
		relName = "_acme-challenge." + sub
	}
	rrsetURL := fmt.Sprintf("%s/api/v1/zones/%s/rrsets/%s/TXT", strings.TrimRight(apiURL, "/"), zone, relName)
	quoted := `"` + validation + `"`
	fqdn := relName + "." + zone + "."

	for range 8 {
		code, raw, _, err := doJSONReq(ctx, hc, http.MethodGet, rrsetURL, "", token, "", "", nil)
		if err != nil {
			return err
		}
		if add {
			var (
				records     []string
				ifMatch     string
				ifNoneMatch string
			)
			switch code {
			case http.StatusNotFound:
				ifNoneMatch = "*"
				records = []string{quoted}
			case http.StatusOK:
				var cur struct {
					Records []string `json:"records"`
					Version string   `json:"version"`
				}
				if err := json.Unmarshal(raw, &cur); err != nil {
					return err
				}
				ifMatch = fmt.Sprintf("%q", cur.Version)
				records = append([]string(nil), cur.Records...)
				if !slices.Contains(records, quoted) {
					records = append(records, quoted)
				}
			default:
				return fmt.Errorf("hook GET %s: status %d: %s", rrsetURL, code, string(raw))
			}

			putCode, putRaw, _, err := doJSONReq(ctx, hc, http.MethodPut, rrsetURL, "", token, ifMatch, ifNoneMatch, map[string]any{
				"ttl":     60,
				"records": records,
			})
			if err != nil {
				return err
			}
			if putCode == http.StatusOK || putCode == http.StatusCreated {
				if ns2DNS != "" {
					return waitForDNSValue(ctx, ns2DNS, fqdn, quoted, true, 15*time.Second)
				}
				return nil
			}
			if putCode != http.StatusPreconditionFailed {
				return fmt.Errorf("hook PUT %s: status %d: %s", rrsetURL, putCode, string(putRaw))
			}
		} else {
			if code == http.StatusNotFound {
				return nil
			}
			if code != http.StatusOK {
				return fmt.Errorf("cleanup GET %s: status %d: %s", rrsetURL, code, string(raw))
			}
			var cur struct {
				Records []string `json:"records"`
				Version string   `json:"version"`
			}
			if err := json.Unmarshal(raw, &cur); err != nil {
				return err
			}
			var remaining []string
			for _, rec := range cur.Records {
				if rec != quoted {
					remaining = append(remaining, rec)
				}
			}
			ifMatch := fmt.Sprintf("%q", cur.Version)
			if len(remaining) == 0 {
				delCode, delRaw, _, err := doJSONReq(ctx, hc, http.MethodDelete, rrsetURL, "", token, ifMatch, "", nil)
				if err != nil {
					return err
				}
				if delCode == http.StatusNoContent || delCode == http.StatusNotFound {
					if ns2DNS != "" {
						return waitForDNSValue(ctx, ns2DNS, fqdn, quoted, false, 15*time.Second)
					}
					return nil
				}
				if delCode != http.StatusPreconditionFailed {
					return fmt.Errorf("cleanup DELETE %s: status %d: %s", rrsetURL, delCode, string(delRaw))
				}
			} else {
				putCode, putRaw, _, err := doJSONReq(ctx, hc, http.MethodPut, rrsetURL, "", token, ifMatch, "", map[string]any{
					"ttl":     60,
					"records": remaining,
				})
				if err != nil {
					return err
				}
				if putCode == http.StatusOK {
					if ns2DNS != "" {
						return waitForDNSValue(ctx, ns2DNS, fqdn, quoted, false, 15*time.Second)
					}
					return nil
				}
				if putCode != http.StatusPreconditionFailed {
					return fmt.Errorf("cleanup PUT %s: status %d: %s", rrsetURL, putCode, string(putRaw))
				}
			}
		}
	}
	return errors.New("certbot hook exceeded optimistic-concurrency retries")
}

// verifyIssuedCertificate fetches Pebble's issuer root CA from its management API, verifies the
// X.509 chain of certPath against that root CA, checks all expected SANs, and optionally confirms
// that the _acme-challenge TXT record has been cleaned up on ns1 and ns2.
func verifyIssuedCertificate(ctx context.Context, certPath, pebbleMgmtURL, caFile string, wantSANs []string, cleanupFQDN string, dnsAddrs []string) error {
	hc, err := newHTTPClientWithCA(caFile, 10*time.Second)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(pebbleMgmtURL, "/")+"/roots/0", nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("fetch Pebble root CA: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	rootPEM, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch Pebble root CA: status=%d err=%w", resp.StatusCode, err)
	}

	chainPEM, err := os.ReadFile(certPath) //nolint:gosec // G304: test harness reads issued certificate path from CLI flag
	if err != nil {
		return fmt.Errorf("read certificate %s: %w", certPath, err)
	}
	if err := verifyCertChainAndSANs(chainPEM, rootPEM, wantSANs, time.Now()); err != nil {
		return err
	}

	if cleanupFQDN != "" {
		for _, addr := range dnsAddrs {
			if err := waitForDNSValue(ctx, addr, cleanupFQDN, "", false, 15*time.Second); err != nil {
				// Ensure TXT RRset is genuinely absent (NXDOMAIN or empty answer).
				rc, vals, qErr := queryDNSTXT(ctx, addr, cleanupFQDN)
				if qErr != nil || (rc != dns.RCodeNXDomain && len(vals) > 0) {
					return fmt.Errorf("challenge TXT %s not cleaned up on %s: rc=%v vals=%v err=%w", cleanupFQDN, addr, rc, vals, qErr)
				}
			}
		}
	}
	return nil
}

func verifyCertChainAndSANs(chainPEM, rootPEM []byte, wantSANs []string, now time.Time) error {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return errors.New("invalid Pebble root CA PEM")
	}
	var certs []*x509.Certificate
	rest := chainPEM
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return fmt.Errorf("parse certificate: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return errors.New("no certificates found in chain PEM")
	}
	leaf := certs[0]
	inters := x509.NewCertPool()
	for _, ic := range certs[1:] {
		inters.AddCert(ic)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("X.509 chain verification against Pebble root CA failed: %w", err)
	}

	gotSANs := slices.Clone(leaf.DNSNames)
	slices.Sort(gotSANs)
	for _, want := range wantSANs {
		if !slices.Contains(gotSANs, want) {
			return fmt.Errorf("certificate SANs %v missing expected %q", gotSANs, want)
		}
	}
	return nil
}

// runNegativeChecks proves specs/013:71-72 against the real ns1 server:
//   - acme_only API token refuses every name/type outside _acme-challenge TXT under acme_name
//   - acme_only TSIG key refuses every name/type outside _acme-challenge TXT under acme_name
//   - unsigned DNS UPDATE is refused (REFUSED)
//   - replayed DNS UPDATE (identical signed message) is refused (NOTAUTH + BADTIME) over UDP and TCP
//   - DNS UPDATE with timestamp > 300s in the past or future is refused (NOTAUTH + BADTIME)
//   - DNS UPDATE with tampered TSIG signature is refused (NOTAUTH + BADSIG)
func runNegativeChecks(ctx context.Context, ns1URL, ns1DNSUDP, ns1DNSTCP, caFile string, creds acmeCredentials, out io.Writer) error {
	hc, err := newHTTPClientWithCA(caFile, 15*time.Second)
	if err != nil {
		return err
	}
	secretBytes, err := base64.StdEncoding.DecodeString(creds.TSIGSecret)
	if err != nil {
		return fmt.Errorf("decode TSIG secret: %w", err)
	}

	// 1. Restricted API token (acme_only=true, acme_name=api.acme.example) MUST refuse non-matching edits.
	forbiddenAPICases := []struct {
		desc    string
		relName string
		rrtype  string
		records []string
	}{
		{"A record on api domain", "api", "A", []string{"192.0.2.99"}},
		{"A record at _acme-challenge.api", "_acme-challenge.api", "A", []string{"192.0.2.99"}},
		{"TXT record without _acme-challenge label", "other.api", "TXT", []string{`"nope"`}},
		{"TXT record at _acme-challenge outside acme_name", "_acme-challenge.other", "TXT", []string{`"nope"`}},
		{"TXT record at zone apex _acme-challenge outside acme_name", "_acme-challenge", "TXT", []string{`"nope"`}},
	}
	for _, tc := range forbiddenAPICases {
		u := fmt.Sprintf("%s/api/v1/zones/%s/rrsets/%s/%s", strings.TrimRight(ns1URL, "/"), creds.Zone, tc.relName, tc.rrtype)
		code, raw, _, err := doJSONReq(ctx, hc, http.MethodPut, u, "", creds.APIToken, "", "*", map[string]any{
			"ttl":     60,
			"records": tc.records,
		})
		if err != nil {
			return fmt.Errorf("API negative (%s): %w", tc.desc, err)
		}
		if code != http.StatusForbidden {
			return fmt.Errorf("API negative (%s): status = %d, want 403 Forbidden (body=%s)", tc.desc, code, string(raw))
		}
	}
	_, _ = fmt.Fprintf(out, "acme [negative]: API acme_only token refused all %d out-of-scope edits with 403\n", len(forbiddenAPICases))

	// 2. DNS UPDATE without TSIG MUST be refused (REFUSED).
	unsignedWire, err := buildDNSUpdate(0x1001, creds.Zone+".", []updateRecordSpec{{
		Name:  "_acme-challenge." + creds.TSIGDomain + ".",
		Type:  dns.TypeTXT,
		Class: dns.ClassIN,
		TTL:   60,
		Text:  `"unsigned"`,
	}}, nil)
	if err != nil {
		return err
	}
	rep, err := sendDNSUpdate(ctx, "udp", ns1DNSUDP, unsignedWire)
	if err != nil {
		return fmt.Errorf("unsigned DNS UPDATE: %w", err)
	}
	if rep.RCode != dns.RCodeRefused {
		return fmt.Errorf("unsigned DNS UPDATE: rcode = %s, want REFUSED", rep.RCode)
	}

	// 3. Restricted TSIG key (acme_only=true, acme_name=tsig.acme.example) MUST refuse non-matching edits.
	forbiddenTSIGCases := []struct {
		desc string
		op   updateRecordSpec
	}{
		{"A record on tsig domain", updateRecordSpec{Name: creds.TSIGDomain + ".", Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Text: "192.0.2.88"}},
		{"A record at _acme-challenge.tsig", updateRecordSpec{Name: "_acme-challenge." + creds.TSIGDomain + ".", Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Text: "192.0.2.88"}},
		{"TXT record without _acme-challenge label", updateRecordSpec{Name: "other." + creds.TSIGDomain + ".", Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Text: `"nope"`}},
		{"TXT record at _acme-challenge outside acme_name", updateRecordSpec{Name: "_acme-challenge.other." + creds.Zone + ".", Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Text: `"nope"`}},
		{"TXT record at zone apex _acme-challenge outside acme_name", updateRecordSpec{Name: "_acme-challenge." + creds.Zone + ".", Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Text: `"nope"`}},
	}
	for i, tc := range forbiddenTSIGCases {
		wire, err := buildDNSUpdate(uint16(0x2000+i), creds.Zone+".", []updateRecordSpec{tc.op}, &tsigSignOptions{
			KeyName:   creds.TSIGKey,
			Algorithm: dns.TSIGHMACSHA256,
			Secret:    secretBytes,
			SignTime:  time.Now(),
			Fudge:     300,
		})
		if err != nil {
			return err
		}
		rep, err := sendDNSUpdate(ctx, "udp", ns1DNSUDP, wire)
		if err != nil {
			return fmt.Errorf("TSIG scope negative (%s): %w", tc.desc, err)
		}
		if rep.RCode != dns.RCodeRefused {
			return fmt.Errorf("TSIG scope negative (%s): rcode = %s, want REFUSED", tc.desc, rep.RCode)
		}
	}
	_, _ = fmt.Fprintf(out, "acme [negative]: TSIG acme_only key refused unsigned and all %d out-of-scope DNS UPDATEs with REFUSED\n", len(forbiddenTSIGCases))

	// 4. Replayed DNS UPDATE MUST be refused (NOTAUTH + TSIGBadTime) on both UDP and TCP.
	validOp := updateRecordSpec{
		Name:  "_acme-challenge." + creds.TSIGDomain + ".",
		Type:  dns.TypeTXT,
		Class: dns.ClassIN,
		TTL:   60,
		Text:  `"replay-test-value"`,
	}
	signedWire, err := buildDNSUpdate(0x3001, creds.Zone+".", []updateRecordSpec{validOp}, &tsigSignOptions{
		KeyName:   creds.TSIGKey,
		Algorithm: dns.TSIGHMACSHA256,
		Secret:    secretBytes,
		SignTime:  time.Now(),
		Fudge:     300,
	})
	if err != nil {
		return err
	}
	firstRep, err := sendDNSUpdate(ctx, "udp", ns1DNSUDP, signedWire)
	if err != nil || firstRep.RCode != dns.RCodeNoError {
		return fmt.Errorf("initial valid DNS UPDATE failed: rcode=%v err=%w", firstRep.RCode, err)
	}
	for _, tc := range []struct {
		proto string
		addr  string
	}{
		{"udp", ns1DNSUDP},
		{"tcp", ns1DNSTCP},
	} {
		replayRep, err := sendDNSUpdate(ctx, tc.proto, tc.addr, signedWire)
		if err != nil {
			return fmt.Errorf("replayed DNS UPDATE (%s): %w", tc.proto, err)
		}
		if replayRep.RCode != dns.RCodeNotAuth || replayRep.TSIGError != dns.TSIGBadTime {
			return fmt.Errorf("replayed DNS UPDATE (%s): rcode=%s tsig_err=%d, want NOTAUTH + BADTIME(18)",
				tc.proto, replayRep.RCode, uint16(replayRep.TSIGError))
		}
	}

	// Clean up the replay-test TXT record via a fresh valid DNS UPDATE (timestamp + 2s to respect monotonicity).
	cleanWire, err := buildDNSUpdate(0x3002, creds.Zone+".", []updateRecordSpec{{
		Name:  validOp.Name,
		Type:  dns.TypeTXT,
		Class: dns.ClassNONE,
		TTL:   0,
		Text:  validOp.Text,
	}}, &tsigSignOptions{
		KeyName:   creds.TSIGKey,
		Algorithm: dns.TSIGHMACSHA256,
		Secret:    secretBytes,
		SignTime:  time.Now().Add(2 * time.Second),
		Fudge:     300,
	})
	if err != nil {
		return err
	}
	if cleanRep, err := sendDNSUpdate(ctx, "udp", ns1DNSUDP, cleanWire); err != nil || cleanRep.RCode != dns.RCodeNoError {
		return fmt.Errorf("cleanup DNS UPDATE failed: rcode=%v err=%w", cleanRep.RCode, err)
	}

	// 5. Timestamps outside the 300 s window (past and future) MUST be refused with NOTAUTH + BADTIME.
	for _, tc := range []struct {
		name   string
		offset time.Duration
	}{
		{"past (-360s)", -360 * time.Second},
		{"future (+360s)", 360 * time.Second},
	} {
		wire, err := buildDNSUpdate(0x4001, creds.Zone+".", []updateRecordSpec{validOp}, &tsigSignOptions{
			KeyName:   creds.TSIGKey,
			Algorithm: dns.TSIGHMACSHA256,
			Secret:    secretBytes,
			SignTime:  time.Now().Add(tc.offset),
			Fudge:     300,
		})
		if err != nil {
			return err
		}
		rep, err := sendDNSUpdate(ctx, "udp", ns1DNSUDP, wire)
		if err != nil {
			return fmt.Errorf("TSIG bad time %s: %w", tc.name, err)
		}
		if rep.RCode != dns.RCodeNotAuth || rep.TSIGError != dns.TSIGBadTime {
			return fmt.Errorf("TSIG bad time %s: rcode=%s tsig_err=%d, want NOTAUTH + BADTIME(18)",
				tc.name, rep.RCode, uint16(rep.TSIGError))
		}
	}

	// 6. Tampered TSIG signature MUST be refused with NOTAUTH + BADSIG.
	tamperedWire, err := buildDNSUpdate(0x5001, creds.Zone+".", []updateRecordSpec{validOp}, &tsigSignOptions{
		KeyName:   creds.TSIGKey,
		Algorithm: dns.TSIGHMACSHA256,
		Secret:    secretBytes,
		SignTime:  time.Now().Add(3 * time.Second),
		Fudge:     300,
		TamperMAC: true,
	})
	if err != nil {
		return err
	}
	tampRep, err := sendDNSUpdate(ctx, "udp", ns1DNSUDP, tamperedWire)
	if err != nil {
		return fmt.Errorf("tampered TSIG: %w", err)
	}
	if tampRep.RCode != dns.RCodeNotAuth || tampRep.TSIGError != dns.TSIGBadSig {
		return fmt.Errorf("tampered TSIG: rcode=%s tsig_err=%d, want NOTAUTH + BADSIG(16)",
			tampRep.RCode, uint16(tampRep.TSIGError))
	}

	_, _ = fmt.Fprintf(out, "acme [negative]: replayed (UDP+TCP), out-of-window (-360s/+360s), and tampered TSIG DNS UPDATEs all refused\n")
	return nil
}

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
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

const sessionCookieName = "__Host-udns-session"

// --- Ephemeral Test PKI ---------------------------------------------------------------------

func generateTestPKI(dir string, hosts []string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: mounted read-only into test containers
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
		Subject:               pkix.Name{CommonName: "udns-generate-e2e-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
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
	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), caCertPEM, 0o644); err != nil { //nolint:gosec // G306: public test CA cert
		return err
	}
	caKeyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER}), 0o600); err != nil {
		return err
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	srvSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          srvSerial,
		Subject:               pkix.Name{CommonName: "ns1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			srvTmpl.IPAddresses = append(srvTmpl.IPAddresses, ip)
		} else {
			srvTmpl.DNSNames = append(srvTmpl.DNSNames, h)
		}
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "server.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o644); err != nil { //nolint:gosec // G306: public test server cert
		return err
	}
	return os.WriteFile(filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER}), 0o644) //nolint:gosec // G306: ephemeral test key mounted ro for container UID 10001
}

// --- Canary Book & Persisted State ----------------------------------------------------------

type canaryBook struct {
	mu    sync.Mutex
	items map[string]string
}

func newCanaryBook() *canaryBook {
	return &canaryBook{items: make(map[string]string)}
}

func (c *canaryBook) add(label, val string) {
	val = strings.TrimSpace(val)
	if len(val) < 8 {
		return
	}
	c.mu.Lock()
	c.items[label] = val
	c.mu.Unlock()
}

func (c *canaryBook) addPEM(label, pemText string) {
	c.add(label+"_pem", pemText)
	idx := 0
	for _, line := range strings.Split(pemText, "\n") {
		line = strings.TrimSpace(line)
		if len(line) < 20 || strings.HasPrefix(line, "-----") {
			continue
		}
		idx++
		c.add(fmt.Sprintf("%s_line%d", label, idx), line)
	}
}

func (c *canaryBook) snapshot() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]string, len(c.items))
	for k, v := range c.items {
		out[k] = v
	}
	return out
}

type dsEntry struct {
	Tag        uint16 `json:"key_tag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
	Use        string `json:"use,omitempty"`
}

type suiteState struct {
	AdminToken       string               `json:"admin_token"`
	AlgRollOldDS     []dsEntry            `json:"alg_roll_old_ds"`
	AlgRollNewDS     []dsEntry            `json:"alg_roll_new_ds"`
	AlgRollOldTag    uint16               `json:"alg_roll_old_tag"`
	AlgRollNewTag    uint16               `json:"alg_roll_new_tag"`
	Anchors          map[string][]dsEntry `json:"anchors"`
	Canaries         map[string]string    `json:"canaries"`
	RollStateAdminTk string               `json:"roll_admin_token,omitempty"`
}

func saveState(path string, st *suiteState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func loadState(path string) (*suiteState, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: state file path from CLI
	if err != nil {
		return nil, err
	}
	var st suiteState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if st.Anchors == nil {
		st.Anchors = make(map[string][]dsEntry)
	}
	if st.Canaries == nil {
		st.Canaries = make(map[string]string)
	}
	return &st, nil
}

// --- HTTP / REST Client ---------------------------------------------------------------------

func newHTTPClient(caPath string, timeout time.Duration) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		raw, err := os.ReadFile(caPath) //nolint:gosec // G304: test CA cert path from CLI
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("parse CA %s failed", caPath)
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}, nil
}

type restClient struct {
	base string
	http *http.Client
}

func (c *restClient) doJSON(ctx context.Context, method, pathStr, cookie, token, ifMatch, ifNoneMatch string, body any) (int, []byte, http.Header, error) {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		payload = b
	}
	for attempt := range 20 {
		var br io.Reader
		if payload != nil {
			br = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.base, "/")+pathStr, br)
		if err != nil {
			return 0, nil, nil, err
		}
		if payload != nil {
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
			if !strings.HasPrefix(ifMatch, `"`) {
				ifMatch = `"` + ifMatch + `"`
			}
			req.Header.Set("If-Match", ifMatch)
		}
		if ifNoneMatch != "" {
			req.Header.Set("If-None-Match", ifNoneMatch)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return 0, nil, nil, err
		}
		raw, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rerr != nil {
			return resp.StatusCode, nil, resp.Header, rerr
		}
		if resp.StatusCode == http.StatusTooManyRequests && attempt < 19 {
			select {
			case <-ctx.Done():
				return resp.StatusCode, raw, resp.Header, ctx.Err()
			case <-time.After(150 * time.Millisecond):
				continue
			}
		}
		return resp.StatusCode, raw, resp.Header, nil
	}
	return 0, nil, nil, fmt.Errorf("request %s %s exhausted 429 retries", method, pathStr)
}

func (c *restClient) signInPermanent(ctx context.Context, user, bootPass, permPass string) (string, error) {
	code, raw, hdr, err := c.doJSON(ctx, http.MethodPost, "/api/v1/session", "", "", "", "", map[string]string{
		"username": user,
		"password": bootPass,
	})
	if err != nil {
		return "", err
	}
	if code == http.StatusUnauthorized && permPass != "" && permPass != bootPass {
		code, raw, hdr, err = c.doJSON(ctx, http.MethodPost, "/api/v1/session", "", "", "", "", map[string]string{
			"username": user,
			"password": permPass,
		})
		if err != nil {
			return "", err
		}
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("sign in %s: status=%d body=%s", user, code, raw)
	}
	cookie := ""
	for _, sc := range hdr.Values("Set-Cookie") {
		if after, ok := strings.CutPrefix(sc, sessionCookieName+"="); ok {
			cookie, _, _ = strings.Cut(after, ";")
			break
		}
	}
	if cookie == "" {
		return "", fmt.Errorf("sign in %s: missing session cookie", user)
	}
	var sess struct {
		MustChangePassword bool `json:"must_change_password"`
	}
	if json.Unmarshal(raw, &sess) == nil && sess.MustChangePassword {
		code, raw, _, err = c.doJSON(ctx, http.MethodPut, "/api/v1/me/password", cookie, "", "", "", map[string]string{
			"current_password": bootPass,
			"new_password":     permPass,
		})
		if err != nil || code != http.StatusOK {
			return "", fmt.Errorf("change password %s: status=%d err=%w body=%s", user, code, err, raw)
		}
	}
	return cookie, nil
}

func (c *restClient) createAdminToken(ctx context.Context, cookie, name string) (string, error) {
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/tokens", cookie, "", "", "", map[string]any{
		"name":        name,
		"role":        "administrator",
		"zones":       nil,
		"acme_only":   false,
		"acme_name":   nil,
		"manage_keys": true,
		"expires_at":  nil,
	})
	if err != nil || code != http.StatusCreated {
		return "", fmt.Errorf("create token %s: status=%d err=%w body=%s", name, code, err, raw)
	}
	var resp struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Secret == "" {
		return "", fmt.Errorf("create token %s: missing secret (%s)", name, raw)
	}
	return resp.Secret, nil
}

func (c *restClient) createZone(ctx context.Context, tok, zone string, nameservers []string) error {
	if len(nameservers) == 0 {
		nameservers = []string{"ns1.generate.test.", "ns2.generate.test."}
	}
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/zones", "", tok, "", "", map[string]any{
		"names":       []string{zone},
		"nameservers": nameservers,
		"contact":     "hostmaster.generate.test.",
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create zone %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	return nil
}

func (c *restClient) getZoneVersion(ctx context.Context, tok, zone string) (string, error) {
	code, raw, hdr, err := c.doJSON(ctx, http.MethodGet, "/api/v1/zones/"+zone, "", tok, "", "", nil)
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("GET zone %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	if et := strings.Trim(hdr.Get("ETag"), `"`); et != "" {
		return et, nil
	}
	var z struct {
		Version string `json:"version"`
	}
	_ = json.Unmarshal(raw, &z)
	return z.Version, nil
}

func (c *restClient) putRRset(ctx context.Context, tok, zone, owner, rrtype string, ttl uint32, records []string, syncPTR bool) (string, error) {
	body := map[string]any{
		"ttl":     ttl,
		"records": records,
	}
	if syncPTR {
		body["sync_ptr"] = true
	}
	code, raw, hdr, err := c.doJSON(ctx, http.MethodPut, "/api/v1/zones/"+zone+"/rrsets/"+owner+"/"+rrtype, "", tok, "", "*", body)
	if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
		return "", fmt.Errorf("PUT %s %s/%s: status=%d err=%w body=%s", zone, owner, rrtype, code, err, raw)
	}
	return strings.Trim(hdr.Get("ETag"), `"`), nil
}

func (c *restClient) deleteRRset(ctx context.Context, tok, zone, owner, rrtype, version string) error {
	code, raw, _, err := c.doJSON(ctx, http.MethodDelete, "/api/v1/zones/"+zone+"/rrsets/"+owner+"/"+rrtype, "", tok, version, "", nil)
	if err != nil || code != http.StatusNoContent {
		return fmt.Errorf("DELETE %s %s/%s: status=%d err=%w body=%s", zone, owner, rrtype, code, err, raw)
	}
	return nil
}

type apiRRsetItem struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     uint32   `json:"ttl"`
	Records []string `json:"records"`
	Version string   `json:"version"`
}

func (c *restClient) listRRsets(ctx context.Context, tok, zone string) ([]apiRRsetItem, error) {
	code, raw, _, err := c.doJSON(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/rrsets?limit=1000", "", tok, "", "", nil)
	if err != nil || code != http.StatusOK {
		return nil, fmt.Errorf("GET rrsets %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	var resp struct {
		Items []apiRRsetItem `json:"items"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	return resp.Items, nil
}

type apiDNSSECState struct {
	State    string `json:"state"`
	Denial   string `json:"denial"`
	NextStep string `json:"next_step"`
	Version  string `json:"version"`
	Keys     []struct {
		ID        string `json:"id"`
		Tag       uint16 `json:"key_tag"`
		Algorithm uint8  `json:"algorithm"`
		State     string `json:"state"`
		DNSKEY    string `json:"dnskey"`
	} `json:"keys"`
	DS []dsEntry `json:"ds"`
}

func (c *restClient) getDNSSEC(ctx context.Context, tok, zone string) (apiDNSSECState, error) {
	code, raw, hdr, err := c.doJSON(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/dnssec", "", tok, "", "", nil)
	if err != nil || code != http.StatusOK {
		return apiDNSSECState{}, fmt.Errorf("GET dnssec %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	var st apiDNSSECState
	if err := json.Unmarshal(raw, &st); err != nil {
		return apiDNSSECState{}, err
	}
	if et := strings.Trim(hdr.Get("ETag"), `"`); et != "" && st.Version == "" {
		st.Version = et
	}
	return st, nil
}

func deriveDSFromDNSKEY(zone, dnskeyText string) (dsEntry, error) {
	origin, err := dns.ParseName(strings.TrimSuffix(zone, ".") + ".")
	if err != nil {
		return dsEntry{}, err
	}
	set, err := dns.ParseRRset(origin, dns.TypeDNSKEY, 300, []string{dnskeyText}, origin)
	if err != nil {
		return dsEntry{}, fmt.Errorf("parse DNSKEY %q: %w", dnskeyText, err)
	}
	var firstData []byte
	for rec := range set.Records() {
		firstData = rec.Data
		break
	}
	if len(firstData) == 0 {
		return dsEntry{}, fmt.Errorf("parsed DNSKEY %q had no records", dnskeyText)
	}
	pub, err := dnssec.ParsePublicKey(firstData)
	if err != nil {
		return dsEntry{}, fmt.Errorf("parse public key: %w", err)
	}
	dsWire := pub.DS(origin)
	if len(dsWire) < 5 {
		return dsEntry{}, errors.New("computed DS wire record too short")
	}
	return dsEntry{
		Tag:        uint16(dsWire[0])<<8 | uint16(dsWire[1]),
		Algorithm:  dsWire[2],
		DigestType: dsWire[3],
		Digest:     fmt.Sprintf("%x", dsWire[4:]),
	}, nil
}

func (c *restClient) enableAndActivateDNSSEC(ctx context.Context, tok, zone, denial string, alg uint8) (apiDNSSECState, error) {
	st, err := c.getDNSSEC(ctx, tok, zone)
	if err != nil {
		return apiDNSSECState{}, err
	}
	body := map[string]any{}
	if denial != "" {
		body["denial"] = denial
	}
	if alg != 0 {
		body["algorithm"] = alg
	}
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/dnssec/enable", "", tok, st.Version, "", body)
	if err != nil || code != http.StatusOK {
		return apiDNSSECState{}, fmt.Errorf("enable DNSSEC %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	var enabled apiDNSSECState
	if err := json.Unmarshal(raw, &enabled); err != nil {
		return apiDNSSECState{}, err
	}
	if len(enabled.DS) == 0 {
		for _, k := range enabled.Keys {
			if k.DNSKEY == "" {
				continue
			}
			d, derr := deriveDSFromDNSKEY(zone, k.DNSKEY)
			if derr != nil {
				return apiDNSSECState{}, fmt.Errorf("derive DS for %s: %w", zone, derr)
			}
			enabled.DS = append(enabled.DS, d)
		}
	}
	if len(enabled.DS) == 0 {
		return apiDNSSECState{}, fmt.Errorf("enable DNSSEC %s returned neither DS nor DNSKEY: %s", zone, raw)
	}
	return enabled, nil
}

// importActiveAlg13Key imports a freshly generated ECDSA P-256 CSK with ds_already_published=true
// so the zone immediately enters state="active" and is ready for immediate CSK / Algorithm rollover.
func (c *restClient) importActiveAlg13Key(ctx context.Context, tok, zone string, canaries *canaryBook) (apiDNSSECState, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return apiDNSSECState{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return apiDNSSECState{}, err
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if canaries != nil {
		canaries.addPEM("dnssec_import_"+zone, privPEM)
	}
	st, err := c.getDNSSEC(ctx, tok, zone)
	if err != nil {
		return apiDNSSECState{}, err
	}
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+zone+"/dnssec/keys/import", "", tok, st.Version, "", map[string]any{
		"private_key":          privPEM,
		"mode":                 "import",
		"ds_already_published": true,
	})
	if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
		return apiDNSSECState{}, fmt.Errorf("import alg-13 key for %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	var out apiDNSSECState
	if err := json.Unmarshal(raw, &out); err != nil {
		return apiDNSSECState{}, err
	}
	if out.State != "active" || len(out.DS) == 0 {
		return apiDNSSECState{}, fmt.Errorf("import alg-13 key for %s: state=%q ds=%d body=%s", zone, out.State, len(out.DS), raw)
	}
	return out, nil
}

type apiSyncStatus struct {
	State          string `json:"state"`
	PeersTotal     int    `json:"peers_total"`
	PeersConnected int    `json:"peers_connected"`
	PendingBatches uint64 `json:"pending_batches"`
	Warnings       []struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	} `json:"warnings"`
}

func (c *restClient) getSyncStatus(ctx context.Context, tok string) (apiSyncStatus, error) {
	code, raw, _, err := c.doJSON(ctx, http.MethodGet, "/api/v1/status", "", tok, "", "", nil)
	if err != nil || code != http.StatusOK {
		return apiSyncStatus{}, fmt.Errorf("GET /status: status=%d err=%w body=%s", code, err, raw)
	}
	var st apiSyncStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return apiSyncStatus{}, err
	}
	if st.State == "" {
		return apiSyncStatus{}, fmt.Errorf("GET /status missing state: %s", raw)
	}
	return st, nil
}

func waitSynchronized(ctx context.Context, clients []*restClient, tok string, wantPeers int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		ok := true
		for _, cl := range clients {
			st, err := cl.getSyncStatus(ctx, tok)
			if err != nil {
				ok = false
				last = fmt.Sprintf("%s: %v", cl.base, err)
				break
			}
			if st.State != "synchronized" || st.PeersConnected < wantPeers || st.PendingBatches != 0 {
				ok = false
				last = fmt.Sprintf("%s: state=%s conn=%d/%d pending=%d", cl.base, st.State, st.PeersConnected, st.PeersTotal, st.PendingBatches)
				break
			}
		}
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("cluster did not synchronize within %s (%s)", timeout, last)
}

func exportAuditAndAccessLogs(ctx context.Context, rest *restClient, tok, prefix, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, ep := range []struct {
		name string
		path string
	}{
		{"audit", "/api/v1/audit"},
		{"access", "/api/v1/access-log"},
	} {
		var buf bytes.Buffer
		cursor := ""
		for range 50 {
			p := ep.path + "?limit=200"
			if cursor != "" {
				p += "&cursor=" + url.QueryEscape(cursor)
			}
			code, raw, _, err := rest.doJSON(ctx, http.MethodGet, p, "", tok, "", "", nil)
			if err != nil || code != http.StatusOK {
				return fmt.Errorf("export %s (%s): status=%d err=%w body=%s", ep.name, p, code, err, raw)
			}
			buf.Write(raw)
			buf.WriteByte('\n')
			var pg struct {
				NextCursor *string `json:"next_cursor"`
			}
			if json.Unmarshal(raw, &pg) != nil || pg.NextCursor == nil || *pg.NextCursor == "" || *pg.NextCursor == cursor {
				break
			}
			cursor = *pg.NextCursor
		}
		dst := filepath.Join(dir, fmt.Sprintf("%s-%s.jsonl", prefix, ep.name))
		if err := os.WriteFile(dst, buf.Bytes(), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// --- DNS Wire, AXFR, EDE & RRSIG Inspection Helpers -----------------------------------------

func buildDNSQueryWithHeader(hdr dns.Header, qname string, qtype dns.Type, dnssecOK bool) ([]byte, error) {
	n, err := dns.ParseName(qname)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	var b dns.Builder
	b.Reset(buf, hdr)
	if err := b.AddQuestion(dns.Question{Name: n, Type: qtype, Class: dns.ClassIN}); err != nil {
		return nil, err
	}
	if dnssecOK {
		if err := b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true}); err != nil {
			return nil, err
		}
	}
	wire, err := b.Finish()
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), wire...), nil
}

func buildDNSQuery(id uint16, qname string, qtype dns.Type, dnssecOK bool) ([]byte, error) {
	return buildDNSQueryWithHeader(dns.Header{ID: id}, qname, qtype, dnssecOK)
}

func exchangeDNS(ctx context.Context, network, addr string, wire []byte) (dns.Message, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return dns.Message{}, err
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	if network == "tcp" {
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(wire)&0xffff))
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return dns.Message{}, err
		}
		if _, err := conn.Write(wire); err != nil {
			return dns.Message{}, err
		}
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return dns.Message{}, err
		}
		respRaw := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
		if _, err := io.ReadFull(conn, respRaw); err != nil {
			return dns.Message{}, err
		}
		var msg dns.Message
		if err := msg.Unpack(respRaw); err != nil {
			return dns.Message{}, err
		}
		return msg, nil
	}

	if _, err := conn.Write(wire); err != nil {
		return dns.Message{}, err
	}
	var buf [4096]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		return dns.Message{}, err
	}
	var msg dns.Message
	if err := msg.Unpack(buf[:n]); err != nil {
		return dns.Message{}, err
	}
	return msg, nil
}

func queryDNS(ctx context.Context, addr, qname string, qtype dns.Type, dnssecOK bool) (dns.Message, error) {
	wire, err := buildDNSQuery(0x4141, qname, qtype, dnssecOK)
	if err != nil {
		return dns.Message{}, err
	}
	msg, err := exchangeDNS(ctx, "udp", addr, wire)
	if err != nil {
		return dns.Message{}, err
	}
	if msg.Header.Truncated {
		return exchangeDNS(ctx, "tcp", addr, wire)
	}
	return msg, nil
}

func pullAXFR(ctx context.Context, tcpAddr, zone string) ([]dns.Record, error) {
	wire, err := buildDNSQuery(0x5252, zone, dns.TypeAXFR, false)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", tcpAddr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(wire)&0xffff))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}

	var all []dns.Record
	soaCount := 0
	for {
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return nil, fmt.Errorf("read AXFR length: %w", err)
		}
		frameLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		raw := make([]byte, frameLen)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return nil, fmt.Errorf("read AXFR frame: %w", err)
		}
		var msg dns.Message
		if err := msg.Unpack(raw); err != nil {
			return nil, fmt.Errorf("unpack AXFR frame: %w", err)
		}
		if msg.Header.RCode != dns.RCodeNoError {
			return nil, fmt.Errorf("AXFR %s returned rcode=%s", zone, msg.Header.RCode)
		}
		for rr := range msg.Records(dns.SectionAnswer) {
			cp := rr
			cp.Data = bytes.Clone(rr.Data)
			all = append(all, cp)
			if rr.Type == dns.TypeSOA {
				soaCount++
			}
		}
		if soaCount >= 2 {
			break
		}
	}
	if soaCount != 2 || len(all) < 2 {
		return nil, fmt.Errorf("AXFR %s incomplete: soaCount=%d records=%d", zone, soaCount, len(all))
	}
	return all, nil
}

func extractAnswerValues(msg *dns.Message, wantType dns.Type) ([]string, bool) {
	var vals []string
	hasSig := false
	for rr := range msg.Records(dns.SectionAnswer) {
		if rr.Type == dns.TypeRRSIG {
			hasSig = true
		}
		if rr.Type == wantType {
			vals = append(vals, string(dns.AppendData(nil, rr.Type, rr.Data)))
		}
	}
	return vals, hasSig
}

// extractRRSIGMeta returns unique (algorithm, keyTag) pairs from RRSIG records in the given section.
type rrsigMeta struct {
	Covered   dns.Type
	Algorithm uint8
	KeyTag    uint16
}

func extractRRSIGMeta(msg *dns.Message, section dns.Section) []rrsigMeta {
	var out []rrsigMeta
	for rr := range msg.Records(section) {
		if rr.Type != dns.TypeRRSIG || len(rr.Data) < 18 {
			continue
		}
		out = append(out, rrsigMeta{
			Covered:   dns.Type(binary.BigEndian.Uint16(rr.Data[0:2])),
			Algorithm: rr.Data[2],
			KeyTag:    binary.BigEndian.Uint16(rr.Data[16:18]),
		})
	}
	return out
}

func extractDNSKEYAlgorithms(msg *dns.Message) []uint8 {
	var algs []uint8
	for rr := range msg.Records(dns.SectionAnswer) {
		if rr.Type != dns.TypeDNSKEY || len(rr.Data) < 4 {
			continue
		}
		alg := rr.Data[3]
		if !slices.Contains(algs, alg) {
			algs = append(algs, alg)
		}
	}
	slices.Sort(algs)
	return algs
}

func hasEDE(msg *dns.Message, wantCode uint16) bool {
	if !msg.HasEDNS {
		return false
	}
	for code, data := range msg.EDNS.Options.All() {
		if code == 15 && len(data) >= 2 {
			got := binary.BigEndian.Uint16(data[:2])
			if got == wantCode {
				return true
			}
		}
	}
	return false
}

// --- Prometheus Metrics Helpers -------------------------------------------------------------

type promHistogram struct {
	buckets map[string]uint64 // le -> count
	count   uint64
}

func fetchMetricsText(ctx context.Context, metricsURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(metricsURL, "/")+"/metrics", nil)
	if err != nil {
		return "", err
	}
	cli := &http.Client{Timeout: 5 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	raw, rerr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if rerr != nil {
		return "", rerr
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s/metrics: HTTP %d", metricsURL, resp.StatusCode)
	}
	return string(raw), nil
}

func parseMetricCounter(text, name string) float64 {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == name {
			if v, err := strconv.ParseFloat(fields[1], 64); err == nil {
				return v
			}
		}
	}
	return 0
}

func parseDNSHistogram(text, transport string) (promHistogram, error) {
	h := promHistogram{buckets: make(map[string]uint64)}
	bPrefix := fmt.Sprintf(`udns_dns_answer_seconds_bucket{transport=%q,le=`, transport)
	cKey := fmt.Sprintf(`udns_dns_answer_seconds_count{transport=%q}`, transport)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, bPrefix) {
			rest := strings.TrimPrefix(line, bPrefix)
			qEnd := strings.IndexByte(rest, '}')
			if qEnd <= 0 {
				continue
			}
			le := strings.Trim(rest[:qEnd], `"`)
			valStr := strings.TrimSpace(rest[qEnd+1:])
			v, err := strconv.ParseFloat(valStr, 64)
			if err != nil {
				return h, fmt.Errorf("parse bucket %q: %w", line, err)
			}
			h.buckets[le] = uint64(v)
		} else if strings.HasPrefix(line, cKey) {
			valStr := strings.TrimSpace(strings.TrimPrefix(line, cKey))
			v, err := strconv.ParseFloat(valStr, 64)
			if err != nil {
				return h, fmt.Errorf("parse count %q: %w", line, err)
			}
			h.count = uint64(v)
		}
	}
	return h, nil
}

func histogramDeltaP99MS(before, after promHistogram) (total uint64, p99UpperMS, under5Ratio float64) {
	if after.count <= before.count {
		return 0, 0, 0
	}
	total = after.count - before.count
	type lePair struct {
		sec   float64
		delta uint64
	}
	var pairs []lePair
	for le, afterV := range after.buckets {
		if le == "+Inf" {
			continue
		}
		sec, err := strconv.ParseFloat(le, 64)
		if err != nil {
			continue
		}
		var d uint64
		if afterV > before.buckets[le] {
			d = afterV - before.buckets[le]
		}
		pairs = append(pairs, lePair{sec: sec, delta: d})
	}
	slices.SortFunc(pairs, func(a, b lePair) int {
		switch {
		case a.sec < b.sec:
			return -1
		case a.sec > b.sec:
			return 1
		default:
			return 0
		}
	})
	p99Target := uint64(float64(total) * 0.99)
	p99UpperMS = 1000
	foundP99 := false
	for _, p := range pairs {
		if p.sec >= 0.004999 && p.sec <= 0.005001 {
			under5Ratio = float64(p.delta) / float64(total)
		}
		if !foundP99 && p.delta >= p99Target {
			p99UpperMS = p.sec * 1000
			foundP99 = true
		}
	}
	return total, p99UpperMS, under5Ratio
}

// --- Container Memory & Zero-Leak Secret Scanner --------------------------------------------

var cgroupMemPaths = []string{"/sys/fs/cgroup/memory.peak", "/sys/fs/cgroup/memory/memory.max_usage_in_bytes"}

func checkProcMem(label string, maxMiB int64, out io.Writer) error {
	for _, path := range cgroupMemPaths {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: fixed cgroup sysfs path
		if err != nil {
			continue
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		peakMiB := float64(v) / (1024 * 1024)
		if v > maxMiB*1024*1024 {
			return fmt.Errorf("%s cgroup memory.peak=%.1f MiB exceeds %d MiB", label, peakMiB, maxMiB)
		}
		_, _ = fmt.Fprintf(out, "generate [mem]: %s cgroup memory.peak=%.1f MiB <= %d MiB\n", label, peakMiB, maxMiB)
		return nil
	}
	return fmt.Errorf("%s: cgroup memory.peak not found", label)
}

func loadSecretFileForms(label, path string) (map[string]string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: explicit secret file path from CLI
	if err != nil {
		return nil, fmt.Errorf("read secret file %s: %w", path, err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("secret file %s is empty", path)
	}
	out := make(map[string]string)
	if trimmed := strings.TrimSpace(string(raw)); len(trimmed) >= 8 {
		out[label+"_text"] = trimmed
	}
	if len(raw) >= 8 {
		out[label+"_hex"] = hex.EncodeToString(raw)
		out[label+"_HEX"] = strings.ToUpper(hex.EncodeToString(raw))
		out[label+"_b64"] = base64.StdEncoding.EncodeToString(raw)
		out[label+"_b64raw"] = base64.RawStdEncoding.EncodeToString(raw)
	}
	if dec, derr := hex.DecodeString(strings.TrimSpace(string(raw))); derr == nil && len(dec) >= 8 {
		out[label+"_raw_b64"] = base64.StdEncoding.EncodeToString(dec)
		out[label+"_raw_b64raw"] = base64.RawStdEncoding.EncodeToString(dec)
	}
	if strings.Contains(string(raw), "-----BEGIN ") {
		cb := newCanaryBook()
		cb.addPEM(label, string(raw))
		for k, v := range cb.snapshot() {
			out[k] = v
		}
	}
	return out, nil
}

func scanLogsForSecrets(dirs []string, secrets map[string]string) (int, error) {
	scanned := 0
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() {
				return nil
			}
			data, err := os.ReadFile(p) //nolint:gosec // G304: log scan directory from CLI
			if err != nil {
				return err
			}
			scanned++
			for label, sec := range secrets {
				if len(sec) < 8 {
					continue
				}
				if bytes.Contains(data, []byte(sec)) {
					return fmt.Errorf("SECRET LEAK DETECTED: canary %q appeared in %s", label, p)
				}
			}
			return nil
		})
		if err != nil {
			return scanned, err
		}
	}
	if scanned == 0 {
		return 0, errors.New("no log files found to scan")
	}
	return scanned, nil
}

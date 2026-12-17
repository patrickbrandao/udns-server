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
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const sessionCookieName = "__Host-udns-session"

type nodeConfig struct {
	Name        string `json:"name"`
	Container   string `json:"container"`
	HTTPSURL    string `json:"https_url"`
	DNSAddr     string `json:"dns_addr"`
	SyncAddr    string `json:"sync_addr"`
	MetricsURL  string `json:"metrics_url"`
	ConfigDir   string `json:"config_dir,omitempty"`
	ProxyTarget string `json:"proxy_target,omitempty"`
}

func newTestHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			MaxIdleConns:        128,
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     30 * time.Second,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: ephemeral self-signed test certificate
		},
	}
}

func writeCertPair(dir string, hosts []string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: mounted into container user 10001
		return err
	}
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
		Subject:               pkix.Name{CommonName: "udns-sync-test"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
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
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), certPEM, 0o644); err != nil { //nolint:gosec // G306: mounted read-only into non-root container
		return err
	}
	// Container user 10001 reads the bind-mounted test key on macOS and Linux.
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), keyPEM, 0o644); err != nil { //nolint:gosec // G306: ephemeral test key mounted into container user 10001
		return err
	}
	return nil
}

type apiClient struct {
	http *http.Client
}

func newAPIClient() *apiClient {
	return &apiClient{http: newTestHTTPClient(15 * time.Second)}
}

func (c *apiClient) doJSON(ctx context.Context, method, fullURL, cookie, token, ifMatch string, body any) (int, []byte, http.Header, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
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
	resp, err := c.http.Do(req)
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

func (c *apiClient) signIn(ctx context.Context, baseURL, user, pass string) (string, error) {
	code, raw, hdr, err := c.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/session", "", "", "", map[string]string{
		"username": user,
		"password": pass,
	})
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("signIn %s: status %d: %s", baseURL, code, string(raw))
	}
	var cookie string
	for _, sc := range hdr.Values("Set-Cookie") {
		if strings.HasPrefix(sc, sessionCookieName+"=") {
			val := strings.TrimPrefix(sc, sessionCookieName+"=")
			val, _, _ = strings.Cut(val, ";")
			cookie = val
			break
		}
	}
	if cookie == "" {
		return "", errors.New("signIn: missing session cookie")
	}
	var acct struct {
		MustChangePassword bool `json:"must_change_password"`
	}
	if json.Unmarshal(raw, &acct) == nil && acct.MustChangePassword {
		pCode, pRaw, _, pErr := c.doJSON(ctx, http.MethodPut, baseURL+"/api/v1/me/password", cookie, "", "", map[string]string{
			"current_password": pass,
			"new_password":     pass + "-perm",
		})
		if pErr != nil || pCode != http.StatusOK {
			return "", fmt.Errorf("change temporary password: status=%d err=%w body=%s", pCode, pErr, string(pRaw))
		}
	}
	return cookie, nil
}

func (c *apiClient) createAdminToken(ctx context.Context, baseURL, cookie, name string) (string, error) {
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/tokens", cookie, "", "", map[string]any{
		"name":       name,
		"role":       "administrator",
		"zones":      nil,
		"acme_only":  false,
		"acme_name":  nil,
		"expires_at": nil,
	})
	if err != nil {
		return "", err
	}
	if code != http.StatusCreated {
		return "", fmt.Errorf("createToken %q: status %d: %s", name, code, string(raw))
	}
	var res struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &res); err != nil || res.Secret == "" {
		return "", fmt.Errorf("createToken decode: %w (%s)", err, string(raw))
	}
	return res.Secret, nil
}

func (c *apiClient) createZone(ctx context.Context, baseURL, token, zone string) error {
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/zones", "", token, "", map[string]any{
		"names":       []string{zone},
		"nameservers": []string{"ns1.sync.test.", "ns2.sync.test."},
		"contact":     "hostmaster.sync.test.",
	})
	if err != nil {
		return err
	}
	if code != http.StatusCreated && code != http.StatusConflict {
		return fmt.Errorf("createZone %s: status %d: %s", zone, code, string(raw))
	}
	return nil
}

func (c *apiClient) putRRset(ctx context.Context, baseURL, token, zone, name, rrtype string, ttl uint32, records []string, ifMatch string) (string, error) {
	u := fmt.Sprintf("%s/api/v1/zones/%s/rrsets/%s/%s", baseURL, zone, name, rrtype)
	var err error
	var code int
	var raw []byte
	var hdr http.Header
	body := map[string]any{"ttl": ttl, "records": records}
	if ifMatch == "*" {
		// Create new RRset using If-None-Match: *
		b, mErr := json.Marshal(body)
		if mErr != nil {
			return "", mErr
		}
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(b))
		if rErr != nil {
			return "", rErr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("If-None-Match", "*")
		resp, dErr := c.http.Do(req)
		if dErr != nil {
			return "", dErr
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ = io.ReadAll(resp.Body)
		code, hdr = resp.StatusCode, resp.Header
	} else {
		code, raw, hdr, err = c.doJSON(ctx, http.MethodPut, u, "", token, ifMatch, body)
		if err != nil {
			return "", err
		}
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return "", fmt.Errorf("putRRset %s/%s %s: status %d: %s", zone, name, rrtype, code, string(raw))
	}
	etag := hdr.Get("ETag")
	if etag == "" {
		var r struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &r) == nil && r.Version != "" {
			etag = fmt.Sprintf("%q", r.Version)
		}
	}
	return etag, nil
}

type batchChange struct {
	Op      string   `json:"op"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     uint32   `json:"ttl,omitempty"`
	Records []string `json:"records,omitempty"`
	Version *string  `json:"version"`
}

func (c *apiClient) createBatch(ctx context.Context, baseURL, token, zone string, changes []batchChange) error {
	u := fmt.Sprintf("%s/api/v1/zones/%s/batches", baseURL, zone)
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, u, "", token, "", map[string]any{"changes": changes})
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("createBatch %s: status %d: %s", zone, code, string(raw))
	}
	return nil
}

type apiStatus struct {
	State          string       `json:"state"`
	PeersTotal     int          `json:"peers_total"`
	PeersConnected int          `json:"peers_connected"`
	PendingBatches uint64       `json:"pending_batches"`
	Warnings       []apiWarning `json:"warnings"`
}

type apiWarning struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

func (c *apiClient) getStatus(ctx context.Context, baseURL, token string) (apiStatus, error) {
	code, raw, _, err := c.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/status", "", token, "", nil)
	if err != nil {
		return apiStatus{}, err
	}
	if code != http.StatusOK {
		return apiStatus{}, fmt.Errorf("getStatus %s: status %d: %s", baseURL, code, string(raw))
	}
	var st apiStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return apiStatus{}, err
	}
	return st, nil
}

type apiServer struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Self      bool     `json:"self"`
	Connected bool     `json:"connected"`
	Addresses []string `json:"addresses"`
	Version   string   `json:"version"`
}

func (c *apiClient) listServers(ctx context.Context, baseURL, token string) ([]apiServer, error) {
	code, raw, _, err := c.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/servers", "", token, "", nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("listServers %s: status %d: %s", baseURL, code, string(raw))
	}
	var res struct {
		Items []apiServer `json:"items"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	return res.Items, nil
}

func (c *apiClient) removeServer(ctx context.Context, baseURL, token, id, version string) error {
	u := fmt.Sprintf("%s/api/v1/servers/%s", baseURL, id)
	code, raw, _, err := c.doJSON(ctx, http.MethodDelete, u, "", token, fmt.Sprintf("%q", version), nil)
	if err != nil {
		return err
	}
	if code != http.StatusNoContent {
		return fmt.Errorf("removeServer %s: status %d: %s", id, code, string(raw))
	}
	return nil
}

type apiRRset struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     uint32   `json:"ttl"`
	Records []string `json:"records"`
	Active  bool     `json:"active"`
	Version string   `json:"version"`
}

func (c *apiClient) listAllRRsets(ctx context.Context, baseURL, token, zone string) ([]apiRRset, error) {
	var all []apiRRset
	cursor := ""
	for {
		u := fmt.Sprintf("%s/api/v1/zones/%s/rrsets?limit=200", baseURL, zone)
		if cursor != "" {
			u += "&cursor=" + cursor
		}
		code, raw, _, err := c.doJSON(ctx, http.MethodGet, u, "", token, "", nil)
		if err != nil {
			return nil, err
		}
		if code != http.StatusOK {
			return nil, fmt.Errorf("listRRsets %s: status %d: %s", zone, code, string(raw))
		}
		var page struct {
			Items      []apiRRset `json:"items"`
			NextCursor *string    `json:"next_cursor"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if page.NextCursor == nil || *page.NextCursor == "" {
			break
		}
		cursor = *page.NextCursor
	}
	return all, nil
}

type apiDNSSEC struct {
	State   string `json:"state"`
	Denial  string `json:"denial"`
	Version string `json:"version"`
	Keys    []struct {
		KeyTag uint16 `json:"key_tag"`
		State  string `json:"state"`
		DNSKEY string `json:"dnskey"`
	} `json:"keys"`
}

func (c *apiClient) getDNSSEC(ctx context.Context, baseURL, token, zone string) (apiDNSSEC, error) {
	u := fmt.Sprintf("%s/api/v1/zones/%s/dnssec", baseURL, zone)
	code, raw, _, err := c.doJSON(ctx, http.MethodGet, u, "", token, "", nil)
	if err != nil {
		return apiDNSSEC{}, err
	}
	if code != http.StatusOK {
		return apiDNSSEC{}, fmt.Errorf("getDNSSEC %s: status %d: %s", zone, code, string(raw))
	}
	var d apiDNSSEC
	if err := json.Unmarshal(raw, &d); err != nil {
		return apiDNSSEC{}, err
	}
	return d, nil
}

func (c *apiClient) enableDNSSEC(ctx context.Context, baseURL, token, zone string) (apiDNSSEC, error) {
	cur, err := c.getDNSSEC(ctx, baseURL, token, zone)
	if err != nil {
		return apiDNSSEC{}, err
	}
	u := fmt.Sprintf("%s/api/v1/zones/%s/dnssec/enable", baseURL, zone)
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, u, "", token, fmt.Sprintf("%q", cur.Version), map[string]string{
		"denial": "nsec3",
	})
	if err != nil {
		return apiDNSSEC{}, err
	}
	if code != http.StatusOK {
		return apiDNSSEC{}, fmt.Errorf("enableDNSSEC %s: status %d: %s", zone, code, string(raw))
	}
	var d apiDNSSEC
	if err := json.Unmarshal(raw, &d); err != nil {
		return apiDNSSEC{}, err
	}
	return d, nil
}

type apiHistoryEntry struct {
	Batch   string `json:"batch"`
	Summary string `json:"summary"`
}

func (c *apiClient) listHistory(ctx context.Context, baseURL, token, zone string) ([]apiHistoryEntry, error) {
	u := fmt.Sprintf("%s/api/v1/zones/%s/history?limit=200", baseURL, zone)
	code, raw, _, err := c.doJSON(ctx, http.MethodGet, u, "", token, "", nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("listHistory %s: status %d: %s", zone, code, string(raw))
	}
	var res struct {
		Items []apiHistoryEntry `json:"items"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	return res.Items, nil
}

func (c *apiClient) fetchMetrics(ctx context.Context, metricsURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL+"/metrics", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("metrics %s: status %d", metricsURL, resp.StatusCode)
	}
	return string(b), nil
}

func (c *apiClient) checkReadyz(ctx context.Context, metricsURL string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL+"/readyz", nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

// parseMetricValue parses a single unlabeled Prometheus metric value from /metrics text.
func parseMetricValue(text, metricName string) float64 {
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == metricName {
			if v, err := strconv.ParseFloat(fields[1], 64); err == nil {
				return v
			}
		}
	}
	return 0
}

// queryDNSUDP sends a DNS query over UDP using internal/dns and returns the parsed response.
func queryDNSUDP(ctx context.Context, addr, qname string, qtype dns.Type, doBit bool) (*dns.Message, error) {
	name, err := dns.ParseName(qname)
	if err != nil {
		return nil, err
	}
	var buf [512]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: 0x4242, RecursionDesired: false})
	if doBit {
		if err := b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true}); err != nil {
			return nil, err
		}
	}
	if err := b.AddQuestion(dns.Question{Name: name, Type: qtype, Class: dns.ClassIN}); err != nil {
		return nil, err
	}
	wire, err := b.Finish()
	if err != nil {
		return nil, err
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(200 * time.Millisecond)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	var respBuf [4096]byte
	n, err := conn.Read(respBuf[:])
	if err != nil {
		return nil, err
	}
	var msg dns.Message
	if err := msg.Unpack(respBuf[:n]); err != nil {
		return nil, err
	}
	return &msg, nil
}

func queryTXTValues(ctx context.Context, addr, qname string) (dns.RCode, []string, bool, error) {
	msg, err := queryDNSUDP(ctx, addr, qname, dns.TypeTXT, true)
	if err != nil {
		return 0, nil, false, err
	}
	var txts []string
	hasRRSIG := false
	for rec := range msg.Records(dns.SectionAnswer) {
		switch rec.Type {
		case dns.TypeTXT:
			txts = append(txts, string(dns.AppendData(nil, dns.TypeTXT, rec.Data)))
		case dns.TypeRRSIG:
			hasRRSIG = true
		}
	}
	slices.Sort(txts)
	return msg.Header.RCode, txts, hasRRSIG, nil
}

func queryAValues(ctx context.Context, addr, qname string) (dns.RCode, []string, bool, error) {
	msg, err := queryDNSUDP(ctx, addr, qname, dns.TypeA, true)
	if err != nil {
		return 0, nil, false, err
	}
	var addrs []string
	hasRRSIG := false
	for rec := range msg.Records(dns.SectionAnswer) {
		switch rec.Type {
		case dns.TypeA:
			addrs = append(addrs, string(dns.AppendData(nil, dns.TypeA, rec.Data)))
		case dns.TypeRRSIG:
			hasRRSIG = true
		}
	}
	slices.Sort(addrs)
	return msg.Header.RCode, addrs, hasRRSIG, nil
}

func queryCNAMEValues(ctx context.Context, addr, qname string) (dns.RCode, []string, bool, error) {
	msg, err := queryDNSUDP(ctx, addr, qname, dns.TypeCNAME, true)
	if err != nil {
		return 0, nil, false, err
	}
	var cnames []string
	hasRRSIG := false
	for rec := range msg.Records(dns.SectionAnswer) {
		switch rec.Type {
		case dns.TypeCNAME:
			cnames = append(cnames, string(dns.AppendData(nil, dns.TypeCNAME, rec.Data)))
		case dns.TypeRRSIG:
			hasRRSIG = true
		}
	}
	slices.Sort(cnames)
	return msg.Header.RCode, cnames, hasRRSIG, nil
}

func queryCNAMEAnswerForA(ctx context.Context, addr, qname string) (dns.RCode, []string, []string, bool, error) {
	msg, err := queryDNSUDP(ctx, addr, qname, dns.TypeA, true)
	if err != nil {
		return 0, nil, nil, false, err
	}
	var cnames, addrs []string
	hasRRSIG := false
	for rec := range msg.Records(dns.SectionAnswer) {
		switch rec.Type {
		case dns.TypeCNAME:
			cnames = append(cnames, string(dns.AppendData(nil, dns.TypeCNAME, rec.Data)))
		case dns.TypeA:
			addrs = append(addrs, string(dns.AppendData(nil, dns.TypeA, rec.Data)))
		case dns.TypeRRSIG:
			hasRRSIG = true
		}
	}
	slices.Sort(cnames)
	slices.Sort(addrs)
	return msg.Header.RCode, cnames, addrs, hasRRSIG, nil
}

type latencySummary struct {
	Count int
	P50   time.Duration
	P95   time.Duration
	P99   time.Duration
	Max   time.Duration
	PctLE float64
}

func summarizeLatencies(samples []time.Duration, threshold time.Duration) latencySummary {
	if len(samples) == 0 {
		return latencySummary{}
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	pct := func(p float64) time.Duration {
		idx := int(math.Ceil(p*float64(len(sorted)))) - 1
		idx = max(0, min(idx, len(sorted)-1))
		return sorted[idx]
	}
	le := 0
	for _, s := range sorted {
		if s <= threshold {
			le++
		}
	}
	return latencySummary{
		Count: len(sorted),
		P50:   pct(0.50),
		P95:   pct(0.95),
		P99:   pct(0.99),
		Max:   sorted[len(sorted)-1],
		PctLE: 100.0 * float64(le) / float64(len(sorted)),
	}
}

type proxyController struct {
	baseURL string
	http    *http.Client
}

func newProxyController(baseURL string) *proxyController {
	return &proxyController{baseURL: strings.TrimRight(baseURL, "/"), http: newTestHTTPClient(5 * time.Second)}
}

func (pc *proxyController) post(ctx context.Context, path string, body any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pc.baseURL+path, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := pc.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("proxy %s: status %d: %s", path, resp.StatusCode, string(raw))
	}
	return nil
}

func (pc *proxyController) setLatency(ctx context.Context, oneWayMS int64) error {
	return pc.post(ctx, "/control/latency", map[string]int64{"one_way_ms": oneWayMS})
}

func (pc *proxyController) setPartition(ctx context.Context, groups [][]string) error {
	return pc.post(ctx, "/control/partition", map[string][][]string{"groups": groups})
}

func (pc *proxyController) heal(ctx context.Context) error {
	return pc.post(ctx, "/control/heal", nil)
}

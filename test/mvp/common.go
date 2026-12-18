package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const sessionCookieName = "__Host-udns-session"

func loopbackAddr() netip.Addr {
	return netip.MustParseAddr("127.0.0.1")
}

// nodeInfo describes one udns-server container reachable on the test network.
type nodeInfo struct {
	Name       string `json:"name"`
	DNSAddr    string `json:"dns_addr"`
	HTTPSURL   string `json:"https_url"`
	HTTPURL    string `json:"http_url,omitempty"`
	MetricsURL string `json:"metrics_url"`
}

// clusterConfig holds the configuration for multi-node scale and rolling-upgrade runs.
type clusterConfig struct {
	Nodes            []nodeInfo `json:"nodes"`
	AdminUser        string     `json:"admin_user"`
	AdminPass        string     `json:"admin_pass"`
	ExpectedZones    int        `json:"expected_zones,omitempty"`
	HostsPerZone     int        `json:"hosts_per_zone,omitempty"`
	PerNodeTarget    int        `json:"per_node_target_qps,omitempty"`
	MinNodeQPS       float64    `json:"min_node_qps,omitempty"`
	PerNodeSec       int        `json:"per_node_seconds,omitempty"`
	SimulSec         int        `json:"simul_seconds,omitempty"`
	SimulTargetQPS   int        `json:"simul_target_qps,omitempty"`
	Workers          int        `json:"workers,omitempty"`
	PropEdits        int        `json:"prop_edits,omitempty"`
	MaxDNSP99MS      float64    `json:"max_dns_p99_ms,omitempty"`
	MaxAPIReadP99MS  float64    `json:"max_api_read_p99_ms,omitempty"`
	MaxAPIWriteP99MS float64    `json:"max_api_write_p99_ms,omitempty"`
	CanariesOut      string     `json:"canaries_out,omitempty"`
}

// statusResponse mirrors the fields of GET /api/v1/status we check.
type statusResponse struct {
	Server         string `json:"server"`
	State          string `json:"state"`
	PeersTotal     int    `json:"peers_total"`
	PeersConnected int    `json:"peers_connected"`
	PendingBatches uint64 `json:"pending_batches"`
	MissingSecrets int    `json:"missing_secrets"`
}

func newInsecureHTTPClient(timeout time.Duration) *http.Client {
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

func loadClusterConfig(path string) (clusterConfig, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: explicit config file passed via CLI flag
	if err != nil {
		return clusterConfig{}, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg clusterConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return clusterConfig{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if len(cfg.Nodes) == 0 {
		return clusterConfig{}, errors.New("config has no nodes")
	}
	if cfg.AdminUser == "" {
		cfg.AdminUser = "admin"
	}
	return cfg, nil
}

// apiClient performs authenticated JSON requests against udns-server.
type apiClient struct {
	http *http.Client
}

func newAPIClient(timeout time.Duration) *apiClient {
	return &apiClient{http: newInsecureHTTPClient(timeout)}
}

func (c *apiClient) doJSON(ctx context.Context, method, fullURL, cookie, token string, extraHeaders map[string]string, body any) (int, []byte, http.Header, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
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
		if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set("X-UDNS-Request", "web")
		}
	case method != http.MethodGet && method != http.MethodHead:
		req.Header.Set("X-UDNS-Request", "web")
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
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
	code, raw, hdr, err := c.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/session", "", "", nil, map[string]string{
		"username": user,
		"password": pass,
	})
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("signIn %s: status %d: %s", baseURL, code, string(raw))
	}
	for _, sc := range hdr.Values("Set-Cookie") {
		if strings.HasPrefix(sc, sessionCookieName+"=") {
			val := strings.TrimPrefix(sc, sessionCookieName+"=")
			val, _, _ = strings.Cut(val, ";")
			if val != "" {
				return val, nil
			}
		}
	}
	return "", fmt.Errorf("signIn %s: missing %s cookie", baseURL, sessionCookieName)
}

func (c *apiClient) createToken(ctx context.Context, baseURL, cookie, name, role string) (string, error) {
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/tokens", cookie, "", nil, map[string]any{
		"name":       name,
		"role":       role,
		"zones":      nil,
		"acme_only":  false,
		"acme_name":  nil,
		"expires_at": nil,
	})
	if err != nil {
		return "", err
	}
	if code != http.StatusCreated {
		return "", fmt.Errorf("createToken %s: status %d: %s", name, code, string(raw))
	}
	var out struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Secret == "" {
		return "", fmt.Errorf("createToken %s: parse response: %w", name, err)
	}
	return out.Secret, nil
}

func (c *apiClient) getStatus(ctx context.Context, baseURL, token string) (statusResponse, error) {
	code, raw, _, err := c.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/status", "", token, nil, nil)
	if err != nil {
		return statusResponse{}, err
	}
	if code != http.StatusOK {
		return statusResponse{}, fmt.Errorf("GET %s/api/v1/status: status %d: %s", baseURL, code, string(raw))
	}
	var st statusResponse
	if err := json.Unmarshal(raw, &st); err != nil {
		return statusResponse{}, fmt.Errorf("parse status %s: %w", baseURL, err)
	}
	return st, nil
}

func (c *apiClient) checkReadyz(ctx context.Context, metricsURL string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL+"/readyz", nil)
	if err != nil {
		return false
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// rawHTTPResp represents a raw HTTP/1.1 response received without client-side URL normalization.
type rawHTTPResp struct {
	StatusCode  int
	ContentType string
	Headers     http.Header
	Body        string
}

// sendRawHTTP sends a verbatim HTTP/1.1 request target (e.g. "/./api/v1/status", "//api/v1/status",
// "/%61pi/v1/status") over TCP or TLS so neither Go's URL parser nor http.Client alters the path.
func sendRawHTTP(ctx context.Context, useTLS bool, addr, method, rawTarget string, headers [][2]string, body []byte) (rawHTTPResp, error) {
	var conn net.Conn
	var err error
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if useTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: ephemeral self-signed test certificate
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return rawHTTPResp{}, err
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	var reqBuf bytes.Buffer
	_, _ = fmt.Fprintf(&reqBuf, "%s %s HTTP/1.1\r\n", method, rawTarget)
	hasHost := false
	hasConn := false
	hasCL := false
	for _, h := range headers {
		if strings.EqualFold(h[0], "Host") {
			hasHost = true
		}
		if strings.EqualFold(h[0], "Connection") {
			hasConn = true
		}
		if strings.EqualFold(h[0], "Content-Length") {
			hasCL = true
		}
		_, _ = fmt.Fprintf(&reqBuf, "%s: %s\r\n", h[0], h[1])
	}
	if !hasHost {
		_, _ = fmt.Fprintf(&reqBuf, "Host: %s\r\n", addr)
	}
	if !hasConn {
		reqBuf.WriteString("Connection: close\r\n")
	}
	if len(body) > 0 && !hasCL {
		_, _ = fmt.Fprintf(&reqBuf, "Content-Length: %d\r\n", len(body))
	}
	reqBuf.WriteString("\r\n")
	reqBuf.Write(body)

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		return rawHTTPResp{}, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		return rawHTTPResp{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	rawBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return rawHTTPResp{}, err
	}
	return rawHTTPResp{
		StatusCode:  resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     resp.Header,
		Body:        string(rawBody),
	}, nil
}

// metricsSnapshot holds Prometheus metrics extracted from /metrics.
type metricsSnapshot struct {
	signedZones       float64
	pendingSigs       float64
	snapshotsReceived uint64
	apiConnsRefused   uint64
	udpBuckets        map[float64]uint64
	udpCount          uint64
	udpSumSeconds     float64
	udpServfailTotal  uint64
	limitedTotal      uint64
}

func scrapeMetrics(ctx context.Context, client *http.Client, metricsURL string) (metricsSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL+"/metrics", nil)
	if err != nil {
		return metricsSnapshot{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return metricsSnapshot{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return metricsSnapshot{}, fmt.Errorf("/metrics returned %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return metricsSnapshot{}, err
	}
	return parseMetrics(string(body)), nil
}

func parseMetrics(text string) metricsSnapshot {
	snap := metricsSnapshot{udpBuckets: map[float64]uint64{}}
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseFloat(fields[len(fields)-1], 64)
		if err != nil {
			continue
		}
		name, labels := splitMetric(fields[0])
		switch name {
		case "udns_dnssec_zones":
			if labels["state"] == "signed" {
				snap.signedZones = val
			}
		case "udns_dnssec_pending_signatures":
			snap.pendingSigs = val
		case "udns_sync_snapshots_received_total":
			snap.snapshotsReceived = uint64(val)
		case "udns_http_connections_refused_total":
			snap.apiConnsRefused += uint64(val)
		case "udns_dns_answer_seconds_bucket":
			if labels["transport"] == "udp" {
				leStr := labels["le"]
				var le float64
				if leStr == "+Inf" {
					le = math.Inf(1)
				} else if parsed, perr := strconv.ParseFloat(leStr, 64); perr == nil {
					le = parsed
				} else {
					continue
				}
				snap.udpBuckets[le] = uint64(val)
			}
		case "udns_dns_answer_seconds_count":
			if labels["transport"] == "udp" {
				snap.udpCount = uint64(val)
			}
		case "udns_dns_answer_seconds_sum":
			if labels["transport"] == "udp" {
				snap.udpSumSeconds = val
			}
		case "udns_dns_answers_total":
			if labels["transport"] == "udp" && labels["rcode"] == "SERVFAIL" {
				snap.udpServfailTotal += uint64(val)
			}
		case "udns_dns_limited_answers_total":
			snap.limitedTotal += uint64(val)
		}
	}
	return snap
}

func splitMetric(s string) (string, map[string]string) {
	open := strings.IndexByte(s, '{')
	if open < 0 || !strings.HasSuffix(s, "}") {
		return s, nil
	}
	name := s[:open]
	inner := s[open+1 : len(s)-1]
	labels := map[string]string{}
	for part := range strings.SplitSeq(inner, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		labels[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return name, labels
}

// serverDNSStats summarizes server-side UDP DNS processing stats across a window.
type serverDNSStats struct {
	count    uint64
	meanUS   float64
	pctLE5ms float64
	p99MS    float64
	servfail uint64
	limited  uint64
}

func diffDNSStats(before, after metricsSnapshot) serverDNSStats {
	var st serverDNSStats
	if after.udpCount > before.udpCount {
		st.count = after.udpCount - before.udpCount
	}
	if after.udpServfailTotal > before.udpServfailTotal {
		st.servfail = after.udpServfailTotal - before.udpServfailTotal
	}
	if after.limitedTotal > before.limitedTotal {
		st.limited = after.limitedTotal - before.limitedTotal
	}
	if st.count == 0 {
		return st
	}
	sumDelta := after.udpSumSeconds - before.udpSumSeconds
	if sumDelta < 0 {
		sumDelta = 0
	}
	st.meanUS = (sumDelta / float64(st.count)) * 1e6

	bounds := make([]float64, 0, len(after.udpBuckets))
	for b := range after.udpBuckets {
		bounds = append(bounds, b)
	}
	sort.Float64s(bounds)

	var le5 uint64
	target99 := 0.99 * float64(st.count)
	prevBound := 0.0
	var prevCum uint64
	found99 := false
	for _, b := range bounds {
		cum := uint64(0)
		if after.udpBuckets[b] > before.udpBuckets[b] {
			cum = after.udpBuckets[b] - before.udpBuckets[b]
		}
		if math.Abs(b-0.005) < 1e-9 {
			le5 = cum
		}
		if !found99 && float64(cum) >= target99 {
			found99 = true
			switch {
			case math.IsInf(b, 1):
				st.p99MS = prevBound * 1000
			case cum > prevCum:
				frac := (target99 - float64(prevCum)) / float64(cum-prevCum)
				st.p99MS = (prevBound + frac*(b-prevBound)) * 1000
			default:
				st.p99MS = b * 1000
			}
		}
		if !math.IsInf(b, 1) {
			prevBound = b
		}
		prevCum = cum
	}
	st.pctLE5ms = 100 * float64(le5) / float64(st.count)
	return st
}

// encodeDNSQuery packs a DNS UDP query with EDNS(0) DO=1.
func encodeDNSQuery(id uint16, qname string, qtype dns.Type) ([]byte, error) {
	name, err := dns.ParseName(qname)
	if err != nil {
		return nil, err
	}
	var buf [512]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: id})
	if err := b.AddQuestion(dns.Question{Name: name, Type: qtype, Class: dns.ClassIN}); err != nil {
		return nil, err
	}
	if err := b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true}); err != nil {
		return nil, err
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(msg))
	copy(out, msg)
	return out, nil
}

func hasRRSIG(m *dns.Message) bool {
	for _, sec := range []dns.Section{dns.SectionAnswer, dns.SectionAuthority} {
		for rec := range m.Records(sec) {
			if rec.Type == dns.TypeRRSIG {
				return true
			}
		}
	}
	return false
}

func queryDNSOnce(ctx context.Context, addr, qname string, qtype dns.Type, timeout time.Duration) (dns.Message, error) {
	var idBuf [2]byte
	_, _ = rand.Read(idBuf[:])
	txID := uint16(idBuf[0])<<8 | uint16(idBuf[1])
	if txID == 0 {
		txID = 1
	}
	wire, err := encodeDNSQuery(txID, qname, qtype)
	if err != nil {
		return dns.Message{}, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return dns.Message{}, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(wire); err != nil {
		return dns.Message{}, err
	}
	rbuf := make([]byte, 4096)
	n, err := conn.Read(rbuf)
	if err != nil {
		return dns.Message{}, err
	}
	var msg dns.Message
	if err := msg.Unpack(rbuf[:n]); err != nil {
		return dns.Message{}, err
	}
	if msg.Header.ID != txID {
		return dns.Message{}, fmt.Errorf("txid mismatch: got %d want %d", msg.Header.ID, txID)
	}
	return msg, nil
}

// answerTexts returns the presentation text of all answer records matching qtype.
func answerTexts(m *dns.Message, qtype dns.Type) []string {
	var out []string
	for rec := range m.Records(dns.SectionAnswer) {
		if rec.Type == qtype {
			out = append(out, string(dns.AppendData(nil, rec.Type, rec.Data)))
		}
	}
	slices.Sort(out)
	return out
}

func percentileMS(samples []time.Duration, pct float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	cp := make([]time.Duration, len(samples))
	copy(cp, samples)
	slices.Sort(cp)
	idx := int(math.Ceil(pct/100*float64(len(cp)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return float64(cp[idx]) / float64(time.Millisecond)
}

func maxMS(samples []time.Duration) float64 {
	if len(samples) == 0 {
		return 0
	}
	var m time.Duration
	for _, s := range samples {
		if s > m {
			m = s
		}
	}
	return float64(m) / float64(time.Millisecond)
}

func pctLE(samples []time.Duration, limit time.Duration) float64 {
	if len(samples) == 0 {
		return 0
	}
	ok := 0
	for _, s := range samples {
		if s <= limit {
			ok++
		}
	}
	return 100 * float64(ok) / float64(len(samples))
}

// generateCertificate creates an ephemeral self-signed ECDSA P-256 certificate valid for localhost
// and the supplied hosts/IPs.
func generateCertificate(hosts ...string) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return certPEM, keyPEM, nil
}

func writeCertificateFiles(dir string, hosts ...string) error {
	certPEM, keyPEM, err := generateCertificate(hosts...)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: container user 10001 reads through bind mount
		return err
	}
	for name, data := range map[string][]byte{"cert.pem": certPEM, "key.pem": keyPEM} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil { //nolint:gosec // G306: ephemeral test cert read by container user 10001
			return err
		}
		if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec // G302: override host umask
			return err
		}
	}
	return nil
}

// waitClusterReadyAndSync waits until every node in nodes reports /readyz == 200, at least wantZones
// DNSSEC-signed zones with zero pending signatures, and GET /api/v1/status reports synchronized with
// wantPeers connected peers and zero pending batches.
func waitClusterReadyAndSync(ctx context.Context, client *apiClient, nodes []nodeInfo, token string, wantZones, wantPeers int, timeout time.Duration) (time.Duration, error) {
	start := time.Now()
	deadline := start.Add(timeout)
	var lastReason string
	for {
		allOK := true
		for _, n := range nodes {
			if !client.checkReadyz(ctx, n.MetricsURL) {
				allOK = false
				lastReason = fmt.Sprintf("%s: /readyz != 200", n.Name)
				break
			}
			snap, err := scrapeMetrics(ctx, client.http, n.MetricsURL)
			if err != nil {
				allOK = false
				lastReason = fmt.Sprintf("%s: metrics: %v", n.Name, err)
				break
			}
			if int(snap.signedZones) < wantZones || snap.pendingSigs != 0 {
				allOK = false
				lastReason = fmt.Sprintf("%s: signed=%.0f/%d pending_sigs=%.0f", n.Name, snap.signedZones, wantZones, snap.pendingSigs)
				break
			}
			if token != "" {
				st, err := client.getStatus(ctx, n.HTTPSURL, token)
				if err != nil {
					allOK = false
					lastReason = fmt.Sprintf("%s: status: %v", n.Name, err)
					break
				}
				if st.State != "synchronized" || st.PeersTotal != wantPeers || st.PeersConnected != wantPeers || st.PendingBatches != 0 {
					allOK = false
					lastReason = fmt.Sprintf("%s: state=%s peers=%d/%d want=%d pending=%d",
						n.Name, st.State, st.PeersConnected, st.PeersTotal, wantPeers, st.PendingBatches)
					break
				}
			}
		}
		if allOK {
			return time.Since(start), nil
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("cluster did not converge within %s (last: %s)", timeout, lastReason)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

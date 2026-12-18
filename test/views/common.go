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
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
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

// generateSelfSignedCert creates an ephemeral ECDSA P-256 certificate valid for hosts and writes cert.pem/key.pem.
func generateSelfSignedCert(dir string, hosts []string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: test cert directory
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "udns-views-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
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
		return fmt.Errorf("create cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), certPEM, 0o644); err != nil { //nolint:gosec // G306: test cert
		return fmt.Errorf("write cert.pem: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), keyPEM, 0o600); err != nil { //nolint:gosec // G703: explicit test cert directory
		return fmt.Errorf("write key.pem: %w", err)
	}
	return nil
}

// apiClient performs authenticated JSON requests against udns-server.
type apiClient struct {
	http *http.Client
}

func newAPIClient(timeout time.Duration) *apiClient {
	return &apiClient{
		http: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     30 * time.Second,
				TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: ephemeral self-signed test cert
			},
		},
	}
}

func (c *apiClient) doJSON(ctx context.Context, method, fullURL, cookie, token string, extraHeaders map[string]string, body any) (int, []byte, http.Header, error) {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		payload = b
	}
	for attempt := range 20 {
		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, reader) //nolint:gosec // G704: explicit E2E test server URL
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
			if method != http.MethodGet && method != http.MethodHead {
				req.Header.Set("X-UDNS-Request", "web")
			}
		case method != http.MethodGet && method != http.MethodHead:
			req.Header.Set("X-UDNS-Request", "web")
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		resp, err := c.http.Do(req) //nolint:gosec // G704: explicit E2E test server URL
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
			case <-time.After(120 * time.Millisecond):
				continue
			}
		}
		return resp.StatusCode, raw, resp.Header, nil
	}
	return 0, nil, nil, errors.New("exhausted retries")
}

func (c *apiClient) signIn(ctx context.Context, baseURL, user, pass string) (string, error) {
	code, raw, hdr, err := c.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/session", "", "", nil, map[string]string{
		"username": user,
		"password": pass,
	})
	if err != nil {
		return "", err
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return "", fmt.Errorf("sign in %s: HTTP %d: %s", user, code, string(raw))
	}
	for _, sc := range hdr.Values("Set-Cookie") {
		if after, ok := strings.CutPrefix(sc, sessionCookieName+"="); ok {
			val, _, _ := strings.Cut(after, ";")
			if val != "" {
				return val, nil
			}
		}
	}
	return "", errors.New("sign in succeeded without session cookie")
}

func (c *apiClient) rotateBootstrapPassword(ctx context.Context, baseURL, user, oldPass, newPass string) (string, error) {
	cookie, err := c.signIn(ctx, baseURL, user, oldPass)
	if err != nil {
		return "", err
	}
	code, raw, _, err := c.doJSON(ctx, http.MethodPut, baseURL+"/api/v1/me/password", cookie, "", nil, map[string]string{
		"current_password": oldPass,
		"new_password":     newPass,
	})
	if err != nil {
		return "", err
	}
	if code != http.StatusNoContent && code != http.StatusOK {
		return "", fmt.Errorf("rotate password: HTTP %d: %s", code, string(raw))
	}
	return c.signIn(ctx, baseURL, user, newPass)
}

// buildDNSQuery packs a single-question DNS wire message with optional EDNS0 DO=1 using internal/dns (D-0024).
func buildDNSQuery(id uint16, qname string, qtype dns.Type, do bool) ([]byte, error) {
	return buildDNSQueryWithHeader(dns.Header{ID: id}, qname, qtype, do)
}

func buildDNSQueryWithHeader(hdr dns.Header, qname string, qtype dns.Type, do bool) ([]byte, error) {
	n, err := dns.ParseName(qname)
	if err != nil {
		return nil, fmt.Errorf("parse qname %q: %w", qname, err)
	}
	var buf [512]byte
	var b dns.Builder
	b.Reset(buf[:], hdr)
	if err := b.AddQuestion(dns.Question{Name: n, Type: qtype, Class: dns.ClassIN}); err != nil {
		return nil, err
	}
	if do {
		if err := b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true}); err != nil {
			return nil, err
		}
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(msg))
	copy(out, msg)
	return out, nil
}

// exchangeDNS sends a DNS query over UDP or TCP (optionally bound to a specific local IP) and unpacks the reply.
func exchangeDNS(ctx context.Context, network, addr, localIP string, wire []byte) (dns.Message, error) {
	var d net.Dialer
	if localIP != "" {
		ip := net.ParseIP(localIP)
		if ip == nil {
			return dns.Message{}, fmt.Errorf("invalid local IP %q", localIP)
		}
		if network == "udp" {
			d.LocalAddr = &net.UDPAddr{IP: ip}
		} else {
			d.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return dns.Message{}, err
	}
	defer func() { _ = conn.Close() }()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	_ = conn.SetDeadline(deadline)

	var respRaw []byte
	if network == "tcp" {
		framed := make([]byte, 2+len(wire))
		binary.BigEndian.PutUint16(framed[:2], uint16(len(wire))) //nolint:gosec // G115: DNS wire <= 65535
		copy(framed[2:], wire)
		if _, err := conn.Write(framed); err != nil {
			return dns.Message{}, err
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return dns.Message{}, err
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		respRaw = make([]byte, n)
		if _, err := io.ReadFull(conn, respRaw); err != nil {
			return dns.Message{}, err
		}
	} else {
		if _, err := conn.Write(wire); err != nil {
			return dns.Message{}, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return dns.Message{}, err
		}
		respRaw = buf[:n]
	}

	var reply dns.Message
	if err := reply.Unpack(respRaw); err != nil {
		return dns.Message{}, fmt.Errorf("unpack reply: %w", err)
	}
	return reply, nil
}

// extractAnswerValues formats all answer RRs matching qtype as text strings, and reports whether RRSIG is present.
func extractAnswerValues(m *dns.Message, wantType dns.Type) (values []string, hasRRSIG bool) {
	var rdataBuf []byte
	for rec := range m.Records(dns.SectionAnswer) {
		if rec.Type == dns.TypeRRSIG {
			hasRRSIG = true
			continue
		}
		if rec.Type == wantType {
			rdataBuf = dns.AppendData(rdataBuf[:0], rec.Type, rec.Data)
			values = append(values, string(rdataBuf))
		}
	}
	sort.Strings(values)
	return values, hasRRSIG
}

// parseDNSHistogram reads cumulative bucket counts from Prometheus text exposition for udns_dns_answer_seconds.
type promHistogram struct {
	buckets map[float64]uint64
	count   uint64
}

func parseDNSHistogram(body, transport string) (promHistogram, error) {
	h := promHistogram{buckets: map[float64]uint64{}}
	sc := bufio.NewScanner(strings.NewReader(body))
	wantTr := fmt.Sprintf(`transport="%s"`, transport)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "udns_dns_answer_seconds_bucket{") && strings.Contains(line, wantTr) {
			leStr, valStr, ok := parsePromBucketLine(line)
			if !ok {
				continue
			}
			val, err := strconv.ParseFloat(valStr, 64)
			if err != nil {
				return h, err
			}
			var le float64
			if leStr == "+Inf" {
				le = math.Inf(1)
			} else {
				le, err = strconv.ParseFloat(leStr, 64)
				if err != nil {
					return h, err
				}
			}
			h.buckets[le] = uint64(val)
		} else if strings.HasPrefix(line, "udns_dns_answer_seconds_count{") && strings.Contains(line, wantTr) {
			fields := strings.Fields(line)
			if len(fields) == 2 {
				v, err := strconv.ParseFloat(fields[1], 64)
				if err != nil {
					return h, err
				}
				h.count = uint64(v)
			}
		}
	}
	return h, sc.Err()
}

func parsePromBucketLine(line string) (le, val string, ok bool) {
	fields := strings.Fields(line)
	if len(fields) != 2 {
		return "", "", false
	}
	const key = `le="`
	idx := strings.Index(fields[0], key)
	if idx < 0 {
		return "", "", false
	}
	rest := fields[0][idx+len(key):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return "", "", false
	}
	return rest[:end], fields[1], true
}

// histogramDeltaP99MS computes an upper bound for p99 latency in milliseconds from two histogram snapshots.
func histogramDeltaP99MS(before, after promHistogram) (total uint64, p99UpperMS float64, under5msRatio float64) {
	if after.count <= before.count {
		return 0, 0, 1
	}
	total = after.count - before.count
	bounds := make([]float64, 0, len(after.buckets))
	for b := range after.buckets {
		bounds = append(bounds, b)
	}
	sort.Float64s(bounds)
	target := uint64(math.Ceil(float64(total) * 0.99))
	p99UpperMS = math.Inf(1)
	var under5 uint64
	for _, b := range bounds {
		d := uint64(0)
		if after.buckets[b] >= before.buckets[b] {
			d = after.buckets[b] - before.buckets[b]
		}
		if math.Abs(b-0.005) < 1e-9 {
			under5 = d
		}
		if math.IsInf(p99UpperMS, 1) && d >= target {
			if math.IsInf(b, 1) {
				p99UpperMS = 999999
			} else {
				p99UpperMS = b * 1000
			}
		}
	}
	under5msRatio = float64(under5) / float64(total)
	return total, p99UpperMS, under5msRatio
}

// checkProcMem reads cgroup memory.peak (bytes) and verifies it stays within maxMiB.
func checkProcMem(label string, maxMiB int64, out io.Writer) error {
	raw, err := os.ReadFile("/sys/fs/cgroup/memory.peak")
	if err != nil {
		raw, err = os.ReadFile("/sys/fs/cgroup/memory.current")
		if err != nil {
			return fmt.Errorf("read cgroup memory: %w", err)
		}
	}
	peakBytes, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return fmt.Errorf("parse cgroup memory %q: %w", string(raw), err)
	}
	peakMiB := float64(peakBytes) / (1024 * 1024)
	_, _ = fmt.Fprintf(out, "views [%s]: cgroup memory.peak=%.1f MiB (limit=%d MiB)\n", label, peakMiB, maxMiB)
	if maxMiB > 0 && peakBytes > maxMiB*1024*1024 {
		return fmt.Errorf("cgroup memory.peak %.1f MiB exceeds %d MiB", peakMiB, maxMiB)
	}
	return nil
}

// queryLogEntry mirrors the JSON lines written to query.log.
type queryLogEntry struct {
	Name      string  `json:"name"`
	Type      string  `json:"type"`
	RCode     string  `json:"rcode"`
	Transport string  `json:"transport"`
	View      *string `json:"view"`
}

func checkQueryLogViews(path string, wantNamed []string, wantDefault bool) error {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: explicit path passed via CLI flag
	if err != nil {
		return fmt.Errorf("read query.log %s: %w", path, err)
	}
	seenNamed := map[string]int{}
	seenDefault := 0
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev queryLogEntry
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if ev.View == nil {
			seenDefault++
		} else {
			seenNamed[*ev.View]++
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	for _, v := range wantNamed {
		if seenNamed[v] == 0 {
			return fmt.Errorf("query.log missing view=%q (seen=%v, default=%d)", v, seenNamed, seenDefault)
		}
	}
	if wantDefault && seenDefault == 0 {
		return fmt.Errorf("query.log missing default view (view=null) entries (seen=%v)", seenNamed)
	}
	return nil
}

// scanLogDirForSecrets scans all regular log files in logDir for known secrets, master.key
// (from the sibling data directory when present), and PEM private key headers (specs/004:96).
func scanLogDirForSecrets(logDir string, extraSecrets map[string]string) (int, error) {
	secrets := map[string][]string{
		"pem_private_key": {"PRIVATE KEY"},
	}
	for label, val := range extraSecrets {
		if len(val) >= 8 {
			secrets[label] = append(secrets[label], val)
		}
	}
	masterKeyPath := filepath.Join(filepath.Dir(logDir), "master.key")
	if mk, err := os.ReadFile(masterKeyPath); err == nil && len(mk) >= 16 { //nolint:gosec // G304: test data dir
		trimmed := strings.TrimSpace(string(mk))
		secrets["master_key"] = []string{trimmed, hex.EncodeToString(mk), base64.StdEncoding.EncodeToString(mk)}
	}

	entries, err := os.ReadDir(logDir)
	if err != nil {
		return 0, fmt.Errorf("read log dir %s: %w", logDir, err)
	}
	scanned := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		p := filepath.Join(logDir, de.Name())
		raw, err := os.ReadFile(p) //nolint:gosec // G304: test log directory
		if err != nil {
			return scanned, fmt.Errorf("read log %s: %w", p, err)
		}
		scanned++
		content := string(raw)
		lower := strings.ToLower(content)
		for label, forms := range secrets {
			for _, f := range forms {
				if len(f) < 8 {
					continue
				}
				if strings.Contains(content, f) || (label != "pem_private_key" && strings.Contains(lower, strings.ToLower(f))) {
					return scanned, fmt.Errorf("SECRET LEAK DETECTED: %s found in %s", label, de.Name())
				}
			}
		}
	}
	if scanned == 0 {
		return 0, fmt.Errorf("no log files found in %s", logDir)
	}
	return scanned, nil
}

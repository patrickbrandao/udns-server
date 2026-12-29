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
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

const sessionCookieName = "__Host-udns-session"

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
		Subject:      pkix.Name{CommonName: "udns-groups-test"},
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
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), keyPEM, 0o600); err != nil {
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
		req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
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

// exchangeDNS sends a DNS query over UDP or TCP and unpacks the reply.
func exchangeDNS(ctx context.Context, network, addr string, wire []byte) (dns.Message, error) {
	var d net.Dialer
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

// extractAnswerValues formats all answer RRs matching wantType as sorted text strings, and reports RRSIG presence.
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

// queryDNSValues sends a DNS query over UDP (falling back to TCP if TC=1) and returns sorted text values and RRSIG flag.
func queryDNSValues(ctx context.Context, addr, qname string, qtype dns.Type, do bool) ([]string, bool, dns.RCode, error) {
	wire, err := buildDNSQuery(0x3141, qname, qtype, do)
	if err != nil {
		return nil, false, 0, err
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rep, err := exchangeDNS(qctx, "udp", addr, wire)
	if err != nil {
		return nil, false, 0, err
	}
	if rep.Header.Truncated {
		rep, err = exchangeDNS(qctx, "tcp", addr, wire)
		if err != nil {
			return nil, false, 0, err
		}
	}
	vals, hasSig := extractAnswerValues(&rep, qtype)
	return vals, hasSig, rep.Header.RCode, nil
}

// querySOASerial fetches the apex SOA serial of zone from addr.
func querySOASerial(ctx context.Context, addr, zone string) (uint32, error) {
	wire, err := buildDNSQuery(0x2718, zone+".", dns.TypeSOA, false)
	if err != nil {
		return 0, err
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rep, err := exchangeDNS(qctx, "udp", addr, wire)
	if err != nil {
		return 0, err
	}
	if rep.Header.RCode != dns.RCodeNoError {
		return 0, fmt.Errorf("SOA %s on %s: rcode=%s", zone, addr, rep.Header.RCode)
	}
	for rec := range rep.Records(dns.SectionAnswer) {
		if rec.Type == dns.TypeSOA {
			soa, err := dns.ReadSOA(rec.Data)
			if err != nil {
				return 0, err
			}
			return soa.Serial, nil
		}
	}
	return 0, fmt.Errorf("SOA %s on %s: no SOA in answer", zone, addr)
}

// waitDNSExact polls addr until (qname, qtype) returns the exact sorted wantValues (and RRSIG when wantSig is true).
func waitDNSExact(ctx context.Context, addr, qname string, qtype dns.Type, wantValues []string, wantSig bool, timeout time.Duration) error {
	want := slices.Clone(wantValues)
	sort.Strings(want)
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		vals, hasSig, rcode, err := queryDNSValues(ctx, addr, qname, qtype, wantSig)
		switch {
		case err != nil:
			lastErr = err
		case rcode != dns.RCodeNoError:
			lastErr = fmt.Errorf("rcode=%s", rcode)
		case wantSig && !hasSig:
			lastErr = errors.New("missing RRSIG with DO=1")
		case !slices.Equal(vals, want):
			lastErr = fmt.Errorf("got %v, want %v", vals, want)
		default:
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout waiting for %s %s == %v on %s: %w", qname, qtype, want, addr, lastErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// dsEntry mirrors GET /api/v1/zones/{zone}/dnssec ds[] entries.
type dsEntry struct {
	Tag        uint16 `json:"key_tag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
}

// anchorsFile persists the DS trust anchors of signed zones for independent validators.
type anchorsFile struct {
	Zones map[string][]dsEntry `json:"zones"`
}

// extractDSEntries extracts DS records from GET/POST /dnssec JSON, deriving them from published DNSKEYs
// when StepWaitZone has not yet elapsed (specs/006).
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

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: test output directory
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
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
	_, _ = fmt.Fprintf(out, "groups [%s]: cgroup memory.peak=%.1f MiB (limit=%d MiB)\n", label, peakMiB, maxMiB)
	if maxMiB > 0 && peakBytes > maxMiB*1024*1024 {
		return fmt.Errorf("cgroup memory.peak %.1f MiB exceeds %d MiB", peakMiB, maxMiB)
	}
	return nil
}

// scanLogDirForSecrets scans all regular files in logDir for known secrets and PEM private key headers.
func scanLogDirForSecrets(logDir string, extraSecrets map[string]string) (int, error) {
	secrets := map[string][]string{
		"pem_private_key": {"PRIVATE KEY"},
	}
	for label, val := range extraSecrets {
		if len(val) >= 8 {
			secrets[label] = append(secrets[label], val)
		}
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

// loadSecretFileForms reads a binary/text secret file and returns raw, hex, and base64 encodings for leak scanning.
func loadSecretFileForms(label, path string) (map[string]string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: explicit secret path passed via CLI flag
	if err != nil {
		return nil, fmt.Errorf("read secret file %s: %w", label, err)
	}
	if len(raw) < 16 {
		return nil, fmt.Errorf("secret file %s (%s) too short (%d bytes)", label, path, len(raw))
	}
	out := map[string]string{
		label + "_hex": hex.EncodeToString(raw),
		label + "_b64": base64.StdEncoding.EncodeToString(raw),
	}
	if trimmed := strings.TrimSpace(string(raw)); len(trimmed) >= 16 {
		out[label+"_raw"] = trimmed
	}
	return out, nil
}

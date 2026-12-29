package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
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
	"hash"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

const sessionCookieName = "__Host-udns-session"

// canaryBook collects every secret created, imported, rotated, or exported during the E2E run
// so Scenario 7 can prove 0 occurrences across all container logs, file logs, audit_log, and access_log.
type canaryBook struct {
	mu    sync.Mutex
	items map[string]string
}

func newCanaryBook() *canaryBook {
	return &canaryBook{items: make(map[string]string)}
}

func (b *canaryBook) add(label, secret string) {
	secret = strings.TrimSpace(secret)
	if len(secret) < 8 {
		return
	}
	b.mu.Lock()
	b.items[label] = secret
	b.mu.Unlock()
}

// addPEM registers both the full PEM block and its interior base64 payload lines (>= 24 chars)
// so even partial single-line log leaks are detected.
func (b *canaryBook) addPEM(label, pemText string) {
	b.add(label, pemText)
	idx := 0
	for _, line := range strings.Split(pemText, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-----") || len(line) < 24 {
			continue
		}
		b.add(fmt.Sprintf("%s_line_%d", label, idx), line)
		idx++
	}
}

// addBINDPrivate registers the full BIND v1.3 .private payload plus every non-header secret field
// value (PrivateKey, PrivateExponent, Prime1, Prime2, etc.).
func (b *canaryBook) addBINDPrivate(label, privText string) {
	b.add(label, privText)
	for _, line := range strings.Split(privText, "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "PrivateKey", "PrivateExponent", "Prime1", "Prime2", "Exponent1", "Exponent2", "Coefficient":
			if len(v) >= 16 {
				b.add(label+"_"+strings.ToLower(k), v)
			}
		}
	}
}

func (b *canaryBook) snapshot() map[string]string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]string, len(b.items))
	for k, v := range b.items {
		out[k] = v
	}
	return out
}

func (b *canaryBook) merge(other map[string]string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, v := range other {
		if len(v) >= 8 {
			b.items[k] = v
		}
	}
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func certSHA256Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// generateTestPKI writes an ephemeral test CA (ca.crt, ca.key), initial server cert (server.crt, server.key),
// Pebble cert (pebble.crt, pebble.key), and pebble-config.json.
func generateTestPKI(dir string, hosts []string) error {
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
		Subject:               pkix.Name{CommonName: "udns-keys-test-ca"},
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
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil { //nolint:gosec // G306: public test CA cert
		return err
	}
	caKeyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER}), 0o644); err != nil { //nolint:gosec // G306: ephemeral test CA key mounted into validator container
		return err
	}

	writeLeaf := func(prefix, cn string, sans []string) error {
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
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
		for _, h := range sans {
			if ip := net.ParseIP(h); ip != nil {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			} else if h != "" {
				tmpl.DNSNames = append(tmpl.DNSNames, h)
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
		if err := os.WriteFile(filepath.Join(dir, prefix+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil { //nolint:gosec // G306: test cert
			return err
		}
		return os.WriteFile(filepath.Join(dir, prefix+".key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o644) //nolint:gosec // G306: ephemeral test key read by UID 10001
	}

	if err := writeLeaf("server", "ns1", hosts); err != nil {
		return err
	}
	if err := writeLeaf("pebble", "pebble", []string{"pebble", "localhost", "127.0.0.1"}); err != nil {
		return err
	}

	pebbleCfg := `{
  "pebble": {
    "listenAddress": "0.0.0.0:14000",
    "managementListenAddress": "0.0.0.0:15000",
    "certificate": "/pki/pebble.crt",
    "privateKey": "/pki/pebble.key",
    "httpPort": 5002,
    "tlsPort": 5001,
    "ocspResponderURL": "",
    "externalAccountBindingRequired": false,
    "domainBlocklist": []
  }
}
`
	return os.WriteFile(filepath.Join(dir, "pebble-config.json"), []byte(pebbleCfg), 0o644) //nolint:gosec // G306: test Pebble config
}

func loadCA(caCertPath, caKeyPath string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	certRaw, err := os.ReadFile(caCertPath) //nolint:gosec // G304: ephemeral test CA path
	if err != nil {
		return nil, nil, nil, err
	}
	keyRaw, err := os.ReadFile(caKeyPath) //nolint:gosec // G304: ephemeral test CA key path
	if err != nil {
		return nil, nil, nil, err
	}
	cb, _ := pem.Decode(certRaw)
	if cb == nil {
		return nil, nil, nil, errors.New("decode CA cert PEM failed")
	}
	caCert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, nil, err
	}
	kb, _ := pem.Decode(keyRaw)
	if kb == nil {
		return nil, nil, nil, errors.New("decode CA key PEM failed")
	}
	caKey, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, nil, err
	}
	return caCert, caKey, certRaw, nil
}

type generatedLeaf struct {
	ChainPEM    string
	PlainKeyPEM string
	EncKeyPEM   string
	Passphrase  string
	Fingerprint string
}

// generateLeafCert creates a fresh ECDSA P-256 certificate signed by the test CA and returns both
// plaintext PKCS#8 PEM and PBES2 AES-256-GCM encrypted PKCS#8 PEM plus its SHA-256 fingerprint.
func generateLeafCert(caCertPath, caKeyPath, cn string, sans []string) (generatedLeaf, error) {
	caCert, caKey, caPEM, err := loadCA(caCertPath, caKeyPath)
	if err != nil {
		return generatedLeaf{}, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return generatedLeaf{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return generatedLeaf{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range sans {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return generatedLeaf{}, err
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return generatedLeaf{}, err
	}
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return generatedLeaf{}, err
	}
	defer clear(pkcs8DER)

	pass, err := randomHex(12)
	if err != nil {
		return generatedLeaf{}, err
	}
	encPEM, err := dnssec.EncryptPKCS8PEM(pkcs8DER, []byte(pass))
	if err != nil {
		return generatedLeaf{}, err
	}
	plainPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})
	chainPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) + string(caPEM)
	return generatedLeaf{
		ChainPEM:    chainPEM,
		PlainKeyPEM: string(plainPEM),
		EncKeyPEM:   string(encPEM),
		Passphrase:  pass,
		Fingerprint: certSHA256Fingerprint(leafCert),
	}, nil
}

// signCSR signs a PKCS#10 CSR PEM with the ephemeral test CA and returns leaf+CA PEM plus SHA-256 fingerprint.
func signCSR(caCertPath, caKeyPath, csrPEM string) (chainPEM, fingerprint string, err error) {
	caCert, caKey, caPEM, err := loadCA(caCertPath, caKeyPath)
	if err != nil {
		return "", "", err
	}
	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return "", "", errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return "", "", err
	}
	if err := csr.CheckSignature(); err != nil {
		return "", "", fmt.Errorf("CSR signature invalid: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               csr.Subject,
		DNSNames:              csr.DNSNames,
		IPAddresses:           csr.IPAddresses,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		return "", "", err
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return "", "", err
	}
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) + string(caPEM)
	return chain, certSHA256Fingerprint(leafCert), nil
}

// pickFreeIP selects a high static IPv4 address from a Docker bridge subnet CIDR (e.g. 172.20.0.0/16 -> 172.20.0.50).
func pickFreeIP(subnet string) (string, error) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(subnet))
	if err != nil {
		return "", fmt.Errorf("parse subnet %q: %w", subnet, err)
	}
	addr := pfx.Masked().Addr()
	if !addr.Is4() {
		return "", fmt.Errorf("subnet %q is not IPv4", subnet)
	}
	b := addr.As4()
	hostBits := 32 - pfx.Bits()
	offset := uint32(50)
	if hostBits < 7 {
		offset = 10
	}
	v := binary.BigEndian.Uint32(b[:]) + offset
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], v)
	res := netip.AddrFrom4(out)
	if !pfx.Contains(res) {
		return "", fmt.Errorf("picked IP %s outside %s", res, subnet)
	}
	return res.String(), nil
}

func loadCAPool(caPath string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(caPath) //nolint:gosec // G304: test CA path
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("parse CA PEM %s failed", caPath)
	}
	return pool, nil
}

func newHTTPClient(pool *x509.CertPool, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
		},
	}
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
			case <-time.After(120 * time.Millisecond):
				continue
			}
		}
		return resp.StatusCode, raw, resp.Header, nil
	}
	return 0, nil, nil, fmt.Errorf("request %s %s exhausted 429 retries", method, pathStr)
}

func (c *restClient) signInPermanent(ctx context.Context, user, initPass, permPass string) (string, error) {
	code, raw, hdr, err := c.doJSON(ctx, http.MethodPost, "/api/v1/session", "", "", "", "", map[string]string{
		"username": user,
		"password": initPass,
	})
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("sign in %s: status=%d err=%w body=%s", user, code, err, raw)
	}
	cookie := extractSessionCookie(hdr)
	if cookie == "" {
		return "", fmt.Errorf("sign in %s: missing session cookie", user)
	}
	var sess struct {
		MustChangePassword bool `json:"must_change_password"`
	}
	if json.Unmarshal(raw, &sess) == nil && sess.MustChangePassword {
		code, raw, _, err = c.doJSON(ctx, http.MethodPut, "/api/v1/me/password", cookie, "", "", "", map[string]string{
			"current_password": initPass,
			"new_password":     permPass,
		})
		if err != nil || code != http.StatusOK {
			return "", fmt.Errorf("change password %s: status=%d err=%w body=%s", user, code, err, raw)
		}
	}
	return cookie, nil
}

func (c *restClient) signIn(ctx context.Context, user, pass string) (string, error) {
	code, raw, hdr, err := c.doJSON(ctx, http.MethodPost, "/api/v1/session", "", "", "", "", map[string]string{
		"username": user,
		"password": pass,
	})
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("sign in %s: status=%d err=%w body=%s", user, code, err, raw)
	}
	cookie := extractSessionCookie(hdr)
	if cookie == "" {
		return "", fmt.Errorf("sign in %s: missing session cookie", user)
	}
	return cookie, nil
}

func extractSessionCookie(hdr http.Header) string {
	for _, sc := range hdr.Values("Set-Cookie") {
		if after, ok := strings.CutPrefix(sc, sessionCookieName+"="); ok {
			val, _, _ := strings.Cut(after, ";")
			return val
		}
	}
	return ""
}

func (c *restClient) reauthenticate(ctx context.Context, cookie, password string) (int, []byte, error) {
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/session/reauthenticate", cookie, "", "", "", map[string]string{
		"password": password,
	})
	return code, raw, err
}

type tokenOpts struct {
	Name              string
	Role              string
	Zones             []string
	ManageKeys        bool
	ExportPrivateKeys bool
}

func (c *restClient) createToken(ctx context.Context, cookie string, opts tokenOpts) (id, secret, version string, err error) {
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/tokens", cookie, "", "", "", map[string]any{
		"name":                opts.Name,
		"role":                opts.Role,
		"zones":               opts.Zones,
		"acme_only":           false,
		"acme_name":           nil,
		"manage_keys":         opts.ManageKeys,
		"export_private_keys": opts.ExportPrivateKeys,
		"expires_at":          nil,
	})
	if err != nil || code != http.StatusCreated {
		return "", "", "", fmt.Errorf("create token %s: status=%d err=%w body=%s", opts.Name, code, err, raw)
	}
	var resp struct {
		Token struct {
			ID      string `json:"id"`
			Version string `json:"version"`
		} `json:"token"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Secret == "" {
		return "", "", "", fmt.Errorf("create token %s: unexpected body %s", opts.Name, raw)
	}
	return resp.Token.ID, resp.Secret, resp.Token.Version, nil
}

func (c *restClient) createZone(ctx context.Context, cookie, zone string) error {
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/zones", cookie, "", "", "", map[string]any{
		"names":       []string{zone},
		"nameservers": []string{"ns1.keys.test.", "ns2.keys.test."},
		"contact":     "hostmaster.keys.test.",
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create zone %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	return nil
}

func (c *restClient) putRRset(ctx context.Context, cookie, zone, name, typ string, ttl uint32, records []string) error {
	code, raw, _, err := c.doJSON(ctx, http.MethodPut, fmt.Sprintf("/api/v1/zones/%s/rrsets/%s/%s", zone, name, typ),
		cookie, "", "", "*", map[string]any{"ttl": ttl, "records": records})
	if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
		return fmt.Errorf("put %s %s %s: status=%d err=%w body=%s", zone, name, typ, code, err, raw)
	}
	return nil
}

func problemCode(raw []byte) string {
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(raw, &p)
	return p.Code
}

func assertNoCacheHeaders(label string, h http.Header) error {
	if cc := h.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		return fmt.Errorf("%s: Cache-Control=%q (want no-store)", label, cc)
	}
	if pr := h.Get("Pragma"); pr != "no-cache" {
		return fmt.Errorf("%s: Pragma=%q (want no-cache)", label, pr)
	}
	return nil
}

// --- Independent Streamable HTTP JSON-RPC 2.0 MCP client -----------------------------------

type mcpClient struct {
	endpoint string
	http     *http.Client
	token    string
	pace     time.Duration
	lastCall time.Time
	nextID   atomic.Int64
}

type mcpCallOutcome struct {
	HTTPStatus int
	Header     http.Header
	IsError    bool
	Text       string
	Data       map[string]any
}

func (c *mcpClient) callRPC(ctx context.Context, method string, params any) (int, http.Header, json.RawMessage, error) {
	if c.pace > 0 && !c.lastCall.IsZero() {
		if wait := c.pace - time.Since(c.lastCall); wait > 0 {
			select {
			case <-ctx.Done():
				return 0, nil, nil, ctx.Err()
			case <-time.After(wait):
			}
		}
	}
	c.lastCall = time.Now()
	id := c.nextID.Add(1)
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	raw, rerr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if rerr != nil {
		return resp.StatusCode, resp.Header, nil, rerr
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, resp.Header, raw, nil
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return resp.StatusCode, resp.Header, raw, err
	}
	if env.Error != nil {
		return resp.StatusCode, resp.Header, raw, fmt.Errorf("JSON-RPC error %d: %s", env.Error.Code, env.Error.Message)
	}
	return resp.StatusCode, resp.Header, env.Result, nil
}

func (c *mcpClient) listToolNames(ctx context.Context) ([]string, error) {
	status, _, res, err := c.callRPC(ctx, "tools/list", map[string]any{})
	if err != nil || status != http.StatusOK {
		return nil, fmt.Errorf("tools/list status=%d err=%w body=%s", status, err, string(res))
	}
	var parsed struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(res, &parsed); err != nil {
		return nil, err
	}
	names := make([]string, len(parsed.Tools))
	for i, t := range parsed.Tools {
		names[i] = t.Name
	}
	return names, nil
}

func (c *mcpClient) callTool(ctx context.Context, name string, args map[string]any) (mcpCallOutcome, error) {
	if args == nil {
		args = map[string]any{}
	}
	status, hdr, res, err := c.callRPC(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return mcpCallOutcome{}, err
	}
	out := mcpCallOutcome{HTTPStatus: status, Header: hdr}
	if status != http.StatusOK {
		out.IsError = true
		out.Text = string(res)
		return out, nil
	}
	var parsed struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(res, &parsed); err != nil {
		return out, err
	}
	out.IsError = parsed.IsError
	if len(parsed.Content) > 0 {
		out.Text = parsed.Content[0].Text
		var data map[string]any
		if json.Unmarshal([]byte(out.Text), &data) == nil {
			out.Data = data
		}
	}
	return out, nil
}

// --- DNS / DoT / DoH / DoQ / RFC 2136 TSIG helpers -----------------------------------------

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

	var respRaw []byte
	if network == "tcp" {
		return sendFramedDNS(conn, wire, 5*time.Second)
	}
	if _, err := conn.Write(wire); err != nil {
		return dns.Message{}, err
	}
	var buf [4096]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		return dns.Message{}, err
	}
	respRaw = buf[:n]
	var msg dns.Message
	if err := msg.Unpack(respRaw); err != nil {
		return dns.Message{}, err
	}
	return msg, nil
}

func sendFramedDNS(conn net.Conn, wire []byte, timeout time.Duration) (dns.Message, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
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

func sendDoQQuery(ctx context.Context, conn *quic.Conn, wire []byte) (dns.Message, error) {
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return dns.Message{}, err
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(wire)&0xffff))
	if _, err := st.Write(lenBuf[:]); err != nil {
		return dns.Message{}, err
	}
	if _, err := st.Write(wire); err != nil {
		return dns.Message{}, err
	}
	if err := st.Close(); err != nil {
		return dns.Message{}, err
	}
	if _, err := io.ReadFull(st, lenBuf[:]); err != nil {
		return dns.Message{}, err
	}
	respRaw := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
	if _, err := io.ReadFull(st, respRaw); err != nil {
		return dns.Message{}, err
	}
	var msg dns.Message
	if err := msg.Unpack(respRaw); err != nil {
		return dns.Message{}, err
	}
	return msg, nil
}

func exchangeDoH(ctx context.Context, client *http.Client, dohURL string, wire []byte) (int, dns.Message, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dohURL, bytes.NewReader(wire))
	if err != nil {
		return 0, dns.Message{}, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return 0, dns.Message{}, err
	}
	raw, rerr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if rerr != nil {
		return resp.StatusCode, dns.Message{}, rerr
	}
	var msg dns.Message
	if resp.StatusCode == http.StatusOK && len(raw) > 0 {
		if err := msg.Unpack(raw); err != nil {
			return resp.StatusCode, dns.Message{}, err
		}
	}
	return resp.StatusCode, msg, nil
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

// --- RFC 2136 DNS UPDATE + RFC 8945 TSIG ---------------------------------------------------

type updateOp struct {
	Name  string
	Type  dns.Type
	Class dns.Class
	TTL   uint32
	Text  string
}

type tsigOpts struct {
	KeyName   string
	Algorithm dns.TSIGAlgorithm
	Secret    []byte
	SignTime  time.Time
}

func buildSignedDNSUpdate(id uint16, zoneStr string, ops []updateOp, tsig tsigOpts) ([]byte, error) {
	zone, err := dns.ParseName(zoneStr)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	var b dns.Builder
	b.Reset(buf, dns.Header{ID: id, Opcode: dns.OpcodeUpdate})
	if err := b.AddQuestion(dns.Question{Name: zone, Type: dns.TypeSOA, Class: dns.ClassIN}); err != nil {
		return nil, err
	}
	for _, op := range ops {
		name, err := dns.ParseName(op.Name)
		if err != nil {
			return nil, err
		}
		var rdata []byte
		if op.Text != "" {
			rdata, err = dns.ParseData(op.Type, op.Text, zone)
			if err != nil {
				return nil, err
			}
		}
		if err := b.AddRecord(dns.SectionAuthority, dns.Record{
			Name: name, Type: op.Type, Class: op.Class, TTL: op.TTL, Data: rdata,
		}); err != nil {
			return nil, err
		}
	}
	wire, err := b.Finish()
	if err != nil {
		return nil, err
	}
	msg := append([]byte(nil), wire...)
	return signTSIG(msg, tsig)
}

func signTSIG(msg []byte, opts tsigOpts) ([]byte, error) {
	keyName, err := dns.ParseName(opts.KeyName)
	if err != nil {
		return nil, err
	}
	var algName dns.Name
	var newHash func() hash.Hash
	switch opts.Algorithm {
	case dns.TSIGHMACSHA256:
		algName, err = dns.ParseName("hmac-sha256.")
		newHash = sha256.New
	case dns.TSIGHMACSHA512:
		algName, err = dns.ParseName("hmac-sha512.")
		newHash = sha512.New
	default:
		return nil, fmt.Errorf("unsupported TSIG algorithm %v", opts.Algorithm)
	}
	if err != nil {
		return nil, err
	}
	signUnix := uint64(max(opts.SignTime.Unix(), 0))
	msgID := binary.BigEndian.Uint16(msg[0:2])
	additional := binary.BigEndian.Uint16(msg[10:12])

	h := hmac.New(newHash, opts.Secret)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], msgID)
	copy(hdr[2:10], msg[2:10])
	binary.BigEndian.PutUint16(hdr[10:12], additional)
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(msg[12:])

	var vars []byte
	vars = keyName.Lower().AppendWire(vars)
	vars = binary.BigEndian.AppendUint16(vars, uint16(dns.ClassANY))
	vars = binary.BigEndian.AppendUint32(vars, 0)
	vars = algName.Lower().AppendWire(vars)
	vars = appendUint48(vars, signUnix)
	vars = binary.BigEndian.AppendUint16(vars, 300) // fudge
	vars = binary.BigEndian.AppendUint16(vars, 0)   // error
	vars = binary.BigEndian.AppendUint16(vars, 0)   // other len
	_, _ = h.Write(vars)
	mac := h.Sum(nil)

	var rdata []byte
	rdata = algName.AppendWire(rdata)
	rdata = appendUint48(rdata, signUnix)
	rdata = binary.BigEndian.AppendUint16(rdata, 300)
	rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(mac)&0xffff))
	rdata = append(rdata, mac...)
	rdata = binary.BigEndian.AppendUint16(rdata, msgID)
	rdata = binary.BigEndian.AppendUint16(rdata, 0)
	rdata = binary.BigEndian.AppendUint16(rdata, 0)

	return dns.AppendRecord(msg, dns.Record{
		Name: keyName, Type: dns.TypeTSIG, Class: dns.ClassANY, TTL: 0, Data: rdata,
	})
}

func appendUint48(b []byte, v uint64) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16((v>>32)&0xffff))
	return binary.BigEndian.AppendUint32(b, uint32(v&0xffffffff))
}

// --- Container memory & zero-leak secret scanner -------------------------------------------

func checkProcMem(label string, maxMiB int64, out io.Writer) error {
	for _, path := range []string{"/sys/fs/cgroup/memory.peak", "/sys/fs/cgroup/memory/memory.max_usage_in_bytes"} {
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
		_, _ = fmt.Fprintf(out, "keys [mem]: %s cgroup memory.peak=%.1f MiB <= %d MiB\n", label, peakMiB, maxMiB)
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
	// If the file itself is hex-encoded (like udns-server master.key), also include raw-byte encodings.
	if dec, derr := hex.DecodeString(strings.TrimSpace(string(raw))); derr == nil && len(dec) >= 8 {
		out[label+"_raw_b64"] = base64.StdEncoding.EncodeToString(dec)
		out[label+"_raw_b64raw"] = base64.RawStdEncoding.EncodeToString(dec)
	}
	// If the file is a PEM private key (like initial server.key), also register every interior base64 line.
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

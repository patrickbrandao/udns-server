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
	"strconv"
	"strings"
	"sync"
	"time"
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
		Subject:               pkix.Name{CommonName: "udns-navigation-e2e-ca"},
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
		Subject:               pkix.Name{CommonName: "nav-main"},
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

type suiteState struct {
	MainAdminCookie string            `json:"main_admin_cookie"`
	MainAdminToken  string            `json:"main_admin_token"`
	BenchTokens     []string          `json:"bench_tokens"`
	Cap50AdminToken string            `json:"cap50_admin_token"`
	Canaries        map[string]string `json:"canaries"`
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
	if st.Canaries == nil {
		st.Canaries = make(map[string]string)
	}
	return &st, nil
}

// --- HTTP / REST Client & Rotated Token Pool ------------------------------------------------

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
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:     tlsCfg,
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     60 * time.Second,
		},
	}, nil
}

type restClient struct {
	base string
	http *http.Client
}

func (c *restClient) doJSONOnce(ctx context.Context, method, pathStr, cookie, token, ifMatch, ifNoneMatch string, body any) (int, []byte, http.Header, error) {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		payload = b
	}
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
	return resp.StatusCode, raw, resp.Header, nil
}

func (c *restClient) doJSON(ctx context.Context, method, pathStr, cookie, token, ifMatch, ifNoneMatch string, body any) (int, []byte, http.Header, error) {
	for attempt := range 25 {
		code, raw, hdr, err := c.doJSONOnce(ctx, method, pathStr, cookie, token, ifMatch, ifNoneMatch, body)
		if err != nil {
			return 0, nil, nil, err
		}
		if code == http.StatusTooManyRequests && attempt < 24 {
			select {
			case <-ctx.Done():
				return code, raw, hdr, ctx.Err()
			case <-time.After(150 * time.Millisecond):
				continue
			}
		}
		return code, raw, hdr, nil
	}
	return 0, nil, nil, fmt.Errorf("request %s %s exhausted 429 retries", method, pathStr)
}

func (c *restClient) getJSONMap(ctx context.Context, pathStr, token string) (int, map[string]any, []byte, error) {
	code, raw, _, err := c.doJSON(ctx, http.MethodGet, pathStr, "", token, "", "", nil)
	if err != nil {
		return 0, nil, nil, err
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return code, m, raw, nil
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

type tokenOpts struct {
	Name         string
	Role         string
	Zones        []string
	ACMEOnly     bool
	ACMEName     any
	RecordGroups []string
}

func (c *restClient) createToken(ctx context.Context, cookie string, opts tokenOpts) (string, error) {
	payload := map[string]any{
		"name":       opts.Name,
		"role":       opts.Role,
		"zones":      opts.Zones,
		"acme_only":  opts.ACMEOnly,
		"acme_name":  opts.ACMEName,
		"expires_at": nil,
	}
	if len(opts.RecordGroups) > 0 {
		payload["record_groups"] = opts.RecordGroups
	}
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/tokens", cookie, "", "", "", payload)
	if err != nil || code != http.StatusCreated {
		return "", fmt.Errorf("create token %s: status=%d err=%w body=%s", opts.Name, code, err, raw)
	}
	var resp struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Secret == "" {
		return "", fmt.Errorf("create token %s: missing secret (%s)", opts.Name, raw)
	}
	return resp.Secret, nil
}

// tokenPool rotates across multiple bearer tokens with per-token pacing below 20 req/s (specs/009)
// so benchmark latency measurements are never skewed by HTTP 429 retries.
type tokenPool struct {
	tokens   []string
	lastUsed []time.Time
	minGap   time.Duration
	next     int
}

func newTokenPool(tokens []string, minGap time.Duration) *tokenPool {
	return &tokenPool{
		tokens:   append([]string(nil), tokens...),
		lastUsed: make([]time.Time, len(tokens)),
		minGap:   minGap,
	}
}

func (p *tokenPool) acquire(ctx context.Context) (string, error) {
	idx := p.next % len(p.tokens)
	p.next++
	if p.minGap > 0 && !p.lastUsed[idx].IsZero() {
		if wait := p.minGap - time.Since(p.lastUsed[idx]); wait > 0 {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(wait):
			}
		}
	}
	p.lastUsed[idx] = time.Now()
	return p.tokens[idx], nil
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

// --- JSON Assertion Helpers -----------------------------------------------------------------

func jsonInt(m map[string]any, key string) (int, error) {
	v, ok := m[key].(float64)
	if !ok {
		return 0, fmt.Errorf("field %q = %T (%v), want JSON number", key, m[key], m[key])
	}
	return int(v), nil
}

func jsonStr(m map[string]any, key string) (string, error) {
	v, ok := m[key].(string)
	if !ok {
		return "", fmt.Errorf("field %q = %T (%v), want string", key, m[key], m[key])
	}
	return v, nil
}

func jsonSlice(m map[string]any, key string) ([]any, error) {
	v, ok := m[key].([]any)
	if !ok {
		return nil, fmt.Errorf("field %q = %T (%v), want JSON array", key, m[key], m[key])
	}
	return v, nil
}

func jsonMap(v any) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("value %T (%v), want JSON object", v, v)
	}
	return m, nil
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
		_, _ = fmt.Fprintf(out, "navigation [mem]: %s cgroup memory.peak=%.1f MiB <= %d MiB\n", label, peakMiB, maxMiB)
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

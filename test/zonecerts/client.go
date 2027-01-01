package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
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
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const sessionCookieName = "__Host-udns-session"

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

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
		Subject:               pkix.Name{CommonName: "udns-zonecerts-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil { //nolint:gosec // G306: public test CA
		return err
	}
	caKeyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER}), 0o644); err != nil { //nolint:gosec // G306: ephemeral test CA key mounted into container user 10001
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
		Subject:               pkix.Name{CommonName: "acme.zonecerts.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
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
	keyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "server.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o644); err != nil { //nolint:gosec // G306: test cert
		return err
	}
	return os.WriteFile(filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o644) //nolint:gosec // G306: ephemeral test key mounted into container user 10001
}

func newHTTPClient(caPath string, timeout time.Duration) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		raw, err := os.ReadFile(caPath) //nolint:gosec // G304: test CA path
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

func (c *restClient) doReq(ctx context.Context, method, pathStr, cookie, token string, extraHeaders map[string]string, body any) (int, []byte, http.Header, error) {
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
	return 0, nil, nil, fmt.Errorf("request %s %s exhausted 429 retries", method, pathStr)
}

func (c *restClient) signInPermanent(ctx context.Context, user, initPass, permPass string) (string, error) {
	code, raw, hdr, err := c.doReq(ctx, http.MethodPost, "/api/v1/session", "", "", nil, map[string]string{
		"username": user,
		"password": initPass,
	})
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("sign in %s: status=%d err=%w body=%s", user, code, err, raw)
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
		code, raw, _, err = c.doReq(ctx, http.MethodPut, "/api/v1/me/password", cookie, "", nil, map[string]string{
			"current_password": initPass,
			"new_password":     permPass,
		})
		if err != nil || code != http.StatusOK {
			return "", fmt.Errorf("change password %s: status=%d err=%w body=%s", user, code, err, raw)
		}
	}
	return cookie, nil
}

func (c *restClient) createToken(ctx context.Context, cookie string, payload map[string]any) (string, error) {
	code, raw, _, err := c.doReq(ctx, http.MethodPost, "/api/v1/tokens", cookie, "", nil, payload)
	if err != nil || code != http.StatusCreated {
		return "", fmt.Errorf("create token %v: status=%d err=%w body=%s", payload["name"], code, err, raw)
	}
	var resp struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Secret == "" {
		return "", fmt.Errorf("create token decode: %s", raw)
	}
	return resp.Secret, nil
}

func (c *restClient) createZone(ctx context.Context, token, zone string, nameservers []string, autoCert bool) error {
	code, raw, _, err := c.doReq(ctx, http.MethodPost, "/api/v1/zones", "", token, nil, map[string]any{
		"names":            []string{zone},
		"nameservers":      nameservers,
		"contact":          "hostmaster.zonecerts.test.",
		"auto_certificate": autoCert,
	})
	if err != nil || (code != http.StatusCreated && code != http.StatusConflict) {
		return fmt.Errorf("create zone %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	return nil
}

func (c *restClient) putRRset(ctx context.Context, token, zone, name, rrtype string, ttl uint32, records []string, extra map[string]any) error {
	body := map[string]any{"ttl": ttl, "records": records}
	for k, v := range extra {
		body[k] = v
	}
	code, raw, _, err := c.doReq(ctx, http.MethodPut, fmt.Sprintf("/api/v1/zones/%s/rrsets/%s/%s", zone, name, rrtype), "", token, map[string]string{"If-None-Match": "*"}, body)
	if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
		return fmt.Errorf("PUT %s %s/%s: status=%d err=%w body=%s", zone, name, rrtype, code, err, raw)
	}
	return nil
}

func (c *restClient) mcpCall(ctx context.Context, token, method string, params any) (int, map[string]any, string, error) {
	payload := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
	code, raw, _, err := c.doReq(ctx, http.MethodPost, "/mcp", "", token, map[string]string{"Accept": "application/json"}, payload)
	if err != nil {
		return code, nil, "", err
	}
	var env struct {
		Result map[string]any `json:"result"`
	}
	_ = json.Unmarshal(raw, &env)
	return code, env.Result, string(raw), nil
}

func fetchMetricsText(ctx context.Context, hc *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"/metrics", nil)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s/metrics: status=%d", url, resp.StatusCode)
	}
	return string(raw), nil
}

func parseMetricCounter(metricsText, prefix string) float64 {
	var total float64
	for _, line := range strings.Split(metricsText, "\n") {
		if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			if v, err := strconv.ParseFloat(fields[len(fields)-1], 64); err == nil {
				total += v
			}
		}
	}
	return total
}

func checkContainerMemory(label string, maxMiB float64, out io.Writer) error {
	var peakBytes int64
	for _, p := range []string{"/sys/fs/cgroup/memory.peak", "/sys/fs/cgroup/memory/memory.max_usage_in_bytes"} {
		if raw, err := os.ReadFile(p); err == nil { //nolint:gosec // G304: cgroup memory path
			if v, perr := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); perr == nil && v > 0 {
				peakBytes = v
				break
			}
		}
	}
	var vmHWMKiB int64
	if raw, err := os.ReadFile("/proc/1/status"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "VmHWM:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					vmHWMKiB, _ = strconv.ParseInt(fields[1], 10, 64)
				}
				break
			}
		}
	}
	peakMiB := float64(peakBytes) / (1024 * 1024)
	hwmMiB := float64(vmHWMKiB) / 1024
	_, _ = fmt.Fprintf(out, "zonecerts [mem]: %s cgroup_peak=%.1f MiB VmHWM=%.1f MiB (limit=%.0f MiB)\n", label, peakMiB, hwmMiB, maxMiB)
	if peakBytes > 0 && peakMiB > maxMiB+0.5 {
		return fmt.Errorf("%s cgroup memory.peak=%.1f MiB exceeds limit %.0f MiB", label, peakMiB, maxMiB)
	}
	return nil
}

type suiteState struct {
	Canaries map[string]string `json:"canaries"`
	RollTok  string            `json:"roll_tok,omitempty"`
}

func saveState(path string, st *suiteState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func loadState(path string) (*suiteState, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: test state path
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

func scanLogsForSecrets(statePath string, dirs, masterKeys []string, out io.Writer) error {
	st, err := loadState(statePath)
	if err != nil {
		return err
	}
	canaries := make(map[string]string, len(st.Canaries)+len(masterKeys)+8)
	for k, v := range st.Canaries {
		if len(v) >= 8 {
			canaries[k] = v
		}
	}
	for _, env := range os.Environ() {
		k, v, ok := strings.Cut(env, "=")
		if ok && strings.HasPrefix(k, "ZC_SECRET_") && len(v) >= 8 {
			canaries[k] = v
		}
	}
	for i, mkPath := range masterKeys {
		raw, rerr := os.ReadFile(mkPath) //nolint:gosec // G304: master.key path in test workdir
		if rerr != nil {
			return fmt.Errorf("read master key %s: %w", mkPath, rerr)
		}
		trimmed := strings.TrimSpace(string(raw))
		if len(trimmed) >= 16 {
			canaries[fmt.Sprintf("master_key_%d", i+1)] = trimmed
			if trimmed != string(raw) {
				canaries[fmt.Sprintf("master_key_trimmed_b64_%d", i+1)] = base64.StdEncoding.EncodeToString([]byte(trimmed))
			}
			if decoded, derr := hex.DecodeString(trimmed); derr == nil && len(decoded) >= 16 {
				canaries[fmt.Sprintf("master_key_raw_b64_%d", i+1)] = base64.StdEncoding.EncodeToString(decoded)
			}
		}
		if len(raw) >= 16 {
			canaries[fmt.Sprintf("master_key_hex_%d", i+1)] = hex.EncodeToString(raw)
			canaries[fmt.Sprintf("master_key_b64_%d", i+1)] = base64.StdEncoding.EncodeToString(raw)
		}
	}
	// Always forbid raw private key PEM markers in any log, history, or metrics output.
	forbiddenMarkers := []string{
		"BEGIN PRIVATE KEY",
		"BEGIN ENCRYPTED PRIVATE KEY",
		"BEGIN EC PRIVATE KEY",
		"BEGIN RSA PRIVATE KEY",
	}

	filesScanned := 0
	var leaks []string
	for _, dir := range dirs {
		walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, werr error) error {
			if werr != nil || d.IsDir() {
				return werr
			}
			raw, rerr := os.ReadFile(path) //nolint:gosec // G304: test log dir
			if rerr != nil {
				return rerr
			}
			filesScanned++
			text := string(raw)
			for _, m := range forbiddenMarkers {
				if strings.Contains(text, m) {
					leaks = append(leaks, fmt.Sprintf("%s contains forbidden marker %q", filepath.Base(path), m))
				}
			}
			for name, secret := range canaries {
				if strings.Contains(text, secret) {
					leaks = append(leaks, fmt.Sprintf("%s leaked canary %q", filepath.Base(path), name))
				}
			}
			return nil
		})
		if walkErr != nil {
			return walkErr
		}
	}
	if filesScanned == 0 {
		return errors.New("scan-secrets scanned 0 files")
	}
	if len(leaks) > 0 {
		slices.Sort(leaks)
		return fmt.Errorf("SECRET LEAK DETECTED (%d hits): %s", len(leaks), strings.Join(leaks, "; "))
	}
	_, _ = fmt.Fprintf(out, "zonecerts [7/7 zero-leak]: passed (%d files scanned against %d secret canaries + PEM markers, 0 leaks)\n",
		filesScanned, len(canaries))
	return nil
}

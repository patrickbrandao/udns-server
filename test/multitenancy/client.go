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
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const sessionCookieName = "__Host-udns-session"

// mcpPace keeps per-token MCP request rates below the server's 20 req/s limit (specs/009, specs/012).
var mcpPace = 55 * time.Millisecond

// generateTestPKI creates an ephemeral CA (ca.crt) and server cert (cert.pem, key.pem) valid for hosts.
func generateTestPKI(dir string, hosts []string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: bind-mounted into test containers
		return fmt.Errorf("mkdir %s: %w", dir, err)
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
		Subject:               pkix.Name{CommonName: "udns-multitenancy-test-ca"},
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
		Subject:               pkix.Name{CommonName: "udns-multitenancy-test"},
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
	keyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o644); err != nil { //nolint:gosec // G306: test cert
		return err
	}
	return os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o644) //nolint:gosec // G306: ephemeral test key mounted read-only for container UID 10001
}

func newHTTPClient(caPath string, timeout time.Duration) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		raw, err := os.ReadFile(caPath) //nolint:gosec // G304: explicit test CA path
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
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     30 * time.Second,
			TLSClientConfig:     tlsCfg,
		},
	}, nil
}

// restClient performs authenticated REST requests against /api/v1 with automatic 429 retry.
type restClient struct {
	base string
	http *http.Client
}

type apiReply struct {
	status int
	raw    []byte
	header http.Header
	body   map[string]any
	code   string
}

func (r apiReply) etag() string {
	return strings.Trim(r.header.Get("ETag"), `"`)
}

func (c *restClient) do(ctx context.Context, method, pathStr, cookie, token, ifMatch, ifNoneMatch string, body any) (apiReply, error) {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return apiReply{}, err
		}
		payload = b
	}
	for attempt := range 25 {
		var br io.Reader
		if payload != nil {
			br = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.base, "/")+pathStr, br)
		if err != nil {
			return apiReply{}, err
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
			return apiReply{}, err
		}
		raw, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rerr != nil {
			return apiReply{status: resp.StatusCode, header: resp.Header}, rerr
		}
		if resp.StatusCode == http.StatusTooManyRequests && attempt < 24 {
			select {
			case <-ctx.Done():
				return apiReply{status: resp.StatusCode, raw: raw, header: resp.Header}, ctx.Err()
			case <-time.After(120 * time.Millisecond):
				continue
			}
		}
		rep := apiReply{status: resp.StatusCode, raw: raw, header: resp.Header}
		var obj map[string]any
		if json.Unmarshal(raw, &obj) == nil {
			rep.body = obj
			if code, ok := obj["code"].(string); ok {
				rep.code = code
			}
		}
		return rep, nil
	}
	return apiReply{}, fmt.Errorf("request %s %s exhausted 429 retries", method, pathStr)
}

func (c *restClient) signIn(ctx context.Context, user, pass string) (string, bool, error) {
	rep, err := c.do(ctx, http.MethodPost, "/api/v1/session", "", "", "", "", map[string]string{
		"username": user,
		"password": pass,
	})
	if err != nil || (rep.status != http.StatusOK && rep.status != http.StatusCreated) {
		return "", false, fmt.Errorf("sign in %s on %s: status=%d err=%w body=%s", user, c.base, rep.status, err, rep.raw)
	}
	cookie := ""
	for _, sc := range rep.header.Values("Set-Cookie") {
		if after, ok := strings.CutPrefix(sc, sessionCookieName+"="); ok {
			cookie, _, _ = strings.Cut(after, ";")
			break
		}
	}
	if cookie == "" {
		return "", false, fmt.Errorf("sign in %s: missing session cookie", user)
	}
	mustChange, _ := rep.body["must_change_password"].(bool)
	return cookie, mustChange, nil
}

func (c *restClient) signInPermanent(ctx context.Context, user, initPass, permPass string) (string, error) {
	cookie, mustChange, err := c.signIn(ctx, user, initPass)
	if err != nil {
		return "", err
	}
	if mustChange {
		rep, err := c.do(ctx, http.MethodPut, "/api/v1/me/password", cookie, "", "", "", map[string]string{
			"current_password": initPass,
			"new_password":     permPass,
		})
		if err != nil || (rep.status != http.StatusOK && rep.status != http.StatusNoContent) {
			return "", fmt.Errorf("change password %s: status=%d err=%w body=%s", user, rep.status, err, rep.raw)
		}
		cookie, _, err = c.signIn(ctx, user, permPass)
		if err != nil {
			return "", err
		}
	}
	return cookie, nil
}

func (c *restClient) createToken(ctx context.Context, cookie string, spec map[string]any) (string, error) {
	payload := map[string]any{
		"acme_only":  false,
		"acme_name":  nil,
		"expires_at": nil,
	}
	for k, v := range spec {
		payload[k] = v
	}
	rep, err := c.do(ctx, http.MethodPost, "/api/v1/tokens", cookie, "", "", "", payload)
	if err != nil || rep.status != http.StatusCreated {
		return "", fmt.Errorf("create token %v: status=%d err=%w body=%s", spec["name"], rep.status, err, rep.raw)
	}
	secret, _ := rep.body["secret"].(string)
	if secret == "" {
		return "", fmt.Errorf("create token %v: missing secret in %s", spec["name"], rep.raw)
	}
	return secret, nil
}

// mcpClient is an independent Streamable HTTP JSON-RPC 2.0 MCP client (never imports internal/mcp).
type mcpClient struct {
	endpoint string
	http     *http.Client
	token    string
	pace     time.Duration
	lastCall time.Time
	nextID   atomic.Int64
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpCallResult struct {
	HTTPStatus  int
	ProblemCode string
	RPCError    *rpcError
	IsError     bool
	ErrCode     string
	Text        string
	Data        map[string]any
}

func (c *mcpClient) rawPost(ctx context.Context, payload []byte) (int, []byte, error) {
	for attempt := range 25 {
		if c.pace > 0 && !c.lastCall.IsZero() {
			if wait := c.pace - time.Since(c.lastCall); wait > 0 {
				select {
				case <-ctx.Done():
					return 0, nil, ctx.Err()
				case <-time.After(wait):
				}
			}
		}
		c.lastCall = time.Now()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+c.token)
		resp, err := c.http.Do(req)
		if err != nil {
			return 0, nil, err
		}
		raw, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rerr != nil {
			return resp.StatusCode, nil, rerr
		}
		if resp.StatusCode == http.StatusTooManyRequests && attempt < 24 {
			select {
			case <-ctx.Done():
				return resp.StatusCode, raw, ctx.Err()
			case <-time.After(120 * time.Millisecond):
				continue
			}
		}
		return resp.StatusCode, raw, nil
	}
	return 0, nil, errors.New("mcp POST exhausted 429 retries")
}

func (c *mcpClient) callRPC(ctx context.Context, method string, params any) (int, json.RawMessage, *rpcError, string, error) {
	id := c.nextID.Add(1)
	reqObj := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		reqObj["params"] = params
	}
	payload, err := json.Marshal(reqObj)
	if err != nil {
		return 0, nil, nil, "", err
	}
	status, raw, err := c.rawPost(ctx, payload)
	if err != nil {
		return 0, nil, nil, "", err
	}
	if status != http.StatusOK {
		var prob struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(raw, &prob)
		return status, raw, nil, prob.Code, nil
	}
	var env struct {
		JSONRPC string          `json:"jsonrpc"`
		Result  json.RawMessage `json:"result"`
		Error   *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return status, raw, nil, "", fmt.Errorf("decode JSON-RPC %s: %w (%s)", method, err, string(raw))
	}
	return status, env.Result, env.Error, "", nil
}

func (c *mcpClient) listTools(ctx context.Context) ([]string, error) {
	status, res, rpcErr, prob, err := c.callRPC(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK || rpcErr != nil {
		return nil, fmt.Errorf("tools/list: status=%d prob=%q rpcErr=%+v body=%s", status, prob, rpcErr, string(res))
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
	slices.Sort(names)
	return names, nil
}

func (c *mcpClient) callTool(ctx context.Context, name string, args map[string]any) (mcpCallResult, error) {
	if args == nil {
		args = map[string]any{}
	}
	status, res, rpcErr, prob, err := c.callRPC(ctx, "tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	})
	if err != nil {
		return mcpCallResult{}, err
	}
	out := mcpCallResult{HTTPStatus: status, ProblemCode: prob, RPCError: rpcErr}
	if status != http.StatusOK || rpcErr != nil {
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
		return out, fmt.Errorf("decode tools/call %s: %w (%s)", name, err, string(res))
	}
	out.IsError = parsed.IsError
	if len(parsed.Content) > 0 {
		out.Text = parsed.Content[0].Text
		var data map[string]any
		if json.Unmarshal([]byte(out.Text), &data) == nil {
			out.Data = data
			if code, ok := data["code"].(string); ok {
				out.ErrCode = code
			}
		}
	}
	return out, nil
}

// queryDNSValues sends a DNS query over UDP (falling back to TCP on TC=1) using internal/dns (D-0024).
func queryDNSValues(ctx context.Context, addr, qname string, qtype dns.Type) ([]string, dns.RCode, error) {
	n, err := dns.ParseName(qname)
	if err != nil {
		return nil, 0, err
	}
	var buf [512]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: 0x4242})
	if err := b.AddQuestion(dns.Question{Name: n, Type: qtype, Class: dns.ClassIN}); err != nil {
		return nil, 0, err
	}
	wire, err := b.Finish()
	if err != nil {
		return nil, 0, err
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rep, err := exchangeDNS(qctx, "udp", addr, wire)
	if err != nil {
		return nil, 0, err
	}
	if rep.Header.Truncated {
		rep, err = exchangeDNS(qctx, "tcp", addr, wire)
		if err != nil {
			return nil, 0, err
		}
	}
	var values []string
	var rdataBuf []byte
	for rec := range rep.Records(dns.SectionAnswer) {
		if rec.Type == qtype {
			rdataBuf = dns.AppendData(rdataBuf[:0], rec.Type, rec.Data)
			values = append(values, string(rdataBuf))
		}
	}
	sort.Strings(values)
	return values, rep.Header.RCode, nil
}

func exchangeDNS(ctx context.Context, network, addr string, wire []byte) (dns.Message, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return dns.Message{}, err
	}
	defer func() { _ = conn.Close() }()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(3 * time.Second)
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
		var lbuf [2]byte
		if _, err := io.ReadFull(conn, lbuf[:]); err != nil {
			return dns.Message{}, err
		}
		respRaw = make([]byte, int(binary.BigEndian.Uint16(lbuf[:])))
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
	var rep dns.Message
	if err := rep.Unpack(respRaw); err != nil {
		return dns.Message{}, err
	}
	return rep, nil
}

func waitDNSExact(ctx context.Context, addr, qname string, qtype dns.Type, want []string, timeout time.Duration) error {
	wantSorted := slices.Clone(want)
	sort.Strings(wantSorted)
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		vals, rc, err := queryDNSValues(ctx, addr, qname, qtype)
		switch {
		case err != nil:
			lastErr = err
		case rc != dns.RCodeNoError:
			lastErr = fmt.Errorf("rcode=%s", rc)
		case !slices.Equal(vals, wantSorted):
			lastErr = fmt.Errorf("got %v, want %v", vals, wantSorted)
		default:
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout waiting for %s %s == %v on %s: %w", qname, qtype, wantSorted, addr, lastErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func fetchMetricValue(ctx context.Context, hc *http.Client, metricsBaseURL, metric string) (float64, error) {
	if metricsBaseURL == "" {
		return 0, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsBaseURL+"/metrics", nil)
	if err != nil {
		return 0, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("GET %s/metrics: HTTP %d", metricsBaseURL, resp.StatusCode)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == metric {
			v, err := strconv.ParseFloat(fields[1], 64)
			if err != nil {
				return 0, err
			}
			return v, nil
		}
	}
	return 0, nil
}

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
	_, _ = fmt.Fprintf(out, "multitenancy [%s]: cgroup memory.peak=%.1f MiB (limit=%d MiB)\n", label, peakMiB, maxMiB)
	if maxMiB > 0 && peakBytes > maxMiB*1024*1024 {
		return fmt.Errorf("cgroup memory.peak %.1f MiB exceeds %d MiB", peakMiB, maxMiB)
	}
	return nil
}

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
		raw, err := os.ReadFile(p) //nolint:gosec // G304: explicit test log dir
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

func loadSecretFileForms(label, path string) (map[string]string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: explicit secret path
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

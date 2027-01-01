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
	"strings"
	"sync/atomic"
	"time"
)

const sessionCookieName = "__Host-udns-session"

// generateTestPKI creates an ephemeral test CA and server TLS certificate for the MCP E2E server.
func generateTestPKI(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: bind-mounted into test container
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
		Subject:               pkix.Name{CommonName: "udns-mcp-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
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
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER}), 0o644); err != nil { //nolint:gosec // G306: ephemeral test CA key mounted read-only into mock ACME container user 10001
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
		Subject:               pkix.Name{CommonName: "mcp1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"mcp1", "mcp-dis", "mcp-full", "mcp-nopriv", "mcp-acme", "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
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
	return os.WriteFile(filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o644) //nolint:gosec // G306: ephemeral test key mounted read-only for container user 10001
}

// signTestCSR signs a PKCS#10 CSR PEM with the ephemeral test CA and returns leaf+CA PEM chain.
func signTestCSR(caCertPath, caKeyPath, csrPEM string) (string, error) {
	caCertRaw, err := os.ReadFile(caCertPath) //nolint:gosec // G304: ephemeral test CA cert
	if err != nil {
		return "", err
	}
	caKeyRaw, err := os.ReadFile(caKeyPath) //nolint:gosec // G304: ephemeral test CA key
	if err != nil {
		return "", err
	}
	caBlock, _ := pem.Decode(caCertRaw)
	if caBlock == nil {
		return "", errors.New("decode test CA cert PEM failed")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return "", err
	}
	keyBlock, _ := pem.Decode(caKeyRaw)
	if keyBlock == nil {
		return "", errors.New("decode test CA key PEM failed")
	}
	caKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return "", err
	}
	csrBlock, _ := pem.Decode([]byte(csrPEM))
	if csrBlock == nil || csrBlock.Type != "CERTIFICATE REQUEST" {
		return "", errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		return "", err
	}
	if err := csr.CheckSignature(); err != nil {
		return "", fmt.Errorf("CSR signature invalid: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}
	leafTmpl := &x509.Certificate{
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
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) + string(caCertRaw), nil
}

func newHTTPClient(caPath string, timeout time.Duration) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		raw, err := os.ReadFile(caPath) //nolint:gosec // G304: test CA cert path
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

// mcpClient is an independent Streamable HTTP JSON-RPC 2.0 MCP client (does not import internal/mcp).
type mcpClient struct {
	endpoint string
	http     *http.Client
	token    string
	cookie   string
	basic    string
	pace     time.Duration
	lastCall time.Time
	nextID   atomic.Int64
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations struct {
		Title           string `json:"title"`
		ReadOnlyHint    bool   `json:"readOnlyHint"`
		DestructiveHint bool   `json:"destructiveHint"`
	} `json:"annotations"`
}

type mcpCallOutcome struct {
	HTTPStatus  int
	Header      http.Header
	ProblemCode string
	RPCError    *rpcError
	IsError     bool
	Text        string
	Data        map[string]any
}

func (c *mcpClient) rawPost(ctx context.Context, payload []byte) (int, http.Header, []byte, error) {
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	switch {
	case c.token != "":
		req.Header.Set("Authorization", "Bearer "+c.token)
	case c.basic != "":
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(c.basic)))
	case c.cookie != "":
		req.Header.Set("Cookie", sessionCookieName+"="+c.cookie)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, raw, err
}

func (c *mcpClient) callRPC(ctx context.Context, method string, params any) (int, http.Header, json.RawMessage, *rpcError, string, error) {
	id := c.nextID.Add(1)
	reqObj := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
	}
	if params != nil {
		reqObj["params"] = params
	}
	payload, err := json.Marshal(reqObj)
	if err != nil {
		return 0, nil, nil, nil, "", err
	}
	status, hdr, raw, err := c.rawPost(ctx, payload)
	if err != nil {
		return 0, nil, nil, nil, "", err
	}
	if status != http.StatusOK {
		var prob struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(raw, &prob)
		return status, hdr, raw, nil, prob.Code, nil
	}
	var env struct {
		JSONRPC string          `json:"jsonrpc"`
		Result  json.RawMessage `json:"result"`
		Error   *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return status, hdr, raw, nil, "", fmt.Errorf("decode JSON-RPC response for %s: %w (%s)", method, err, string(raw))
	}
	if env.JSONRPC != "2.0" {
		return status, hdr, raw, nil, "", fmt.Errorf("unexpected jsonrpc version %q", env.JSONRPC)
	}
	return status, hdr, env.Result, env.Error, "", nil
}

func (c *mcpClient) initialize(ctx context.Context, protoVer string) (string, error) {
	status, _, res, rpcErr, prob, err := c.callRPC(ctx, "initialize", map[string]any{
		"protocolVersion": protoVer,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "udns-independent-mcp-e2e", "version": "1.0.0"},
	})
	if err != nil {
		return "", err
	}
	if status != http.StatusOK || rpcErr != nil {
		return "", fmt.Errorf("initialize(%s): status=%d prob=%q rpcErr=%+v body=%s", protoVer, status, prob, rpcErr, string(res))
	}
	var parsed struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
		Capabilities map[string]any `json:"capabilities"`
	}
	if err := json.Unmarshal(res, &parsed); err != nil || parsed.ProtocolVersion == "" || parsed.ServerInfo.Name == "" {
		return "", fmt.Errorf("initialize(%s): unexpected result %s", protoVer, string(res))
	}
	return parsed.ProtocolVersion, nil
}

func (c *mcpClient) notifyInitialized(ctx context.Context) error {
	payload := []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	status, _, raw, err := c.rawPost(ctx, payload)
	if err != nil {
		return err
	}
	if status != http.StatusAccepted {
		return fmt.Errorf("notifications/initialized: got HTTP %d (%s), want 202", status, string(raw))
	}
	return nil
}

func (c *mcpClient) ping(ctx context.Context) error {
	status, _, res, rpcErr, prob, err := c.callRPC(ctx, "ping", map[string]any{})
	if err != nil {
		return err
	}
	if status != http.StatusOK || rpcErr != nil {
		return fmt.Errorf("ping: status=%d prob=%q rpcErr=%+v body=%s", status, prob, rpcErr, string(res))
	}
	return nil
}

func (c *mcpClient) listTools(ctx context.Context) ([]mcpTool, string, error) {
	status, _, res, rpcErr, prob, err := c.callRPC(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, "", err
	}
	if status != http.StatusOK || rpcErr != nil {
		return nil, "", fmt.Errorf("tools/list: status=%d prob=%q rpcErr=%+v body=%s", status, prob, rpcErr, string(res))
	}
	var parsed struct {
		Tools []mcpTool `json:"tools"`
	}
	if err := json.Unmarshal(res, &parsed); err != nil {
		return nil, "", fmt.Errorf("decode tools/list: %w (%s)", err, string(res))
	}
	return parsed.Tools, string(res), nil
}

func (c *mcpClient) callTool(ctx context.Context, name string, args map[string]any) (mcpCallOutcome, error) {
	if args == nil {
		args = map[string]any{}
	}
	status, hdr, res, rpcErr, prob, err := c.callRPC(ctx, "tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	})
	if err != nil {
		return mcpCallOutcome{}, err
	}
	out := mcpCallOutcome{
		HTTPStatus:  status,
		Header:      hdr,
		ProblemCode: prob,
		RPCError:    rpcErr,
	}
	if status != http.StatusOK || rpcErr != nil {
		out.Text = string(res)
		return out, nil
	}
	var parsed struct {
		Content []struct {
			Type string `json:"type"`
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
		}
	}
	return out, nil
}

// restClient provisions test accounts, zones, permissions, tokens, and inspects history via /api/v1.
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
			"current_password": initPass,
			"new_password":     permPass,
		})
		if err != nil || code != http.StatusOK {
			return "", fmt.Errorf("change password %s: status=%d err=%w body=%s", user, code, err, raw)
		}
	}
	return cookie, nil
}

type tokenCreateOpts struct {
	Name                     string
	Role                     string
	Zones                    []string
	ACMEOnly                 bool
	ACMEName                 any
	RecordGroups             []string
	Capabilities             []string
	ManageKeys               bool
	ExportPrivateKeys        bool
	DownloadZoneCertificates bool
	Certificates             []string
}

func (c *restClient) createTokenOpts(ctx context.Context, cookie string, opts tokenCreateOpts) (id, secret, version string, err error) {
	payload := map[string]any{
		"name":                       opts.Name,
		"role":                       opts.Role,
		"zones":                      opts.Zones,
		"acme_only":                  opts.ACMEOnly,
		"acme_name":                  opts.ACMEName,
		"manage_keys":                opts.ManageKeys,
		"export_private_keys":        opts.ExportPrivateKeys,
		"download_zone_certificates": opts.DownloadZoneCertificates,
		"expires_at":                 nil,
	}
	if len(opts.RecordGroups) > 0 {
		payload["record_groups"] = opts.RecordGroups
	}
	if len(opts.Capabilities) > 0 {
		payload["capabilities"] = opts.Capabilities
	}
	if len(opts.Certificates) > 0 {
		payload["certificates"] = opts.Certificates
	}
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/tokens", cookie, "", "", "", payload)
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

func (c *restClient) createToken(ctx context.Context, cookie, name, role string, zones []string, acmeOnly bool, acmeName any, recordGroups ...string) (id, secret, version string, err error) {
	return c.createTokenOpts(ctx, cookie, tokenCreateOpts{
		Name:         name,
		Role:         role,
		Zones:        zones,
		ACMEOnly:     acmeOnly,
		ACMEName:     acmeName,
		RecordGroups: recordGroups,
	})
}

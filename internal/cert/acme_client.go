package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultACMEDirectory is the default public ACME v2 directory URL (D-0053, specs/016).
const DefaultACMEDirectory = "https://acme-v02.api.letsencrypt.org/directory"

const (
	acmeErrorBadNonce    = "urn:ietf:params:acme:error:badNonce"
	maxACMEResponseBytes = 1 << 20 // 1 MiB
	maxNonceRetries      = 3
	maxPollAttempts      = 60
	defaultPollInterval  = 2 * time.Second
	maxPollWait          = 10 * time.Second
	acmeUserAgent        = "udns-server-acme"
)

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	KeyChange  string `json:"keyChange,omitempty"`
}

type acmeProblem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (p *acmeProblem) Error() string {
	if p.Detail != "" && p.Type != "" {
		return fmt.Sprintf("acme error %s (%d): %s", p.Type, p.Status, p.Detail)
	}
	if p.Type != "" {
		return fmt.Sprintf("acme error %s (%d)", p.Type, p.Status)
	}
	return fmt.Sprintf("acme error (HTTP %d)", p.Status)
}

type acmeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type acmeOrder struct {
	Status         string           `json:"status"`
	Identifiers    []acmeIdentifier `json:"identifiers"`
	Authorizations []string         `json:"authorizations"`
	Finalize       string           `json:"finalize"`
	Certificate    string           `json:"certificate"`
	Error          *acmeProblem     `json:"error,omitempty"`
}

type acmeChallenge struct {
	Type   string       `json:"type"`
	URL    string       `json:"url"`
	Token  string       `json:"token"`
	Status string       `json:"status"`
	Error  *acmeProblem `json:"error,omitempty"`
}

type acmeAuthorization struct {
	Status     string          `json:"status"`
	Identifier acmeIdentifier  `json:"identifier"`
	Challenges []acmeChallenge `json:"challenges"`
}

// ecJWK represents an ECDSA P-256 public key as a JWK with fields in
// lexicographic order for canonical RFC 7638 thumbprint serialization.
type ecJWK struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func makeECJWK(pub *ecdsa.PublicKey) (ecJWK, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return ecJWK{}, errors.New("cert: JWK requires an ECDSA P-256 public key")
	}
	raw, err := pub.Bytes()
	if err != nil || len(raw) != 65 || raw[0] != 0x04 {
		return ecJWK{}, errors.New("cert: invalid ECDSA P-256 public key encoding")
	}
	return ecJWK{
		Crv: "P-256",
		Kty: "EC",
		X:   base64.RawURLEncoding.EncodeToString(raw[1:33]),
		Y:   base64.RawURLEncoding.EncodeToString(raw[33:65]),
	}, nil
}

// jwkThumbprint computes the RFC 7638 SHA-256 JWK thumbprint (base64url without padding).
func jwkThumbprint(pub *ecdsa.PublicKey) (string, error) {
	jwk, err := makeECJWK(pub)
	if err != nil {
		return "", err
	}
	canonical, err := json.Marshal(jwk)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

type jwsProtectedHeader struct {
	Alg   string `json:"alg"`
	JWK   *ecJWK `json:"jwk,omitempty"`
	KID   string `json:"kid,omitempty"`
	Nonce string `json:"nonce,omitempty"`
	URL   string `json:"url"`
}

type jwsBody struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// signJWS constructs a flattened JWS (RFC 7515 / RFC 8555 §6.2) signed with ES256.
// A nil payload produces a POST-as-GET request with an empty payload string (RFC 8555 §6.3).
func signJWS(key *ecdsa.PrivateKey, kid, nonce, reqURL string, payload []byte) ([]byte, error) {
	if key == nil || key.Curve != elliptic.P256() {
		return nil, errors.New("cert: JWS signing requires an ECDSA P-256 key")
	}
	hdr := jwsProtectedHeader{
		Alg:   "ES256",
		Nonce: nonce,
		URL:   reqURL,
	}
	if kid != "" {
		hdr.KID = kid
	} else {
		jwk, err := makeECJWK(&key.PublicKey)
		if err != nil {
			return nil, err
		}
		hdr.JWK = &jwk
	}
	hdrJSON, err := json.Marshal(hdr)
	if err != nil {
		return nil, err
	}
	protectedB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	payloadB64 := ""
	if payload != nil {
		payloadB64 = base64.RawURLEncoding.EncodeToString(payload)
	}

	signingInput := protectedB64 + "." + payloadB64
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, fmt.Errorf("cert: sign JWS: %w", err)
	}
	sig := formatES256Signature(r, s)

	body := jwsBody{
		Protected: protectedB64,
		Payload:   payloadB64,
		Signature: base64.RawURLEncoding.EncodeToString(sig[:]),
	}
	return json.Marshal(body)
}

// formatES256Signature encodes an ECDSA P-256 (r, s) signature as fixed-width
// 64-byte big-endian r || s with leading zero-padding (RFC 7515 / RFC 7518 §3.4).
func formatES256Signature(r, s *big.Int) [64]byte {
	var sig [64]byte
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

type acmeOriginKey struct {
	scheme string
	host   string
	port   string
}

func acmeOriginOfURL(u *url.URL) acmeOriginKey {
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" && scheme == "https" {
		port = "443"
	}
	return acmeOriginKey{
		scheme: scheme,
		host:   strings.ToLower(u.Hostname()),
		port:   port,
	}
}

type acmeClient struct {
	directoryURL string
	origin       *acmeOriginKey
	httpClient   *http.Client
	pollInterval time.Duration

	nonceMu sync.Mutex
	nonce   string
}

func defaultACMETransport() *http.Transport {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		cfg := tr.TLSClientConfig.Clone()
		if cfg.MinVersion < tls.VersionTLS12 {
			cfg.MinVersion = tls.VersionTLS12
		}
		tr.TLSClientConfig = cfg
	}
	return tr
}

func newACMEClient(directoryURL string, httpClient *http.Client, pollInterval time.Duration) *acmeClient {
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	var origin *acmeOriginKey
	if u, err := url.Parse(directoryURL); err == nil && u.Scheme != "" && u.Hostname() != "" {
		o := acmeOriginOfURL(u)
		origin = &o
	}
	c := &acmeClient{
		directoryURL: directoryURL,
		origin:       origin,
		pollInterval: pollInterval,
	}
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout:       30 * time.Second,
			Transport:     defaultACMETransport(),
			CheckRedirect: c.checkRedirect,
		}
	} else {
		clientCopy := *httpClient
		if clientCopy.CheckRedirect == nil {
			clientCopy.CheckRedirect = c.checkRedirect
		}
		if clientCopy.Transport == nil {
			clientCopy.Transport = defaultACMETransport()
		} else if tr, ok := clientCopy.Transport.(*http.Transport); ok && tr != nil {
			trCopy := tr.Clone()
			if trCopy.TLSClientConfig == nil {
				trCopy.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			} else {
				cfg := trCopy.TLSClientConfig.Clone()
				if cfg.MinVersion < tls.VersionTLS12 {
					cfg.MinVersion = tls.VersionTLS12
				}
				trCopy.TLSClientConfig = cfg
			}
			clientCopy.Transport = trCopy
		}
		httpClient = &clientCopy
	}
	c.httpClient = httpClient
	return c
}

func (c *acmeClient) checkRedirect(req *http.Request, via []*http.Request) error {
	if err := checkACMERedirect(req, via); err != nil {
		return err
	}
	if err := c.validateURL(req.URL.String(), true); err != nil {
		return fmt.Errorf("cert: refused redirect: %w", err)
	}
	return nil
}

func checkACMERedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("cert: stopped after 10 redirects")
	}
	if req == nil || req.URL == nil {
		return errors.New("cert: invalid redirect URL")
	}
	var expected *acmeOriginKey
	if len(via) > 0 && via[0] != nil && via[0].URL != nil {
		o := acmeOriginOfURL(via[0].URL)
		expected = &o
	}
	if err := validateACMEURLWithOrigin(req.URL.String(), true, expected); err != nil {
		return fmt.Errorf("cert: refused redirect: %w", err)
	}
	return nil
}

func (c *acmeClient) popNonce() string {
	c.nonceMu.Lock()
	defer c.nonceMu.Unlock()
	n := c.nonce
	c.nonce = ""
	return n
}

func (c *acmeClient) saveNonce(n string) {
	n = strings.TrimSpace(n)
	if n == "" {
		return
	}
	c.nonceMu.Lock()
	c.nonce = n
	c.nonceMu.Unlock()
}

func (c *acmeClient) clearNonce() {
	c.nonceMu.Lock()
	c.nonce = ""
	c.nonceMu.Unlock()
}

func validateACMEURL(raw string, allowQuery bool) error {
	return validateACMEURLWithOrigin(raw, allowQuery, nil)
}

func (c *acmeClient) validateURL(raw string, allowQuery bool) error {
	return validateACMEURLWithOrigin(raw, allowQuery, c.origin)
}

func validateACMEURLWithOrigin(raw string, allowQuery bool, expected *acmeOriginKey) error {
	if raw == "" {
		return errors.New("URL is empty")
	}
	if strings.Contains(raw, "#") {
		return errors.New("ACME URL must not include a fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid URL")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return errors.New("ACME URL must use https")
	}
	if u.Hostname() == "" {
		return errors.New("ACME URL must include a host")
	}
	if u.User != nil {
		return errors.New("ACME URL must not include user credentials")
	}
	if u.Fragment != "" {
		return errors.New("ACME URL must not include a fragment")
	}
	if !allowQuery && (u.RawQuery != "" || u.ForceQuery) {
		return errors.New("ACME directory URL must not include a query string")
	}
	if expected != nil && acmeOriginOfURL(u) != *expected {
		return errors.New("ACME URL origin does not match directory")
	}
	return nil
}

func (c *acmeClient) fetchDirectory(ctx context.Context) (acmeDirectory, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.directoryURL, nil)
	if err != nil {
		return acmeDirectory{}, fmt.Errorf("cert: build directory request: %w", err)
	}
	req.Header.Set("User-Agent", acmeUserAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return acmeDirectory{}, fmt.Errorf("cert: fetch ACME directory: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := readLimitedBody(resp.Body)
	if err != nil {
		return acmeDirectory{}, fmt.Errorf("cert: read ACME directory: %w", err)
	}
	c.saveNonce(resp.Header.Get("Replay-Nonce"))

	if resp.StatusCode != http.StatusOK {
		return acmeDirectory{}, parseACMEProblem(resp.StatusCode, body)
	}
	var dir acmeDirectory
	if err := json.Unmarshal(body, &dir); err != nil {
		return acmeDirectory{}, fmt.Errorf("cert: decode ACME directory: %w", err)
	}
	for name, endpoint := range map[string]string{
		"newNonce":   dir.NewNonce,
		"newAccount": dir.NewAccount,
		"newOrder":   dir.NewOrder,
	} {
		if err := c.validateURL(endpoint, true); err != nil {
			return acmeDirectory{}, fmt.Errorf("cert: invalid directory %s endpoint: %w", name, err)
		}
	}
	if dir.KeyChange != "" {
		if err := c.validateURL(dir.KeyChange, true); err != nil {
			return acmeDirectory{}, fmt.Errorf("cert: invalid directory keyChange endpoint: %w", err)
		}
	}
	return dir, nil
}

func (c *acmeClient) fetchNonce(ctx context.Context, newNonceURL string) (string, error) {
	if err := c.validateURL(newNonceURL, true); err != nil {
		return "", fmt.Errorf("cert: invalid ACME newNonce URL: %w", err)
	}
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		req, err := http.NewRequestWithContext(ctx, method, newNonceURL, nil)
		if err != nil {
			return "", fmt.Errorf("cert: build newNonce request: %w", err)
		}
		req.Header.Set("User-Agent", acmeUserAgent)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("cert: fetch ACME nonce: %w", err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if method == http.MethodHead && resp.StatusCode == http.StatusMethodNotAllowed {
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", fmt.Errorf("cert: newNonce returned HTTP %d", resp.StatusCode)
		}
		nonce := strings.TrimSpace(resp.Header.Get("Replay-Nonce"))
		if nonce == "" {
			return "", errors.New("cert: ACME server omitted Replay-Nonce header")
		}
		return nonce, nil
	}
	return "", errors.New("cert: unable to obtain Replay-Nonce")
}

type acmeResponse struct {
	statusCode int
	header     http.Header
	body       []byte
}

// postSigned sends an authenticated ACME request using JWS ES256 and automatically
// retries on urn:ietf:params:acme:error:badNonce (RFC 8555 §6.5).
func (c *acmeClient) postSigned(ctx context.Context, newNonceURL, targetURL string, key *ecdsa.PrivateKey, kid string, payload []byte, accept string) (acmeResponse, error) {
	if err := c.validateURL(targetURL, true); err != nil {
		return acmeResponse{}, fmt.Errorf("cert: invalid ACME target URL: %w", err)
	}
	if accept == "" {
		accept = "application/json"
	}

	var lastErr error
	for attempt := 0; attempt <= maxNonceRetries; attempt++ {
		nonce := c.popNonce()
		if nonce == "" {
			var err error
			nonce, err = c.fetchNonce(ctx, newNonceURL)
			if err != nil {
				return acmeResponse{}, err
			}
		}

		jwsPayload, err := signJWS(key, kid, nonce, targetURL, payload)
		if err != nil {
			return acmeResponse{}, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(jwsPayload))
		if err != nil {
			return acmeResponse{}, fmt.Errorf("cert: build ACME request: %w", err)
		}
		req.Header.Set("Content-Type", "application/jose+json")
		req.Header.Set("Accept", accept)
		req.Header.Set("User-Agent", acmeUserAgent)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return acmeResponse{}, fmt.Errorf("cert: ACME POST failed: %w", err)
		}
		body, readErr := readLimitedBody(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return acmeResponse{}, fmt.Errorf("cert: read ACME response: %w", readErr)
		}

		// Always record Replay-Nonce even on error responses (RFC 8555 §6.5).
		c.saveNonce(resp.Header.Get("Replay-Nonce"))

		if resp.StatusCode == http.StatusBadRequest {
			prob := parseACMEProblem(resp.StatusCode, body)
			if prob.Type == acmeErrorBadNonce {
				lastErr = prob
				if attempt < maxNonceRetries {
					continue
				}
				c.clearNonce()
				return acmeResponse{}, lastErr
			}
			return acmeResponse{}, prob
		}

		return acmeResponse{
			statusCode: resp.StatusCode,
			header:     resp.Header,
			body:       body,
		}, nil
	}
	return acmeResponse{}, lastErr
}

func (c *acmeClient) registerAccount(ctx context.Context, dir acmeDirectory, key *ecdsa.PrivateKey, email string) (string, error) {
	reqBody := struct {
		TermsOfServiceAgreed bool     `json:"termsOfServiceAgreed"`
		Contact              []string `json:"contact,omitempty"`
	}{
		TermsOfServiceAgreed: true,
	}
	if email != "" {
		reqBody.Contact = []string{"mailto:" + email}
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}
	resp, err := c.postSigned(ctx, dir.NewNonce, dir.NewAccount, key, "", payload, "application/json")
	if err != nil {
		return "", fmt.Errorf("cert: register ACME account: %w", err)
	}
	if resp.statusCode != http.StatusOK && resp.statusCode != http.StatusCreated {
		return "", parseACMEProblem(resp.statusCode, resp.body)
	}
	loc := strings.TrimSpace(resp.header.Get("Location"))
	if err := c.validateURL(loc, true); err != nil {
		return "", fmt.Errorf("cert: invalid ACME account Location: %w", err)
	}
	return loc, nil
}

func (c *acmeClient) createOrder(ctx context.Context, dir acmeDirectory, key *ecdsa.PrivateKey, kid, domain string) (string, acmeOrder, error) {
	reqBody := struct {
		Identifiers []acmeIdentifier `json:"identifiers"`
	}{
		Identifiers: []acmeIdentifier{{Type: "dns", Value: domain}},
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return "", acmeOrder{}, err
	}
	resp, err := c.postSigned(ctx, dir.NewNonce, dir.NewOrder, key, kid, payload, "application/json")
	if err != nil {
		return "", acmeOrder{}, fmt.Errorf("cert: create ACME order: %w", err)
	}
	if resp.statusCode != http.StatusCreated && resp.statusCode != http.StatusOK {
		return "", acmeOrder{}, parseACMEProblem(resp.statusCode, resp.body)
	}
	loc := strings.TrimSpace(resp.header.Get("Location"))
	if err := c.validateURL(loc, true); err != nil {
		return "", acmeOrder{}, fmt.Errorf("cert: invalid ACME order Location: %w", err)
	}
	var order acmeOrder
	if err := json.Unmarshal(resp.body, &order); err != nil {
		return "", acmeOrder{}, fmt.Errorf("cert: decode ACME order: %w", err)
	}
	return loc, order, nil
}

func (c *acmeClient) getAuthorization(ctx context.Context, dir acmeDirectory, key *ecdsa.PrivateKey, kid, authzURL string) (acmeAuthorization, time.Duration, error) {
	resp, err := c.postSigned(ctx, dir.NewNonce, authzURL, key, kid, nil, "application/json")
	if err != nil {
		return acmeAuthorization{}, 0, fmt.Errorf("cert: fetch authorization: %w", err)
	}
	if resp.statusCode != http.StatusOK {
		return acmeAuthorization{}, 0, parseACMEProblem(resp.statusCode, resp.body)
	}
	var authz acmeAuthorization
	if err := json.Unmarshal(resp.body, &authz); err != nil {
		return acmeAuthorization{}, 0, fmt.Errorf("cert: decode authorization: %w", err)
	}
	return authz, parseRetryAfter(resp.header.Get("Retry-After"), c.pollInterval), nil
}

func (c *acmeClient) respondChallenge(ctx context.Context, dir acmeDirectory, key *ecdsa.PrivateKey, kid, chalURL string) error {
	// RFC 8555 §7.5.1: responding to a challenge sends an empty JSON object "{}".
	resp, err := c.postSigned(ctx, dir.NewNonce, chalURL, key, kid, []byte("{}"), "application/json")
	if err != nil {
		return fmt.Errorf("cert: respond to challenge: %w", err)
	}
	if resp.statusCode != http.StatusOK && resp.statusCode != http.StatusAccepted {
		return parseACMEProblem(resp.statusCode, resp.body)
	}
	return nil
}

func (c *acmeClient) pollAuthorization(ctx context.Context, dir acmeDirectory, key *ecdsa.PrivateKey, kid, authzURL string) (acmeAuthorization, error) {
	for attempt := 0; attempt < maxPollAttempts; attempt++ {
		authz, wait, err := c.getAuthorization(ctx, dir, key, kid, authzURL)
		if err != nil {
			return acmeAuthorization{}, err
		}
		switch authz.Status {
		case "valid":
			return authz, nil
		case "invalid", "deactivated", "expired", "revoked":
			for _, ch := range authz.Challenges {
				if ch.Error != nil {
					return authz, fmt.Errorf("cert: authorization %s: %w", authz.Status, ch.Error)
				}
			}
			return authz, fmt.Errorf("cert: authorization ended with status %q", authz.Status)
		case "pending", "processing":
			if err := sleepContext(ctx, wait); err != nil {
				return acmeAuthorization{}, err
			}
		default:
			return authz, fmt.Errorf("cert: unexpected authorization status %q", authz.Status)
		}
	}
	return acmeAuthorization{}, errors.New("cert: timed out waiting for ACME authorization")
}

func (c *acmeClient) finalizeOrder(ctx context.Context, dir acmeDirectory, key *ecdsa.PrivateKey, kid, finalizeURL string, csrDER []byte) (acmeOrder, error) {
	reqBody := struct {
		CSR string `json:"csr"`
	}{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return acmeOrder{}, err
	}
	resp, err := c.postSigned(ctx, dir.NewNonce, finalizeURL, key, kid, payload, "application/json")
	if err != nil {
		return acmeOrder{}, fmt.Errorf("cert: finalize ACME order: %w", err)
	}
	if resp.statusCode != http.StatusOK && resp.statusCode != http.StatusCreated {
		return acmeOrder{}, parseACMEProblem(resp.statusCode, resp.body)
	}
	var order acmeOrder
	if err := json.Unmarshal(resp.body, &order); err != nil {
		return acmeOrder{}, fmt.Errorf("cert: decode finalized order: %w", err)
	}
	return order, nil
}

func (c *acmeClient) getOrder(ctx context.Context, dir acmeDirectory, key *ecdsa.PrivateKey, kid, orderURL string) (acmeOrder, time.Duration, error) {
	resp, err := c.postSigned(ctx, dir.NewNonce, orderURL, key, kid, nil, "application/json")
	if err != nil {
		return acmeOrder{}, 0, fmt.Errorf("cert: fetch ACME order: %w", err)
	}
	if resp.statusCode != http.StatusOK {
		return acmeOrder{}, 0, parseACMEProblem(resp.statusCode, resp.body)
	}
	var order acmeOrder
	if err := json.Unmarshal(resp.body, &order); err != nil {
		return acmeOrder{}, 0, fmt.Errorf("cert: decode ACME order: %w", err)
	}
	return order, parseRetryAfter(resp.header.Get("Retry-After"), c.pollInterval), nil
}

func (c *acmeClient) pollOrder(ctx context.Context, dir acmeDirectory, key *ecdsa.PrivateKey, kid, orderURL string, wantStatuses ...string) (acmeOrder, error) {
	want := make(map[string]bool, len(wantStatuses))
	for _, s := range wantStatuses {
		want[s] = true
	}
	for attempt := 0; attempt < maxPollAttempts; attempt++ {
		order, wait, err := c.getOrder(ctx, dir, key, kid, orderURL)
		if err != nil {
			return acmeOrder{}, err
		}
		if want[order.Status] {
			return order, nil
		}
		switch order.Status {
		case "invalid":
			if order.Error != nil {
				return order, fmt.Errorf("cert: order invalid: %w", order.Error)
			}
			return order, errors.New("cert: ACME order became invalid")
		case "pending", "processing", "ready":
			if err := sleepContext(ctx, wait); err != nil {
				return acmeOrder{}, err
			}
		default:
			return order, fmt.Errorf("cert: unexpected ACME order status %q", order.Status)
		}
	}
	return acmeOrder{}, errors.New("cert: timed out waiting for ACME order")
}

func (c *acmeClient) downloadCertificate(ctx context.Context, dir acmeDirectory, key *ecdsa.PrivateKey, kid, certURL string) ([]byte, error) {
	resp, err := c.postSigned(ctx, dir.NewNonce, certURL, key, kid, nil, "application/pem-certificate-chain")
	if err != nil {
		return nil, fmt.Errorf("cert: download certificate: %w", err)
	}
	if resp.statusCode != http.StatusOK {
		return nil, parseACMEProblem(resp.statusCode, resp.body)
	}
	return resp.body, nil
}

// changeAccountKey performs an RFC 8555 §7.3.5 account key rollover using nested JWS:
// the inner JWS is signed by newKey with its JWK, url=dir.KeyChange, and NO nonce;
// the outer JWS is signed by oldKey with kid=accountURL, a fresh nonce, and url=dir.KeyChange.
func (c *acmeClient) changeAccountKey(ctx context.Context, dir acmeDirectory, oldKey, newKey *ecdsa.PrivateKey, accountURL string) error {
	if dir.KeyChange == "" {
		return errors.New("cert: ACME directory does not advertise a keyChange endpoint")
	}
	if err := c.validateURL(dir.KeyChange, true); err != nil {
		return fmt.Errorf("cert: invalid ACME keyChange URL: %w", err)
	}
	if oldKey == nil || newKey == nil || accountURL == "" {
		return errors.New("cert: keyChange requires registered account and both keys")
	}
	oldJWK, err := makeECJWK(&oldKey.PublicKey)
	if err != nil {
		return err
	}
	innerObj := struct {
		Account string `json:"account"`
		OldKey  ecJWK  `json:"oldKey"`
	}{
		Account: accountURL,
		OldKey:  oldJWK,
	}
	innerPayload, err := json.Marshal(innerObj)
	if err != nil {
		return fmt.Errorf("cert: marshal keyChange payload: %w", err)
	}
	// RFC 8555 §7.3.5: inner JWS carries jwk (newKey), url=keyChange, and MUST NOT carry nonce.
	innerJWS, err := signJWS(newKey, "", "", dir.KeyChange, innerPayload)
	if err != nil {
		return fmt.Errorf("cert: sign inner keyChange JWS: %w", err)
	}
	resp, err := c.postSigned(ctx, dir.NewNonce, dir.KeyChange, oldKey, accountURL, innerJWS, "application/json")
	if err != nil {
		return fmt.Errorf("cert: ACME keyChange failed: %w", err)
	}
	if resp.statusCode != http.StatusOK {
		return parseACMEProblem(resp.statusCode, resp.body)
	}
	return nil
}

func readLimitedBody(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxACMEResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxACMEResponseBytes {
		return nil, errors.New("ACME response exceeds 1 MB")
	}
	return data, nil
}

func parseACMEProblem(statusCode int, body []byte) *acmeProblem {
	var p acmeProblem
	if err := json.Unmarshal(body, &p); err == nil && (p.Type != "" || p.Detail != "") {
		if p.Status == 0 {
			p.Status = statusCode
		}
		return &p
	}
	return &acmeProblem{Status: statusCode, Detail: http.StatusText(statusCode)}
}

func parseRetryAfter(val string, fallback time.Duration) time.Duration {
	val = strings.TrimSpace(val)
	if val == "" {
		return fallback
	}
	if secs, err := strconv.ParseInt(val, 10, 64); err == nil {
		if secs <= 0 {
			return fallback
		}
		if secs >= int64(maxPollWait/time.Second) {
			return maxPollWait
		}
		return time.Duration(secs) * time.Second
	} else if errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(val, "-") {
		return maxPollWait
	}
	if t, err := http.ParseTime(val); err == nil {
		d := time.Until(t)
		if d <= 0 {
			return fallback
		}
		if d > maxPollWait {
			return maxPollWait
		}
		return d
	}
	return fallback
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

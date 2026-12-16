package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api/contract"
)

const (
	apiPrefix     = "/api/v1"
	sessionCookie = "__Host-udns-session"
)

// newHTTPClient returns an HTTP client that accepts the ephemeral test certificates and never
// follows redirects automatically.
func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			MaxIdleConns:        128,
			MaxIdleConnsPerHost: 128,
			IdleConnTimeout:     30 * time.Second,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: ephemeral test certificate
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// pacer keeps each credential safely below the 20 req/s API rate limit of specs/009.
type pacer struct {
	interval time.Duration
	mu       sync.Mutex
	last     map[string]time.Time
}

func newPacer(interval time.Duration) *pacer {
	return &pacer{interval: interval, last: map[string]time.Time{}}
}

func (p *pacer) wait(ctx context.Context, key string) error {
	if p == nil || p.interval <= 0 {
		return nil
	}
	p.mu.Lock()
	now := time.Now()
	prev := p.last[key]
	next := now
	if !prev.IsZero() && prev.Add(p.interval).After(now) {
		next = prev.Add(p.interval)
	}
	p.last[key] = next
	p.mu.Unlock()

	if d := time.Until(next); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// callSpec describes one HTTP request to the API.
type callSpec struct {
	method       string
	path         string // relative to /api/v1, e.g. "/zones/example.com"
	rawPath      string // if non-empty, full path (e.g. "/api/v1/zones/0%2F25...")
	body         any
	ifMatch      string
	headers      http.Header
	noOrigin     bool   // omit X-UDNS-Request: web
	clientIP     string // sent in X-Forwarded-For through trusted proxy
	cookie       string // override actor cookie
	token        string // override actor token
	overrideCred bool   // do not inherit actor cookie/token
}

// callResult is the captured HTTP response.
type callResult struct {
	status      int
	header      http.Header
	body        []byte
	requestBody []byte
	query       url.Values
	problem     problemBody
	etag        string
	cookie      string
}

type problemBody struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

// doRequest executes a single HTTP request and parses common metadata.
func doRequest(ctx context.Context, client *http.Client, baseURL string, spec callSpec) (callResult, error) {
	var bodyBytes []byte
	if spec.body != nil {
		var err error
		bodyBytes, err = json.Marshal(spec.body)
		if err != nil {
			return callResult{}, fmt.Errorf("marshal body: %w", err)
		}
	}

	h := http.Header{}
	for k, vals := range spec.headers {
		for _, v := range vals {
			h.Add(k, v)
		}
	}
	if len(bodyBytes) > 0 && h.Get("Content-Type") == "" {
		h.Set("Content-Type", "application/json")
	}
	if spec.ifMatch != "" && h.Get("If-Match") == "" {
		h.Set("If-Match", fmt.Sprintf("%q", spec.ifMatch))
	}
	if spec.token != "" {
		h.Set("Authorization", "Bearer "+spec.token)
	} else if spec.cookie != "" {
		h.Set("Cookie", sessionCookie+"="+spec.cookie)
	}
	if !spec.noOrigin && spec.method != http.MethodGet && spec.token == "" && h.Get("X-UDNS-Request") == "" {
		h.Set("X-UDNS-Request", "web")
	}
	if spec.clientIP != "" {
		h.Set("X-Forwarded-For", spec.clientIP)
	}

	fullPath := spec.rawPath
	if fullPath == "" {
		fullPath = apiPrefix + spec.path
	}
	var q url.Values
	if _, rawQ, ok := strings.Cut(fullPath, "?"); ok {
		q, _ = url.ParseQuery(rawQ)
	}

	resp, err := rawRequest(ctx, client, spec.method, baseURL, fullPath, h, bodyBytes)
	if err != nil {
		return callResult{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return callResult{}, fmt.Errorf("read response body: %w", err)
	}

	res := callResult{
		status:      resp.StatusCode,
		header:      resp.Header.Clone(),
		body:        respBody,
		requestBody: bodyBytes,
		query:       q,
		etag:        strings.Trim(resp.Header.Get("ETag"), `"`),
	}
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			res.cookie = c.Value
		}
	}
	if res.status >= http.StatusBadRequest && len(respBody) > 0 {
		_ = json.Unmarshal(respBody, &res.problem)
	}
	return res, nil
}

// toExchange converts a callResult into a contract.Exchange for OpenAPI validation.
func (r callResult) toExchange(secrets ...string) contract.Exchange {
	return contract.Exchange{
		Query:       r.query,
		RequestBody: r.requestBody,
		Secrets:     secrets,
		Status:      r.status,
		Header:      r.header,
		Body:        r.body,
	}
}

func decodeMap(body []byte) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	return m, nil
}

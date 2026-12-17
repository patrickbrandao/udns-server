package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// reverseProxy builds a real HTTP reverse proxy that forwards requests to upstream, appends the
// real client IP to X-Forwarded-For, sets/appends X-Forwarded-Proto, and preserves unusual paths
// (dot segments, %2F, %61, double slashes) without normalizing them away.
func reverseProxy(upstream *url.URL, proto string) http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.Host = pr.In.Host

			rawPath, rawQuery, _ := strings.Cut(pr.In.RequestURI, "?")
			if rawPath != "" {
				if strings.HasPrefix(rawPath, "//") {
					// Avoid url.URL.RequestURI treating Opaque "//..." as scheme-relative.
					pr.Out.URL.Path = rawPath
					pr.Out.URL.RawPath = rawPath
				} else {
					pr.Out.URL.Opaque = rawPath
				}
				pr.Out.URL.RawQuery = rawQuery
			}

			// Preserve any client-supplied X-Forwarded-Proto values and append what this listener used
			// so forged "https" on the plain HTTP listener becomes mixed ("https", "http").
			inProtos := pr.In.Header.Values("X-Forwarded-Proto")
			pr.Out.Header.Del("X-Forwarded-Proto")
			for _, p := range inProtos {
				pr.Out.Header.Add("X-Forwarded-Proto", p)
			}
			pr.Out.Header.Add("X-Forwarded-Proto", proto)

			// Preserve client-supplied X-Forwarded-For lines and append the true remote IP to the right.
			inXFF := pr.In.Header.Values("X-Forwarded-For")
			pr.Out.Header.Del("X-Forwarded-For")
			for _, x := range inXFF {
				pr.Out.Header.Add("X-Forwarded-For", x)
			}
			if host, _, err := net.SplitHostPort(pr.In.RemoteAddr); err == nil && host != "" {
				pr.Out.Header.Add("X-Forwarded-For", host)
			}
		},
		Transport: &http.Transport{
			MaxIdleConns:        128,
			MaxIdleConnsPerHost: 128,
			IdleConnTimeout:     30 * time.Second,
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	return rp
}

// runSecurityProxy starts HTTPS and plain HTTP reverse proxy listeners pointing to upstreamRaw.
func runSecurityProxy(ctx context.Context, httpsAddr, httpAddr, upstreamRaw string, out io.Writer) error {
	upstream, err := url.Parse(upstreamRaw)
	if err != nil {
		return fmt.Errorf("parse upstream %q: %w", upstreamRaw, err)
	}
	certPEM, keyPEM, err := generateCertificate("sec-proxy", "proxy")
	if err != nil {
		return fmt.Errorf("generate proxy cert: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("load proxy cert: %w", err)
	}

	var lc net.ListenConfig
	tlsLn, err := lc.Listen(ctx, "tcp", httpsAddr)
	if err != nil {
		return fmt.Errorf("listen https %s: %w", httpsAddr, err)
	}
	plainLn, err := lc.Listen(ctx, "tcp", httpAddr)
	if err != nil {
		_ = tlsLn.Close()
		return fmt.Errorf("listen http %s: %w", httpAddr, err)
	}

	httpsSrv := &http.Server{
		Handler:           reverseProxy(upstream, "https"),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
	}
	httpSrv := &http.Server{
		Handler:           reverseProxy(upstream, "http"),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		if err := httpsSrv.Serve(tls.NewListener(tlsLn, httpsSrv.TLSConfig)); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	go func() {
		if err := httpSrv.Serve(plainLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	_, _ = fmt.Fprintf(out, "mvp [proxy]: listening https=%s http=%s upstream=%s\n", tlsLn.Addr(), plainLn.Addr(), upstream)
	select {
	case <-ctx.Done():
	case err := <-errCh:
		return err
	}

	shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = httpsSrv.Shutdown(shutCtx)
	_ = httpSrv.Shutdown(shutCtx)
	return nil
}

// runHoldConns opens holdCount keep-alive HTTP/1.1 connections from one IP, verifies that
// probeCount additional connections from the same IP are refused by the server's per-IP limit (64),
// writes readyFile (if set), and holds the connections open until ctx is canceled (SIGTERM).
func runHoldConns(ctx context.Context, addr string, holdCount, probeCount int, readyFile string, out io.Writer) error {
	if holdCount <= 0 {
		holdCount = 64
	}
	if probeCount <= 0 {
		probeCount = 6
	}
	held := make([]net.Conn, 0, holdCount)
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	for i := range holdCount {
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("hold conn #%d dial %s: %w", i+1, addr, err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", addr)
		if _, err := conn.Write([]byte(req)); err != nil {
			_ = conn.Close()
			return fmt.Errorf("hold conn #%d write: %w", i+1, err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			_ = conn.Close()
			return fmt.Errorf("hold conn #%d read: %w", i+1, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			return fmt.Errorf("hold conn #%d status=%d (want 200)", i+1, resp.StatusCode)
		}
		_ = conn.SetDeadline(time.Time{})
		held = append(held, conn)
	}

	// Excess connections from the same IP must be refused/closed without serving HTTP.
	refused := 0
	for i := range probeCount {
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			refused++
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", addr)
		_, werr := conn.Write([]byte(req))
		if werr != nil {
			refused++
			_ = conn.Close()
			continue
		}
		br := bufio.NewReader(conn)
		resp, rerr := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		_ = conn.Close()
		if rerr != nil {
			refused++
			continue
		}
		_ = resp.Body.Close()
		return fmt.Errorf("excess conn #%d unexpectedly succeeded with HTTP %d while %d held", i+1, resp.StatusCode, holdCount)
	}

	_, _ = fmt.Fprintf(out, "mvp [hold-conns]: held=%d excess_refused=%d/%d from same IP\n", len(held), refused, probeCount)
	if readyFile != "" {
		if err := os.WriteFile(readyFile, []byte("ready\n"), 0o600); err != nil {
			return fmt.Errorf("write ready file %s: %w", readyFile, err)
		}
	}

	<-ctx.Done()
	return nil
}

// runCheckPublished verifies from the host that credentials and forged proxy headers sent to
// Docker's published HTTP port are refused with 403 insecure_connection.
func runCheckPublished(ctx context.Context, httpURL, httpsURL, user, bootstrapPass, permPass string, out io.Writer) error {
	client := newAPIClient(10 * time.Second)
	cookie, err := signInEnsurePermanent(ctx, client, httpsURL, user, bootstrapPass, permPass)
	if err != nil {
		return fmt.Errorf("check-published HTTPS sign-in: %w", err)
	}
	tok, err := client.createToken(ctx, httpsURL, cookie, fmt.Sprintf("pub-sec-%d", time.Now().UnixNano()%1_000_000), "viewer")
	if err != nil {
		return err
	}

	cases := []struct {
		name    string
		method  string
		path    string
		cookie  string
		token   string
		headers map[string]string
		body    any
	}{
		{
			name: "plain HTTP login", method: http.MethodPost, path: "/api/v1/session",
			body: map[string]string{"username": user, "password": permPass},
		},
		{
			name: "published HTTP login with forged X-Forwarded-Proto", method: http.MethodPost, path: "/api/v1/session",
			headers: map[string]string{"X-Forwarded-Proto": "https"},
			body:    map[string]string{"username": user, "password": permPass},
		},
		{
			name: "published HTTP login with forged X-Forwarded-For+Proto", method: http.MethodPost, path: "/api/v1/session",
			headers: map[string]string{"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https"},
			body:    map[string]string{"username": user, "password": permPass},
		},
		{
			name: "published HTTP Bearer token", method: http.MethodGet, path: "/api/v1/status",
			token:   tok,
			headers: map[string]string{"X-Forwarded-Proto": "https"},
		},
		{
			name: "published HTTP session cookie", method: http.MethodGet, path: "/api/v1/status",
			cookie:  cookie,
			headers: map[string]string{"X-Forwarded-Proto": "https"},
		},
	}

	for _, tc := range cases {
		code, raw, _, err := client.doJSON(ctx, tc.method, httpURL+tc.path, tc.cookie, tc.token, tc.headers, tc.body)
		if err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
		if err := expectProblem(code, raw, http.StatusForbidden, "insecure_connection"); err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
	}

	_, _ = fmt.Fprintf(out, "mvp [security published]: all %d published-port HTTP/forged-header attempts refused (403 insecure_connection)\n", len(cases))
	return nil
}

type securityOptions struct {
	directHTTP    string
	directHTTPS   string
	proxyHTTP     string
	proxyHTTPS    string
	dnsAddr       string
	metricsURL    string
	user          string
	pass          string
	checkHeld     bool
	slowTimeout   time.Duration // override in unit tests; defaults to 16s for real 10s ReadHeaderTimeout
	burstDuration time.Duration // override in unit tests; defaults to 4s
	out           io.Writer
}

type unusualPathCase struct {
	method  string
	rawPath string
}

var unusualPaths = []unusualPathCase{
	{method: http.MethodGet, rawPath: "/api"},
	{method: http.MethodGet, rawPath: "/api/"},
	{method: http.MethodGet, rawPath: "/./api/v1/status"},
	{method: http.MethodGet, rawPath: "/x/../api/v1/status"},
	{method: http.MethodGet, rawPath: "/%61pi/v1/status"},
	{method: http.MethodGet, rawPath: "//api/v1/status"},
	{method: http.MethodGet, rawPath: "/api/v1/zones/..%2f..%2fstatus"},
	{method: http.MethodGet, rawPath: "/api/v1/nonexistent"},
	{method: http.MethodGet, rawPath: "/./mcp"},
	{method: http.MethodPost, rawPath: "/./mcp"},
	{method: http.MethodGet, rawPath: "/x/../mcp"},
	{method: http.MethodPost, rawPath: "/x/../mcp"},
}

func isHTMLResponse(resp rawHTTPResp) bool {
	ct := strings.ToLower(resp.ContentType)
	bodyLower := strings.ToLower(resp.Body)
	return strings.Contains(ct, "text/html") ||
		strings.Contains(bodyLower, "<!doctype html") ||
		strings.Contains(bodyLower, "<html")
}

func expectProblem(statusCode int, raw []byte, wantStatus int, wantCode string) error {
	if statusCode != wantStatus {
		return fmt.Errorf("status=%d (want %d) body=%s", statusCode, wantStatus, string(raw))
	}
	var prob struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(raw, &prob); err != nil {
		return fmt.Errorf("invalid problem JSON (status=%d): %w body=%s", statusCode, err, string(raw))
	}
	if wantCode != "" && prob.Code != wantCode {
		return fmt.Errorf("problem code=%q (want %q) body=%s", prob.Code, wantCode, string(raw))
	}
	return nil
}

// runSecuritySuite runs the complete P-08 defensive HTTP security and page-vs-API separation suite.
func runSecuritySuite(ctx context.Context, opts securityOptions) error {
	client := newAPIClient(15 * time.Second)

	// 1. Obtain valid session cookie and API tokens over direct HTTPS (also verifies IP B works
	//    while IP A holds 64 connections!).
	cookie, err := client.signIn(ctx, opts.directHTTPS, opts.user, opts.pass)
	if err != nil {
		return fmt.Errorf("security direct HTTPS sign-in: %w", err)
	}
	tok, err := client.createToken(ctx, opts.directHTTPS, cookie, fmt.Sprintf("sec-admin-%d", time.Now().UnixNano()%1_000_000), "administrator")
	if err != nil {
		return err
	}

	// Verify Client IP B is unaffected while Client IP A saturates the 64-conn per-IP limit.
	if opts.checkHeld {
		if err := verifySecondIPUnaffected(ctx, client, opts.directHTTP, opts.directHTTPS, opts.metricsURL, tok); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(opts.out, "mvp [security conns]: second IP unaffected (200 OK on / and /api/v1/status) while peer IP hit 64-conn ceiling\n")
	}

	// 2. Unusual paths & page-vs-API/MCP separation (direct HTTPS, direct HTTP, and via trusted proxy HTTPS).
	if err := checkUnusualPaths(ctx, opts.directHTTPS, opts.directHTTP, opts.proxyHTTPS, tok); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(opts.out, "mvp [security paths]: all %d unusual /api and /mcp paths verified direct+proxy (0 HTML leaks, 0 auth/rate-limit bypasses)\n", len(unusualPaths))

	// 3. Body limit > 32 KB on POST /api/v1/session (direct HTTPS and via proxy HTTPS).
	if err := checkSessionBodyLimit(ctx, client, opts.directHTTPS, opts.proxyHTTPS); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(opts.out, "mvp [security body-limit]: >32 KiB POST /api/v1/session rejected with 413 body_too_large (direct+proxy)\n")

	// 4. Slowloris (slow drip) connection closed within ReadHeaderTimeout (~10s).
	slowDur, err := checkSlowDripTimeout(ctx, opts.directHTTP, opts.slowTimeout)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(opts.out, "mvp [security slow-drip]: slow header drip connection closed by server in %s\n", slowDur.Round(time.Millisecond))

	// 5. Forged proxy headers and insecure transport (direct HTTP, trusted HTTP proxy, trusted HTTPS proxy).
	if err := checkForgedProxyHeaders(ctx, client, opts, cookie, tok); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(opts.out, "mvp [security proxy-headers]: forged X-Forwarded-Proto, spoofed/multiple X-Forwarded-For, and plain-HTTP credentials all safely rejected\n")

	// 6. Concurrent static web / + API burst while DNS serves signed answers with 0 errors.
	if err := checkWebAPIBurstWithDNS(ctx, client, opts, tok); err != nil {
		return err
	}
	return nil
}

func verifySecondIPUnaffected(ctx context.Context, client *apiClient, directHTTP, directHTTPS, metricsURL, token string) error {
	// Static web page over direct HTTP from IP B must succeed.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, directHTTP+"/", nil)
	if err != nil {
		return err
	}
	resp, err := client.http.Do(req)
	if err != nil {
		return fmt.Errorf("IP B GET /: %w", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("IP B GET / status=%d (want 200)", resp.StatusCode)
	}

	// Authenticated API status over direct HTTPS from IP B must succeed.
	if _, err := client.getStatus(ctx, directHTTPS, token); err != nil {
		return fmt.Errorf("IP B GET /api/v1/status: %w", err)
	}

	// Server metrics must confirm refused connections from saturated IP A.
	if metricsURL != "" {
		snap, err := scrapeMetrics(ctx, client.http, metricsURL)
		if err != nil {
			return fmt.Errorf("scrape refused conns metric: %w", err)
		}
		if snap.apiConnsRefused < 1 {
			return fmt.Errorf("expected udns_http_connections_refused_total >= 1, got %d", snap.apiConnsRefused)
		}
	}
	return nil
}

func parseHostPort(rawURL string) (useTLS bool, addr string, err error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false, "", err
	}
	return u.Scheme == "https", u.Host, nil
}

func checkUnusualPaths(ctx context.Context, directHTTPS, directHTTP, proxyHTTPS, token string) error {
	type target struct {
		label  string
		url    string
		authed bool
	}
	targets := []target{
		{label: "direct-https-unauth", url: directHTTPS, authed: false},
		{label: "direct-https-auth", url: directHTTPS, authed: true},
		{label: "direct-http-unauth", url: directHTTP, authed: false},
	}
	if proxyHTTPS != "" {
		targets = append(targets,
			target{label: "proxy-https-unauth", url: proxyHTTPS, authed: false},
			target{label: "proxy-https-auth", url: proxyHTTPS, authed: true},
		)
	}

	for _, t := range targets {
		useTLS, addr, err := parseHostPort(t.url)
		if err != nil {
			return err
		}
		for _, tc := range unusualPaths {
			var hdrs [][2]string
			var body []byte
			if t.authed {
				hdrs = append(hdrs, [2]string{"Authorization", "Bearer " + token})
			}
			if tc.method == http.MethodPost {
				hdrs = append(hdrs, [2]string{"Content-Type", "application/json"})
				body = []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
			}
			resp, err := sendRawHTTP(ctx, useTLS, addr, tc.method, tc.rawPath, hdrs, body)
			if err != nil {
				return fmt.Errorf("%s %s %s: %w", t.label, tc.method, tc.rawPath, err)
			}
			if isHTMLResponse(resp) {
				return fmt.Errorf("%s %s %s returned HTML (status=%d ct=%q)", t.label, tc.method, tc.rawPath, resp.StatusCode, resp.ContentType)
			}
			if !t.authed && resp.StatusCode == http.StatusOK {
				return fmt.Errorf("%s %s %s bypassed auth with HTTP 200: %s", t.label, tc.method, tc.rawPath, resp.Body)
			}
			if t.authed && (tc.method != http.MethodPost || !strings.Contains(tc.rawPath, "mcp")) && resp.StatusCode == http.StatusOK {
				return fmt.Errorf("%s %s %s unexpectedly matched a route with HTTP 200", t.label, tc.method, tc.rawPath)
			}
		}
		// Wait briefly between target sweeps so rate limit window stays clean for the next check.
		time.Sleep(1100 * time.Millisecond)
	}

	// Prove rate-limiting cannot be bypassed via encoded / normalized API and MCP paths:
	// 1. Bursting unusual API paths consumes the same per-IP 20 req/s bucket so a valid API route
	//    immediately afterwards returns 429 rate_limited.
	useTLS, addr, err := parseHostPort(directHTTPS)
	if err != nil {
		return err
	}
	if err := assertUnusualAPIBurstRateLimited(ctx, useTLS, addr); err != nil {
		return fmt.Errorf("rate-limit on unusual API paths: %w", err)
	}
	time.Sleep(1100 * time.Millisecond)
	// 2. Bursting normalized MCP paths (POST /./mcp) directly hits 429 rate_limited.
	if err := assertPathRateLimited(ctx, useTLS, addr, http.MethodPost, "/./mcp",
		[][2]string{{"Content-Type", "application/json"}},
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)); err != nil {
		return fmt.Errorf("rate-limit on POST /./mcp: %w", err)
	}
	time.Sleep(1100 * time.Millisecond)
	return nil
}

func assertUnusualAPIBurstRateLimited(ctx context.Context, useTLS bool, addr string) error {
	paths := []string{"/%61pi/v1/status", "/./api/v1/status", "/x/../api/v1/status", "//api/v1/status"}
	var (
		wg       sync.WaitGroup
		htmlErr  atomic.Bool
		firstErr atomic.Pointer[error]
	)
	// 6 workers x 4 requests = 24 rapid requests well within 1s to saturate the 20 req/s IP bucket.
	for w := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 4 {
				p := paths[(id+j)%len(paths)]
				resp, err := sendRawHTTP(ctx, useTLS, addr, http.MethodGet, p, nil, nil)
				if err != nil {
					firstErr.CompareAndSwap(nil, &err)
					return
				}
				if isHTMLResponse(resp) {
					htmlErr.Store(true)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	if p := firstErr.Load(); p != nil {
		return *p
	}
	if htmlErr.Load() {
		return errors.New("unusual API burst returned HTML")
	}
	// The very next request to /api/v1/status from the same IP must be rate-limited (429).
	resp, err := sendRawHTTP(ctx, useTLS, addr, http.MethodGet, "/api/v1/status", nil, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		return fmt.Errorf("GET /api/v1/status after 24 unusual API requests returned %d (want 429): %s", resp.StatusCode, resp.Body)
	}
	return nil
}

func assertPathRateLimited(ctx context.Context, useTLS bool, addr, method, rawPath string, hdrs [][2]string, body []byte) error {
	var (
		wg       sync.WaitGroup
		hit429   atomic.Bool
		htmlErr  atomic.Bool
		firstErr atomic.Pointer[error]
	)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 6 {
				if hit429.Load() {
					return
				}
				resp, err := sendRawHTTP(ctx, useTLS, addr, method, rawPath, hdrs, body)
				if err != nil {
					firstErr.CompareAndSwap(nil, &err)
					return
				}
				if isHTMLResponse(resp) {
					htmlErr.Store(true)
					return
				}
				if resp.StatusCode == http.StatusTooManyRequests {
					hit429.Store(true)
					return
				}
			}
		}()
	}
	wg.Wait()
	if p := firstErr.Load(); p != nil {
		return *p
	}
	if htmlErr.Load() {
		return errors.New("returned HTML during burst")
	}
	if !hit429.Load() {
		return errors.New("expected 429 rate_limited within 36 rapid requests, never triggered")
	}
	return nil
}

func checkSessionBodyLimit(ctx context.Context, client *apiClient, directHTTPS, proxyHTTPS string) error {
	// maxSignIn is 32 KiB; send ~36 KiB JSON payload.
	oversized := map[string]string{
		"username": "admin",
		"password": strings.Repeat("a", 36*1024),
	}
	urls := []string{directHTTPS}
	if proxyHTTPS != "" {
		urls = append(urls, proxyHTTPS)
	}
	for _, base := range urls {
		code, raw, _, err := client.doJSON(ctx, http.MethodPost, base+"/api/v1/session", "", "", nil, oversized)
		if err != nil {
			return fmt.Errorf("oversized session POST to %s: %w", base, err)
		}
		if err := expectProblem(code, raw, http.StatusRequestEntityTooLarge, "body_too_large"); err != nil {
			return fmt.Errorf("oversized session POST to %s: %w", base, err)
		}
	}
	return nil
}

func checkSlowDripTimeout(ctx context.Context, directHTTP string, maxWait time.Duration) (time.Duration, error) {
	if maxWait <= 0 {
		maxWait = 16 * time.Second
	}
	_, addr, err := parseHostPort(directHTTP)
	if err != nil {
		return 0, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, fmt.Errorf("slow-drip dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	start := time.Now()
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n", addr); err != nil {
		return 0, fmt.Errorf("slow-drip initial write: %w", err)
	}

	// Watch for server close in a reader goroutine while dripping header bytes slowly.
	closedCh := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 256)
		_, _ = conn.Read(buf)
		closedCh <- struct{}{}
	}()

	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(maxWait)
	defer deadline.Stop()

	for {
		select {
		case <-ctx.Done():
			return time.Since(start), ctx.Err()
		case <-closedCh:
			dur := time.Since(start)
			if dur < 500*time.Millisecond {
				return dur, fmt.Errorf("slow-drip connection closed prematurely after %s", dur)
			}
			return dur, nil
		case <-deadline.C:
			return time.Since(start), fmt.Errorf("slow-drip connection was not closed within %s", maxWait)
		case <-ticker.C:
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			if _, werr := conn.Write([]byte("X-Slow: drip\r\n")); werr != nil {
				dur := time.Since(start)
				if dur < 500*time.Millisecond {
					return dur, fmt.Errorf("slow-drip connection closed prematurely on write after %s: %w", dur, werr)
				}
				return dur, nil
			}
		}
	}
}

func checkForgedProxyHeaders(ctx context.Context, client *apiClient, opts securityOptions, cookie, token string) error {
	// 1. Direct plain HTTP from untrusted IP B: every credential / forged header must return 403 insecure_connection.
	directCases := []struct {
		name    string
		method  string
		path    string
		cookie  string
		token   string
		headers map[string]string
		body    any
	}{
		{
			name: "direct HTTP plain login", method: http.MethodPost, path: "/api/v1/session",
			body: map[string]string{"username": opts.user, "password": opts.pass},
		},
		{
			name: "direct HTTP forged X-Forwarded-Proto", method: http.MethodPost, path: "/api/v1/session",
			headers: map[string]string{"X-Forwarded-Proto": "https"},
			body:    map[string]string{"username": opts.user, "password": opts.pass},
		},
		{
			name: "direct HTTP forged XFF 127.0.0.1 + Proto", method: http.MethodPost, path: "/api/v1/session",
			headers: map[string]string{"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https"},
			body:    map[string]string{"username": opts.user, "password": opts.pass},
		},
		{
			name: "direct HTTP Bearer token + forged Proto", method: http.MethodGet, path: "/api/v1/status",
			token:   token,
			headers: map[string]string{"X-Forwarded-Proto": "https"},
		},
		{
			name: "direct HTTP session cookie + forged Proto", method: http.MethodGet, path: "/api/v1/status",
			cookie:  cookie,
			headers: map[string]string{"X-Forwarded-Proto": "https"},
		},
		{
			name: "direct HTTP MCP token + forged Proto", method: http.MethodPost, path: "/mcp",
			token:   token,
			headers: map[string]string{"X-Forwarded-Proto": "https"},
			body:    map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"},
		},
	}
	for _, tc := range directCases {
		code, raw, _, err := client.doJSON(ctx, tc.method, opts.directHTTP+tc.path, tc.cookie, tc.token, tc.headers, tc.body)
		if err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
		if err := expectProblem(code, raw, http.StatusForbidden, "insecure_connection"); err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
	}

	// 2. Through trusted plain HTTP proxy: plain and mixed X-Forwarded-Proto ("https", "http") refused.
	if opts.proxyHTTP != "" {
		proxyHTTPCases := []struct {
			name    string
			method  string
			path    string
			cookie  string
			token   string
			headers map[string]string
			body    any
		}{
			{
				name: "proxy HTTP plain login", method: http.MethodPost, path: "/api/v1/session",
				body: map[string]string{"username": opts.user, "password": opts.pass},
			},
			{
				name: "proxy HTTP mixed X-Forwarded-Proto", method: http.MethodPost, path: "/api/v1/session",
				headers: map[string]string{"X-Forwarded-Proto": "https"},
				body:    map[string]string{"username": opts.user, "password": opts.pass},
			},
			{
				name: "proxy HTTP Bearer token + mixed Proto", method: http.MethodGet, path: "/api/v1/status",
				token:   token,
				headers: map[string]string{"X-Forwarded-Proto": "https"},
			},
			{
				name: "proxy HTTP cookie + mixed Proto", method: http.MethodGet, path: "/api/v1/status",
				cookie:  cookie,
				headers: map[string]string{"X-Forwarded-Proto": "https"},
			},
		}
		for _, tc := range proxyHTTPCases {
			code, raw, _, err := client.doJSON(ctx, tc.method, opts.proxyHTTP+tc.path, tc.cookie, tc.token, tc.headers, tc.body)
			if err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
			if err := expectProblem(code, raw, http.StatusForbidden, "insecure_connection"); err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
		}
	}

	// 3. Through trusted HTTPS proxy: legitimate auth works, while rotating spoofed left-hand
	//    X-Forwarded-For IPs (and multiple XFF headers) CANNOT bypass per-IP rate limiting.
	if opts.proxyHTTPS != "" {
		if _, err := client.getStatus(ctx, opts.proxyHTTPS, token); err != nil {
			return fmt.Errorf("trusted proxy HTTPS authenticated status failed: %w", err)
		}
		time.Sleep(1100 * time.Millisecond)

		useTLS, addr, err := parseHostPort(opts.proxyHTTPS)
		if err != nil {
			return err
		}
		var (
			xffWG       sync.WaitGroup
			hit429      atomic.Bool
			badStatus   atomic.Int64
			xffFirstErr atomic.Pointer[error]
		)
		for w := range 6 {
			xffWG.Add(1)
			go func(id int) {
				defer xffWG.Done()
				for j := range 6 {
					if hit429.Load() {
						return
					}
					n := id*6 + j + 1
					hdrs := [][2]string{
						{"X-Forwarded-For", fmt.Sprintf("203.0.113.%d, 198.51.100.%d", n, n+50)},
						{"X-Forwarded-For", fmt.Sprintf("192.0.2.%d", n)},
					}
					resp, err := sendRawHTTP(ctx, useTLS, addr, http.MethodGet, "/api/v1/status", hdrs, nil)
					if err != nil {
						xffFirstErr.CompareAndSwap(nil, &err)
						return
					}
					if resp.StatusCode == http.StatusTooManyRequests {
						hit429.Store(true)
						return
					}
					if resp.StatusCode != http.StatusUnauthorized {
						badStatus.CompareAndSwap(0, int64(resp.StatusCode))
						return
					}
				}
			}(w)
		}
		xffWG.Wait()
		if p := xffFirstErr.Load(); p != nil {
			return fmt.Errorf("spoofed XFF burst: %w", *p)
		}
		if bs := badStatus.Load(); bs != 0 {
			return fmt.Errorf("spoofed XFF burst unexpected status=%d", bs)
		}
		if !hit429.Load() {
			return errors.New("rotating spoofed left-hand X-Forwarded-For bypassed per-IP rate limit (no 429 in 36 reqs)")
		}
		time.Sleep(1100 * time.Millisecond)

		// Malformed X-Forwarded-For through trusted proxy must be handled cleanly without 5xx.
		resp, err := sendRawHTTP(ctx, useTLS, addr, http.MethodGet, "/api/v1/status", [][2]string{
			{"X-Forwarded-For", "not-an-ip, bogus!@#"},
		}, nil)
		if err != nil {
			return fmt.Errorf("malformed XFF request: %w", err)
		}
		if resp.StatusCode != http.StatusUnauthorized {
			return fmt.Errorf("malformed XFF status=%d (want 401)", resp.StatusCode)
		}
	}
	return nil
}

func checkWebAPIBurstWithDNS(ctx context.Context, client *apiClient, opts securityOptions, token string) error {
	// Provision a small signed zone on the security server so DNS serves signed DO=1 answers.
	const secZone = "sec.mvp.test"
	code, raw, _, err := client.doJSON(ctx, http.MethodPost, opts.directHTTPS+"/api/v1/zones", "", token, nil, map[string]any{
		"names":       []string{secZone},
		"nameservers": []string{"sec.mvp.test."},
		"contact":     "hostmaster.sec.mvp.test.",
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create security DNS zone: status=%d err=%w body=%s", code, err, string(raw))
	}
	code, raw, _, err = client.doJSON(ctx, http.MethodPut, opts.directHTTPS+"/api/v1/zones/"+secZone+"/rrsets/www/A", "", token,
		map[string]string{"If-None-Match": "*"}, map[string]any{"ttl": 60, "records": []string{"192.0.2.99"}})
	if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
		return fmt.Errorf("create security DNS record: status=%d err=%w body=%s", code, err, string(raw))
	}
	dnssecURL := opts.directHTTPS + "/api/v1/zones/" + secZone + "/dnssec"
	code, raw, hdr, err := client.doJSON(ctx, http.MethodGet, dnssecURL, "", token, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("get security dnssec: status=%d err=%w body=%s", code, err, string(raw))
	}
	code, raw, _, err = client.doJSON(ctx, http.MethodPost, dnssecURL+"/enable", "", token,
		map[string]string{"If-Match": hdr.Get("ETag")}, map[string]string{"denial": "nsec3"})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("enable security dnssec: status=%d err=%w body=%s", code, err, string(raw))
	}

	// Wait until sec.mvp.test is signed.
	if opts.metricsURL != "" {
		deadline := time.Now().Add(30 * time.Second)
		for {
			snap, serr := scrapeMetrics(ctx, client.http, opts.metricsURL)
			if serr == nil && snap.signedZones >= 1 && snap.pendingSigs == 0 {
				break
			}
			if time.Now().After(deadline) {
				return errors.New("security server did not finish signing sec.mvp.test within 30s")
			}
			time.Sleep(150 * time.Millisecond)
		}
	}

	// Run concurrent static web / + API burst alongside continuous DNS DO=1 queries for 4 seconds.
	wire, err := encodeDNSQuery(1, "www."+secZone+".", dns.TypeA)
	if err != nil {
		return err
	}
	pool := []querySample{{wire: wire, wantRCode: dns.RCodeNoError, wantRRSIG: true}}

	var before metricsSnapshot
	if opts.metricsURL != "" {
		before, _ = scrapeMetrics(ctx, client.http, opts.metricsURL)
	}

	burstDur := opts.burstDuration
	if burstDur <= 0 {
		burstDur = 4 * time.Second
	}
	burstCtx, cancelBurst := context.WithTimeout(ctx, burstDur)
	defer cancelBurst()

	var (
		wg                        sync.WaitGroup
		webOK, webErrs            atomic.Int64
		apiOK, apiRateLimited     atomic.Int64
		apiUnexpectedErrs         atomic.Int64
		dnsTotal, dnsErrs, dnsMis atomic.Int64
	)

	// 12 static web workers hitting GET / (checking 200, text/html, CSP nonce, X-Frame-Options, nosniff).
	for w := range 12 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for burstCtx.Err() == nil {
				req, rerr := http.NewRequestWithContext(burstCtx, http.MethodGet, opts.directHTTP+"/", nil)
				if rerr != nil {
					return
				}
				if id%2 == 0 {
					req.Header.Set("Accept-Encoding", "gzip")
				}
				resp, derr := client.http.Do(req)
				if derr != nil {
					if burstCtx.Err() != nil {
						return
					}
					webErrs.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				csp := resp.Header.Get("Content-Security-Policy")
				if resp.StatusCode != http.StatusOK ||
					!strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") ||
					!strings.Contains(csp, "'nonce-") ||
					resp.Header.Get("X-Frame-Options") != "DENY" ||
					resp.Header.Get("X-Content-Type-Options") != "nosniff" {
					webErrs.Add(1)
					continue
				}
				webOK.Add(1)
			}
		}(w)
	}

	// 4 API workers bursting authenticated status calls (200 or 429 expected; never 5xx).
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for burstCtx.Err() == nil {
				c, _, _, derr := client.doJSON(burstCtx, http.MethodGet, opts.directHTTPS+"/api/v1/status", "", token, nil, nil)
				if derr != nil {
					if burstCtx.Err() != nil {
						return
					}
					apiUnexpectedErrs.Add(1)
					continue
				}
				switch c {
				case http.StatusOK:
					apiOK.Add(1)
				case http.StatusTooManyRequests, http.StatusServiceUnavailable:
					apiRateLimited.Add(1)
				default:
					apiUnexpectedErrs.Add(1)
				}
			}
		}()
	}

	// Continuous DNS DO=1 queries during the web + API burst.
	if opts.dnsAddr != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, c, e, m, rerr := runDNSWorkload(burstCtx, opts.dnsAddr, pool, 2000, 4, burstDur)
			if rerr != nil && burstCtx.Err() == nil {
				dnsErrs.Add(1)
			}
			dnsTotal.Add(c)
			dnsErrs.Add(e)
			dnsMis.Add(m)
		}()
	}

	wg.Wait()

	var servfail uint64
	if opts.metricsURL != "" {
		if after, aerr := scrapeMetrics(ctx, client.http, opts.metricsURL); aerr == nil {
			servfail = diffDNSStats(before, after).servfail
		}
	}

	_, _ = fmt.Fprintf(opts.out, "mvp [security burst]: web_200=%d web_err=%d api_200=%d api_429=%d api_err=%d dns_queries=%d dns_err=%d missing_rrsig=%d servfail=%d\n",
		webOK.Load(), webErrs.Load(), apiOK.Load(), apiRateLimited.Load(), apiUnexpectedErrs.Load(),
		dnsTotal.Load(), dnsErrs.Load(), dnsMis.Load(), servfail)

	if webOK.Load() == 0 || webErrs.Load() > 0 {
		return fmt.Errorf("web burst failed: ok=%d errors=%d", webOK.Load(), webErrs.Load())
	}
	if apiUnexpectedErrs.Load() > 0 {
		return fmt.Errorf("API burst had %d unexpected errors", apiUnexpectedErrs.Load())
	}
	if opts.dnsAddr != "" && (dnsTotal.Load() == 0 || dnsErrs.Load() > 0 || dnsMis.Load() > 0 || servfail > 0) {
		return fmt.Errorf("DNS degraded during web/API burst: total=%d err=%d missing_rrsig=%d servfail=%d",
			dnsTotal.Load(), dnsErrs.Load(), dnsMis.Load(), servfail)
	}
	return nil
}

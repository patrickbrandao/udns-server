package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"time"

	"github.com/patrickbrandao/udns-server/internal/metrics"
)

// defaultHealthTimeout is how long healthcheck waits for the answer of the server.
const defaultHealthTimeout = 3 * time.Second

// healthResult is the output of healthcheck --json. The field names are part of the
// command line contract.
type healthResult struct {
	Ready bool   `json:"ready"`
	URL   string `json:"url"`
	// Status is the HTTP status of /readyz, or 0 when there was no answer.
	Status int `json:"status"`
	// Error says why the server is not ready, or is "" when it is.
	Error string `json:"error"`
}

func runHealthcheck(sys *system, args []string) int {
	fs := newFlagSet("healthcheck", "[--config <file>] [--timeout <duration>] [--json]",
		"Ask the running server, over its local socket (udns.sock) or at /readyz on metrics.listen, whether it is ready.\n"+
			"Exit with 0 if it is ready, and with 1 if it is not or does not answer.")
	path := fs.configFlag()
	fs.option("--timeout <duration>", "how long to wait for the answer, such as 3s (default 3s)")
	timeout := fs.Duration("timeout", defaultHealthTimeout, "how long to wait for the answer")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if *timeout <= 0 {
		printf(sys.stderr, "%s healthcheck: --timeout must be greater than zero\n", programName)
		fs.usage(sys.stderr)
		return exitUsage
	}

	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}

	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s healthcheck: %v\n", programName, err)
		return exitFailure
	}

	res := checkHealthWithSocket(context.Background(), filepath.Join(cfg.DataDir, localSocket), cfg.Metrics.Listen, *timeout)
	if *asJSON {
		code := exitOK
		if !res.Ready {
			code = exitFailure
		}
		return writeJSON(sys, "healthcheck", res, code)
	}
	if !res.Ready {
		printf(sys.stderr, "%s healthcheck: %s\n", programName, res.Error)
		return exitFailure
	}
	if _, err := io.WriteString(sys.stdout, "ready\n"); err != nil {
		printf(sys.stderr, "%s healthcheck: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}

// checkHealthWithSocket queries the local Unix socket first when available, and falls back to
// /readyz on metrics.listen when the socket is absent or refused (specs/016).
func checkHealthWithSocket(ctx context.Context, socket, listen string, timeout time.Duration) healthResult {
	if socket != "" {
		if res, ok := checkHealthSocket(ctx, socket, timeout); ok {
			return res
		}
	}
	return checkHealth(ctx, listen, timeout)
}

// checkHealthSocket asks /readyz over the local Unix socket. It returns ok=false when the socket
// does not exist or is unavailable so the caller can fall back to metrics.listen.
func checkHealthSocket(ctx context.Context, socket string, timeout time.Duration) (healthResult, bool) {
	target := "unix://" + socket + metrics.PathReadyz
	res := healthResult{URL: target}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+localReadyz, http.NoBody)
	if err != nil {
		return healthResult{}, false
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		if isSocketUnavailable(err) {
			return healthResult{}, false
		}
		if errors.Is(err, context.DeadlineExceeded) {
			res.Error = fmt.Sprintf("no answer from %s within %s", target, timeout)
		} else {
			res.Error = fmt.Sprintf("cannot reach %s: %v", target, err)
		}
		return res, true
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))

	res.Status = resp.StatusCode
	if resp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("not ready: %s answered HTTP %d", target, resp.StatusCode)
		return res, true
	}
	res.Ready = true
	return res, true
}

// checkHealth asks /readyz on the metrics address listen.
func checkHealth(ctx context.Context, listen string, timeout time.Duration) healthResult {
	if listen == "" {
		return healthResult{Error: "metrics.listen is empty, so the health endpoint is off"}
	}
	target, err := readyURL(listen)
	if err != nil {
		return healthResult{Error: err.Error()}
	}
	res := healthResult{URL: target}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	client := &http.Client{
		// The endpoint is local: never use a proxy from the environment.
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		if errors.Is(err, context.DeadlineExceeded) {
			res.Error = fmt.Sprintf("no answer from %s within %s", target, timeout)
		} else {
			res.Error = fmt.Sprintf("cannot reach %s: %v", target, err)
		}
		return res
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))

	res.Status = resp.StatusCode
	if resp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("not ready: %s answered HTTP %d", target, resp.StatusCode)
		return res
	}
	res.Ready = true
	return res
}

// readyURL returns the URL of /readyz on the metrics address. A wildcard host, such as
// ":2055" or "[::]:2055", is reached on the loopback address of its family.
func readyURL(listen string) (string, error) {
	// The messages name the key, never its value (D-0053).
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		reason := "not a host and port"
		if addrErr, ok := errors.AsType[*net.AddrError](err); ok {
			reason = addrErr.Err
		}
		return "", fmt.Errorf("invalid metrics.listen: %s", reason)
	}
	if port == "0" {
		return "", errors.New("metrics.listen uses port 0, which changes on every start")
	}
	if host == "" {
		host = "127.0.0.1"
	} else if a, err := netip.ParseAddr(host); err == nil && a.IsUnspecified() {
		host = "127.0.0.1"
		if a.Is6() {
			host = "::1"
		}
	}
	u := url.URL{Scheme: "http", Host: net.JoinHostPort(host, port), Path: metrics.PathReadyz}
	return u.String(), nil
}

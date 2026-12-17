package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"strings"
	"time"
)

// httpReply is the JSON output of `probe http`.
type httpReply struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body"`
}

// runHTTP performs one local loopback HTTP request from inside a container's network namespace.
// Usage: probe http <method> <url> [-H "Key: Value"]... [-body <string>]
func runHTTP(timeout time.Duration, args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		_, _ = fmt.Fprintln(stderr, "usage: probe http <method> <url> [-H \"Key: Value\"]... [-body <string>]")
		return 2
	}
	method, rawURL := args[0], args[1]
	parsed, err := neturl.Parse(rawURL)
	if err != nil || parsed.Scheme != "http" || (parsed.Hostname() != "127.0.0.1" && parsed.Hostname() != "::1" && parsed.Hostname() != "localhost") {
		_, _ = fmt.Fprintf(stderr, "probe http: refusing non-loopback URL %q\n", rawURL)
		return 2
	}
	headers := make(http.Header)
	var body string
	for rest := args[2:]; len(rest) > 0; {
		switch rest[0] {
		case "-H":
			if len(rest) < 2 {
				_, _ = fmt.Fprintln(stderr, "probe http: missing value for -H")
				return 2
			}
			k, v, ok := strings.Cut(rest[1], ":")
			if !ok {
				_, _ = fmt.Fprintf(stderr, "probe http: invalid header %q\n", rest[1])
				return 2
			}
			headers.Add(strings.TrimSpace(k), strings.TrimSpace(v))
			rest = rest[2:]
		case "-body":
			if len(rest) < 2 {
				_, _ = fmt.Fprintln(stderr, "probe http: missing value for -body")
				return 2
			}
			body = rest[1]
			rest = rest[2:]
		default:
			_, _ = fmt.Fprintf(stderr, "probe http: unknown argument %q\n", rest[0])
			return 2
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var reader io.Reader = http.NoBody
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, parsed.String(), reader) //nolint:gosec // G704: restricted above to loopback URLs for container tests
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "probe http: %v\n", err)
		return 1
	}
	req.Header = headers
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req) //nolint:gosec // G704: restricted above to loopback URLs for container tests
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "probe http: %v\n", err)
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "probe http: %v\n", err)
		return 1
	}
	replyHeaders := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			replyHeaders[k] = strings.Join(vals, "\n")
		}
	}
	out := httpReply{
		Status:  resp.StatusCode,
		Headers: replyHeaders,
		Body:    string(raw),
	}
	if err := json.NewEncoder(stdout).Encode(out); err != nil {
		_, _ = fmt.Fprintf(stderr, "probe http: %v\n", err)
		return 1
	}
	return 0
}

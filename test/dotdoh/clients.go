package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const sessionCookieName = "__Host-udns-session"

// externalExec runs dig/kdig and returns combined output. Replaceable in unit tests.
var externalExec = func(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: fixed dig/kdig client binaries
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// loadCAPool loads a PEM CA file into a CertPool for strict TLS validation.
func loadCAPool(caFile string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(caFile) //nolint:gosec // G304: explicit test CA path passed via CLI flag
	if err != nil {
		return nil, fmt.Errorf("read CA %s: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("CA %s contains no valid PEM certificate", caFile)
	}
	return pool, nil
}

// apiClient performs authenticated HTTPS requests against udns-server validating against caFile.
type apiClient struct {
	http *http.Client
}

func newAPIClient(caPool *x509.CertPool, timeout time.Duration) *apiClient {
	return &apiClient{
		http: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				MaxIdleConns:    32,
				IdleConnTimeout: 30 * time.Second,
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					RootCAs:    caPool,
				},
			},
		},
	}
}

func (c *apiClient) doJSON(ctx context.Context, method, fullURL, cookie string, extraHeaders map[string]string, body any) (int, []byte, http.Header, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader) //nolint:gosec // G704: explicit E2E test server URL
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.Header.Set("Cookie", sessionCookieName+"="+cookie)
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("X-UDNS-Request", "web")
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req) //nolint:gosec // G704: explicit E2E test server URL
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, resp.Header, err
	}
	return resp.StatusCode, raw, resp.Header, nil
}

func (c *apiClient) signIn(ctx context.Context, baseURL, user, pass string) (string, error) {
	code, raw, hdr, err := c.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/session", "", nil, map[string]string{
		"username": user,
		"password": pass,
	})
	if err != nil {
		return "", err
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return "", fmt.Errorf("sign in %s: HTTP %d: %s", user, code, string(raw))
	}
	for _, sc := range hdr.Values("Set-Cookie") {
		if after, ok := strings.CutPrefix(sc, sessionCookieName+"="); ok {
			val, _, _ := strings.Cut(after, ";")
			if val != "" {
				return val, nil
			}
		}
	}
	return "", errors.New("sign in succeeded without session cookie")
}

func (c *apiClient) rotateBootstrapPassword(ctx context.Context, baseURL, user, oldPass, newPass string) (string, error) {
	cookie, err := c.signIn(ctx, baseURL, user, oldPass)
	if err != nil {
		return "", err
	}
	code, raw, _, err := c.doJSON(ctx, http.MethodPut, baseURL+"/api/v1/me/password", cookie, nil, map[string]string{
		"current_password": oldPass,
		"new_password":     newPass,
	})
	if err != nil {
		return "", err
	}
	if code != http.StatusNoContent && code != http.StatusOK {
		return "", fmt.Errorf("rotate password: HTTP %d: %s", code, string(raw))
	}
	return c.signIn(ctx, baseURL, user, newPass)
}

// buildDNSQuery packs a single-question DNS wire message with optional EDNS0 DO=1 using internal/dns (D-0024).
func buildDNSQuery(id uint16, qname string, qtype dns.Type, do bool) ([]byte, error) {
	n, err := dns.ParseName(qname)
	if err != nil {
		return nil, fmt.Errorf("parse qname %q: %w", qname, err)
	}
	var buf [512]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: id})
	if err := b.AddQuestion(dns.Question{Name: n, Type: qtype, Class: dns.ClassIN}); err != nil {
		return nil, err
	}
	if do {
		if err := b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true}); err != nil {
			return nil, err
		}
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(msg))
	copy(out, msg)
	return out, nil
}

// sendFramedDNS writes a 2-byte length-prefixed DNS query over an open TCP/TLS stream and reads one reply.
func sendFramedDNS(conn net.Conn, wire []byte, timeout time.Duration) (dns.Message, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	framed := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(wire))) //nolint:gosec // G115: DNS wire <= 65535
	copy(framed[2:], wire)
	if _, err := conn.Write(framed); err != nil {
		return dns.Message{}, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return dns.Message{}, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return dns.Message{}, err
	}
	var rep dns.Message
	if err := rep.Unpack(resp); err != nil {
		return dns.Message{}, fmt.Errorf("unpack DNS reply: %w", err)
	}
	return rep, nil
}

// exchangeUDP sends one DNS query over UDP and unpacks the reply.
func exchangeUDP(ctx context.Context, addr string, wire []byte) (dns.Message, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return dns.Message{}, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(wire); err != nil {
		return dns.Message{}, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return dns.Message{}, err
	}
	var rep dns.Message
	if err := rep.Unpack(buf[:n]); err != nil {
		return dns.Message{}, err
	}
	return rep, nil
}

// exchangeDoH executes a single RFC 8484 DoH request (GET or POST) and returns HTTP status, reply message, and headers.
func exchangeDoH(ctx context.Context, cli *http.Client, endpoint, method string, wire []byte, extraHeaders map[string]string) (int, dns.Message, http.Header, error) {
	var req *http.Request
	var err error
	if method == http.MethodGet {
		enc := base64.RawURLEncoding.EncodeToString(wire)
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?dns="+enc, nil) //nolint:gosec // G704: explicit E2E test DoH endpoint
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire)) //nolint:gosec // G704: explicit E2E test DoH endpoint
		if err == nil {
			req.Header.Set("Content-Type", "application/dns-message")
		}
	}
	if err != nil {
		return 0, dns.Message{}, nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := cli.Do(req) //nolint:gosec // G704: explicit E2E test DoH endpoint
	if err != nil {
		return 0, dns.Message{}, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, dns.Message{}, resp.Header, err
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, dns.Message{}, resp.Header, nil
	}
	var msg dns.Message
	if err := msg.Unpack(raw); err != nil {
		return resp.StatusCode, dns.Message{}, resp.Header, fmt.Errorf("unpack DoH reply: %w", err)
	}
	return resp.StatusCode, msg, resp.Header, nil
}

// extractAnswerValues returns all answer RRs matching qtype plus whether an RRSIG is present.
func extractAnswerValues(m *dns.Message, wantType dns.Type) ([]string, bool) {
	var vals []string
	var buf []byte
	hasSig := false
	for rec := range m.Records(dns.SectionAnswer) {
		if rec.Type == dns.TypeRRSIG {
			hasSig = true
			continue
		}
		if rec.Type == wantType {
			buf = dns.AppendData(buf[:0], rec.Type, rec.Data)
			vals = append(vals, string(buf))
		}
	}
	slices.Sort(vals)
	return vals, hasSig
}

// parsedCLIResult holds the normalized fields parsed from BIND dig or Knot kdig output.
type parsedCLIResult struct {
	RCode    string
	AA       bool
	Answers  []string
	HasRRSIG bool
}

// parseDigOrKdig parses both BIND 9 `dig` and Knot `kdig` textual output into a comparable result.
func parseDigOrKdig(output, wantType string) parsedCLIResult {
	var res parsedCLIResult
	inAnswer := false
	wantType = strings.ToUpper(wantType)
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, ";;") {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "status:") {
				if idx := strings.Index(lower, "status:"); idx >= 0 {
					rest := strings.TrimSpace(line[idx+len("status:"):])
					rc, _, _ := strings.Cut(rest, ",")
					rc = strings.Fields(rc)[0]
					res.RCode = strings.ToUpper(strings.TrimRight(rc, ";"))
				}
			}
			if strings.Contains(lower, "flags:") {
				if idx := strings.Index(lower, "flags:"); idx >= 0 {
					flagPart, _, _ := strings.Cut(lower[idx+len("flags:"):], ";")
					for _, f := range strings.Fields(flagPart) {
						if f == "aa" {
							res.AA = true
						}
					}
				}
			}
			inAnswer = strings.Contains(lower, "answer section:")
			continue
		}
		if strings.HasPrefix(line, ";") {
			continue
		}
		if !inAnswer {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		rrType := strings.ToUpper(fields[3])
		if rrType == "RRSIG" {
			res.HasRRSIG = true
			continue
		}
		if rrType == wantType {
			res.Answers = append(res.Answers, strings.Join(fields[4:], " "))
		}
	}
	slices.Sort(res.Answers)
	return res
}

// buildToolArgs constructs exact command-line arguments for BIND 9 dig or Knot kdig across all 5 transports.
func buildToolArgs(tool, mode, host string, port int, tlsHost, caFile, qname, qtype string, dnssec bool) []string {
	args := []string{"@" + host, "-p", strconv.Itoa(port)}
	if tool == "dig" {
		args = append(args, "+tries=1", "+time=5")
	} else {
		args = append(args, "+retry=0", "+timeout=5")
	}
	switch mode {
	case "udp":
		args = append(args, "+notcp")
	case "tcp":
		args = append(args, "+tcp")
	case "dot":
		args = append(args, "+tls", "+tls-ca="+caFile, "+tls-hostname="+tlsHost)
	case "doh-post":
		args = append(args, "+https=/dns-query", "+tls-ca="+caFile, "+tls-hostname="+tlsHost)
	case "doh-get":
		args = append(args, "+https-get=/dns-query", "+tls-ca="+caFile, "+tls-hostname="+tlsHost)
	}
	if dnssec {
		args = append(args, "+dnssec")
	}
	args = append(args, qname, qtype)
	return args
}

func runClientQuery(ctx context.Context, tool, mode, host string, port int, tlsHost, caFile, qname, qtype string, dnssec bool) (parsedCLIResult, string, error) {
	args := buildToolArgs(tool, mode, host, port, tlsHost, caFile, qname, qtype, dnssec)
	out, err := externalExec(ctx, tool, args...)
	if err != nil {
		return parsedCLIResult{}, out, fmt.Errorf("%s (%s) failed: %w\n%s", tool, mode, err, out)
	}
	return parseDigOrKdig(out, qtype), out, nil
}

// parseMetricSum returns the sum of all samples matching metricName and every required label substring.
func parseMetricSum(body, metricName string, labels ...string) (float64, bool) {
	var total float64
	found := false
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, metricName) {
			continue
		}
		// Ensure exact metric name boundary ('{' or space).
		if len(line) > len(metricName) && line[len(metricName)] != '{' && line[len(metricName)] != ' ' {
			continue
		}
		matched := true
		for _, lbl := range labels {
			if !strings.Contains(line, lbl) {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		v, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			continue
		}
		total += v
		found = true
	}
	return total, found
}

// queryLogRecord mirrors the JSON lines written by udns-server to query.log.
type queryLogRecord struct {
	Name      string  `json:"name"`
	Transport string  `json:"transport"`
	View      *string `json:"view"`
}

func checkQueryLogDotDoh(path string) error {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: explicit path passed via CLI flag
	if err != nil {
		return fmt.Errorf("read query.log %s: %w", path, err)
	}
	transports := map[string]int{}
	views := map[string]int{}
	defaultViews := 0
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec queryLogRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		transports[rec.Transport]++
		if rec.View == nil {
			defaultViews++
		} else {
			views[*rec.View]++
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	for _, tr := range []string{"udp", "tcp", "dot", "doh"} {
		if transports[tr] == 0 {
			return fmt.Errorf("query.log missing transport=%q (seen=%v)", tr, transports)
		}
	}
	for _, v := range []string{"net-corp", "geo-br"} {
		if views[v] == 0 {
			return fmt.Errorf("query.log missing view=%q (seen=%v, default=%d)", v, views, defaultViews)
		}
	}
	if defaultViews == 0 {
		return fmt.Errorf("query.log missing default view (null) entries (seen=%v)", views)
	}
	return nil
}

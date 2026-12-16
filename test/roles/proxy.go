package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// generateCertificate creates an ephemeral self-signed ECDSA P-256 certificate valid for localhost
// and the supplied host names and IP addresses.
func generateCertificate(hosts ...string) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return certPEM, keyPEM, nil
}

// writeCertificateFiles writes cert.pem and key.pem into dir with world-readable permissions so
// an unprivileged container user can read them through a read-only mount.
func writeCertificateFiles(dir string, hosts ...string) error {
	certPEM, keyPEM, err := generateCertificate(hosts...)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: container user 10001 reads through bind mount
		return err
	}
	for name, data := range map[string][]byte{"cert.pem": certPEM, "key.pem": keyPEM} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o644); err != nil { //nolint:gosec // G306: ephemeral test cert read by container user 10001
			return err
		}
		if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // G302: override restrictive host umask
			return err
		}
	}
	return nil
}

// reverseProxy builds a real HTTP reverse proxy that forwards requests to upstream, sets
// X-Forwarded-Proto to proto ("https" or "http"), sets X-Forwarded-For, and preserves encoded
// slashes (%2F) in the request path.
func reverseProxy(upstream *url.URL, proto string) http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.Host = pr.In.Host
			// Preserve the exact encoded path so %2F reaches udns-server unchanged.
			if pr.In.URL.RawPath != "" {
				pr.Out.URL.Path = pr.In.URL.Path
				pr.Out.URL.RawPath = pr.In.URL.RawPath
			}
			pr.Out.Header.Set("X-Forwarded-Proto", proto)
			if incoming := pr.In.Header.Get("X-Forwarded-For"); incoming != "" {
				pr.Out.Header.Set("X-Forwarded-For", incoming)
			} else if host, _, err := net.SplitHostPort(pr.In.RemoteAddr); err == nil {
				pr.Out.Header.Set("X-Forwarded-For", host)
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

// runProxy starts both an HTTPS reverse proxy listener and a plain HTTP reverse proxy listener
// pointing to upstream, and blocks until ctx is canceled.
func runProxy(ctx context.Context, httpsAddr, httpAddr, upstreamRaw string, out io.Writer) error {
	upstream, err := url.Parse(upstreamRaw)
	if err != nil {
		return fmt.Errorf("parse upstream %q: %w", upstreamRaw, err)
	}
	certPEM, keyPEM, err := generateCertificate("proxy", "udns-proxy")
	if err != nil {
		return fmt.Errorf("generate proxy certificate: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("load proxy certificate: %w", err)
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

	_, _ = fmt.Fprintf(out, "proxy: listening https=%s http=%s upstream=%s\n", tlsLn.Addr(), plainLn.Addr(), upstream)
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

// rawRequest sends an HTTP request with an exact raw path (preserving %2F or unescaped forms)
// without Go normalizing the URL path before sending.
func rawRequest(ctx context.Context, client *http.Client, method, baseURL, rawPath string, headers http.Header, body []byte) (*http.Response, error) {
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	reqPath, rawQuery, _ := strings.Cut(rawPath, "?")
	req, err := http.NewRequestWithContext(ctx, method, baseURL, byteReader(body))
	if err != nil {
		return nil, err
	}
	req.URL.Scheme = parsed.Scheme
	req.URL.Host = parsed.Host
	req.URL.RawQuery = rawQuery
	if unescaped, uerr := url.PathUnescape(reqPath); uerr == nil {
		req.URL.Path = unescaped
		req.URL.RawPath = reqPath
	} else {
		req.URL.Path = reqPath
		req.URL.RawPath = reqPath
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	return client.Do(req)
}

func byteReader(b []byte) io.Reader {
	if len(b) == 0 {
		return nil
	}
	return strings.NewReader(string(b))
}

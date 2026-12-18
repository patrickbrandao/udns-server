package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// proxyRoute maps one TLS listen address to the client IP injected in X-Forwarded-For.
type proxyRoute struct {
	ListenAddr string
	ClientIP   string
}

func parseProxyRoutes(spec string) ([]proxyRoute, error) {
	var routes []proxyRoute
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		addr, ip, ok := strings.Cut(item, "=")
		if !ok || strings.TrimSpace(addr) == "" || net.ParseIP(strings.TrimSpace(ip)) == nil {
			return nil, fmt.Errorf("invalid proxy route %q (want listenAddr=clientIP)", item)
		}
		routes = append(routes, proxyRoute{
			ListenAddr: strings.TrimSpace(addr),
			ClientIP:   strings.TrimSpace(ip),
		})
	}
	if len(routes) == 0 {
		return nil, errors.New("at least one proxy route is required")
	}
	return routes, nil
}

// buildTLSReverseProxyHandler forwards requests to upstream HTTP with trusted TLS proxy headers.
func buildTLSReverseProxyHandler(upstream *url.URL, forwardedFor string) http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-For", forwardedFor)
		},
	}
	return rp
}

// runTLSProxy starts one or more TLS reverse proxies terminating HTTPS (TLS 1.2+) and forwarding
// DoH requests over plain HTTP to upstreamURL with X-Forwarded-Proto: https and X-Forwarded-For.
func runTLSProxy(ctx context.Context, certFile, keyFile, upstreamURL, routesSpec string, out io.Writer) error {
	upstream, err := url.Parse(upstreamURL)
	if err != nil {
		return fmt.Errorf("parse upstream %q: %w", upstreamURL, err)
	}
	routes, err := parseProxyRoutes(routesSpec)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load proxy TLS cert: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}

	var servers []*http.Server
	var wg sync.WaitGroup
	errCh := make(chan error, len(routes))

	for _, r := range routes {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", r.ListenAddr)
		if err != nil {
			for _, s := range servers {
				_ = s.Close()
			}
			return fmt.Errorf("listen %s: %w", r.ListenAddr, err)
		}
		tlsLn := tls.NewListener(ln, tlsCfg)
		srv := &http.Server{
			Handler:           buildTLSReverseProxyHandler(upstream, r.ClientIP),
			ReadHeaderTimeout: 10 * time.Second,
		}
		servers = append(servers, srv)
		_, _ = fmt.Fprintf(out, "dotdoh [proxy]: listening on %s -> %s (X-Forwarded-For=%s)\n", ln.Addr(), upstreamURL, r.ClientIP)
		wg.Add(1)
		go func(s *http.Server, l net.Listener) {
			defer wg.Done()
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}(srv, tlsLn)
	}

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutCtx)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}

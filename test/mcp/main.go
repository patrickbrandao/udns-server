package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func main() {
	if err := runMain(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "mcp-e2e: %v\n", err)
		os.Exit(1)
	}
}

func runMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: mcp <cert|acme-ca|run> [flags]")
	}
	switch args[0] {
	case "cert":
		return cmdCert(args[1:], out)
	case "acme-ca":
		return cmdACMECA(ctx, args[1:], out)
	case "run":
		return cmdRun(ctx, args[1:], out)
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func cmdACMECA(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("acme-ca", flag.ContinueOnError)
	listen := fs.String("listen", ":8443", "TLS listen address")
	certPath := fs.String("cert", "", "server TLS cert path")
	keyPath := fs.String("key", "", "server TLS key path")
	caCert := fs.String("ca-cert", "", "CA cert path")
	caKey := fs.String("ca-key", "", "CA key path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *certPath == "" || *keyPath == "" || *caCert == "" || *caKey == "" {
		return errors.New("acme-ca requires -cert, -key, -ca-cert, and -ca-key")
	}
	return serveMockACME(ctx, *listen, *certPath, *keyPath, *caCert, *caKey, out)
}

func cmdCert(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("cert", flag.ContinueOnError)
	dir := fs.String("dir", "", "output directory for PKI")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("cert requires -dir")
	}
	if err := generateTestPKI(*dir); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "mcp: generated test PKI in %s\n", *dir)
	return nil
}

func cmdRun(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	httpsURL := fs.String("https", "", "server HTTPS base URL (default lifecycle mode)")
	httpsDisabledURL := fs.String("https-disabled", "", "server HTTPS base URL with mcp.key_management=disabled")
	httpsFullURL := fs.String("https-full", "", "server HTTPS base URL with mcp.key_management=full")
	httpsNoPrivURL := fs.String("https-nopriv", "", "server HTTPS base URL with mcp.key_management=full and mcp.zone_certificates_private_key=false")
	httpURL := fs.String("http", "", "server plain HTTP base URL (published port)")
	caPath := fs.String("ca", "", "test CA certificate path")
	caKeyPath := fs.String("ca-key", "", "test CA private key path (used to sign CSRs)")
	user := fs.String("user", "admin", "admin username")
	pass := fs.String("pass", "", "initial admin password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *httpsURL == "" || *pass == "" {
		return errors.New("run requires -https and -pass")
	}
	hc, err := newHTTPClient(*caPath, 20*time.Second)
	if err != nil {
		return err
	}
	rest := &restClient{base: *httpsURL, http: hc}
	actors, err := provisionActors(ctx, rest, *user, *pass)
	if err != nil {
		return err
	}

	httpsMCP := strings.TrimRight(*httpsURL, "/") + "/mcp"
	httpMCP := ""
	if *httpURL != "" {
		httpMCP = strings.TrimRight(*httpURL, "/") + "/mcp"
	}
	disabledMCP := ""
	if *httpsDisabledURL != "" {
		disabledMCP = strings.TrimRight(*httpsDisabledURL, "/") + "/mcp"
		if err := waitPeerMCPReady(ctx, disabledMCP, hc, actors.globalAdmin); err != nil {
			return fmt.Errorf("wait disabled MCP peer: %w", err)
		}
	}
	fullMCP := ""
	var fullRest *restClient
	if *httpsFullURL != "" {
		fullMCP = strings.TrimRight(*httpsFullURL, "/") + "/mcp"
		fullRest = &restClient{base: *httpsFullURL, http: hc}
		if err := waitPeerMCPReady(ctx, fullMCP, hc, actors.globalAdmin); err != nil {
			return fmt.Errorf("wait full MCP peer: %w", err)
		}
	}
	noPrivMCP := ""
	if *httpsNoPrivURL != "" {
		noPrivMCP = strings.TrimRight(*httpsNoPrivURL, "/") + "/mcp"
		if err := waitPeerMCPReady(ctx, noPrivMCP, hc, actors.globalAdmin); err != nil {
			return fmt.Errorf("wait nopriv MCP peer: %w", err)
		}
	}

	if err := checkTransportAndAuth(ctx, httpMCP, httpsMCP, hc, actors, out); err != nil {
		return err
	}
	if err := checkAllToolsAndHistoryOrigin(ctx, httpsMCP, hc, rest, actors, out); err != nil {
		return err
	}
	if err := checkKeyManagementModesAnd20Tools(ctx, keyModesConfig{
		lifecycleMCP: httpsMCP,
		disabledMCP:  disabledMCP,
		fullMCP:      fullMCP,
		fullRest:     fullRest,
		caCertPath:   *caPath,
		caKeyPath:    *caKeyPath,
	}, hc, actors, out); err != nil {
		return err
	}
	if err := checkZoneCert22ToolsAndPolicies(ctx, fullMCP, noPrivMCP, fullRest, *caPath, *caKeyPath, hc, actors, out); err != nil {
		return err
	}
	if err := checkPromptInjectionIsolation(ctx, httpsMCP, fullMCP, hc, actors, out); err != nil {
		return err
	}
	if err := checkFullRoleMatrix(ctx, httpsMCP, fullMCP, hc, actors, out); err != nil {
		return err
	}
	return nil
}

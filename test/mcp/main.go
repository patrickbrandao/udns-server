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
		return errors.New("usage: mcp <cert|run> [flags]")
	}
	switch args[0] {
	case "cert":
		return cmdCert(args[1:], out)
	case "run":
		return cmdRun(ctx, args[1:], out)
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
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
	httpsURL := fs.String("https", "", "server HTTPS base URL")
	httpURL := fs.String("http", "", "server plain HTTP base URL (published port)")
	caPath := fs.String("ca", "", "test CA certificate path")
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

	if err := checkTransportAndAuth(ctx, httpMCP, httpsMCP, hc, actors, out); err != nil {
		return err
	}
	if err := checkAllTenToolsAndHistoryOrigin(ctx, httpsMCP, hc, rest, actors, out); err != nil {
		return err
	}
	if err := checkPromptInjectionIsolation(ctx, httpsMCP, hc, actors, out); err != nil {
		return err
	}
	if err := checkFullRoleMatrix(ctx, httpsMCP, hc, actors, out); err != nil {
		return err
	}
	return nil
}

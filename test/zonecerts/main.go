package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := runMain(ctx, os.Args[1:], os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintf(os.Stderr, "zonecerts-e2e: %v\n", err)
		os.Exit(1)
	}
}

func runMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: zonecerts <cert|acme-server|dns-mock|run-main|run-rolling-before|run-rolling-after|proc-mem|scan-secrets> [flags]")
	}
	switch args[0] {
	case "cert":
		return cmdCert(args[1:], out)
	case "acme-server":
		return cmdACMEServer(ctx, args[1:], out)
	case "dns-mock":
		return cmdDNSMock(ctx, args[1:], out)
	case "run-main":
		return cmdRunMain(ctx, args[1:], out)
	case "run-rolling-before":
		return cmdRunRolling(ctx, args[1:], false, out)
	case "run-rolling-after":
		return cmdRunRolling(ctx, args[1:], true, out)
	case "proc-mem":
		return cmdProcMem(args[1:], out)
	case "scan-secrets":
		return cmdScanSecrets(args[1:], out)
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func cmdCert(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("cert", flag.ContinueOnError)
	dir := fs.String("dir", "", "output directory for PKI")
	hosts := fs.String("hosts", "localhost,127.0.0.1", "comma-separated DNS/IP SANs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("cert requires -dir")
	}
	var hostList []string
	for _, h := range strings.Split(*hosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hostList = append(hostList, h)
		}
	}
	if err := generateTestPKI(*dir, hostList); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "zonecerts: generated test PKI in %s\n", *dir)
	return nil
}

func cmdACMEServer(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("acme-server", flag.ContinueOnError)
	listen := fs.String("listen", ":8443", "HTTPS ACME listen address")
	control := fs.String("control", ":8091", "HTTP control listen address")
	certPath := fs.String("cert", "", "server TLS cert PEM path")
	keyPath := fs.String("key", "", "server TLS key PEM path")
	caCert := fs.String("ca-cert", "", "CA cert PEM path")
	caKey := fs.String("ca-key", "", "CA key PEM path")
	dnsTargets := fs.String("dns-targets", "", "comma-separated DNS server addresses for dns-01 TXT checks")
	eabKID := fs.String("eab-kid", "", "expected EAB kid for /eab/directory")
	eabHMAC := fs.String("eab-hmac", "", "expected base64url EAB HMAC key for /eab/directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *certPath == "" || *keyPath == "" || *caCert == "" || *caKey == "" {
		return errors.New("acme-server requires -cert, -key, -ca-cert, and -ca-key")
	}
	var targets []string
	for _, t := range strings.Split(*dnsTargets, ",") {
		if t = strings.TrimSpace(t); t != "" {
			targets = append(targets, t)
		}
	}
	return serveMockACME(ctx, acmeMockConfig{
		ListenAddr:  *listen,
		ControlAddr: *control,
		TLSCertPath: *certPath,
		TLSKeyPath:  *keyPath,
		CACertPath:  *caCert,
		CAKeyPath:   *caKey,
		DNSTargets:  targets,
		EABKID:      *eabKID,
		EABHMAC:     *eabHMAC,
	}, out)
}

func cmdDNSMock(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("dns-mock", flag.ContinueOnError)
	listen := fs.String("listen", ":53", "UDP/TCP DNS listen address")
	control := fs.String("control", ":8092", "HTTP control listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return serveDNSMock(ctx, *listen, *control, out)
}

func cmdRunMain(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run-main", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "JSON config path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return errors.New("run-main requires -config")
	}
	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		return err
	}
	var cfg suiteConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse run-main config: %w", err)
	}
	return runAllMainScenarios(ctx, cfg, out)
}

func cmdRunRolling(ctx context.Context, args []string, after bool, out io.Writer) error {
	fs := flag.NewFlagSet("run-rolling", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "JSON rolling config path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return errors.New("run-rolling requires -config")
	}
	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		return err
	}
	var cfg rollingConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse rolling config: %w", err)
	}
	if after {
		return runRollingAfter(ctx, cfg, out)
	}
	return runRollingBefore(ctx, cfg, out)
}

func cmdProcMem(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("proc-mem", flag.ContinueOnError)
	label := fs.String("label", "node", "node label")
	maxMiB := fs.Float64("max-mib", 256, "maximum peak memory in MiB")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return checkContainerMemory(*label, *maxMiB, out)
}

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func cmdScanSecrets(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("scan-secrets", flag.ContinueOnError)
	statePath := fs.String("state", "", "state JSON path with secret canaries")
	var dirs, masterKeys stringListFlag
	fs.Var(&dirs, "dir", "directory to recursively scan")
	fs.Var(&masterKeys, "master-key", "master.key file path to include as canary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *statePath == "" || len(dirs) == 0 {
		return errors.New("scan-secrets requires -state and at least one -dir")
	}
	return scanLogsForSecrets(*statePath, dirs, masterKeys, out)
}

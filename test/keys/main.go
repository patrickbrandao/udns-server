package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

type stringListFlag []string

func (f *stringListFlag) String() string { return strings.Join(*f, ",") }
func (f *stringListFlag) Set(v string) error {
	if v != "" {
		*f = append(*f, v)
	}
	return nil
}

func splitCSV(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	if err := runCLI(os.Args[1:], os.Stdout); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "keys-e2e: %v\n", err)
		os.Exit(1)
	}
}

func runCLI(args []string, out io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runMain(ctx, args, out)
}

func runMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: keys <cert|pick-ip|run-main|run-acme|rotate-master|verify-restart|proc-mem|scan-secrets> [flags]")
	}
	switch args[0] {
	case "cert":
		return cmdCert(args[1:], out)
	case "pick-ip":
		return cmdPickIP(args[1:], out)
	case "run-main":
		return cmdRunMain(ctx, args[1:], out)
	case "run-acme":
		return cmdRunACME(ctx, args[1:], out)
	case "rotate-master":
		return cmdRotateMaster(ctx, args[1:], out)
	case "verify-restart":
		return cmdVerifyRestart(ctx, args[1:], out)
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
	dir := fs.String("dir", "", "output directory for PKI and pebble-config.json")
	hosts := fs.String("hosts", "ns1,ns2,localhost,127.0.0.1", "comma-separated SAN hosts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("cert requires -dir")
	}
	if err := generateTestPKI(*dir, splitCSV(*hosts)); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "keys: generated test PKI in %s\n", *dir)
	return nil
}

func cmdPickIP(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("pick-ip", flag.ContinueOnError)
	subnet := fs.String("subnet", "", "Docker bridge IPv4 subnet CIDR")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ip, err := pickFreeIP(*subnet)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, ip)
	return nil
}

func cmdRunMain(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run-main", flag.ContinueOnError)
	var opts mainSuiteOpts
	fs.StringVar(&opts.ns1URL, "ns1-url", "", "ns1 HTTPS base URL (mcp.key_management=full)")
	fs.StringVar(&opts.ns2URL, "ns2-url", "", "ns2 HTTPS base URL (mcp.key_management=lifecycle)")
	fs.StringVar(&opts.ns1DNS, "ns1-dns", "", "ns1 DNS host:port")
	fs.StringVar(&opts.ns2DNS, "ns2-dns", "", "ns2 DNS host:port")
	fs.StringVar(&opts.ns1DoT, "ns1-dot", "", "ns1 DoT host:port")
	fs.StringVar(&opts.ns1DoQ, "ns1-doq", "", "ns1 DoQ host:port")
	fs.StringVar(&opts.caCertPath, "ca", "", "test CA certificate path")
	fs.StringVar(&opts.caKeyPath, "ca-key", "", "test CA private key path")
	fs.StringVar(&opts.bootPass, "boot-pass", "", "initial admin password")
	fs.StringVar(&opts.permPass, "perm-pass", "", "permanent admin password")
	fs.StringVar(&opts.acme1IP, "acme1-ip", "", "static IP for acme1.keys.test")
	fs.StringVar(&opts.stateOut, "state-out", "", "output JSON state file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.ns1URL == "" || opts.ns2URL == "" || opts.ns1DNS == "" || opts.ns2DNS == "" ||
		opts.ns1DoT == "" || opts.ns1DoQ == "" || opts.caCertPath == "" || opts.caKeyPath == "" ||
		opts.bootPass == "" || opts.permPass == "" || opts.stateOut == "" {
		return errors.New("run-main requires -ns1-url, -ns2-url, -ns1-dns, -ns2-dns, -ns1-dot, -ns1-doq, -ca, -ca-key, -boot-pass, -perm-pass, and -state-out")
	}
	opts.ns1URL = strings.TrimRight(opts.ns1URL, "/")
	opts.ns2URL = strings.TrimRight(opts.ns2URL, "/")
	return runMainSuite(ctx, opts, out)
}

func cmdRunACME(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run-acme", flag.ContinueOnError)
	acmeURL := fs.String("acme-url", "", "acme1 HTTPS URL (https://acme1.keys.test:2443)")
	acmeAddr := fs.String("acme-addr", "", "acme1 host:port for TLS dial")
	pebbleMgmt := fs.String("pebble-mgmt", "", "Pebble management HTTPS URL")
	caPath := fs.String("ca", "", "test CA certificate path (for Pebble mgmt)")
	bootPass := fs.String("boot-pass", "", "acme1 initial admin password")
	permPass := fs.String("perm-pass", "", "acme1 permanent admin password")
	statePath := fs.String("state", "", "persisted state JSON path")
	logDir := fs.String("log-dir", "", "directory for exported audit/access logs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *acmeURL == "" || *acmeAddr == "" || *pebbleMgmt == "" || *caPath == "" ||
		*bootPass == "" || *permPass == "" || *statePath == "" || *logDir == "" {
		return errors.New("run-acme requires -acme-url, -acme-addr, -pebble-mgmt, -ca, -boot-pass, -perm-pass, -state, and -log-dir")
	}
	return runACMESuite(ctx, strings.TrimRight(*acmeURL, "/"), *acmeAddr, strings.TrimRight(*pebbleMgmt, "/"),
		*caPath, *bootPass, *permPass, *statePath, *logDir, out)
}

func cmdRotateMaster(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("rotate-master", flag.ContinueOnError)
	ns1URL := fs.String("ns1-url", "", "ns1 HTTPS base URL")
	caPath := fs.String("ca", "", "test CA certificate path")
	statePath := fs.String("state", "", "persisted state JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ns1URL == "" || *caPath == "" || *statePath == "" {
		return errors.New("rotate-master requires -ns1-url, -ca, and -state")
	}
	return runRotateMasterKey(ctx, strings.TrimRight(*ns1URL, "/"), *caPath, *statePath, out)
}

func cmdVerifyRestart(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify-restart", flag.ContinueOnError)
	ns1URL := fs.String("ns1-url", "", "ns1 HTTPS base URL")
	ns2URL := fs.String("ns2-url", "", "ns2 HTTPS base URL")
	ns1DNS := fs.String("ns1-dns", "", "ns1 DNS host:port")
	ns1DoT := fs.String("ns1-dot", "", "ns1 DoT host:port")
	ns1DoQ := fs.String("ns1-doq", "", "ns1 DoQ host:port")
	caPath := fs.String("ca", "", "test CA certificate path")
	statePath := fs.String("state", "", "persisted state JSON path")
	logDir := fs.String("log-dir", "", "directory for exported audit/access logs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ns1URL == "" || *ns2URL == "" || *ns1DNS == "" || *ns1DoT == "" || *ns1DoQ == "" ||
		*caPath == "" || *statePath == "" || *logDir == "" {
		return errors.New("verify-restart requires -ns1-url, -ns2-url, -ns1-dns, -ns1-dot, -ns1-doq, -ca, -state, and -log-dir")
	}
	return runVerifyRestart(ctx, strings.TrimRight(*ns1URL, "/"), strings.TrimRight(*ns2URL, "/"),
		*ns1DNS, *ns1DoT, *ns1DoQ, *caPath, *statePath, *logDir, out)
}

func cmdProcMem(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("proc-mem", flag.ContinueOnError)
	label := fs.String("label", "keys", "container label")
	maxMiB := fs.Int64("max-mib", 256, "maximum cgroup memory.peak in MiB")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return checkProcMem(*label, *maxMiB, out)
}

func cmdScanSecrets(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("scan-secrets", flag.ContinueOnError)
	var dirs, secretFiles stringListFlag
	statePath := fs.String("state", "", "optional persisted state JSON path containing runtime secret canaries")
	fs.Var(&dirs, "dir", "log directory to scan (repeatable)")
	fs.Var(&secretFiles, "secret-file", "label=path secret file to scan for (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(dirs) == 0 {
		return errors.New("scan-secrets requires at least one -dir")
	}
	secrets := make(map[string]string)
	if *statePath != "" {
		st, err := loadState(*statePath)
		if err != nil {
			return err
		}
		for k, v := range st.Canaries {
			if len(v) >= 8 {
				secrets[k] = v
			}
		}
	}
	for _, env := range os.Environ() {
		k, v, ok := strings.Cut(env, "=")
		if !ok || len(v) < 8 {
			continue
		}
		if strings.HasPrefix(k, "KEYS_SECRET_") || k == "UDNS_ADMIN_PASSWORD" || k == "UDNS_SYNC_GROUP_SECRET" {
			secrets[k] = v
		}
	}
	for _, sf := range secretFiles {
		label, path, ok := strings.Cut(sf, "=")
		if !ok || label == "" || path == "" {
			return fmt.Errorf("invalid -secret-file %q (want label=path)", sf)
		}
		forms, err := loadSecretFileForms(label, path)
		if err != nil {
			return err
		}
		for k, v := range forms {
			secrets[k] = v
		}
	}
	scanned, err := scanLogsForSecrets(dirs, secrets)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "keys [7/7 zero-leak]: scanned %d log file(s) across %d dir(s) against %d secret canaries — 0 leaks\n",
		scanned, len(dirs), len(secrets))
	return nil
}

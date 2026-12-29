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
	if v == "" {
		return nil
	}
	*f = append(*f, v)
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
		_, _ = fmt.Fprintf(os.Stderr, "multitenancy-e2e: %v\n", err)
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
		return errors.New("usage: multitenancy <cert|matrix|rolling-before|rolling-after|proc-mem|scan-secrets> [flags]")
	}
	switch args[0] {
	case "cert":
		return cmdCert(args[1:], out)
	case "matrix":
		return cmdMatrix(ctx, args[1:], out)
	case "rolling-before":
		return cmdRollingBefore(ctx, args[1:], out)
	case "rolling-after":
		return cmdRollingAfter(ctx, args[1:], out)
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
	dir := fs.String("dir", "", "output directory for ca.crt, cert.pem, key.pem")
	hosts := fs.String("hosts", "mt,ns-new,ns-old,127.0.0.1,localhost", "comma-separated SAN hosts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("cert requires -dir")
	}
	if err := generateTestPKI(*dir, splitCSV(*hosts)); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "multitenancy: generated test PKI in %s\n", *dir)
	return nil
}

func cmdMatrix(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("matrix", flag.ContinueOnError)
	url := fs.String("url", "", "v0.16.0 server HTTPS base URL")
	ca := fs.String("ca", "", "CA certificate path")
	bootPass := fs.String("boot-pass", "", "initial admin password")
	permPass := fs.String("perm-pass", "", "permanent admin password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *url == "" || *ca == "" || *bootPass == "" || *permPass == "" {
		return errors.New("matrix requires -url, -ca, -boot-pass, and -perm-pass")
	}
	return runMatrix(ctx, matrixOptions{
		baseURL:  strings.TrimRight(*url, "/"),
		caPath:   *ca,
		bootPass: *bootPass,
		permPass: *permPass,
	}, out)
}

func cmdRollingBefore(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("rolling-before", flag.ContinueOnError)
	newURL := fs.String("new-url", "", "ns-new (v0.16.0) HTTPS base URL")
	oldURL := fs.String("old-url", "", "ns-old (v0.15.0) HTTPS base URL")
	oldDNS := fs.String("old-dns", "", "ns-old DNS UDP address (host:port)")
	newMetrics := fs.String("new-metrics", "", "ns-new metrics HTTP base URL")
	oldMetrics := fs.String("old-metrics", "", "ns-old metrics HTTP base URL")
	ca := fs.String("ca", "", "CA certificate path")
	bootPass := fs.String("boot-pass", "", "initial admin password")
	permPass := fs.String("perm-pass", "", "permanent admin password")
	state := fs.String("state", "", "output JSON state path for rolling-after")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *newURL == "" || *oldURL == "" || *oldDNS == "" || *ca == "" || *bootPass == "" || *permPass == "" || *state == "" {
		return errors.New("rolling-before requires -new-url, -old-url, -old-dns, -ca, -boot-pass, -perm-pass, and -state")
	}
	return runRollingBefore(ctx, rollingOptions{
		newURL:     strings.TrimRight(*newURL, "/"),
		oldURL:     strings.TrimRight(*oldURL, "/"),
		oldDNS:     *oldDNS,
		newMetrics: strings.TrimRight(*newMetrics, "/"),
		oldMetrics: strings.TrimRight(*oldMetrics, "/"),
		caPath:     *ca,
		bootPass:   *bootPass,
		permPass:   *permPass,
		statePath:  *state,
	}, out)
}

func cmdRollingAfter(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("rolling-after", flag.ContinueOnError)
	newURL := fs.String("new-url", "", "ns-new (v0.16.0) HTTPS base URL")
	oldURL := fs.String("old-url", "", "ns-old (upgraded v0.16.0) HTTPS base URL")
	newDNS := fs.String("new-dns", "", "ns-new DNS UDP address (host:port)")
	oldDNS := fs.String("old-dns", "", "ns-old DNS UDP address (host:port)")
	newMetrics := fs.String("new-metrics", "", "ns-new metrics HTTP base URL")
	oldMetrics := fs.String("old-metrics", "", "ns-old metrics HTTP base URL")
	ca := fs.String("ca", "", "CA certificate path")
	permPass := fs.String("perm-pass", "", "permanent admin password")
	state := fs.String("state", "", "input JSON state path from rolling-before")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *newURL == "" || *oldURL == "" || *ca == "" || *permPass == "" || *state == "" {
		return errors.New("rolling-after requires -new-url, -old-url, -ca, -perm-pass, and -state")
	}
	return runRollingAfter(ctx, rollingOptions{
		newURL:     strings.TrimRight(*newURL, "/"),
		oldURL:     strings.TrimRight(*oldURL, "/"),
		newDNS:     *newDNS,
		oldDNS:     *oldDNS,
		newMetrics: strings.TrimRight(*newMetrics, "/"),
		oldMetrics: strings.TrimRight(*oldMetrics, "/"),
		caPath:     *ca,
		permPass:   *permPass,
		statePath:  *state,
	}, out)
}

func cmdProcMem(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("proc-mem", flag.ContinueOnError)
	label := fs.String("label", "multitenancy", "label")
	maxMiB := fs.Int64("max-mib", 256, "maximum cgroup memory.peak in MiB")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return checkProcMem(*label, *maxMiB, out)
}

func cmdScanSecrets(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("scan-secrets", flag.ContinueOnError)
	var dirs, secretFiles stringListFlag
	fs.Var(&dirs, "dir", "log directory to scan (repeatable)")
	fs.Var(&secretFiles, "secret-file", "label=path secret file to scan for (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(dirs) == 0 {
		return errors.New("scan-secrets requires at least one -dir")
	}
	extras := map[string]string{}
	for _, env := range os.Environ() {
		k, v, ok := strings.Cut(env, "=")
		if !ok || len(v) < 8 {
			continue
		}
		if strings.HasPrefix(k, "MT_SECRET_") || k == "UDNS_ADMIN_PASSWORD" || k == "UDNS_SYNC_GROUP_SECRET" {
			extras[k] = v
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
			extras[k] = v
		}
	}
	totalScanned := 0
	for _, d := range dirs {
		n, err := scanLogDirForSecrets(d, extras)
		if err != nil {
			return err
		}
		totalScanned += n
	}
	_, _ = fmt.Fprintf(out, "multitenancy [secrets]: scanned %d log file(s) across %d dir(s) against %d secrets — 0 leaks\n",
		totalScanned, len(dirs), len(extras))
	return nil
}

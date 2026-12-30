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
	"time"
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
		_, _ = fmt.Fprintf(os.Stderr, "generate-e2e: %v\n", err)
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
		return errors.New("usage: generate <cert|run-main|sign-v6|bench-v6|run-dnssec-xfr|run-water-torture|rolling-before|rolling-after|proc-mem|scan-secrets> [flags]")
	}
	switch args[0] {
	case "cert":
		return cmdCert(args[1:], out)
	case "run-main":
		return cmdRunMain(ctx, args[1:], out)
	case "sign-v6":
		return cmdSignV6(ctx, args[1:], out)
	case "bench-v6":
		return cmdBenchV6(ctx, args[1:], out)
	case "run-dnssec-xfr":
		return cmdRunDNSSECXFR(ctx, args[1:], out)
	case "run-water-torture":
		return cmdRunWaterTorture(ctx, args[1:], out)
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
	dir := fs.String("dir", "", "output directory for PKI")
	hosts := fs.String("hosts", "ns1,ns2,wt,roll-new,roll-old,localhost,127.0.0.1", "comma-separated SAN hosts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("cert requires -dir")
	}
	if err := generateTestPKI(*dir, splitCSV(*hosts)); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "generate: generated test PKI in %s\n", *dir)
	return nil
}

func cmdRunMain(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run-main", flag.ContinueOnError)
	var opts mainOpts
	fs.StringVar(&opts.ns1URL, "ns1-url", "", "ns1 HTTPS base URL")
	fs.StringVar(&opts.ns2URL, "ns2-url", "", "ns2 HTTPS base URL")
	fs.StringVar(&opts.ns1DNS, "ns1-dns", "", "ns1 DNS host:port")
	fs.StringVar(&opts.ns2DNS, "ns2-dns", "", "ns2 DNS host:port")
	fs.StringVar(&opts.caPath, "ca", "", "test CA cert path")
	fs.StringVar(&opts.bootPass, "boot-pass", "", "initial admin password")
	fs.StringVar(&opts.permPass, "perm-pass", "", "permanent admin password")
	fs.StringVar(&opts.stateOut, "state-out", "", "output state JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.ns1URL == "" || opts.ns2URL == "" || opts.ns1DNS == "" || opts.ns2DNS == "" ||
		opts.caPath == "" || opts.bootPass == "" || opts.permPass == "" || opts.stateOut == "" {
		return errors.New("run-main requires -ns1-url, -ns2-url, -ns1-dns, -ns2-dns, -ca, -boot-pass, -perm-pass, and -state-out")
	}
	return runMainScenarios(ctx, opts, out)
}

func cmdSignV6(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sign-v6", flag.ContinueOnError)
	var opts dnssecXFRPhaseOpts
	fs.StringVar(&opts.ns1URL, "ns1-url", "", "ns1 HTTPS base URL")
	fs.StringVar(&opts.ns2URL, "ns2-url", "", "ns2 HTTPS base URL")
	fs.StringVar(&opts.ns1DNS, "ns1-dns", "", "ns1 DNS host:port")
	fs.StringVar(&opts.ns2DNS, "ns2-dns", "", "ns2 DNS host:port")
	fs.StringVar(&opts.caPath, "ca", "", "test CA cert path")
	fs.StringVar(&opts.statePath, "state", "", "state JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.ns1URL == "" || opts.ns2URL == "" || opts.ns1DNS == "" || opts.ns2DNS == "" || opts.caPath == "" || opts.statePath == "" {
		return errors.New("sign-v6 requires -ns1-url, -ns2-url, -ns1-dns, -ns2-dns, -ca, and -state")
	}
	return signIPv6ZonesForBench(ctx, opts, out)
}

func cmdBenchV6(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("bench-v6", flag.ContinueOnError)
	var opts benchV6Options
	fs.StringVar(&opts.dnsAddr, "dns", "", "DNS host:port")
	fs.StringVar(&opts.metricsURL, "metrics", "", "metrics HTTP base URL")
	fs.BoolVar(&opts.signed, "signed", false, "run DO=1 warm-LRU signed IPv6 /64 benchmark")
	fs.IntVar(&opts.count, "count", 0, "number of IPv6 addresses (x2 for PTR+AAAA)")
	fs.IntVar(&opts.workers, "workers", 24, "number of concurrent UDP workers")
	fs.IntVar(&opts.targetQPS, "target-qps", 11500, "target QPS")
	fs.Float64Var(&opts.minQPS, "min-qps", 10000, "minimum passing QPS")
	fs.DurationVar(&opts.warmup, "warmup", 2*time.Second, "warmup duration")
	fs.DurationVar(&opts.duration, "duration", 6*time.Second, "measurement duration")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.dnsAddr == "" || opts.metricsURL == "" {
		return errors.New("bench-v6 requires -dns and -metrics")
	}
	return runBenchV6(ctx, opts, out)
}

func cmdRunDNSSECXFR(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run-dnssec-xfr", flag.ContinueOnError)
	var opts dnssecXFRPhaseOpts
	fs.StringVar(&opts.ns1URL, "ns1-url", "", "ns1 HTTPS base URL")
	fs.StringVar(&opts.ns2URL, "ns2-url", "", "ns2 HTTPS base URL")
	fs.StringVar(&opts.ns1DNS, "ns1-dns", "", "ns1 DNS host:port")
	fs.StringVar(&opts.ns2DNS, "ns2-dns", "", "ns2 DNS host:port")
	fs.StringVar(&opts.caPath, "ca", "", "test CA cert path")
	fs.StringVar(&opts.statePath, "state", "", "state JSON path")
	fs.StringVar(&opts.logDir, "log-dir", "", "exported audit/access logs directory")
	fs.StringVar(&opts.subnet, "subnet", "", "Docker bridge CIDR for AXFR allow_transfer")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.ns1URL == "" || opts.ns2URL == "" || opts.ns1DNS == "" || opts.ns2DNS == "" || opts.caPath == "" || opts.statePath == "" {
		return errors.New("run-dnssec-xfr requires -ns1-url, -ns2-url, -ns1-dns, -ns2-dns, -ca, and -state")
	}
	return runDNSSECAndXFRScenarios(ctx, opts, out)
}

func cmdRunWaterTorture(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run-water-torture", flag.ContinueOnError)
	var opts waterTortureOpts
	fs.StringVar(&opts.wtURL, "url", "", "wt HTTPS base URL")
	fs.StringVar(&opts.wtDNS, "dns", "", "wt DNS host:port")
	fs.StringVar(&opts.wtMetrics, "metrics", "", "wt metrics HTTP base URL")
	fs.StringVar(&opts.caPath, "ca", "", "test CA cert path")
	fs.StringVar(&opts.bootPass, "boot-pass", "", "initial admin password")
	fs.StringVar(&opts.permPass, "perm-pass", "", "permanent admin password")
	fs.StringVar(&opts.logDir, "log-dir", "", "exported audit/access logs directory")
	fs.IntVar(&opts.floodTotal, "flood", 1600, "random nonexistent flood queries")
	fs.IntVar(&opts.probeTarget, "probes", 120, "minimum legitimate probes per class")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.wtURL == "" || opts.wtDNS == "" || opts.wtMetrics == "" || opts.caPath == "" || opts.bootPass == "" || opts.permPass == "" {
		return errors.New("run-water-torture requires -url, -dns, -metrics, -ca, -boot-pass, and -perm-pass")
	}
	return runWaterTortureScenario(ctx, opts, out)
}

func cmdRollingBefore(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("rolling-before", flag.ContinueOnError)
	var opts rollingOpts
	fs.StringVar(&opts.newURL, "new-url", "", "roll-new HTTPS URL")
	fs.StringVar(&opts.oldURL, "old-url", "", "roll-old HTTPS URL")
	fs.StringVar(&opts.newDNS, "new-dns", "", "roll-new DNS host:port")
	fs.StringVar(&opts.oldDNS, "old-dns", "", "roll-old DNS host:port")
	fs.StringVar(&opts.newMetrics, "new-metrics", "", "roll-new metrics HTTP URL")
	fs.StringVar(&opts.oldMetrics, "old-metrics", "", "roll-old metrics HTTP URL")
	fs.StringVar(&opts.caPath, "ca", "", "test CA cert path")
	fs.StringVar(&opts.bootPass, "boot-pass", "", "initial admin password")
	fs.StringVar(&opts.permPass, "perm-pass", "", "permanent admin password")
	fs.StringVar(&opts.statePath, "state", "", "state JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.newURL == "" || opts.oldURL == "" || opts.newDNS == "" || opts.oldDNS == "" ||
		opts.newMetrics == "" || opts.oldMetrics == "" || opts.caPath == "" || opts.bootPass == "" || opts.permPass == "" || opts.statePath == "" {
		return errors.New("rolling-before requires all node URLs, metrics, -ca, -boot-pass, -perm-pass, and -state")
	}
	return runRollingBefore(ctx, opts, out)
}

func cmdRollingAfter(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("rolling-after", flag.ContinueOnError)
	var opts rollingOpts
	fs.StringVar(&opts.newURL, "new-url", "", "roll-new HTTPS URL")
	fs.StringVar(&opts.oldURL, "old-url", "", "roll-old HTTPS URL")
	fs.StringVar(&opts.newDNS, "new-dns", "", "roll-new DNS host:port")
	fs.StringVar(&opts.oldDNS, "old-dns", "", "roll-old DNS host:port")
	fs.StringVar(&opts.newMetrics, "new-metrics", "", "roll-new metrics HTTP URL")
	fs.StringVar(&opts.oldMetrics, "old-metrics", "", "roll-old metrics HTTP URL")
	fs.StringVar(&opts.caPath, "ca", "", "test CA cert path")
	fs.StringVar(&opts.statePath, "state", "", "state JSON path")
	fs.StringVar(&opts.logDir, "log-dir", "", "exported audit/access logs directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.newURL == "" || opts.oldURL == "" || opts.newDNS == "" || opts.oldDNS == "" ||
		opts.newMetrics == "" || opts.oldMetrics == "" || opts.caPath == "" || opts.statePath == "" {
		return errors.New("rolling-after requires all node URLs, metrics, -ca, and -state")
	}
	return runRollingAfter(ctx, opts, out)
}

func cmdProcMem(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("proc-mem", flag.ContinueOnError)
	label := fs.String("label", "generate", "container label")
	maxMiB := fs.Int64("max-mib", 256, "maximum cgroup memory.peak in MiB")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return checkProcMem(*label, *maxMiB, out)
}

func cmdScanSecrets(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("scan-secrets", flag.ContinueOnError)
	var dirs, secretFiles, states stringListFlag
	fs.Var(&states, "state", "persisted state JSON path containing runtime secret canaries (repeatable)")
	fs.Var(&dirs, "dir", "log directory to scan (repeatable)")
	fs.Var(&secretFiles, "secret-file", "label=path secret file to scan for (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(dirs) == 0 {
		return errors.New("scan-secrets requires at least one -dir")
	}
	secrets := make(map[string]string)
	for _, sp := range states {
		st, err := loadState(sp)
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
		if strings.HasPrefix(k, "GEN_SECRET_") || k == "UDNS_ADMIN_PASSWORD" || k == "UDNS_SYNC_GROUP_SECRET" {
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
	_, _ = fmt.Fprintf(out, "generate [zero-leak]: scanned %d log file(s) across %d dir(s) against %d secret canaries — 0 leaks\n",
		scanned, len(dirs), len(secrets))
	return nil
}

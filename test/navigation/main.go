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
		_, _ = fmt.Fprintf(os.Stderr, "navigation-e2e: %v\n", err)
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
		return errors.New("usage: navigation <cert|seed|run-core|run-isolation|proc-mem|scan-secrets> [flags]")
	}
	switch args[0] {
	case "cert":
		return cmdCert(args[1:], out)
	case "seed":
		return cmdSeed(ctx, args[1:], out)
	case "run-core":
		return cmdRunCore(ctx, args[1:], out)
	case "run-isolation":
		return cmdRunIsolation(ctx, args[1:], out)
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
	hosts := fs.String("hosts", "nav-main,nav-cap50,localhost,127.0.0.1", "comma-separated SAN hosts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("cert requires -dir")
	}
	if err := generateTestPKI(*dir, splitCSV(*hosts)); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "navigation: generated test PKI in %s\n", *dir)
	return nil
}

func cmdSeed(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("seed", flag.ContinueOnError)
	var opts seedOptions
	fs.StringVar(&opts.dir, "dir", "", "udns-server data directory to seed")
	fs.StringVar(&opts.mode, "mode", seedModeMain, "seed profile: main or cap50")
	fs.IntVar(&opts.bulkZones, "bulk-zones", 0, "override bulk zone count (0 uses default 500)")
	fs.IntVar(&opts.hostsPerZone, "hosts-per-zone", 0, "override hosts per bulk zone (0 uses default 97)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.dir == "" {
		return errors.New("seed requires -dir")
	}
	opts.out = out
	return seedDatabase(ctx, opts)
}

func cmdRunCore(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run-core", flag.ContinueOnError)
	var opts coreOpts
	fs.StringVar(&opts.mainURL, "main-url", "", "main 500-zone server HTTPS base URL")
	fs.StringVar(&opts.cap50URL, "cap50-url", "", "cap50 (max_all_items=50) server HTTPS base URL")
	fs.StringVar(&opts.caPath, "ca", "", "test CA certificate path")
	fs.StringVar(&opts.mainBootPass, "main-boot-pass", "", "main server initial admin password")
	fs.StringVar(&opts.mainPermPass, "main-perm-pass", "", "main server permanent admin password")
	fs.StringVar(&opts.cap50BootPass, "cap50-boot-pass", "", "cap50 server initial admin password")
	fs.StringVar(&opts.cap50PermPass, "cap50-perm-pass", "", "cap50 server permanent admin password")
	fs.StringVar(&opts.stateOut, "state-out", "", "output state JSON path")
	fs.IntVar(&opts.benchIters, "bench-iters", defaultBenchIters, "measured iterations per search class")
	fs.IntVar(&opts.benchWarmup, "bench-warmup", defaultBenchWarmup, "warmup iterations per search class")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.mainURL == "" || opts.cap50URL == "" || opts.caPath == "" ||
		opts.mainBootPass == "" || opts.mainPermPass == "" ||
		opts.cap50BootPass == "" || opts.cap50PermPass == "" || opts.stateOut == "" {
		return errors.New("run-core requires -main-url, -cap50-url, -ca, passwords, and -state-out")
	}
	return runCoreScenarios(ctx, opts, out)
}

func cmdRunIsolation(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run-isolation", flag.ContinueOnError)
	var opts isolationOpts
	fs.StringVar(&opts.mainURL, "main-url", "", "main 500-zone server HTTPS base URL")
	fs.StringVar(&opts.cap50URL, "cap50-url", "", "cap50 server HTTPS base URL")
	fs.StringVar(&opts.caPath, "ca", "", "test CA certificate path")
	fs.StringVar(&opts.statePath, "state", "", "state JSON path")
	fs.StringVar(&opts.logDir, "log-dir", "", "directory for exported audit/access logs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.mainURL == "" || opts.cap50URL == "" || opts.caPath == "" || opts.statePath == "" || opts.logDir == "" {
		return errors.New("run-isolation requires -main-url, -cap50-url, -ca, -state, and -log-dir")
	}
	return runIsolationScenarios(ctx, opts, out)
}

func cmdProcMem(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("proc-mem", flag.ContinueOnError)
	label := fs.String("label", "navigation", "container label")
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
		if strings.HasPrefix(k, "NAV_SECRET_") || k == "UDNS_ADMIN_PASSWORD" {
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
	_, _ = fmt.Fprintf(out, "navigation [zero-leak]: scanned %d log file(s) across %d dir(s) against %d secret canaries — 0 leaks\n",
		scanned, len(dirs), len(secrets))
	return nil
}

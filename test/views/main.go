package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "views: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: views <cert|mmdb|seed-v010|check-upgrade|check-upgrade-after|setup-views|verify-view|check-qlog|check-query|check-nogeo|check-cli-status|setup-sync|mutate-sync|seed-bench|bench|proc-mem|scan-secrets> [flags]")
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "cert":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		dir := fs.String("dir", "", "output directory")
		hosts := fs.String("hosts", "localhost,127.0.0.1", "comma-separated hostnames/IPs")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return generateSelfSignedCert(*dir, strings.Split(*hosts, ","))

	case "mmdb":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		outPath := fs.String("out", "", "output .mmdb path")
		spec := fs.String("spec", "", "comma-separated CIDR=CC entries")
		epoch := fs.Uint64("epoch", 1700000000, "build epoch")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return writeMMDBFile(*outPath, *spec, *epoch)

	case "seed-v010":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		dir := fs.String("dir", "", "data directory")
		adminPass := fs.String("admin-pass", "", "admin password")
		viewerPass := fs.String("viewer-pass", "", "viewer password")
		meta := fs.String("meta", "", "output metadata JSON path")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return seedV010Database(ctx, *dir, *adminPass, *viewerPass, *meta, stdout)

	case "check-upgrade", "check-upgrade-after":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		url := fs.String("url", "", "server HTTPS URL")
		dnsAddr := fs.String("dns", "", "server DNS addr")
		adminPass := fs.String("admin-pass", "", "admin password")
		viewerPass := fs.String("viewer-pass", "", "viewer password")
		meta := fs.String("meta", "", "metadata JSON path")
		cidr := fs.String("cidr", "10.0.0.0/8", "client CIDR for corp view")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return checkUpgrade(ctx, *url, *dnsAddr, *adminPass, *viewerPass, *meta, *cidr, cmd == "check-upgrade", stdout)

	case "setup-views":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		var opts setupViewsOptions
		fs.StringVar(&opts.baseURL, "url", "", "server HTTPS URL")
		fs.StringVar(&opts.dnsAddr, "dns", "", "server DNS addr")
		fs.StringVar(&opts.bootPass, "boot-pass", "", "bootstrap admin password")
		fs.StringVar(&opts.permPass, "perm-pass", "", "permanent admin password")
		fs.StringVar(&opts.c1IP, "c1-ip", "", "client 1 IP")
		fs.StringVar(&opts.c3IP, "c3-ip", "", "client 3 IP")
		fs.StringVar(&opts.c4IP, "c4-ip", "", "client 4 IP")
		fs.StringVar(&opts.c5IP, "c5-ip", "", "client 5 IP")
		fs.StringVar(&opts.anchorsPath, "anchors", "", "output anchors JSON path")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return setupViewsZones(ctx, opts, stdout)

	case "verify-view":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		dnsAddr := fs.String("dns", "", "server DNS addr")
		view := fs.String("view", "", "expected view name")
		anchors := fs.String("anchors", "", "anchors JSON path")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return verifyView(ctx, *dnsAddr, *view, *anchors, stdout)

	case "check-qlog":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		path := fs.String("file", "", "query.log path")
		viewsList := fs.String("views", "v1-net,v2-br,v3-mixed,v4-tie-alpha,v5-tie-beta", "comma-separated expected view names")
		var secretFlags stringListFlag
		fs.Var(&secretFlags, "secret", "repeatable label=value secret to scan for leaks")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		var want []string
		for _, v := range strings.Split(*viewsList, ",") {
			if s := strings.TrimSpace(v); s != "" {
				want = append(want, s)
			}
		}
		if err := checkQueryLogViews(*path, want, true); err != nil {
			return err
		}
		secrets, err := collectSecrets(os.Environ(), secretFlags, nil, "")
		if err != nil {
			return err
		}
		scanned, err := scanLogDirForSecrets(filepath.Dir(*path), secrets)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "views [query.log]: verified views %v and default (null); 0 secret leaks across %d log file(s)\n", want, scanned)
		return nil

	case "check-query":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		dnsAddr := fs.String("dns", "", "server DNS addr")
		qname := fs.String("qname", "", "query name")
		want := fs.String("want", "", "expected A answer")
		timeout := fs.Duration("timeout", 10*time.Second, "poll timeout")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if err := waitDNSAnswer(ctx, *dnsAddr, *qname, dns.TypeA, *want, false, *timeout); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "views [query]: %s @%s -> %s\n", *qname, *dnsAddr, *want)
		return nil

	case "check-nogeo":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		url := fs.String("url", "", "server HTTPS URL")
		dnsAddr := fs.String("dns", "", "server DNS addr")
		bootPass := fs.String("boot-pass", "", "bootstrap admin password")
		permPass := fs.String("perm-pass", "", "permanent admin password")
		viewerPass := fs.String("viewer-pass", "", "viewer password")
		missingPath := fs.String("missing-path", "", "configured missing MMDB path that must not leak")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return checkNoGeoIP(ctx, *url, *dnsAddr, *bootPass, *permPass, *viewerPass, *missingPath, stdout)

	case "check-cli-status":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		file := fs.String("file", "", "CLI status --json output file")
		missingPath := fs.String("missing-path", "", "forbidden path substring")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		raw, err := os.ReadFile(*file) //nolint:gosec // G304: explicit path passed via CLI flag
		if err != nil {
			return err
		}
		if err := verifyStatusGeoIPJSON(raw, true, false, true, *missingPath); err != nil {
			return fmt.Errorf("CLI status --json: %w", err)
		}
		_, _ = fmt.Fprintln(stdout, "views [cli-status]: verified udns-server status --json geoip.loaded=false + geoip_unavailable")
		return nil

	case "setup-sync":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		ns1 := fs.String("ns1", "", "ns1 HTTPS URL")
		ns2 := fs.String("ns2", "", "ns2 HTTPS URL")
		ns3 := fs.String("ns3", "", "ns3 HTTPS URL")
		bootPass := fs.String("boot-pass", "", "bootstrap admin password")
		permPass := fs.String("perm-pass", "", "permanent admin password")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return setupSyncViews(ctx, *ns1, *ns2, *ns3, *bootPass, *permPass, stdout)

	case "mutate-sync":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		ns1 := fs.String("ns1", "", "ns1 HTTPS URL")
		ns2 := fs.String("ns2", "", "ns2 HTTPS URL")
		ns3 := fs.String("ns3", "", "ns3 HTTPS URL")
		permPass := fs.String("perm-pass", "", "permanent admin password")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return mutateSyncViews(ctx, *ns1, *ns2, *ns3, *permPass, stdout)

	case "seed-bench":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		dir := fs.String("dir", "", "data directory")
		mmdb := fs.String("mmdb", "", "output MMDB path")
		adminPass := fs.String("admin-pass", "", "admin password")
		zones := fs.Int("zones", benchDefaultZones, "number of signed zones")
		hosts := fs.Int("hosts", benchDefaultHosts, "hosts per zone")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return seedBenchDatabase(ctx, *dir, *mmdb, *adminPass, *zones, *hosts, stdout)

	case "bench":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		var opts benchOptions
		fs.StringVar(&opts.dnsAddr, "dns", "127.0.0.1:2053", "DNS addr")
		fs.StringVar(&opts.metricsURL, "metrics", "http://127.0.0.1:2055", "metrics URL")
		fs.IntVar(&opts.numZones, "zones", benchDefaultZones, "zones")
		fs.IntVar(&opts.targetQPS, "target-qps", 11200, "target QPS")
		fs.Float64Var(&opts.minQPS, "min-qps", 10000, "minimum QPS")
		fs.IntVar(&opts.workers, "workers", 24, "workers")
		fs.DurationVar(&opts.warmup, "warmup", 2*time.Second, "warmup")
		fs.DurationVar(&opts.duration, "duration", 8*time.Second, "duration")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return runViewsBench(ctx, opts, stdout)

	case "proc-mem":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		label := fs.String("label", "server", "label")
		maxMiB := fs.Int64("max-mib", 256, "max MiB")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return checkProcMem(*label, *maxMiB, stdout)

	case "scan-secrets":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		var dirs stringListFlag
		var secretFlags stringListFlag
		var secretFileFlags stringListFlag
		fs.Var(&dirs, "dir", "repeatable log directory to scan")
		fs.Var(&secretFlags, "secret", "repeatable label=value secret to scan for leaks")
		fs.Var(&secretFileFlags, "secret-file", "repeatable label=/path/to/file secret file to scan for leaks")
		meta := fs.String("meta", "", "optional v010 metadata JSON path containing admin_token")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		secrets, err := collectSecrets(os.Environ(), secretFlags, secretFileFlags, *meta)
		if err != nil {
			return err
		}
		_, err = scanSecretDirs(dirs, secrets, stdout)
		return err

	default:
		return fmt.Errorf("unknown subcommand %q", cmd)
	}
}

type stringListFlag []string

func (s *stringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// collectSecrets gathers non-empty secrets from standard UDNS_* / VIEWS_SECRET_* environment variables,
// repeatable label=value flag entries, repeatable label=/path/to/file entries, and optional upgrade metadata JSON.
func collectSecrets(env []string, flagPairs []string, filePairs []string, metaPath string) (map[string]string, error) {
	secrets := make(map[string]string)
	for _, entry := range env {
		key, val, ok := strings.Cut(entry, "=")
		if !ok || val == "" {
			continue
		}
		switch {
		case key == "UDNS_ADMIN_PASSWORD":
			secrets["admin_password"] = val
		case key == "UDNS_SYNC_GROUP_SECRET":
			secrets["group_secret"] = val
		case key == "UDNS_BACKUP_KEY":
			secrets["backup_key"] = val
		case strings.HasPrefix(key, "VIEWS_SECRET_"):
			label := strings.ToLower(strings.TrimPrefix(key, "VIEWS_SECRET_"))
			if label != "" {
				secrets[label] = val
			}
		}
	}
	for _, pair := range flagPairs {
		label, val, ok := strings.Cut(pair, "=")
		label = strings.TrimSpace(label)
		if !ok || label == "" {
			return nil, fmt.Errorf("invalid -secret %q: want label=value", pair)
		}
		if val != "" {
			secrets[label] = val
		}
	}
	for _, pair := range filePairs {
		label, path, ok := strings.Cut(pair, "=")
		label = strings.TrimSpace(label)
		path = strings.TrimSpace(path)
		if !ok || label == "" || path == "" {
			return nil, fmt.Errorf("invalid -secret-file %q: want label=/path/to/file", pair)
		}
		if err := addSecretFile(secrets, label, path); err != nil {
			return nil, err
		}
	}
	if metaPath != "" {
		meta, err := loadUpgradeMeta(metaPath)
		if err != nil {
			return nil, fmt.Errorf("load secret metadata %s: %w", metaPath, err)
		}
		if meta.AdminToken != "" {
			secrets["v010_admin_token"] = meta.AdminToken
		}
	}
	return secrets, nil
}

// addSecretFile reads a secret file (such as master.key) and registers its literal and encoded
// representations under label without ever echoing the secret contents on error.
func addSecretFile(secrets map[string]string, label, path string) error {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: explicit path passed via CLI flag
	if err != nil {
		return fmt.Errorf("read -secret-file %s (%s): %w", label, path, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(raw) < 8 || len(bytes.TrimSpace(raw)) == 0 {
		return fmt.Errorf("secret file %s (%s) is too short (%d bytes)", label, path, len(raw))
	}
	if len(trimmed) >= 8 {
		secrets[label] = trimmed
	}
	if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) >= 16 {
		secrets[label+"_base64"] = base64.StdEncoding.EncodeToString(decoded)
	} else {
		secrets[label+"_hex"] = hex.EncodeToString(raw)
		secrets[label+"_base64"] = base64.StdEncoding.EncodeToString(raw)
	}
	return nil
}

// scanSecretDirs scans every directory in dirs for any leaked secret, PEM private key, or master.key.
func scanSecretDirs(dirs []string, secrets map[string]string, out io.Writer) (int, error) {
	if len(dirs) == 0 {
		return 0, fmt.Errorf("at least one -dir is required")
	}
	totalFiles := 0
	for _, dir := range dirs {
		n, err := scanLogDirForSecrets(dir, secrets)
		if err != nil {
			return totalFiles + n, fmt.Errorf("%s: %w", filepath.Base(dir), err)
		}
		totalFiles += n
	}
	_, _ = fmt.Fprintf(out, "views [scan-secrets]: 0 secret leaks across %d log file(s) in %d dir(s) (%d named secrets + PEM/master.key)\n",
		totalFiles, len(dirs), len(secrets))
	return totalFiles, nil
}

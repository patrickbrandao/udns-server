// Command mvp executes the Phase F5 MVP end-to-end verification suite against real udns-server
// containers (specs/PLAN.md F5, D-0007, specs/003 RF-05, and P-08 HTTP/web defensive security):
//   - Scenario 1: 5 synchronized servers x 500 signed zones x 50,000 records x >= 10,000 QPS/server
//     (DO=1, >= 99% <= 5 ms), concurrent API reads/writes + 4-peer propagation <= 1 s in 99%,
//     and full-scale node crash/recovery convergence;
//   - Scenario 2: 3-node rolling upgrade one server at a time with 0 lost DNS queries;
//   - Scenario 3: defensive HTTP security and page-vs-API/MCP separation (direct + reverse proxy).
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := runMain(ctx, os.Args[1:], os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintf(os.Stderr, "mvp: %v\n", err)
		os.Exit(1)
	}
}

func runMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: mvp <seed|cert|proc-mem|proxy|hold-conns|check-published|security|scale-bench|scale-outage|scale-converge|backup-load|check-backup|scan-secrets|rolling-setup|rolling-client|rolling-wait> [flags]")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "seed":
		fs := flag.NewFlagSet("seed", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		dir := fs.String("dir", "/data", "data directory")
		zones := fs.Int("zones", mvpDefaultZones, "number of signed zones")
		hosts := fs.Int("hosts", mvpDefaultHosts, "host records per zone (+3 apex = records/zone)")
		adminUser := fs.String("admin-user", "admin", "administrator username")
		adminPass := fs.String("admin-pass", "", "administrator permanent password")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *adminPass == "" {
			return fmt.Errorf("seed: -admin-pass is required")
		}
		return seedScaleDatabase(ctx, seedOptions{
			dir:       *dir,
			numZones:  *zones,
			numHosts:  *hosts,
			adminUser: *adminUser,
			adminPass: *adminPass,
			out:       out,
		})

	case "cert":
		fs := flag.NewFlagSet("cert", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		dir := fs.String("dir", "", "output directory for cert.pem and key.pem")
		hosts := fs.String("hosts", "", "comma-separated hostnames/IPs")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *dir == "" {
			return fmt.Errorf("cert: -dir is required")
		}
		var list []string
		if *hosts != "" {
			list = strings.Split(*hosts, ",")
		}
		return writeCertificateFiles(*dir, list...)

	case "proc-mem":
		fs := flag.NewFlagSet("proc-mem", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		label := fs.String("label", "server", "label")
		maxMiB := fs.Float64("max-mib", 0, "optional maximum allowed cgroup memory.peak in MiB")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return checkProcMemory(*label, *maxMiB, out)

	case "proxy":
		fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		httpsAddr := fs.String("https", ":8443", "HTTPS listen address")
		httpAddr := fs.String("http", ":8080", "HTTP listen address")
		upstream := fs.String("upstream", "http://sec-srv:2080", "upstream base URL")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return runSecurityProxy(ctx, *httpsAddr, *httpAddr, *upstream, out)

	case "hold-conns":
		fs := flag.NewFlagSet("hold-conns", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		addr := fs.String("addr", "", "target host:port")
		hold := fs.Int("hold", 64, "keep-alive connections to hold")
		probe := fs.Int("probe", 6, "excess connections expected to be refused")
		readyFile := fs.String("ready-file", "", "file written once connections are held and excess refused")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *addr == "" {
			return fmt.Errorf("hold-conns: -addr is required")
		}
		return runHoldConns(ctx, *addr, *hold, *probe, *readyFile, out)

	case "check-published":
		fs := flag.NewFlagSet("check-published", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		httpURL := fs.String("http", "", "published HTTP URL")
		httpsURL := fs.String("https", "", "published HTTPS URL")
		user := fs.String("user", "admin", "admin username")
		bootPass := fs.String("bootstrap-pass", "", "initial bootstrap password")
		pass := fs.String("pass", "", "permanent admin password")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *httpURL == "" || *httpsURL == "" || *pass == "" {
			return fmt.Errorf("check-published: -http, -https and -pass are required")
		}
		return runCheckPublished(ctx, *httpURL, *httpsURL, *user, *bootPass, *pass, out)

	case "security":
		fs := flag.NewFlagSet("security", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		directHTTP := fs.String("direct-http", "", "direct HTTP URL")
		directHTTPS := fs.String("direct-https", "", "direct HTTPS URL")
		proxyHTTP := fs.String("proxy-http", "", "trusted HTTP proxy URL")
		proxyHTTPS := fs.String("proxy-https", "", "trusted HTTPS proxy URL")
		dnsAddr := fs.String("dns", "", "DNS UDP host:port")
		metricsURL := fs.String("metrics", "", "metrics HTTP URL")
		user := fs.String("user", "admin", "admin username")
		pass := fs.String("pass", "", "permanent admin password")
		checkHeld := fs.Bool("check-held", false, "verify second IP succeeds while another IP holds 64 connections")
		slowTimeout := fs.Duration("slow-timeout", 16*time.Second, "max wait for slow-drip connection close")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *directHTTP == "" || *directHTTPS == "" || *pass == "" {
			return fmt.Errorf("security: -direct-http, -direct-https and -pass are required")
		}
		return runSecuritySuite(ctx, securityOptions{
			directHTTP:  *directHTTP,
			directHTTPS: *directHTTPS,
			proxyHTTP:   *proxyHTTP,
			proxyHTTPS:  *proxyHTTPS,
			dnsAddr:     *dnsAddr,
			metricsURL:  *metricsURL,
			user:        *user,
			pass:        *pass,
			checkHeld:   *checkHeld,
			slowTimeout: *slowTimeout,
			out:         out,
		})

	case "scale-bench":
		fs := flag.NewFlagSet("scale-bench", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgPath := fs.String("config", "", "cluster config JSON path")
		canariesOut := fs.String("canaries-out", "", "optional JSON path to save created token/cookie canaries")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg, err := loadClusterConfig(*cfgPath)
		if err != nil {
			return err
		}
		if *canariesOut != "" {
			cfg.CanariesOut = *canariesOut
		}
		return runScaleBench(ctx, cfg, out)

	case "backup-load":
		fs := flag.NewFlagSet("backup-load", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgPath := fs.String("config", "", "cluster config JSON path")
		node := fs.String("node", "", "target node name (defaults to first node)")
		readyFile := fs.String("ready-file", "", "file written once DNS load is running")
		doneFile := fs.String("done-file", "", "file waited on to signal backup completion")
		minDur := fs.Duration("min-duration", 5*time.Second, "minimum load window duration")
		maxDur := fs.Duration("max-duration", 90*time.Second, "maximum load window duration")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg, err := loadClusterConfig(*cfgPath)
		if err != nil {
			return err
		}
		return runBackupLoad(ctx, cfg, *node, *readyFile, *doneFile, *minDur, *maxDur, out)

	case "check-backup":
		fs := flag.NewFlagSet("check-backup", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		kind := fs.String("kind", "", "backup CLI JSON kind (create|verify)")
		file := fs.String("file", "", "JSON file path")
		minZones := fs.Int("min-zones", 500, "minimum expected zones for verify")
		minRRsets := fs.Int("min-rrsets", 49500, "minimum expected RRsets for verify")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *kind == "" || *file == "" {
			return fmt.Errorf("check-backup: -kind and -file are required")
		}
		return checkBackupCLIJSON(*kind, *file, *minZones, *minRRsets, out)

	case "scan-secrets":
		fs := flag.NewFlagSet("scan-secrets", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		logsDir := fs.String("logs-dir", "", "directory containing captured container logs")
		dataDir := fs.String("data-dir", "", "optional server data directory (master.key, logs/, backups/)")
		secretsFiles := fs.String("secrets", "", "comma-separated JSON files of secret canaries")
		backupKey := fs.String("backup-key", "", "optional hex backup.key to also extract DNSSEC private keys")
		minNonEmpty := fs.Int("min-non-empty", 1, "minimum number of non-empty log files required")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return scanSecretsInLogs(*logsDir, *dataDir, *secretsFiles, *backupKey, *minNonEmpty, out)

	case "scale-outage":
		fs := flag.NewFlagSet("scale-outage", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgPath := fs.String("config", "", "cluster config JSON path")
		down := fs.String("down", "", "name of killed node")
		outEdits := fs.String("out-edits", "", "output JSON path for outage mutations")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *down == "" || *outEdits == "" {
			return fmt.Errorf("scale-outage: -down and -out-edits are required")
		}
		cfg, err := loadClusterConfig(*cfgPath)
		if err != nil {
			return err
		}
		return runScaleOutage(ctx, cfg, *down, *outEdits, out)

	case "scale-converge":
		fs := flag.NewFlagSet("scale-converge", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgPath := fs.String("config", "", "cluster config JSON path")
		edits := fs.String("edits", "", "input JSON path of outage mutations")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *edits == "" {
			return fmt.Errorf("scale-converge: -edits is required")
		}
		cfg, err := loadClusterConfig(*cfgPath)
		if err != nil {
			return err
		}
		return runScaleConverge(ctx, cfg, *edits, out)

	case "rolling-setup":
		fs := flag.NewFlagSet("rolling-setup", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgPath := fs.String("config", "", "cluster config JSON path")
		bootPass := fs.String("bootstrap-pass", "", "initial bootstrap admin password")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg, err := loadClusterConfig(*cfgPath)
		if err != nil {
			return err
		}
		return runRollingSetup(ctx, cfg, *bootPass, out)

	case "rolling-client":
		fs := flag.NewFlagSet("rolling-client", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgPath := fs.String("config", "", "cluster config JSON path")
		readyFile := fs.String("ready-file", "", "file written once continuous DNS queries and API editor are running")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg, err := loadClusterConfig(*cfgPath)
		if err != nil {
			return err
		}
		return runRollingClient(ctx, cfg, *readyFile, out)

	case "rolling-wait":
		fs := flag.NewFlagSet("rolling-wait", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgPath := fs.String("config", "", "cluster config JSON path")
		node := fs.String("node", "", "restarted node name")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *node == "" {
			return fmt.Errorf("rolling-wait: -node is required")
		}
		cfg, err := loadClusterConfig(*cfgPath)
		if err != nil {
			return err
		}
		return runRollingWait(ctx, cfg, *node, out)

	default:
		return fmt.Errorf("unknown subcommand %q", sub)
	}
}

func checkProcMemory(label string, maxMiB float64, out io.Writer) error {
	var peakMiB, hwmMiB float64
	if raw, err := os.ReadFile("/sys/fs/cgroup/memory.peak"); err == nil {
		var b int64
		if _, err := fmt.Sscanf(strings.TrimSpace(string(raw)), "%d", &b); err == nil {
			peakMiB = float64(b) / (1024 * 1024)
		}
	}
	if raw, err := os.ReadFile("/proc/1/status"); err == nil {
		for line := range strings.Lines(string(raw)) {
			if strings.HasPrefix(line, "VmHWM:") {
				var kb int64
				if _, err := fmt.Sscanf(strings.TrimPrefix(line, "VmHWM:"), "%d", &kb); err == nil {
					hwmMiB = float64(kb) / 1024
				}
			}
		}
	}
	_, _ = fmt.Fprintf(out, "mvp [%s]: memory: VmHWM=%.1f MiB, cgroup memory.peak=%.1f MiB\n", label, hwmMiB, peakMiB)
	if maxMiB > 0 && peakMiB > maxMiB {
		return fmt.Errorf("%s memory peak %.1f MiB exceeds limit %.1f MiB", label, peakMiB, maxMiB)
	}
	return nil
}

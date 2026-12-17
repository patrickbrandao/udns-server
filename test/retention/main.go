package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	if err := runMain(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "retention-e2e: %v\n", err)
		os.Exit(1)
	}
}

func runMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: retention <cert|periods|set-switch-deadline|check-switch|stuck-syslog|flood-stuck|verify-security|leak-exercise|leak-scan> [flags]")
	}
	switch args[0] {
	case "cert":
		return cmdCert(args[1:], out)
	case "periods":
		return cmdPeriods(ctx, args[1:], out)
	case "set-switch-deadline":
		return cmdSetSwitchDeadline(ctx, args[1:], out)
	case "check-switch":
		return cmdCheckSwitch(ctx, args[1:], out)
	case "stuck-syslog":
		return cmdStuckSyslog(ctx, args[1:])
	case "flood-stuck":
		return cmdFloodStuck(ctx, args[1:], out)
	case "verify-security":
		return cmdVerifySecurity(args[1:], out)
	case "leak-exercise":
		return cmdLeakExercise(ctx, args[1:], out)
	case "leak-scan":
		return cmdLeakScan(ctx, args[1:], out)
	case "mkfifo":
		return cmdMkfifo(args[1:], out)
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func cmdCert(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("cert", flag.ContinueOnError)
	dir := fs.String("dir", "", "output PKI dir")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("cert requires -dir")
	}
	if err := generateTestPKI(*dir); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "retention: generated test PKI in %s\n", *dir)
	return nil
}

func cmdPeriods(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("periods", flag.ContinueOnError)
	dir := fs.String("dir", "", "working dir")
	s3Endpoint := fs.String("s3-endpoint", "", "optional S3 endpoint")
	s3Bucket := fs.String("s3-bucket", "", "optional S3 bucket")
	s3Prefix := fs.String("s3-prefix", "ret", "optional S3 prefix")
	s3Region := fs.String("s3-region", "us-east-1", "optional S3 region")
	s3Access := fs.String("s3-access", "", "optional S3 access key")
	s3Secret := fs.String("s3-secret", "", "optional S3 secret key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("periods requires -dir")
	}
	var s3Cfg *s3RetentionConfig
	if *s3Endpoint != "" {
		s3Cfg = &s3RetentionConfig{
			Endpoint:  *s3Endpoint,
			Bucket:    *s3Bucket,
			Prefix:    *s3Prefix,
			Region:    *s3Region,
			AccessKey: *s3Access,
			SecretKey: *s3Secret,
		}
	}
	return runRetentionPeriods(ctx, *dir, s3Cfg, out)
}

func cmdSetSwitchDeadline(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("set-switch-deadline", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "server data directory")
	in := fs.Duration("in", 4*time.Second, "deadline offset from now")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dataDir == "" {
		return errors.New("set-switch-deadline requires -data-dir")
	}
	if err := setSwitchDeadline(ctx, *dataDir, *in); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "retention: set local_switch deadline to now + %v\n", *in)
	return nil
}

func cmdCheckSwitch(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("check-switch", flag.ContinueOnError)
	apiURL := fs.String("api", "", "HTTPS API URL")
	dnsAddr := fs.String("dns", "", "DNS UDP addr")
	caPath := fs.String("ca", "", "CA cert path")
	user := fs.String("user", "admin", "admin user")
	pass := fs.String("pass", "", "admin password")
	wantEnabled := fs.Bool("want-enabled", true, "expected enabled state")
	probe := fs.String("probe", "", "DNS probe name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *apiURL == "" || *pass == "" {
		return errors.New("check-switch requires -api and -pass")
	}
	return checkSwitchState(ctx, *apiURL, *dnsAddr, *caPath, *user, *pass, *wantEnabled, *probe, out)
}

func cmdStuckSyslog(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("stuck-syslog", flag.ContinueOnError)
	listen := fs.String("listen", ":5514", "TCP listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return runStuckTCPServer(ctx, *listen)
}

func cmdFloodStuck(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("flood-stuck", flag.ContinueOnError)
	apiURL := fs.String("api", "", "HTTPS API URL")
	dnsAddr := fs.String("dns", "", "DNS UDP addr")
	metricsURL := fs.String("metrics", "", "metrics URL")
	caPath := fs.String("ca", "", "CA cert path")
	queries := fs.Int("queries", 100000, "number of DNS queries")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *apiURL == "" || *dnsAddr == "" || *metricsURL == "" {
		return errors.New("flood-stuck requires -api, -dns, and -metrics")
	}
	return runStuckFlood(ctx, *apiURL, *dnsAddr, *metricsURL, *caPath, *queries, out)
}

func cmdVerifySecurity(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify-security", flag.ContinueOnError)
	logPath := fs.String("log", "", "healthy log file to scan")
	count := fs.Int("count", 20, "number of expected security canaries")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *logPath == "" {
		return errors.New("verify-security requires -log")
	}
	return verifySecurityCanaries(*logPath, *count, out)
}

func cmdLeakExercise(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("leak-exercise", flag.ContinueOnError)
	apiURL := fs.String("api", "", "HTTPS API URL")
	dnsAddr := fs.String("dns", "", "DNS UDP addr")
	caPath := fs.String("ca", "", "CA cert path")
	user := fs.String("user", "admin", "admin user")
	pass := fs.String("pass", "", "initial admin password")
	groupSecret := fs.String("group-secret", "", "group secret canary")
	backupKey := fs.String("backup-key", "", "backup key canary")
	s3Secret := fs.String("s3-secret", "", "S3 secret canary")
	outFile := fs.String("out", "", "canaries output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *apiURL == "" || *pass == "" || *outFile == "" {
		return errors.New("leak-exercise requires -api, -pass, and -out")
	}
	return runLeakExercise(ctx, *apiURL, *dnsAddr, *caPath, *user, *pass, *groupSecret, *backupKey, *s3Secret, *outFile, out)
}

func cmdLeakScan(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("leak-scan", flag.ContinueOnError)
	canaries := fs.String("canaries", "", "canaries JSON path")
	logs := fs.String("logs", "", "comma-separated log file paths")
	masterKey := fs.String("master-key", "", "master.key path")
	bkpFile := fs.String("backup", "", "encrypted backup path to extract DNSSEC private key")
	bkpKey := fs.String("backup-key", "", "backup key hex")
	dataDir := fs.String("data-dir", "", "server data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *canaries == "" || *logs == "" {
		return errors.New("leak-scan requires -canaries and -logs")
	}
	return runLeakScan(ctx, *canaries, *logs, *masterKey, *bkpFile, *bkpKey, *dataDir, out)
}

func cmdMkfifo(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("mkfifo", flag.ContinueOnError)
	p := fs.String("path", "", "FIFO file path to create")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *p == "" {
		return errors.New("mkfifo requires -path")
	}
	if err := os.MkdirAll(filepath.Dir(*p), 0o700); err != nil {
		return err
	}
	if err := syscall.Mkfifo(*p, 0o600); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "retention: created FIFO %s\n", *p)
	return nil
}

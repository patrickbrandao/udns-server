// Command roles verifies the HTTP API role matrix, reverse proxy handling (including %2F and
// published-port HTTP refusal), X-UDNS-Account enforcement, and 100 simultaneous logins against
// the real udns-server binary over the network (specs/003, specs/009, specs/010; task 131).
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
		fmt.Fprintf(os.Stderr, "roles: %v\n", err)
		os.Exit(1)
	}
}

func runMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: roles <cert|proxy|check-published|run> [flags]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "cert":
		fs := flag.NewFlagSet("cert", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		dir := fs.String("dir", "", "output directory for cert.pem and key.pem")
		hosts := fs.String("hosts", "server,127.0.0.1", "comma-separated host names or IPs")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *dir == "" {
			return fmt.Errorf("cert: -dir is required")
		}
		return writeCertificateFiles(*dir, strings.Split(*hosts, ",")...)

	case "proxy":
		fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		httpsAddr := fs.String("https", ":8443", "HTTPS listen address")
		httpAddr := fs.String("http", ":8080", "plain HTTP listen address")
		upstream := fs.String("upstream", "", "upstream server URL")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *upstream == "" {
			return fmt.Errorf("proxy: -upstream is required")
		}
		return runProxy(ctx, *httpsAddr, *httpAddr, *upstream, out)

	case "check-published":
		fs := flag.NewFlagSet("check-published", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		httpURL := fs.String("http", "", "published plain HTTP URL")
		httpsURL := fs.String("https", "", "published HTTPS URL")
		user := fs.String("user", "admin", "administrator username")
		pass := fs.String("pass", "", "administrator password")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *httpURL == "" || *pass == "" {
			return fmt.Errorf("check-published: -http and -pass are required")
		}
		return checkPublished(ctx, *httpURL, *httpsURL, *user, *pass, out)

	case "run":
		fs := flag.NewFlagSet("run", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		contractPath := fs.String("contract", "/openapi.yaml", "path to openapi.yaml")
		proxyHTTPS := fs.String("proxy-https", "", "reverse proxy HTTPS URL")
		proxyHTTP := fs.String("proxy-http", "", "reverse proxy plain HTTP URL")
		directHTTP := fs.String("direct-http", "", "direct server HTTP URL")
		directHTTPS := fs.String("direct-https", "", "direct server HTTPS URL")
		dnsAddr := fs.String("dns", "", "server DNS UDP address")
		user := fs.String("user", "admin", "administrator username")
		pass := fs.String("pass", "", "administrator password")
		burst := fs.Bool("burst", true, "run 100 simultaneous logins burst")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *proxyHTTPS == "" || *pass == "" {
			return fmt.Errorf("run: -proxy-https and -pass are required")
		}
		c, err := loadContractYAML(*contractPath)
		if err != nil {
			return err
		}
		r := &runner{
			contract:    c,
			client:      newHTTPClient(30 * time.Second),
			pacer:       newPacer(60 * time.Millisecond),
			proxyHTTPS:  *proxyHTTPS,
			proxyHTTP:   *proxyHTTP,
			directHTTP:  *directHTTP,
			directHTTPS: *directHTTPS,
			dnsAddr:     *dnsAddr,
			adminUser:   *user,
			adminPass:   *pass,
			out:         out,
		}
		return r.runAll(ctx, *burst)

	case "proc-mem":
		return printProcMemory(out)

	default:
		return fmt.Errorf("unknown subcommand %q", sub)
	}
}

// printProcMemory reports the container cgroup memory.peak and PID 1 VmHWM in MiB.
func printProcMemory(out io.Writer) error {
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
	_, _ = fmt.Fprintf(out, "roles: server memory (256 MB limit, automatic GOMEMLIMIT + GOGC=200): VmHWM=%.1f MiB, cgroup memory.peak=%.1f MiB\n", hwmMiB, peakMiB)
	return nil
}

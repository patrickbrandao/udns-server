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
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "dotdoh: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: dotdoh <certs|mmdb|proxy|setup|check-clients|cert-rotate|check-metrics|check-qlog|check-limits> [flags]")
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "certs":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		dir := fs.String("dir", "", "output directory")
		hosts := fs.String("hosts", "dot.test,proxy.test,127.0.0.1,localhost", "comma-separated SANs")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return generateCAAndLeaves(*dir, strings.Split(*hosts, ","))

	case "mmdb":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		outPath := fs.String("out", "", "output .mmdb path")
		spec := fs.String("spec", "203.0.113.0/24=BR", "comma-separated CIDR=CC entries")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return writeCountryMMDB(*outPath, *spec)

	case "proxy":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		cert := fs.String("cert", "", "TLS cert path")
		key := fs.String("key", "", "TLS key path")
		upstream := fs.String("upstream", "", "upstream HTTP URL")
		routes := fs.String("routes", "", "comma-separated listenAddr=clientIP routes")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return runTLSProxy(ctx, *cert, *key, *upstream, *routes, stdout)

	case "setup":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		url := fs.String("url", "", "server HTTPS URL")
		dnsAddr := fs.String("dns", "", "server DNS addr")
		ca := fs.String("ca", "", "CA PEM path")
		bootPass := fs.String("boot-pass", "", "bootstrap admin password")
		permPass := fs.String("perm-pass", "", "permanent admin password")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return setupDotDoh(ctx, *url, *dnsAddr, *ca, *bootPass, *permPass, stdout)

	case "check-clients":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		var opts clientCheckOptions
		fs.StringVar(&opts.serverHost, "server", "dot.test", "server host")
		fs.IntVar(&opts.dnsPort, "dns-port", 2053, "UDP/TCP DNS port")
		fs.IntVar(&opts.httpPort, "http-port", 2080, "HTTP port")
		fs.IntVar(&opts.httpsPort, "https-port", 2443, "HTTPS/DoH port")
		fs.IntVar(&opts.dotPort, "dot-port", 2853, "DoT port")
		fs.StringVar(&opts.proxyHost, "proxy", "proxy.test", "proxy host")
		fs.IntVar(&opts.proxyNetPort, "proxy-net-port", 8443, "proxy CIDR view port")
		fs.IntVar(&opts.proxyGeoPort, "proxy-geo-port", 8444, "proxy GeoIP view port")
		fs.IntVar(&opts.proxyDefPort, "proxy-def-port", 8445, "proxy default view port")
		fs.StringVar(&opts.caFile, "ca", "", "CA PEM path")
		fs.StringVar(&opts.serverTLSHost, "server-tls-host", "dot.test", "server TLS hostname")
		fs.StringVar(&opts.proxyTLSHost, "proxy-tls-host", "proxy.test", "proxy TLS hostname")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return checkClients(ctx, opts, stdout)

	case "cert-rotate":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		dotAddr := fs.String("dot", "", "DoT addr")
		dohURL := fs.String("doh", "", "DoH URL")
		tlsHost := fs.String("tls-host", "dot.test", "TLS hostname")
		ca := fs.String("ca", "", "CA PEM path")
		ready := fs.String("ready-file", "", "ready marker path")
		rotated := fs.String("rotated-file", "", "rotated marker path")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return runCertRotation(ctx, *dotAddr, *dohURL, *tlsHost, *ca, *ready, *rotated, stdout)

	case "check-metrics":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		metricsURL := fs.String("metrics", "", "metrics base URL")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return checkMetrics(ctx, *metricsURL, stdout)

	case "check-qlog":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		file := fs.String("file", "", "query.log path")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if err := checkQueryLogDotDoh(*file); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(stdout, "dotdoh [query.log]: verified transports (udp, tcp, dot, doh) and views (net-corp, geo-br, null)")
		return nil

	case "check-limits":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(stderr)
		dnsAddr := fs.String("dns", "", "DNS UDP addr")
		dotAddr := fs.String("dot", "", "DoT addr")
		dohURL := fs.String("doh", "", "DoH URL")
		metricsURL := fs.String("metrics", "", "metrics URL")
		tlsHost := fs.String("tls-host", "limit.test", "TLS hostname")
		ca := fs.String("ca", "", "CA PEM path")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return checkLimits(ctx, *dnsAddr, *dotAddr, *dohURL, *metricsURL, *tlsHost, *ca, stdout)

	default:
		return fmt.Errorf("unknown subcommand %q", cmd)
	}
}

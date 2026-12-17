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
	if err := runCLI(os.Args[1:], os.Stdout); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "acme: %v\n", err)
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
		return errors.New("usage: acme <cert|setup|hook-auth|hook-cleanup|verify-cert|negative> [flags]")
	}
	switch args[0] {
	case "cert":
		return cmdCert(args[1:])
	case "setup":
		return cmdSetup(ctx, args[1:])
	case "hook-auth":
		return cmdHook(ctx, true, args[1:])
	case "hook-cleanup":
		return cmdHook(ctx, false, args[1:])
	case "verify-cert":
		return cmdVerifyCert(ctx, args[1:], out)
	case "negative":
		return cmdNegative(ctx, args[1:], out)
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func cmdCert(args []string) error {
	fs := flag.NewFlagSet("cert", flag.ContinueOnError)
	dir := fs.String("dir", "", "output directory for test CA, server cert, pebble cert and config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	return generateTestPKI(*dir)
}

func cmdSetup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	ns1URL := fs.String("ns1", "", "ns1 HTTPS URL")
	ns2URL := fs.String("ns2", "", "ns2 HTTPS URL")
	ns2DNS := fs.String("ns2-dns", "", "ns2 DNS host:port")
	caFile := fs.String("ca", "", "CA certificate PEM")
	user := fs.String("user", "admin", "admin username")
	pass := fs.String("pass", "", "admin password")
	outFile := fs.String("out", "", "output JSON credentials path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ns1URL == "" || *ns2URL == "" || *ns2DNS == "" || *pass == "" || *outFile == "" {
		return errors.New("-ns1, -ns2, -ns2-dns, -pass and -out are required")
	}
	return setupACME(ctx, *ns1URL, *ns2URL, *ns2DNS, *caFile, *user, *pass, *outFile)
}

func cmdHook(ctx context.Context, add bool, args []string) error {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	apiURL := fs.String("api", os.Getenv("UDNS_ACME_API"), "udns-server HTTPS URL")
	ns2DNS := fs.String("ns2-dns", os.Getenv("UDNS_ACME_NS2_DNS"), "ns2 DNS host:port to verify propagation")
	caFile := fs.String("ca", os.Getenv("UDNS_ACME_CA"), "CA certificate PEM")
	zone := fs.String("zone", os.Getenv("UDNS_ACME_ZONE"), "DNS zone")
	token := fs.String("token", os.Getenv("UDNS_ACME_TOKEN"), "acme_only API token")
	domain := fs.String("domain", os.Getenv("CERTBOT_DOMAIN"), "domain being validated")
	validation := fs.String("validation", os.Getenv("CERTBOT_VALIDATION"), "ACME DNS-01 validation token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return runCertbotHook(ctx, add, *apiURL, *ns2DNS, *caFile, *zone, *token, *domain, *validation)
}

func cmdVerifyCert(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify-cert", flag.ContinueOnError)
	certPath := fs.String("cert", "", "path to fullchain PEM")
	pebbleMgmt := fs.String("pebble-mgmt", "", "Pebble management HTTPS URL")
	caFile := fs.String("ca", "", "CA PEM trusting Pebble management endpoint")
	sans := fs.String("sans", "", "comma-separated expected DNS SANs")
	cleanupFQDN := fs.String("cleanup-fqdn", "", "challenge FQDN expected to be absent after cleanup")
	dnsAddrs := fs.String("dns", "", "comma-separated DNS host:port addresses to verify cleanup")
	label := fs.String("label", "client", "label for output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *certPath == "" || *pebbleMgmt == "" || *sans == "" {
		return errors.New("-cert, -pebble-mgmt and -sans are required")
	}
	var wantSANs []string
	for s := range strings.SplitSeq(*sans, ",") {
		if s = strings.TrimSpace(s); s != "" {
			wantSANs = append(wantSANs, s)
		}
	}
	var addrs []string
	for a := range strings.SplitSeq(*dnsAddrs, ",") {
		if a = strings.TrimSpace(a); a != "" {
			addrs = append(addrs, a)
		}
	}
	if err := verifyIssuedCertificate(ctx, *certPath, *pebbleMgmt, *caFile, wantSANs, *cleanupFQDN, addrs); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "acme [%s]: verified certificate chain against Pebble root CA (SANs=%v) and challenge cleanup\n", *label, wantSANs)
	return nil
}

func cmdNegative(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("negative", flag.ContinueOnError)
	ns1URL := fs.String("ns1", "", "ns1 HTTPS URL")
	ns1DNSUDP := fs.String("ns1-dns-udp", "", "ns1 UDP DNS host:port")
	ns1DNSTCP := fs.String("ns1-dns-tcp", "", "ns1 TCP DNS host:port (defaults to ns1-dns-udp)")
	caFile := fs.String("ca", "", "CA PEM")
	credsPath := fs.String("creds", "", "path to JSON credentials written by setup")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ns1URL == "" || *ns1DNSUDP == "" || *credsPath == "" {
		return errors.New("-ns1, -ns1-dns-udp and -creds are required")
	}
	tcpAddr := *ns1DNSTCP
	if tcpAddr == "" {
		tcpAddr = *ns1DNSUDP
	}
	raw, err := os.ReadFile(*credsPath)
	if err != nil {
		return err
	}
	var creds acmeCredentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return err
	}
	return runNegativeChecks(ctx, *ns1URL, *ns1DNSUDP, tcpAddr, *caFile, creds, out)
}

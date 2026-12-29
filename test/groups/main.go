package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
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
	if err := runMain(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "groups-e2e: %v\n", err)
		os.Exit(1)
	}
}

func runMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: groups <cert|setup-scale|propagate-edit|validate-dnssec|precedence|cname-isolation|detach-materialize|proc-mem|scan-secrets> [flags]")
	}
	switch args[0] {
	case "cert":
		return cmdCert(args[1:], out)
	case "setup-scale":
		return cmdSetupScale(ctx, args[1:], out)
	case "propagate-edit":
		return cmdPropagateEdit(ctx, args[1:], out)
	case "validate-dnssec":
		return cmdValidateDNSSEC(ctx, args[1:], out)
	case "precedence":
		return cmdPrecedence(ctx, args[1:], out)
	case "cname-isolation":
		return cmdCNAMEIsolation(ctx, args[1:], out)
	case "detach-materialize":
		return cmdDetachMaterialize(ctx, args[1:], out)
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
	dir := fs.String("dir", "", "output directory")
	hosts := fs.String("hosts", "ns1,ns2,ns3,127.0.0.1,localhost", "comma-separated SAN hosts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("cert requires -dir")
	}
	if err := generateSelfSignedCert(*dir, splitCSV(*hosts)); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "groups: generated self-signed TLS cert in %s\n", *dir)
	return nil
}

func cmdSetupScale(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("setup-scale", flag.ContinueOnError)
	url := fs.String("url", "", "primary server HTTPS base URL")
	nodes := fs.String("nodes", "", "comma-separated DNS host:port list")
	bootPass := fs.String("boot-pass", "", "initial admin password")
	permPass := fs.String("perm-pass", "", "permanent admin password")
	zones := fs.Int("zones", 200, "total number of zones to attach to std-site-01")
	signed := fs.Int("signed", 20, "number of DNSSEC-signed zones")
	anchors := fs.String("anchors", "", "output anchors JSON path")
	serials := fs.String("serials", "", "output initial SOA serials JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dnsNodes := splitCSV(*nodes)
	if *url == "" || len(dnsNodes) == 0 || *bootPass == "" || *permPass == "" || *anchors == "" || *serials == "" {
		return errors.New("setup-scale requires -url, -nodes, -boot-pass, -perm-pass, -anchors, and -serials")
	}
	return runSetupScale(ctx, setupScaleOptions{
		baseURL:     strings.TrimRight(*url, "/"),
		dnsNodes:    dnsNodes,
		bootPass:    *bootPass,
		permPass:    *permPass,
		totalZones:  *zones,
		signedZones: *signed,
		anchorsPath: *anchors,
		serialsPath: *serials,
	}, out)
}

func cmdPropagateEdit(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("propagate-edit", flag.ContinueOnError)
	url := fs.String("url", "", "primary server HTTPS base URL")
	nodes := fs.String("nodes", "", "comma-separated DNS host:port list")
	permPass := fs.String("perm-pass", "", "permanent admin password")
	zones := fs.Int("zones", 200, "total number of zones")
	signed := fs.Int("signed", 20, "number of DNSSEC-signed zones")
	serials := fs.String("serials", "", "input initial SOA serials JSON path")
	newIP := fs.String("new-ip", stdWWWUpdated, "new A record IP for www")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dnsNodes := splitCSV(*nodes)
	if *url == "" || len(dnsNodes) == 0 || *permPass == "" || *serials == "" {
		return errors.New("propagate-edit requires -url, -nodes, -perm-pass, and -serials")
	}
	return runPropagateEdit(ctx, propagateEditOptions{
		baseURL:     strings.TrimRight(*url, "/"),
		dnsNodes:    dnsNodes,
		permPass:    *permPass,
		totalZones:  *zones,
		signedZones: *signed,
		serialsPath: *serials,
		newIP:       *newIP,
	}, out)
}

func cmdValidateDNSSEC(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("validate-dnssec", flag.ContinueOnError)
	nodes := fs.String("nodes", "", "comma-separated DNS host:port list")
	anchors := fs.String("anchors", "", "anchors JSON path")
	wantWWW := fs.String("want-www", stdWWWInitial, "expected www A value on attached zones")
	detached := fs.String("detached", "", "optional detached+materialized zone name")
	detachedWWW := fs.String("detached-www", "", "expected www A value on detached zone")
	delvZones := fs.String("delv-zones", "", "optional comma-separated subset of zones for delv")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return validateDNSSEC(ctx, validateDNSSECOptions{
		nodes:       splitCSV(*nodes),
		anchorsPath: *anchors,
		wantWWW:     *wantWWW,
		detached:    strings.TrimSpace(*detached),
		detachedWWW: strings.TrimSpace(*detachedWWW),
		delvZones:   splitCSV(*delvZones),
	}, out)
}

func cmdPrecedence(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("precedence", flag.ContinueOnError)
	url := fs.String("url", "", "primary server HTTPS base URL")
	nodes := fs.String("nodes", "", "comma-separated DNS host:port list")
	permPass := fs.String("perm-pass", "", "permanent admin password")
	zones := fs.Int("zones", 200, "total number of zones")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dnsNodes := splitCSV(*nodes)
	if *url == "" || len(dnsNodes) == 0 || *permPass == "" {
		return errors.New("precedence requires -url, -nodes, and -perm-pass")
	}
	return runPrecedence(ctx, strings.TrimRight(*url, "/"), dnsNodes, *permPass, *zones, out)
}

func cmdCNAMEIsolation(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("cname-isolation", flag.ContinueOnError)
	url := fs.String("url", "", "primary server HTTPS base URL")
	nodes := fs.String("nodes", "", "comma-separated DNS host:port list")
	permPass := fs.String("perm-pass", "", "permanent admin password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dnsNodes := splitCSV(*nodes)
	if *url == "" || len(dnsNodes) == 0 || *permPass == "" {
		return errors.New("cname-isolation requires -url, -nodes, and -perm-pass")
	}
	return runCNAMEIsolation(ctx, strings.TrimRight(*url, "/"), dnsNodes, *permPass, out)
}

func cmdDetachMaterialize(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("detach-materialize", flag.ContinueOnError)
	url := fs.String("url", "", "primary server HTTPS base URL")
	nodes := fs.String("nodes", "", "comma-separated DNS host:port list")
	permPass := fs.String("perm-pass", "", "permanent admin password")
	zones := fs.Int("zones", 200, "total number of zones")
	signed := fs.Int("signed", 20, "number of signed zones")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dnsNodes := splitCSV(*nodes)
	if *url == "" || len(dnsNodes) == 0 || *permPass == "" {
		return errors.New("detach-materialize requires -url, -nodes, and -perm-pass")
	}
	return runDetachMaterialize(ctx, strings.TrimRight(*url, "/"), dnsNodes, *permPass, *zones, *signed, out)
}

func cmdProcMem(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("proc-mem", flag.ContinueOnError)
	label := fs.String("label", "groups", "label")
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
		if strings.HasPrefix(k, "GROUPS_SECRET_") || k == "UDNS_ADMIN_PASSWORD" || k == "UDNS_SYNC_GROUP_SECRET" {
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
	_, _ = fmt.Fprintf(out, "groups [secrets]: scanned %d log file(s) across %d dir(s) against %d secrets — 0 leaks\n",
		totalScanned, len(dirs), len(extras))
	return nil
}

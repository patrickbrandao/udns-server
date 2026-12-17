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
	"time"
)

func main() {
	if err := runCLI(os.Args[1:], os.Stdout); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "sync: %v\n", err)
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
		return errors.New("usage: sync <cert|proxy|run|stall> [flags]")
	}
	switch args[0] {
	case "cert":
		return cmdCert(args[1:])
	case "proxy":
		return cmdProxy(ctx, args[1:], out)
	case "run":
		return cmdRun(ctx, args[1:], out)
	case "stall":
		return cmdStall(ctx, args[1:], out)
	default:
		return fmt.Errorf("unknown subcommand %q (want cert, proxy, run, or stall)", args[0])
	}
}

func cmdCert(args []string) error {
	fs := flag.NewFlagSet("cert", flag.ContinueOnError)
	dir := fs.String("dir", "", "output directory for cert.pem and key.pem")
	hosts := fs.String("hosts", "127.0.0.1,localhost", "comma-separated hostnames or IPs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	return writeCertPair(*dir, strings.Split(*hosts, ","))
}

func cmdProxy(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	control := fs.String("control", ":8090", "HTTP control listen address")
	routesSpec := fs.String("routes", "", "comma-separated routes node:port=host:port")
	delayMS := fs.Int64("delay-ms", 0, "initial one-way latency in milliseconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	routes, err := parseProxyRoutes(*routesSpec)
	if err != nil {
		return err
	}
	return serveProxy(ctx, *control, routes, time.Duration(*delayMS)*time.Millisecond, out)
}

func cmdRun(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to JSON run configuration")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return errors.New("-config is required")
	}
	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		return fmt.Errorf("read config %s: %w", *cfgPath, err)
	}
	var cfg runConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("decode config %s: %w", *cfgPath, err)
	}
	if len(cfg.Nodes) < 5 {
		return fmt.Errorf("config has %d nodes, want at least 5", len(cfg.Nodes))
	}
	return newRunner(cfg, out).runAll(ctx)
}

func cmdStall(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("stall", flag.ContinueOnError)
	target := fs.String("target", "", "sync target host:port")
	secret := fs.String("secret", "", "group secret")
	serverID := fs.String("server-id", "51a11ed000000001", "synthetic server ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" || *secret == "" {
		return errors.New("-target and -secret are required")
	}
	gid, err := discoverGroupID(ctx, *target, []byte(*secret))
	if err != nil {
		return fmt.Errorf("discover group_id: %w", err)
	}
	tc, err := connectStalledPeer(ctx, *target, []byte(*secret), gid, *serverID)
	if err != nil {
		return err
	}
	defer func() { _ = tc.Close() }()
	_, _ = fmt.Fprintf(out, "stalled-peer connected to %s\n", *target)
	<-ctx.Done()
	return nil
}

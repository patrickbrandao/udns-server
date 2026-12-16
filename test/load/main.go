// Command load runs the end-to-end scale and performance benchmarks of udns-server against the
// real binary in CPU- and memory-limited Docker containers (specs/000 RNF-01..03, specs/003,
// specs/009 RNF-01; task 131).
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
		fmt.Fprintf(os.Stderr, "load: %v\n", err)
		os.Exit(1)
	}
}

func runMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: load <seed|probe|run|proc-mem> [flags]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "seed":
		fs := flag.NewFlagSet("seed", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		dir := fs.String("dir", "/data", "data directory")
		mode := fs.String("mode", modeZones500, "zones500 or zone49k")
		adminPass := fs.String("admin-pass", "", "administrator password")
		loginPass := fs.String("login-pass", "", "concurrent login user password")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *adminPass == "" || *loginPass == "" {
			return fmt.Errorf("seed: -admin-pass and -login-pass are required")
		}
		return seedDatabase(ctx, seedOptions{
			dir:       *dir,
			mode:      *mode,
			adminPass: *adminPass,
			loginPass: *loginPass,
			out:       out,
		})

	case "probe":
		fs := flag.NewFlagSet("probe", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		duration := fs.Duration("duration", 10*time.Second, "probe duration")
		outFile := fs.String("out", "", "optional JSON output file")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		res := runProbe(ctx, *duration)
		return writeProbeFile(*outFile, res, out)

	case "run":
		fs := flag.NewFlagSet("run", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		name := fs.String("name", "scenario", "scenario name")
		mode := fs.String("mode", modeZones500, "zones500 or zone49k")
		profile := fs.String("profile", "1g", "container memory profile label")
		dnsAddr := fs.String("dns", "127.0.0.1:2053", "DNS UDP address")
		apiURL := fs.String("api", "http://127.0.0.1:2080", "API base URL")
		metricsURL := fs.String("metrics", "http://127.0.0.1:2055", "metrics base URL")
		adminPass := fs.String("admin-pass", "", "administrator password")
		loginPass := fs.String("login-pass", "", "concurrent login user password")
		withAPI := fs.Bool("with-api", true, "run concurrent API reads, writes, and logins")
		targetQPS := fs.Int("qps", 10500, "target DNS queries per second")
		minQPS := fs.Float64("min-qps", 10000, "minimum required DNS QPS")
		workers := fs.Int("workers", 24, "number of DNS UDP worker goroutines")
		duration := fs.Duration("duration", 10*time.Second, "measurement duration")
		warmup := fs.Duration("warmup", 2*time.Second, "warmup duration")
		probeFile := fs.String("probe-file", "", "JSON file written by companion probe container")
		traceSlow := fs.Duration("trace-slow", 0, "log API requests slower than this duration")
		maxDNSRatio := fs.Float64("max-dns-ratio", 0, "maximum allowed dns_server_mean_us / ref_unit_us")
		maxReadRatio := fs.Float64("max-read-ratio", 0, "maximum allowed api_read_p50_us / ref_unit_us")
		maxWriteRatio := fs.Float64("max-write-ratio", 0, "maximum allowed api_write_p50_us / ref_unit_us")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *withAPI && (*adminPass == "" || *loginPass == "") {
			return fmt.Errorf("run: -admin-pass and -login-pass are required when -with-api is true")
		}
		_, err := runBench(ctx, benchConfig{
			name:       *name,
			mode:       *mode,
			profile:    *profile,
			dnsAddr:    *dnsAddr,
			apiURL:     *apiURL,
			metricsURL: *metricsURL,
			adminPass:  *adminPass,
			loginPass:  *loginPass,
			withAPI:    *withAPI,
			targetQPS:  *targetQPS,
			minQPS:     *minQPS,
			workers:    *workers,
			duration:   *duration,
			warmup:     *warmup,
			probeFile:  *probeFile,
			traceSlow:  *traceSlow,
			thresholds: thresholds{
				minQPS:           *minQPS,
				maxDNSP99MS:      5.0,
				maxAPIReadP99MS:  100.0,
				maxAPIWriteP99MS: 300.0,
				maxDNSRatio:      *maxDNSRatio,
				maxReadRatio:     *maxReadRatio,
				maxWriteRatio:    *maxWriteRatio,
			},
			out: out,
		})
		return err

	case "proc-mem":
		fs := flag.NewFlagSet("proc-mem", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		label := fs.String("label", "server", "scenario label")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		return printProcMemory(*label, out)

	default:
		return fmt.Errorf("unknown subcommand %q", sub)
	}
}

func printProcMemory(label string, out io.Writer) error {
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
	_, _ = fmt.Fprintf(out, "load [%s]: memory: VmHWM=%.1f MiB, cgroup memory.peak=%.1f MiB\n", label, hwmMiB, peakMiB)
	return nil
}

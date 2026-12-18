package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/backup"
)

// runBackupLoad drives >= minNodeQPS DNS queries (DO=1, 500 signed zones / 50k records) against a
// single node while an external backup (`udns-server backup create`) executes concurrently
// (specs/015:61). It writes readyFile once the load window is active and stops shortly after
// doneFile appears (and at least minDur has elapsed).
func runBackupLoad(
	ctx context.Context,
	cfg clusterConfig,
	nodeName, readyFile, doneFile string,
	minDur, maxDur time.Duration,
	out io.Writer,
) error {
	node := cfg.Nodes[0]
	if nodeName != "" {
		found := false
		for _, n := range cfg.Nodes {
			if n.Name == nodeName {
				node = n
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("backup-load: node %q not found in config", nodeName)
		}
	}

	wantZones := cfg.ExpectedZones
	if wantZones <= 0 {
		wantZones = mvpDefaultZones
	}
	hostsPerZone := cfg.HostsPerZone
	if hostsPerZone <= 0 {
		hostsPerZone = mvpDefaultHosts
	}
	targetQPS := cfg.PerNodeTarget
	if targetQPS <= 0 {
		targetQPS = 11_000
	}
	minNodeQPS := cfg.MinNodeQPS
	if minNodeQPS <= 0 {
		minNodeQPS = 10_000
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = 24
	}
	if minDur <= 0 {
		minDur = 5 * time.Second
	}
	if maxDur <= 0 {
		maxDur = 90 * time.Second
	}

	pool, err := buildScaleQueryPool(wantZones, hostsPerZone)
	if err != nil {
		return err
	}
	client := newAPIClient(20 * time.Second)

	// Warm up sockets and caches before capturing metrics.
	if _, _, _, _, err := runDNSWorkload(ctx, node.DNSAddr, pool, min(targetQPS, 4000), 8, time.Second); err != nil {
		return fmt.Errorf("backup-load warmup %s: %w", node.Name, err)
	}
	before, err := scrapeMetrics(ctx, client.http, node.MetricsURL)
	if err != nil {
		return fmt.Errorf("backup-load metrics before %s: %w", node.Name, err)
	}

	loadCtx, cancelLoad := context.WithCancel(ctx)
	defer cancelLoad()

	var (
		wg       sync.WaitGroup
		lats     []time.Duration
		count    int64
		errs     int64
		miss     int64
		runErr   error
		readyErr atomic.Pointer[error]
	)
	t0 := time.Now()
	wg.Add(1)
	go func() {
		defer wg.Done()
		lats, count, errs, miss, runErr = runDNSWorkload(loadCtx, node.DNSAddr, pool, targetQPS, workers, maxDur)
	}()

	// Let DNS workers reach steady state before triggering the concurrent backup.
	select {
	case <-time.After(500 * time.Millisecond):
	case <-ctx.Done():
		cancelLoad()
		wg.Wait()
		return ctx.Err()
	}
	if readyFile != "" {
		if werr := os.WriteFile(readyFile, []byte("ready\n"), 0o644); werr != nil { //nolint:gosec // G306: inter-container sync marker
			readyErr.Store(&werr)
			cancelLoad()
			wg.Wait()
			return fmt.Errorf("write ready file %s: %w", readyFile, werr)
		}
	}

	// Keep driving full DNS load until doneFile appears (or maxDur elapses) and at least minDur passes.
	deadline := t0.Add(maxDur)
	doneSeenAt := time.Time{}
	for ctx.Err() == nil {
		now := time.Now()
		if !now.Before(deadline) {
			break
		}
		if doneFile != "" && doneSeenAt.IsZero() {
			if _, serr := os.Stat(doneFile); serr == nil {
				doneSeenAt = now
			}
		}
		if doneFile == "" && now.Sub(t0) >= minDur {
			break
		}
		if !doneSeenAt.IsZero() && now.Sub(t0) >= minDur && now.Sub(doneSeenAt) >= 500*time.Millisecond {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	cancelLoad()
	wg.Wait()
	elapsed := time.Since(t0)

	if p := readyErr.Load(); p != nil {
		return *p
	}
	if doneFile != "" && doneSeenAt.IsZero() {
		return fmt.Errorf("backup-load timed out after %s waiting for %s", maxDur, doneFile)
	}
	if runErr != nil && ctx.Err() == nil {
		return fmt.Errorf("backup-load dns workload %s: %w", node.Name, runErr)
	}

	after, err := scrapeMetrics(ctx, client.http, node.MetricsURL)
	if err != nil {
		return fmt.Errorf("backup-load metrics after %s: %w", node.Name, err)
	}
	srv := diffDNSStats(before, after)
	res := nodeBenchResult{
		Node:           node.Name,
		DurationSec:    elapsed.Seconds(),
		Queries:        count,
		Errors:         errs,
		MissingRRSIG:   miss,
		AchievedQPS:    float64(count) / elapsed.Seconds(),
		ClientP50MS:    percentileMS(lats, 50),
		ClientP99MS:    percentileMS(lats, 99),
		ServerCount:    srv.count,
		ServerMeanUS:   srv.meanUS,
		ServerPctLE5MS: srv.pctLE5ms,
		ServerP99MS:    srv.p99MS,
		ServerServfail: srv.servfail,
		ServerLimited:  srv.limited,
	}
	_, _ = fmt.Fprintf(out, "mvp [scale-backup %s]: duration=%.2fs qps=%.0f queries=%d errors=%d missing_rrsig=%d servfail=%d server_mean=%.1fus server_p99=%.3fms server_le5ms=%.2f%% client_p50=%.2fms client_p99=%.2fms\n",
		res.Node, res.DurationSec, res.AchievedQPS, res.Queries, res.Errors, res.MissingRRSIG, res.ServerServfail,
		res.ServerMeanUS, res.ServerP99MS, res.ServerPctLE5MS, res.ClientP50MS, res.ClientP99MS)
	return evalNodeBenchResult(res, minNodeQPS, cfg.MaxDNSP99MS)
}

// checkBackupCLIJSON validates JSON output from `udns-server backup create --json` or
// `udns-server backup verify --json`.
func checkBackupCLIJSON(kind, file string, minZones, minRRsets int, out io.Writer) error {
	raw, err := os.ReadFile(file) //nolint:gosec // G304: explicit test output path
	if err != nil {
		return fmt.Errorf("read backup JSON %s: %w", file, err)
	}
	switch kind {
	case "create":
		var v struct {
			Backup *struct {
				Path      string `json:"path"`
				SizeBytes int64  `json:"size_bytes"`
			} `json:"backup"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("invalid backup create JSON: %w (body=%s)", err, raw)
		}
		if v.Error != "" || v.Backup == nil || v.Backup.Path == "" || v.Backup.SizeBytes <= 0 {
			return fmt.Errorf("invalid backup create JSON: body=%s", raw)
		}
		_, _ = fmt.Fprintf(out, "%s %d\n", v.Backup.Path, v.Backup.SizeBytes)
		return nil
	case "verify":
		var v struct {
			Valid  bool `json:"valid"`
			Backup *struct {
				Zones    int `json:"zones"`
				RRsets   int `json:"rrsets"`
				Accounts int `json:"accounts"`
				Batches  int `json:"batches"`
			} `json:"backup"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("invalid backup verify JSON (want zones>=%d rrsets>=%d): %w (body=%s)",
				minZones, minRRsets, err, raw)
		}
		if v.Error != "" || !v.Valid || v.Backup == nil ||
			v.Backup.Zones < minZones || v.Backup.RRsets < minRRsets {
			return fmt.Errorf("invalid backup verify JSON (want zones>=%d rrsets>=%d): body=%s",
				minZones, minRRsets, raw)
		}
		_, _ = fmt.Fprintf(out, "mvp [scale-backup verify]: valid=true zones=%d rrsets=%d accounts=%d batches=%d\n",
			v.Backup.Zones, v.Backup.RRsets, v.Backup.Accounts, v.Backup.Batches)
		return nil
	default:
		return fmt.Errorf("unknown check-backup kind %q", kind)
	}
}

// scanSecretsInLogs verifies that none of the known test secrets, tokens, master.key, backup.key,
// PEM private keys, or DNSSEC private keys appear in any container or server log file (specs/004:96).
func scanSecretsInLogs(logsDir, dataDir, secretsFilesCSV, backupKeyHex string, minNonEmpty int, out io.Writer) error {
	secrets := map[string][]string{
		"pem_private_key": {"PRIVATE KEY"},
	}

	addSecret := func(label, val string) {
		val = strings.TrimSpace(val)
		if len(val) < 8 {
			return
		}
		secrets[label] = append(secrets[label], val)
		if _, suffix, ok := strings.Cut(val, "_"); ok && len(suffix) >= 12 {
			secrets[label+"_suffix"] = append(secrets[label+"_suffix"], suffix)
		}
	}

	for p := range strings.SplitSeq(secretsFilesCSV, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		raw, err := os.ReadFile(p) //nolint:gosec // G304: explicit canary file
		if err != nil {
			return fmt.Errorf("read secrets file %s: %w", p, err)
		}
		var m map[string]string
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("parse secrets file %s: %w", p, err)
		}
		for k, v := range m {
			addSecret(k, v)
		}
	}
	if backupKeyHex != "" {
		addSecret("backup_key", backupKeyHex)
	}

	var scanPaths []string
	if logsDir != "" {
		entries, err := os.ReadDir(logsDir)
		if err != nil {
			return fmt.Errorf("read logs dir %s: %w", logsDir, err)
		}
		for _, de := range entries {
			if !de.IsDir() {
				scanPaths = append(scanPaths, filepath.Join(logsDir, de.Name()))
			}
		}
	}
	if dataDir != "" {
		if mk, err := os.ReadFile(filepath.Join(dataDir, "master.key")); err == nil && len(mk) >= 16 { //nolint:gosec // G304: test data dir
			trimmed := strings.TrimSpace(string(mk))
			secrets["master_key"] = []string{trimmed, hex.EncodeToString(mk), base64.StdEncoding.EncodeToString(mk)}
		}
		if entries, err := os.ReadDir(filepath.Join(dataDir, "logs")); err == nil {
			for _, de := range entries {
				if !de.IsDir() {
					scanPaths = append(scanPaths, filepath.Join(dataDir, "logs", de.Name()))
				}
			}
		}
		if backupKeyHex != "" {
			if bkey, err := hex.DecodeString(strings.TrimSpace(backupKeyHex)); err == nil && len(bkey) == 32 {
				if bkpEntries, err := os.ReadDir(filepath.Join(dataDir, "backups")); err == nil {
					for _, de := range bkpEntries {
						if de.IsDir() || !strings.HasSuffix(de.Name(), ".udnsbak") {
							continue
						}
						decoded, derr := backup.ReadBackup(filepath.Join(dataDir, "backups", de.Name()), bkey)
						if derr != nil {
							continue
						}
						added := 0
						for _, chunk := range decoded.Chunks {
							for _, it := range chunk.Items {
								if it.Key.Kind == "dnssec-key" && len(it.Private) >= 16 {
									secrets["dnssec_private_key"] = append(secrets["dnssec_private_key"],
										hex.EncodeToString(it.Private),
										base64.StdEncoding.EncodeToString(it.Private),
										base64.RawStdEncoding.EncodeToString(it.Private),
									)
									added++
									if added >= 8 {
										break
									}
								}
							}
							if added >= 8 {
								break
							}
						}
						break
					}
				}
			}
		}
	}

	if len(scanPaths) == 0 {
		return errors.New("scan-secrets: no log files to scan")
	}

	nonEmpty := 0
	for _, p := range scanPaths {
		raw, err := os.ReadFile(p) //nolint:gosec // G304: test log file
		if err != nil {
			return fmt.Errorf("read log file %s: %w", p, err)
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			nonEmpty++
		}
		content := string(raw)
		lower := strings.ToLower(content)
		for label, forms := range secrets {
			for _, f := range forms {
				if len(f) < 8 {
					continue
				}
				if strings.Contains(content, f) || (label != "pem_private_key" && strings.Contains(lower, strings.ToLower(f))) {
					return fmt.Errorf("SECRET LEAK DETECTED: %s found in %s", label, filepath.Base(p))
				}
			}
		}
	}
	if nonEmpty < minNonEmpty {
		return fmt.Errorf("scan-secrets: only %d non-empty log file(s) scanned (want >= %d)", nonEmpty, minNonEmpty)
	}
	_, _ = fmt.Fprintf(out, "mvp [secret-scan]: 0 secret leaks across %d log files (%d non-empty, %d secret categories checked)\n",
		len(scanPaths), nonEmpty, len(secrets))
	return nil
}

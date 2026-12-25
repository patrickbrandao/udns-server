package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type zoneActionRequest struct {
	Zone string `json:"zone"`
}

type zoneActionResult struct {
	Zone   string `json:"zone"`
	Action string `json:"action"`
	Sent   int    `json:"sent,omitempty"`
	Serial uint32 `json:"serial,omitempty"`
	State  string `json:"state,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (s *server) handleZoneResyncLocal(ctx context.Context, rawZone string) zoneActionResult {
	res := zoneActionResult{Zone: strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawZone)), "."), Action: "resync"}
	z, err := dns.ParseName(rawZone)
	if err != nil || z.IsRoot() {
		res.Error = "invalid zone name"
		return res
	}
	if s.transfers == nil {
		res.Error = "transfer manager is not active on this server"
		return res
	}
	if err := s.transfers.ResyncNow(ctx, z); err != nil {
		res.Error = err.Error()
		return res
	}
	if st, ok, err := s.db.SecondaryState(ctx, z); err == nil && ok {
		res.Serial = st.Serial
		res.State = st.State
	}
	_, _ = s.db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "zone.resync",
		Target: res.Zone,
		Detail: fmt.Sprintf("serial=%d state=%s", res.Serial, res.State),
	})
	return res
}

func (s *server) handleZoneNotifyLocal(ctx context.Context, rawZone string) zoneActionResult {
	res := zoneActionResult{Zone: strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawZone)), "."), Action: "notify"}
	z, err := dns.ParseName(rawZone)
	if err != nil || z.IsRoot() {
		res.Error = "invalid zone name"
		return res
	}
	if s.transfers == nil {
		res.Error = "transfer manager is not active on this server"
		return res
	}
	sent, err := s.transfers.NotifyZone(ctx, z)
	res.Sent = sent
	if err != nil {
		res.Error = err.Error()
		return res
	}
	_, _ = s.db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "zone.notify",
		Target: res.Zone,
		Detail: fmt.Sprintf("sent=%d", sent),
	})
	return res
}

func runZoneResync(sys *system, args []string) int {
	return runZoneAction(sys, args, "zone resync", localZoneResync,
		"Trigger an immediate refresh/AXFR for a secondary or secondary_catalog zone on the running server.")
}

func runZoneNotify(sys *system, args []string) int {
	return runZoneAction(sys, args, "zone notify", localZoneNotify,
		"Send a manual DNS NOTIFY (RFC 1996) for a primary or catalog zone from the running server.")
}

func runZoneAction(sys *system, args []string, cmdName, endpoint, summary string) int {
	fs := newFlagSet(cmdName, "[--config <file>] [--json] <zone>", summary)
	fs.argument = "<zone>"
	path := fs.configFlag()
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s %s: %v\n", programName, cmdName, err)
		return exitFailure
	}
	ctx, cancel := context.WithTimeout(context.Background(), localTime)
	defer cancel()

	var res zoneActionResult
	if askErr := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, endpoint,
		zoneActionRequest{Zone: fs.value}, &res); askErr != nil {
		res = zoneActionResult{
			Zone:   fs.value,
			Action: strings.TrimPrefix(cmdName, "zone "),
			Error:  fmt.Sprintf("cannot reach running server over local socket: %v", askErr),
		}
	}
	if *asJSON {
		code := exitOK
		if res.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, cmdName, res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s %s: %s\n", programName, cmdName, res.Error)
		return exitFailure
	}
	if endpoint == localZoneNotify {
		printf(sys.stdout, "%s: sent NOTIFY to %d target(s)\n", res.Zone, res.Sent)
	} else {
		printf(sys.stdout, "%s: resynchronized (serial %d, state %s)\n", res.Zone, res.Serial, res.State)
	}
	return exitOK
}

type zoneCheckResult struct {
	File     string   `json:"file"`
	Zone     string   `json:"zone,omitempty"`
	Format   string   `json:"format,omitempty"`
	Valid    bool     `json:"valid"`
	Names    int      `json:"names"`
	RRsets   int      `json:"rrsets"`
	Records  int      `json:"records"`
	Skipped  int      `json:"skipped,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
	Errors   []string `json:"errors,omitempty"`
}

type zoneMemResult struct {
	Target        string `json:"target"`
	Source        string `json:"source"` // "file" or "store"
	Zone          string `json:"zone"`
	Names         int    `json:"names"`
	Records       int    `json:"records"`
	Signed        bool   `json:"signed"`
	Denial        string `json:"denial,omitempty"`
	Keys          int    `json:"keys,omitempty"`
	UnsignedBytes int64  `json:"unsigned_bytes"`
	DNSSECBytes   int64  `json:"dnssec_bytes"`
	TotalBytes    int64  `json:"total_bytes"`
	EstNSECBytes  int64  `json:"estimated_nsec_bytes"`
	EstNSEC3Bytes int64  `json:"estimated_nsec3_bytes"`
	ViewsIncluded int    `json:"views_included,omitempty"`
	Error         string `json:"error,omitempty"`
}

func runZoneCheck(sys *system, args []string) int {
	fs := newFlagSet("zone check", "[--zone <name>] [--format <auto|bind|route53|cloudflare|gcp|azure|technitium>] [--json] <file>",
		"Validate a BIND or cloud JSON zone file offline without a running server.")
	fs.argument = "<file>"
	zoneFlag := fs.String("zone", "", "zone origin name (inferred from $ORIGIN, SOA, or file name when omitted)")
	fs.option("--zone <name>", "zone origin name (inferred from $ORIGIN, SOA, or file name when omitted)")
	fmtFlag := fs.String("format", "auto", "input format: auto, bind, route53, cloudflare, gcp, azure or technitium")
	fs.option("--format <fmt>", "input format: auto, bind, route53, cloudflare, gcp, azure or technitium")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}

	res, _, _, err := loadZoneFromFile(fs.value, *zoneFlag, *fmtFlag)
	if err != nil {
		res.Errors = append(res.Errors, err.Error())
		res.Valid = false
	}
	code := exitOK
	if !res.Valid {
		code = exitFailure
	}
	if *asJSON {
		return writeJSON(sys, "zone check", res, code)
	}
	if res.Valid {
		printf(sys.stdout, "%s: ok (%s, format=%s, names=%d, rrsets=%d, records=%d)\n",
			res.File, res.Zone, res.Format, res.Names, res.RRsets, res.Records)
		for _, w := range res.Warnings {
			printf(sys.stdout, "warning: %s\n", w)
		}
		return exitOK
	}
	for _, w := range res.Warnings {
		printf(sys.stderr, "warning: %s\n", w)
	}
	for _, e := range res.Errors {
		printf(sys.stderr, "%s zone check: %s\n", programName, e)
	}
	return exitFailure
}

func runZoneMem(sys *system, args []string) int {
	fs := newFlagSet("zone mem", "[--config <file>] [--zone <name>] [--format <fmt>] [--denial <nsec|nsec3>] [--keys <n>] [--json] <zone|file>",
		"Estimate in-memory footprint for a zone file offline or a hosted zone in the local database.")
	fs.argument = "<zone|file>"
	path := fs.configFlag()
	zoneFlag := fs.String("zone", "", "zone origin name when reading from a file")
	fs.option("--zone <name>", "zone origin name when reading from a file")
	fmtFlag := fs.String("format", "auto", "input format when reading from a file")
	fs.option("--format <fmt>", "input format when reading from a file")
	denialFlag := fs.String("denial", "nsec3", "DNSSEC denial mode for estimate: nsec or nsec3")
	fs.option("--denial <mode>", "DNSSEC denial mode for estimate: nsec or nsec3 (default: nsec3)")
	keysFlag := fs.Int("keys", 1, "number of active DNSSEC keys for estimate (0 for unsigned)")
	fs.option("--keys <n>", "number of active DNSSEC keys for estimate (default: 1; 0 for unsigned)")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	if *keysFlag < 0 {
		code, _ := fs.fail(sys, fmt.Sprintf("%s zone mem: --keys must be >= 0\n", programName))
		return code
	}
	denial, ok := parseDenialFlag(*denialFlag)
	if !ok {
		code, _ := fs.fail(sys, fmt.Sprintf("%s zone mem: invalid --denial %q (use nsec or nsec3)\n", programName, *denialFlag))
		return code
	}

	target := fs.value
	if info, statErr := os.Stat(target); statErr == nil && !info.IsDir() {
		checkRes, zone, _, err := loadZoneFromFile(target, *zoneFlag, *fmtFlag)
		if err != nil {
			res := zoneMemResult{Target: target, Source: "file", Error: err.Error()}
			if *asJSON {
				return writeJSON(sys, "zone mem", res, exitFailure)
			}
			printf(sys.stderr, "%s zone mem: %v\n", programName, err)
			return exitFailure
		}
		unsigned, dnssecBytes, total := dnssec.EstimateZoneMemory(zone, denial, *keysFlag)
		_, estNSEC, _ := dnssec.EstimateZoneMemory(zone, dnssec.NSEC, max(*keysFlag, 1))
		_, estNSEC3, _ := dnssec.EstimateZoneMemory(zone, dnssec.NSEC3, max(*keysFlag, 1))
		res := zoneMemResult{
			Target:        target,
			Source:        "file",
			Zone:          checkRes.Zone,
			Names:         zone.NumNames(),
			Records:       zone.NumRecords(),
			Signed:        *keysFlag > 0,
			Denial:        strings.ToLower(*denialFlag),
			Keys:          *keysFlag,
			UnsignedBytes: unsigned,
			DNSSECBytes:   dnssecBytes,
			TotalBytes:    total,
			EstNSECBytes:  estNSEC,
			EstNSEC3Bytes: estNSEC3,
		}
		return printZoneMem(sys, res, *asJSON)
	}

	// Database mode: open local store and inspect the hosted zone.
	zname, err := dns.ParseName(target)
	if err != nil || zname.IsRoot() {
		msg := fmt.Sprintf("target %q is neither an existing file nor a valid zone name", target)
		if *asJSON {
			return writeJSON(sys, "zone mem", zoneMemResult{Target: target, Source: "store", Error: msg}, exitFailure)
		}
		printf(sys.stderr, "%s zone mem: %s\n", programName, msg)
		return exitFailure
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		if *asJSON {
			return writeJSON(sys, "zone mem", zoneMemResult{Target: target, Source: "store", Error: err.Error()}, exitFailure)
		}
		printf(sys.stderr, "%s zone mem: %v\n", programName, err)
		return exitFailure
	}
	ctx, cancel := context.WithTimeout(context.Background(), localTime)
	defer cancel()
	db, err := sys.openStore(ctx, cfg.DataDir)
	if err != nil {
		if *asJSON {
			return writeJSON(sys, "zone mem", zoneMemResult{Target: target, Source: "store", Error: err.Error()}, exitFailure)
		}
		printf(sys.stderr, "%s zone mem: %v\n", programName, err)
		return exitFailure
	}
	defer func() { _ = db.Close() }()

	snap := db.ServedSnapshot()
	var zone *dns.Zone
	if snap.Zones != nil {
		for z := range snap.Zones.All() {
			if z.Name().Equal(zname) {
				zone = z
				break
			}
		}
	}
	if zone == nil {
		msg := fmt.Sprintf("zone %q not found in database", strings.TrimSuffix(zname.String(), "."))
		if *asJSON {
			return writeJSON(sys, "zone mem", zoneMemResult{Target: target, Source: "store", Error: msg}, exitFailure)
		}
		printf(sys.stderr, "%s zone mem: %s\n", programName, msg)
		return exitFailure
	}

	unsigned := zone.EstimatedBytes()
	estNSEC := dnssec.SizeOf(zone, dnssec.NSEC, max(*keysFlag, 1)).Memory()
	estNSEC3 := dnssec.SizeOf(zone, dnssec.NSEC3, max(*keysFlag, 1)).Memory()
	viewsCount := 0
	for _, v := range snap.Views(zone.Name()) {
		if v.Zone != nil {
			viewsCount++
			unsigned += v.Zone.EstimatedBytes()
			estNSEC += dnssec.SizeOf(v.Zone, dnssec.NSEC, max(*keysFlag, 1)).Memory()
			estNSEC3 += dnssec.SizeOf(v.Zone, dnssec.NSEC3, max(*keysFlag, 1)).Memory()
		}
	}
	signed := false
	dnssecBytes := int64(0)
	if sz, ok := zone.Attached().(*dnssec.Zone); ok && sz != nil {
		signed = true
		dnssecBytes = sz.Size().Memory()
		for _, v := range snap.Views(zone.Name()) {
			if v.Zone != nil {
				if vsz, vok := v.Zone.Attached().(*dnssec.Zone); vok && vsz != nil {
					dnssecBytes += vsz.Size().Memory()
				}
			}
		}
	} else if *keysFlag > 0 {
		if denial == dnssec.NSEC {
			dnssecBytes = estNSEC
		} else {
			dnssecBytes = estNSEC3
		}
	}
	res := zoneMemResult{
		Target:        target,
		Source:        "store",
		Zone:          strings.TrimSuffix(zone.Name().String(), "."),
		Names:         zone.NumNames(),
		Records:       zone.NumRecords(),
		Signed:        signed,
		Denial:        strings.ToLower(*denialFlag),
		Keys:          *keysFlag,
		UnsignedBytes: unsigned,
		DNSSECBytes:   dnssecBytes,
		TotalBytes:    unsigned + dnssecBytes,
		EstNSECBytes:  estNSEC,
		EstNSEC3Bytes: estNSEC3,
		ViewsIncluded: viewsCount,
	}
	return printZoneMem(sys, res, *asJSON)
}

func printZoneMem(sys *system, res zoneMemResult, asJSON bool) int {
	if asJSON {
		return writeJSON(sys, "zone mem", res, exitOK)
	}
	printf(sys.stdout, "zone:     %s (source=%s)\n", res.Zone, res.Source)
	printf(sys.stdout, "names:    %d\n", res.Names)
	printf(sys.stdout, "records:  %d\n", res.Records)
	if res.ViewsIncluded > 0 {
		printf(sys.stdout, "views:    %d\n", res.ViewsIncluded)
	}
	printf(sys.stdout, "unsigned: %s (%d bytes)\n", formatMemBytes(res.UnsignedBytes), res.UnsignedBytes)
	printf(sys.stdout, "dnssec:   %s (%d bytes, mode=%s, keys=%d)\n", formatMemBytes(res.DNSSECBytes), res.DNSSECBytes, res.Denial, res.Keys)
	printf(sys.stdout, "total:    %s (%d bytes)\n", formatMemBytes(res.TotalBytes), res.TotalBytes)
	printf(sys.stdout, "estimate: nsec=%s, nsec3=%s\n", formatMemBytes(res.EstNSECBytes), formatMemBytes(res.EstNSEC3Bytes))
	return exitOK
}

func formatMemBytes(b int64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(b)/float64(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func parseDenialFlag(s string) (dnssec.Denial, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "nsec":
		return dnssec.NSEC, true
	case "nsec3":
		return dnssec.NSEC3, true
	default:
		return 0, false
	}
}

func loadZoneFromFile(filePath, zoneOverride, formatStr string) (zoneCheckResult, *dns.Zone, *dns.ImportResult, error) {
	res := zoneCheckResult{File: filePath}
	data, err := os.ReadFile(filePath) //nolint:gosec // G304: CLI command explicitly reads the operator-specified zone file path
	if err != nil {
		return res, nil, nil, err
	}
	origin, err := resolveZoneOrigin(filePath, zoneOverride, data)
	if err != nil {
		return res, nil, nil, err
	}
	res.Zone = strings.TrimSuffix(origin.String(), ".")

	imp, err := dns.ImportZone(origin, data, dns.ImportFormat(strings.ToLower(strings.TrimSpace(formatStr))))
	if err != nil {
		return res, nil, nil, err
	}
	res.Format = string(imp.Format)
	res.Skipped = imp.Skipped
	for _, w := range imp.Warnings {
		msg := w.Message
		if w.Line > 0 {
			msg = fmt.Sprintf("line %d: %s", w.Line, msg)
		}
		res.Warnings = append(res.Warnings, msg)
	}

	activeSets := make([]dns.RRset, 0, len(imp.RRsets))
	for _, ir := range imp.RRsets {
		if !ir.Disabled {
			activeSets = append(activeSets, ir.RRset)
		}
	}
	zone, probs := dns.NewZone(origin, activeSets)
	res.Names = zone.NumNames()
	res.RRsets = len(activeSets)
	res.Records = zone.NumRecords()
	for _, p := range probs {
		if p.Warning {
			res.Warnings = append(res.Warnings, p.Error())
		} else {
			res.Errors = append(res.Errors, p.Error())
		}
	}
	res.Valid = len(res.Errors) == 0
	return res, zone, imp, nil
}

func resolveZoneOrigin(filePath, zoneOverride string, data []byte) (dns.Name, error) {
	if strings.TrimSpace(zoneOverride) != "" {
		n, err := dns.ParseName(zoneOverride)
		if err != nil || n.IsRoot() {
			return dns.Name{}, fmt.Errorf("invalid --zone %q", zoneOverride)
		}
		return n, nil
	}
	// Try to infer from BIND $ORIGIN directive or SOA owner name.
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "{") || strings.HasPrefix(line, "[") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "$ORIGIN") {
			if n, err := dns.ParseName(fields[1]); err == nil && !n.IsRoot() {
				return n, nil
			}
		}
		if len(fields) >= 4 && !strings.HasPrefix(fields[0], "$") && fields[0] != "@" {
			for _, f := range fields[1:min(4, len(fields))] {
				if strings.EqualFold(f, "SOA") {
					if n, err := dns.ParseName(fields[0]); err == nil && !n.IsRoot() {
						return n, nil
					}
				}
			}
		}
	}
	// Fall back to basename without common zone extensions (e.g. example.com.zone -> example.com).
	base := filepath.Base(filePath)
	for _, ext := range []string{".zone", ".db", ".bind", ".txt", ".json"} {
		if trimmed, ok := strings.CutSuffix(strings.ToLower(base), ext); ok {
			base = base[:len(trimmed)]
			break
		}
	}
	if n, err := dns.ParseName(base); err == nil && !n.IsRoot() && strings.Contains(base, ".") {
		return n, nil
	}
	return dns.Name{}, fmt.Errorf("cannot infer zone origin from %q; specify --zone <name>", filePath)
}

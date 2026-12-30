package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type zoneActionRequest struct {
	Zone      string `json:"zone"`
	TimeoutMS int64  `json:"timeout_ms,omitempty"`
}

func zoneActionTimeout(ms int64) time.Duration {
	if ms <= 0 {
		return localTime
	}
	d := time.Duration(ms) * time.Millisecond
	if d > maxZoneActionTimeout {
		return maxZoneActionTimeout
	}
	return d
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
	fs := newFlagSet(cmdName, "[--config <file>] [--timeout <duration>] [--json] <zone>", summary)
	fs.argument = "<zone>"
	path := fs.configFlag()
	timeout := fs.Duration("timeout", localTime, "maximum time to wait for the operation (default: 30s)")
	fs.option("--timeout <duration>", "maximum time to wait for the operation (default: 30s, max: 10m)")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	if *timeout <= 0 || *timeout > maxZoneActionTimeout {
		code, _ := fs.fail(sys, fmt.Sprintf("%s %s: --timeout must be between 1ms and %s\n", programName, cmdName, maxZoneActionTimeout))
		return code
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s %s: %v\n", programName, cmdName, err)
		return exitFailure
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	timeoutMS := max(timeout.Milliseconds(), 1)
	var res zoneActionResult
	if askErr := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, endpoint,
		zoneActionRequest{Zone: fs.value, TimeoutMS: timeoutMS}, &res); askErr != nil {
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
	File          string   `json:"file"`
	Zone          string   `json:"zone,omitempty"`
	Format        string   `json:"format,omitempty"`
	Valid         bool     `json:"valid"`
	Names         int      `json:"names"`
	RRsets        int      `json:"rrsets"`
	Records       int      `json:"records"`
	GenerateRules int      `json:"generate_rules,omitempty"`
	Skipped       int      `json:"skipped,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`
	Errors        []string `json:"errors,omitempty"`
}

type zoneMemRequest struct {
	Target string `json:"target"`
	Zone   string `json:"zone"`
	Denial string `json:"denial"`
	Keys   int    `json:"keys"`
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
	GenerateRules int    `json:"generate_rules,omitempty"`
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
		if res.GenerateRules > 0 {
			printf(sys.stdout, "%s: ok (%s, format=%s, names=%d, rrsets=%d, records=%d, generate_rules=%d)\n",
				res.File, res.Zone, res.Format, res.Names, res.RRsets, res.Records, res.GenerateRules)
		} else {
			printf(sys.stdout, "%s: ok (%s, format=%s, names=%d, rrsets=%d, records=%d)\n",
				res.File, res.Zone, res.Format, res.Names, res.RRsets, res.Records)
		}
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
			GenerateRules: checkRes.GenerateRules,
		}
		return printZoneMem(sys, res, *asJSON)
	}

	// Database mode: ask the running server over the local socket, or fall back to offline store inspection.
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

	req := zoneMemRequest{
		Target: target,
		Zone:   target,
		Denial: strings.ToLower(*denialFlag),
		Keys:   *keysFlag,
	}
	var res zoneMemResult
	askErr := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, localZoneMem, req, &res)
	if askErr != nil {
		if !isSocketUnavailable(askErr) {
			res = zoneMemResult{Target: target, Source: "store", Error: fmt.Sprintf("the server did not answer over its local socket: %v", askErr)}
		} else {
			db, errMsg := sys.openOfflineDatabase(ctx, cfg.DataDir, askErr)
			if errMsg != "" {
				res = zoneMemResult{Target: target, Source: "store", Error: errMsg}
			} else {
				res = zoneMemFromStore(db, req)
				if cerr := db.Close(); cerr != nil && res.Error == "" {
					printf(sys.stderr, "%s zone mem: warning: database did not close cleanly: %v\n", programName, cerr)
				}
			}
		}
	}
	if res.Error != "" {
		if *asJSON {
			return writeJSON(sys, "zone mem", res, exitFailure)
		}
		printf(sys.stderr, "%s zone mem: %s\n", programName, res.Error)
		return exitFailure
	}
	return printZoneMem(sys, res, *asJSON)
}

func zoneMemFromStore(db database, req zoneMemRequest) zoneMemResult {
	rawZone := req.Zone
	if rawZone == "" {
		rawZone = req.Target
	}
	zname, err := dns.ParseName(rawZone)
	if err != nil || zname.IsRoot() {
		return zoneMemResult{Target: req.Target, Source: "store", Error: fmt.Sprintf("invalid zone name %q", rawZone)}
	}
	denial, ok := parseDenialFlag(req.Denial)
	reportDenial := strings.ToLower(strings.TrimSpace(req.Denial))
	if !ok {
		denial = dnssec.NSEC3
		reportDenial = "nsec3"
	}
	keys := max(req.Keys, 0)
	reportKeys := keys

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
		zone = snap.CatalogZone(zname)
	}
	if zone == nil {
		return zoneMemResult{
			Target: req.Target,
			Source: "store",
			Error:  fmt.Sprintf("zone %q not found in database", strings.TrimSuffix(zname.String(), ".")),
		}
	}

	unsigned := zone.EstimatedBytes()
	estNSEC := dnssec.SizeOf(zone, dnssec.NSEC, max(keys, 1)).Memory()
	estNSEC3 := dnssec.SizeOf(zone, dnssec.NSEC3, max(keys, 1)).Memory()
	views := snap.Views(zone.Name())
	viewsCount := 0
	for _, v := range views {
		if v.Zone != nil {
			viewsCount++
			unsigned += v.Zone.EstimatedBytes()
			estNSEC += dnssec.SizeOf(v.Zone, dnssec.NSEC, max(keys, 1)).Memory()
			estNSEC3 += dnssec.SizeOf(v.Zone, dnssec.NSEC3, max(keys, 1)).Memory()
		}
	}

	signed := false
	dnssecBytes := int64(0)
	if sz, ok := zone.Attached().(*dnssec.Zone); ok && sz != nil {
		signed = true
		dnssecBytes = sz.Size().Memory()
		for _, v := range views {
			if v.Zone != nil {
				if vsz, vok := v.Zone.Attached().(*dnssec.Zone); vok && vsz != nil {
					dnssecBytes += vsz.Size().Memory()
				}
			}
		}
		if sec, serr := db.SecureZone(store.ZoneKey(zone.Name())); serr == nil && sec.DNSSEC.State != store.DNSSECUnsigned {
			if sec.DNSSEC.Denial != "" {
				reportDenial = string(sec.DNSSEC.Denial)
			}
			if kCount := len(sz.Keys()); kCount > 0 {
				reportKeys = kCount
			}
		}
	} else if pz, ok := zone.Attached().(*dnssec.PresignedZone); ok && pz != nil {
		signed = true
		dnssecBytes = pz.EstimatedBytes()
		for _, v := range views {
			if v.Zone != nil {
				if vpz, vok := v.Zone.Attached().(*dnssec.PresignedZone); vok && vpz != nil {
					dnssecBytes += vpz.EstimatedBytes()
				}
			}
		}
	} else if sec, serr := db.SecureZone(store.ZoneKey(zone.Name())); serr == nil && sec.DNSSEC.State != store.DNSSECUnsigned && len(sec.DNSSEC.Keys) > 0 {
		// Offline store has no Signer attached to *dns.Zone; compute accurate DNSSEC memory from stored DNSSEC metadata.
		signed = true
		actualDenial := dnssec.NSEC3
		reportDenial = "nsec3"
		if sec.DNSSEC.Denial == store.DenialNSEC {
			actualDenial = dnssec.NSEC
			reportDenial = "nsec"
		}
		var pubs []dnssec.PublicKey
		for _, k := range sec.DNSSEC.Keys {
			if k.Role == store.KeySpare {
				continue
			}
			if pub, perr := dnssec.ParsePublicKey(k.PublicKey); perr == nil {
				pubs = append(pubs, pub)
			}
		}
		if len(pubs) == 0 {
			for _, k := range sec.DNSSEC.Keys {
				if pub, perr := dnssec.ParsePublicKey(k.PublicKey); perr == nil {
					pubs = append(pubs, pub)
				}
			}
		}
		if len(pubs) > 0 {
			reportKeys = len(pubs)
			dnssecBytes = dnssec.SizeOfKeys(zone, actualDenial, pubs).Memory()
			for _, v := range views {
				if v.Zone != nil {
					dnssecBytes += dnssec.SizeOfKeys(v.Zone, actualDenial, pubs).Memory()
				}
			}
		} else {
			reportKeys = len(sec.DNSSEC.Keys)
			dnssecBytes = dnssec.SizeOf(zone, actualDenial, reportKeys).Memory()
			for _, v := range views {
				if v.Zone != nil {
					dnssecBytes += dnssec.SizeOf(v.Zone, actualDenial, reportKeys).Memory()
				}
			}
		}
	} else if keys > 0 {
		if denial == dnssec.NSEC {
			dnssecBytes = estNSEC
		} else {
			dnssecBytes = estNSEC3
		}
	}

	genRulesCount := 0
	if zi, ok := db.ZoneInfo(store.ZoneKey(zone.Name())); ok {
		genRulesCount = zi.GenerateRulesCount + zi.PairedGenerateRulesCount
	}
	return zoneMemResult{
		Target:        req.Target,
		Source:        "store",
		Zone:          strings.TrimSuffix(zone.Name().String(), "."),
		Names:         zone.NumNames(),
		Records:       zone.NumRecords(),
		Signed:        signed,
		Denial:        reportDenial,
		Keys:          reportKeys,
		UnsignedBytes: unsigned,
		DNSSECBytes:   dnssecBytes,
		TotalBytes:    unsigned + dnssecBytes,
		EstNSECBytes:  estNSEC,
		EstNSEC3Bytes: estNSEC3,
		ViewsIncluded: viewsCount,
		GenerateRules: genRulesCount,
	}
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
	if res.GenerateRules > 0 {
		printf(sys.stdout, "generate: %d rule(s)\n", res.GenerateRules)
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
	res.GenerateRules = len(imp.GenerateRules)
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

type zoneImportRequest struct {
	Zone         string `json:"zone"`
	Format       string `json:"format"`
	GenerateMode string `json:"generate_mode,omitempty"`
	Content      string `json:"content"`
	Overwrite    bool   `json:"overwrite"`
	DryRun       bool   `json:"dry_run"`
}

type zoneImportResult struct {
	Zone          string              `json:"zone"`
	Format        string              `json:"format,omitempty"`
	Imported      int                 `json:"imported"`
	GenerateRules int                 `json:"generate_rules,omitempty"`
	Skipped       int                 `json:"skipped"`
	DryRun        bool                `json:"dry_run"`
	Warnings      []dns.ImportWarning `json:"warnings,omitempty"`
	Error         string              `json:"error,omitempty"`
}

type zoneExportResult struct {
	Zone    string `json:"zone"`
	Content string `json:"content,omitempty"`
	Error   string `json:"error,omitempty"`
}

func importZoneIntoStore(ctx context.Context, db database, req zoneImportRequest) zoneImportResult {
	res := zoneImportResult{
		Zone:   strings.TrimSuffix(strings.ToLower(strings.TrimSpace(req.Zone)), "."),
		DryRun: req.DryRun,
	}
	z, err := dns.ParseName(req.Zone)
	if err != nil || z.IsRoot() {
		res.Error = "invalid zone name"
		return res
	}
	zi, ok := db.ZoneInfo(store.ZoneKey(z))
	if !ok {
		res.Error = fmt.Sprintf("zone %q not found", res.Zone)
		return res
	}
	if kind := store.NormalizeZoneKind(zi.Kind); kind != store.ZoneKindPrimary {
		res.Error = fmt.Sprintf("zone %q is a %s zone and cannot be imported directly", res.Zone, kind)
		return res
	}
	format := dns.ImportFormat(strings.ToLower(strings.TrimSpace(req.Format)))
	if format == "" {
		format = dns.FormatAuto
	}
	genMode := strings.ToLower(strings.TrimSpace(req.GenerateMode))
	if genMode == "" {
		genMode = dns.ImportGenerateDynamic
	}
	imp, err := dns.ImportZoneWithOptions(z, []byte(req.Content), dns.ImportOptions{
		Format:       format,
		GenerateMode: genMode,
		MaxExpand:    dns.DefaultGenerateMaxExpand,
	})
	if err != nil {
		res.Error = err.Error()
		return res
	}
	genRules, gerr := api.ImportedGenerateRulesToStore(imp.GenerateRules)
	if gerr != nil {
		res.Error = gerr.Error()
		return res
	}
	res.Format = string(imp.Format)
	res.GenerateRules = len(genRules)
	res.Skipped = imp.Skipped
	warnings := imp.Warnings

	const maxImportCommentLen = 500
	existing := map[store.Key]store.Version{}
	items, err := db.Items(ctx, store.Query{Kind: store.KindRRset, Zone: &z})
	if err != nil {
		res.Error = err.Error()
		return res
	}
	for _, it := range items {
		if it.Key.Kind == store.KindRRset && it.Key.View == "" {
			existing[it.Key] = it.Version
		}
	}

	importedKeys := make(map[store.Key]bool, len(imp.RRsets))
	for _, item := range imp.RRsets {
		importedKeys[store.RRsetKey(z, item.RRset.Name, item.RRset.Type)] = true
	}

	var edits []store.RRsetEdit
	if req.Overwrite {
		for k, ver := range existing {
			if importedKeys[k] {
				continue
			}
			if k.Name.Equal(z) && (k.Type == dns.TypeSOA || k.Type == dns.TypeNS) {
				continue
			}
			edits = append(edits, store.RRsetEdit{EditItem: store.EditItem{Key: k, Base: ver}})
		}
	}
	for _, item := range imp.RRsets {
		if len(item.Comment) > maxImportCommentLen {
			res.Error = fmt.Sprintf("comment for %s %s exceeds maximum length of %d bytes", item.RRset.Name, item.RRset.Type, maxImportCommentLen)
			return res
		}
		rr := item.RRset
		k := store.RRsetKey(z, rr.Name, rr.Type)
		disabled := item.Disabled
		if disabled && rr.Name.Equal(z) && (rr.Type == dns.TypeSOA || rr.Type == dns.TypeNS) {
			disabled = false
			warnings = append(warnings, dns.ImportWarning{
				Name:    rr.Name.String(),
				Type:    rr.Type.String(),
				Message: "apex SOA and NS records cannot be disabled; imported as enabled",
			})
		}
		edits = append(edits, store.RRsetEdit{
			EditItem: store.EditItem{
				Key:   k,
				Base:  existing[k],
				Value: store.Value{RRset: &rr},
			},
			Meta: &store.RRsetMetaPatch{
				SetDisabled: true,
				Disabled:    disabled,
				SetComment:  true,
				Comment:     item.Comment,
			},
		})
	}

	res.Warnings = warnings
	if len(edits)+len(genRules) > store.MaxBatchItems {
		res.Error = fmt.Sprintf("import exceeds the single-batch limit of %d items (got %d)", store.MaxBatchItems, len(edits)+len(genRules))
		return res
	}
	if len(genRules) > 0 {
		rrItems := make([]store.EditItem, 0, len(edits))
		for _, ed := range edits {
			ei := ed.EditItem
			if ed.Meta != nil && ei.Value.RRset != nil {
				m := store.RRsetMeta{Disabled: ed.Meta.Disabled, Comment: ed.Meta.Comment}
				if !m.IsZero() {
					ei.Value.Meta = &m
				}
			}
			rrItems = append(rrItems, ei)
		}
		impRes, cerr := db.CommitZoneImportWithGenerate(ctx, store.ZoneImportWithGenerateRequest{
			Author:          localOperator,
			Source:          store.SourceCLI,
			Zone:            z,
			DryRun:          req.DryRun,
			RRsetEdits:      rrItems,
			GenerateRules:   genRules,
			ReplaceGenerate: req.Overwrite,
		})
		if cerr != nil {
			res.Error = cerr.Error()
			return res
		}
		if req.DryRun && len(impRes.Problems) > 0 {
			res.Error = impRes.Problems[0].Err.Error()
			return res
		}
	} else if len(edits) > 0 {
		if req.DryRun {
			preview, perr := db.CommitRRsets(ctx, localOperator, store.SourceCLI, true, edits, nil, nil)
			if perr != nil {
				res.Error = perr.Error()
				return res
			}
			if len(preview.Problems) > 0 {
				res.Error = preview.Problems[0].Err.Error()
				return res
			}
		} else {
			if _, cerr := db.CommitRRsets(ctx, localOperator, store.SourceCLI, false, edits, nil, nil); cerr != nil {
				res.Error = cerr.Error()
				return res
			}
		}
	}
	res.Imported = len(imp.RRsets)
	if !req.DryRun {
		_, _ = db.RecordAudit(ctx, store.AuditEntry{
			Origin: string(store.SourceCLI),
			Action: "zone.import",
			Target: res.Zone,
			Detail: fmt.Sprintf("format=%s imported=%d generate_rules=%d skipped=%d overwrite=%t", res.Format, res.Imported, res.GenerateRules, res.Skipped, req.Overwrite),
		})
	}
	return res
}

func exportZoneBytesFromStore(ctx context.Context, db database, rawZone string) (zoneName string, data []byte, status int, errMsg string) {
	zoneName = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawZone)), ".")
	z, err := dns.ParseName(rawZone)
	if err != nil || z.IsRoot() {
		return zoneName, nil, http.StatusBadRequest, "invalid zone name"
	}
	zi, ok := db.ZoneInfo(store.ZoneKey(z))
	if !ok {
		return zoneName, nil, http.StatusNotFound, fmt.Sprintf("zone %q not found", zoneName)
	}
	var exported []dns.ImportedRRset
	if zi.Kind.IsSecondary() {
		sets, serr := db.SecondaryRRsets(ctx, z)
		if serr != nil && !errors.Is(serr, store.ErrNotFound) {
			return zoneName, nil, http.StatusInternalServerError, serr.Error()
		}
		for _, rr := range sets {
			exported = append(exported, dns.ImportedRRset{RRset: rr})
		}
	} else {
		items, ierr := db.Items(ctx, store.Query{Kind: store.KindRRset, Zone: &z})
		if ierr != nil {
			return zoneName, nil, http.StatusInternalServerError, ierr.Error()
		}
		exported = make([]dns.ImportedRRset, 0, len(items))
		for _, it := range items {
			if it.Key.Kind == store.KindRRset && it.Key.View == "" && it.Active && it.Value.RRset != nil {
				var m store.RRsetMeta
				if it.Value.Meta != nil {
					m = *it.Value.Meta
				}
				exported = append(exported, dns.ImportedRRset{
					RRset:    *it.Value.RRset,
					Disabled: m.Disabled,
					Comment:  m.Comment,
				})
			}
		}
	}
	outBytes := dns.ExportBINDWithMeta(z, exported)
	if store.NormalizeZoneKind(zi.Kind) == store.ZoneKindPrimary {
		if genRules, gerr := db.ListGenerateRules(ctx, z, ""); gerr == nil {
			outBytes = api.AppendGenerateDirectivesBIND(outBytes, genRules)
		}
	}
	return zoneName, outBytes, http.StatusOK, ""
}

func exportZoneFromStore(ctx context.Context, db database, rawZone string) zoneExportResult {
	zoneName, data, _, errMsg := exportZoneBytesFromStore(ctx, db, rawZone)
	if errMsg != "" {
		return zoneExportResult{Zone: zoneName, Error: errMsg}
	}
	return zoneExportResult{Zone: zoneName, Content: string(data)}
}

func runZoneImport(sys *system, args []string) int {
	fs := newFlagSet("zone import", "[--config <file>] [--zone <name>] [--format <auto|bind|route53|cloudflare|gcp|azure|technitium>] [--overwrite] [--dry-run] [--json] <file>",
		"Import DNS records from a BIND or cloud JSON file into an existing primary zone.\n"+
			"Works with the server running (over the local socket) or stopped (offline).")
	fs.argument = "<file>"
	path := fs.configFlag()
	zoneFlag := fs.String("zone", "", "target zone name (inferred from $ORIGIN, SOA, or file name when omitted)")
	fs.option("--zone <name>", "target zone name (inferred from $ORIGIN, SOA, or file name when omitted)")
	fmtFlag := fs.String("format", "auto", "input format: auto, bind, route53, cloudflare, gcp, azure or technitium")
	fs.option("--format <fmt>", "input format: auto, bind, route53, cloudflare, gcp, azure or technitium")
	genModeFlag := fs.String("generate-mode", "dynamic", "how BIND $GENERATE directives are imported: dynamic or expand")
	fs.option("--generate-mode <mode>", "how BIND $GENERATE directives are imported: dynamic (default) or expand")
	overwrite := fs.Bool("overwrite", false, "remove existing non-apex records absent from the import file")
	fs.option("--overwrite", "remove existing non-apex records absent from the import file")
	dryRun := fs.Bool("dry-run", false, "validate and preview the import without writing changes")
	fs.option("--dry-run", "validate and preview the import without writing changes")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	data, err := os.ReadFile(fs.value)
	if err != nil {
		return finishZoneImport(sys, zoneImportResult{Error: err.Error()}, *asJSON)
	}
	origin, err := resolveZoneOrigin(fs.value, *zoneFlag, data)
	if err != nil {
		return finishZoneImport(sys, zoneImportResult{Error: err.Error()}, *asJSON)
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		return finishZoneImport(sys, zoneImportResult{Zone: strings.TrimSuffix(origin.String(), "."), Error: err.Error()}, *asJSON)
	}

	req := zoneImportRequest{
		Zone:         strings.TrimSuffix(origin.String(), "."),
		Format:       *fmtFlag,
		GenerateMode: *genModeFlag,
		Content:      string(data),
		Overwrite:    *overwrite,
		DryRun:       *dryRun,
	}
	ctx, cancel := context.WithTimeout(context.Background(), localTime)
	defer cancel()

	var res zoneImportResult
	askErr := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, localZoneImport, req, &res)
	if askErr != nil {
		if !isSocketUnavailable(askErr) {
			res = zoneImportResult{Zone: req.Zone, DryRun: req.DryRun, Error: fmt.Sprintf("the server did not answer over its local socket: %v", askErr)}
		} else {
			db, errMsg := sys.openOfflineDatabase(ctx, cfg.DataDir, askErr)
			if errMsg != "" {
				res = zoneImportResult{Zone: req.Zone, DryRun: req.DryRun, Error: errMsg}
			} else {
				res = importZoneIntoStore(ctx, db, req)
				if cerr := db.Close(); cerr != nil && res.Error == "" {
					printf(sys.stderr, "%s zone import: warning: database did not close cleanly: %v\n", programName, cerr)
				}
			}
		}
	}
	return finishZoneImport(sys, res, *asJSON)
}

func finishZoneImport(sys *system, res zoneImportResult, asJSON bool) int {
	code := exitOK
	if res.Error != "" {
		code = exitFailure
	}
	if asJSON {
		return writeJSON(sys, "zone import", res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s zone import: %s\n", programName, res.Error)
		return exitFailure
	}
	action := "imported"
	if res.DryRun {
		action = "validated (dry-run)"
	}
	if res.GenerateRules > 0 {
		printf(sys.stdout, "%s: %s %d RRset(s) and %d $GENERATE rule(s) (format=%s, skipped=%d)\n", res.Zone, action, res.Imported, res.GenerateRules, res.Format, res.Skipped)
	} else {
		printf(sys.stdout, "%s: %s %d RRset(s) (format=%s, skipped=%d)\n", res.Zone, action, res.Imported, res.Format, res.Skipped)
	}
	for _, w := range res.Warnings {
		printf(sys.stdout, "warning: %s\n", w.Message)
	}
	return exitOK
}

func runZoneExport(sys *system, args []string) int {
	fs := newFlagSet("zone export", "[--config <file>] [--output <file>] [--json] <zone>",
		"Export a zone as a standards-compliant BIND RFC 1035 zone file.\n"+
			"Works with the server running (over the local socket) or stopped (offline).")
	fs.argument = "<zone>"
	path := fs.configFlag()
	outPath := fs.String("output", "", "write exported zone file to this path instead of stdout")
	fs.option("--output <file>", "write exported zone file to this path instead of stdout")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		return finishZoneExport(sys, zoneExportResult{Zone: fs.value, Error: err.Error()}, *outPath, *asJSON)
	}

	ctx, cancel := context.WithTimeout(context.Background(), backupLocalTime)
	defer cancel()

	resp, askErr := localDoRaw(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, localZoneExport, zoneActionRequest{Zone: fs.value})
	if askErr == nil {
		defer func() { _ = resp.Body.Close() }()
		zoneName := strings.TrimSpace(resp.Header.Get("X-UDNS-Zone"))
		if zoneName == "" {
			zoneName = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fs.value)), ".")
		}
		if resp.StatusCode != http.StatusOK {
			rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, maxLocal))
			errMsg := strings.TrimSpace(string(rawErr))
			if errMsg == "" {
				errMsg = fmt.Sprintf("it answered %s", resp.Status)
			}
			return finishZoneExport(sys, zoneExportResult{Zone: zoneName, Error: errMsg}, *outPath, *asJSON)
		}
		if *asJSON {
			raw, rerr := io.ReadAll(resp.Body)
			if rerr != nil {
				return finishZoneExport(sys, zoneExportResult{Zone: zoneName, Error: rerr.Error()}, *outPath, true)
			}
			return finishZoneExport(sys, zoneExportResult{Zone: zoneName, Content: string(raw)}, *outPath, true)
		}
		if *outPath != "" {
			if err := writeStreamToFile(*outPath, resp.Body); err != nil {
				printf(sys.stderr, "%s zone export: %v\n", programName, err)
				return exitFailure
			}
			printf(sys.stdout, "%s: exported to %s\n", zoneName, *outPath)
			return exitOK
		}
		if _, err := io.Copy(sys.stdout, resp.Body); err != nil {
			printf(sys.stderr, "%s zone export: %v\n", programName, err)
			return exitFailure
		}
		return exitOK
	}

	var res zoneExportResult
	if !isSocketUnavailable(askErr) {
		res = zoneExportResult{Zone: fs.value, Error: fmt.Sprintf("the server did not answer over its local socket: %v", askErr)}
	} else {
		db, errMsg := sys.openOfflineDatabase(ctx, cfg.DataDir, askErr)
		if errMsg != "" {
			res = zoneExportResult{Zone: fs.value, Error: errMsg}
		} else {
			res = exportZoneFromStore(ctx, db, fs.value)
			if cerr := db.Close(); cerr != nil && res.Error == "" {
				printf(sys.stderr, "%s zone export: warning: database did not close cleanly: %v\n", programName, cerr)
			}
		}
	}
	return finishZoneExport(sys, res, *outPath, *asJSON)
}

func writeStreamToFile(path string, r io.Reader) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // G304: CLI command explicitly writes the operator-specified output file
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(f, r)
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func finishZoneExport(sys *system, res zoneExportResult, outPath string, asJSON bool) int {
	if res.Error != "" {
		if asJSON {
			return writeJSON(sys, "zone export", res, exitFailure)
		}
		printf(sys.stderr, "%s zone export: %s\n", programName, res.Error)
		return exitFailure
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, []byte(res.Content), 0o600); err != nil {
			res.Error = err.Error()
			if asJSON {
				return writeJSON(sys, "zone export", res, exitFailure)
			}
			printf(sys.stderr, "%s zone export: %v\n", programName, err)
			return exitFailure
		}
		if asJSON {
			return writeJSON(sys, "zone export", res, exitOK)
		}
		printf(sys.stdout, "%s: exported to %s\n", res.Zone, outPath)
		return exitOK
	}
	if asJSON {
		return writeJSON(sys, "zone export", res, exitOK)
	}
	if _, err := io.WriteString(sys.stdout, res.Content); err != nil {
		printf(sys.stderr, "%s zone export: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}

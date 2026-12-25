package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/backup"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// CLI request/response payloads exchanged over udns.sock and printed with --json.

type cliWarning struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type cliSwitchStatus struct {
	Enabled bool       `json:"enabled"`
	Until   *time.Time `json:"until,omitempty"`
}

type cliSyncStatus struct {
	State          string    `json:"state"`
	Since          time.Time `json:"since"`
	PeersTotal     int       `json:"peers_total"`
	PeersConnected int       `json:"peers_connected"`
	PendingBatches uint64    `json:"pending_batches"`
}

type cliPeerStatus struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Self            bool       `json:"self"`
	State           string     `json:"state,omitempty"`
	Connected       bool       `json:"connected"`
	Addresses       []string   `json:"addresses,omitempty"`
	Software        string     `json:"software,omitempty"`
	PendingBatches  uint64     `json:"pending_batches"`
	LagMS           *uint64    `json:"lag_ms,omitempty"`
	LastConfirmedAt *time.Time `json:"last_confirmed_at,omitempty"`
}

type cliCertStatus struct {
	Enabled        bool       `json:"enabled"`
	Source         string     `json:"source,omitempty"`
	Issuer         string     `json:"issuer,omitempty"`
	NotBefore      *time.Time `json:"not_before,omitempty"`
	NotAfter       *time.Time `json:"not_after,omitempty"`
	RenewalFailing bool       `json:"renewal_failing"`
	LastError      string     `json:"last_error,omitempty"`
}

type cliGeoIPStatus struct {
	Configured bool       `json:"configured"`
	Loaded     bool       `json:"loaded"`
	UpdatedAt  *time.Time `json:"updated_at"`
}

type cliStatusResult struct {
	Server         string          `json:"server"`
	ServerID       string          `json:"server_id,omitempty"`
	Version        string          `json:"version"`
	Commit         string          `json:"commit"`
	Ready          bool            `json:"ready"`
	Waiting        bool            `json:"waiting"`
	WritesStopped  bool            `json:"writes_stopped"`
	Started        time.Time       `json:"started"`
	UptimeSeconds  int64           `json:"uptime_seconds"`
	Sync           cliSyncStatus   `json:"sync"`
	Peers          []cliPeerStatus `json:"peers"`
	MissingSecrets int             `json:"missing_secrets"`
	QueryLog       cliSwitchStatus `json:"query_log"`
	Debug          cliSwitchStatus `json:"debug"`
	GeoIP          cliGeoIPStatus  `json:"geoip"`
	Certificate    cliCertStatus   `json:"certificate"`
	Backup         *backup.Status  `json:"backup,omitempty"`
	Warnings       []cliWarning    `json:"warnings"`
	Error          string          `json:"error,omitempty"`
}

type serverRemoveRequest struct {
	Target string `json:"target"`
}

type serverRemoveResult struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name,omitempty"`
	Removed bool   `json:"removed"`
	Error   string `json:"error,omitempty"`
}

type queryLogRequest struct {
	Enabled bool   `json:"enabled"`
	Zone    string `json:"zone,omitempty"`
	Hours   *int   `json:"hours,omitempty"`
}

type debugRequest struct {
	Enabled bool `json:"enabled"`
	Hours   *int `json:"hours,omitempty"`
}

type switchCommandResult struct {
	Scope   string     `json:"scope,omitempty"`
	Zone    string     `json:"zone,omitempty"`
	Enabled bool       `json:"enabled"`
	Until   *time.Time `json:"until,omitempty"`
	Error   string     `json:"error,omitempty"`
}

type backupCreateResult struct {
	Result *backup.CreateResult `json:"backup,omitempty"`
	Error  string               `json:"error,omitempty"`
}

type backupListResult struct {
	Backups []backup.BackupEntry `json:"backups"`
	Error   string               `json:"error,omitempty"`
}

type backupVerifyResult struct {
	Valid  bool                 `json:"valid"`
	File   string               `json:"file"`
	Backup *backup.VerifyResult `json:"backup,omitempty"`
	Error  string               `json:"error,omitempty"`
}

type backupRestoreZoneRequest struct {
	File string `json:"file"`
	Zone string `json:"zone"`
}

type backupRestoreZoneResult struct {
	Result *backup.RestoreZoneResult `json:"zone_restore,omitempty"`
	Error  string                    `json:"error,omitempty"`
}

type backupRestoreOutput struct {
	Mode        string                    `json:"mode"`
	File        string                    `json:"file"`
	NewGroup    *backup.RestoreResult     `json:"new_group,omitempty"`
	ZoneRestore *backup.RestoreZoneResult `json:"zone_restore,omitempty"`
	Error       string                    `json:"error,omitempty"`
}

// runStatus queries the running server over udns.sock and prints local & synchronization status.
func runStatus(sys *system, args []string) int {
	fs := newFlagSet("status", "[--config <file>] [--json]",
		"Show the local status, readiness, synchronization state, peers, warnings, GeoIP, certificate, backup, query log and debug state of the running server.")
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
		printf(sys.stderr, "%s status: %v\n", programName, err)
		return exitFailure
	}
	ctx, cancel := context.WithTimeout(context.Background(), localTime)
	defer cancel()
	var res cliStatusResult
	if err := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodGet, localStatus, nil, &res); err != nil {
		errMsg := fmt.Sprintf("cannot reach running server over local socket: %v", err)
		if *asJSON {
			return writeJSON(sys, "status", cliStatusResult{Error: errMsg}, exitFailure)
		}
		printf(sys.stderr, "%s status: %s\n", programName, errMsg)
		return exitFailure
	}
	if *asJSON {
		return writeJSON(sys, "status", res, exitOK)
	}
	if err := writeStatusText(sys.stdout, res); err != nil {
		printf(sys.stderr, "%s status: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}

func writeStatusText(w io.Writer, st cliStatusResult) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Server: %s", st.Server)
	if st.ServerID != "" {
		fmt.Fprintf(&b, " (%s)", st.ServerID)
	}
	fmt.Fprintf(&b, "\nVersion: %s (%s)\n", st.Version, st.Commit)
	readyStr := "ready"
	if !st.Ready {
		if st.Waiting {
			readyStr = "waiting for first copy"
		} else {
			readyStr = "not ready"
		}
	}
	if st.WritesStopped {
		readyStr += " (writes stopped)"
	}
	fmt.Fprintf(&b, "State: %s\n", readyStr)
	fmt.Fprintf(&b, "Sync: %s (peers %d/%d connected, %d pending batches)\n",
		st.Sync.State, st.Sync.PeersConnected, st.Sync.PeersTotal, st.Sync.PendingBatches)
	if len(st.Peers) > 0 {
		b.WriteString("Peers:\n")
		for _, p := range st.Peers {
			role := "peer"
			if p.Self {
				role = "self"
			}
			conn := "disconnected"
			if p.Connected {
				conn = "connected"
			}
			fmt.Fprintf(&b, "  %s (%s) [%s, %s, pending=%d]\n", p.Name, p.ID, role, conn, p.PendingBatches)
		}
	}
	fmt.Fprintf(&b, "Query log: %s\n", formatSwitchText(st.QueryLog.Enabled, st.QueryLog.Until))
	fmt.Fprintf(&b, "Debug: %s\n", formatSwitchText(st.Debug.Enabled, st.Debug.Until))
	switch {
	case !st.GeoIP.Configured:
		b.WriteString("GeoIP: not configured\n")
	case st.GeoIP.Loaded:
		if st.GeoIP.UpdatedAt != nil {
			fmt.Fprintf(&b, "GeoIP: loaded (updated %s)\n", st.GeoIP.UpdatedAt.UTC().Format(time.RFC3339))
		} else {
			b.WriteString("GeoIP: loaded\n")
		}
	default:
		b.WriteString("GeoIP: unavailable\n")
	}
	if st.Certificate.Enabled {
		certState := "ok"
		if st.Certificate.RenewalFailing {
			certState = "renewal failing"
		}
		expires := "unknown"
		if st.Certificate.NotAfter != nil {
			expires = st.Certificate.NotAfter.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(&b, "Certificate: %s (%s, expires %s)\n", st.Certificate.Source, certState, expires)
	} else {
		b.WriteString("Certificate: off\n")
	}
	if st.Backup != nil && st.Backup.Enabled {
		s3 := "local only"
		if st.Backup.S3Enabled {
			s3 = "local + s3"
		}
		fmt.Fprintf(&b, "Backup: enabled (%s, schedule %s UTC)\n", s3, st.Backup.Schedule)
	} else {
		b.WriteString("Backup: disabled\n")
	}
	if len(st.Warnings) > 0 {
		b.WriteString("Warnings:\n")
		for _, warn := range st.Warnings {
			fmt.Fprintf(&b, "  %s: %s\n", warn.Code, warn.Detail)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func formatSwitchText(enabled bool, until *time.Time) string {
	if !enabled {
		return "off"
	}
	if until == nil {
		return "on (indefinite)"
	}
	return "on (until " + until.UTC().Format(time.RFC3339) + ")"
}

// runServerRemove removes a server from the group by name or ID, via udns.sock or offline.
func runServerRemove(sys *system, args []string) int {
	fs := newFlagSet("server remove", "[--config <file>] [--json] <name|id>",
		"Remove a server from the synchronization group and record an audit entry.\n"+
			"Works with the server running (via udns.sock) or stopped.")
	fs.argument = "<name|id>"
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
		printf(sys.stderr, "%s server remove: %v\n", programName, err)
		return exitFailure
	}
	ctx, cancel := context.WithTimeout(context.Background(), localTime)
	defer cancel()

	var res serverRemoveResult
	askErr := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, localServerRemove,
		serverRemoveRequest{Target: fs.value}, &res)
	if askErr != nil {
		if !isSocketUnavailable(askErr) {
			res = serverRemoveResult{Error: fmt.Sprintf("the server did not answer over its local socket: %v", askErr)}
		} else {
			db, errMsg := sys.openOfflineDatabase(ctx, cfg.DataDir, askErr)
			if errMsg != "" {
				res = serverRemoveResult{Error: errMsg}
			} else {
				res = removeServerLocal(ctx, db, nil, fs.value)
				_ = db.Close()
			}
		}
	}
	if *asJSON {
		code := exitOK
		if res.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, "server remove", res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s server remove: %s\n", programName, res.Error)
		return exitFailure
	}
	label := res.ID
	if res.Name != "" {
		label = fmt.Sprintf("%s (%s)", res.Name, res.ID)
	}
	if _, err := fmt.Fprintf(sys.stdout, "Removed server %s from the group.\n", label); err != nil {
		printf(sys.stderr, "%s server remove: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}

func runQueryLogOn(sys *system, args []string) int  { return runQueryLogToggle(sys, args, true) }
func runQueryLogOff(sys *system, args []string) int { return runQueryLogToggle(sys, args, false) }

func runQueryLogToggle(sys *system, args []string, enable bool) int {
	sub := "off"
	summary := "[--config <file>] [--zone <zone>] [--json]"
	about := "Disable DNS query logging for the whole server or for a specific zone."
	if enable {
		sub = "on"
		summary = "[--config <file>] [--zone <zone>] [--hours <1..72>] [--json]"
		about = "Enable DNS query logging for the whole server (timed, 1..72 hours, default 1h) or for a zone (timed or indefinite)."
	}
	cmdName := "query-log " + sub
	fs := newFlagSet(cmdName, summary, about)
	path := fs.configFlag()
	fs.option("--zone <zone>", "apply only to this zone (synchronized across the group)")
	zone := fs.String("zone", "", "zone name")
	var hoursFlag *int
	if enable {
		fs.option("--hours <1..72>", "duration in hours (1..72; default 1 for whole server, indefinite for a zone)")
		hoursFlag = fs.Int("hours", 0, "duration in hours")
	}
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}

	var hours *int
	if enable {
		hoursSet := false
		fs.Visit(func(fl *flag.Flag) {
			if fl.Name == "hours" {
				hoursSet = true
			}
		})
		if hoursSet {
			if *hoursFlag < 1 || *hoursFlag > maxSwitchHours {
				code, _ := fs.fail(sys, fmt.Sprintf("%s %s: --hours must be between 1 and %d\n", programName, cmdName, maxSwitchHours))
				return code
			}
			h := *hoursFlag
			hours = &h
		} else if strings.TrimSpace(*zone) == "" {
			h := 1
			hours = &h
		}
	}

	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s %s: %v\n", programName, cmdName, err)
		return exitFailure
	}
	req := queryLogRequest{Enabled: enable, Zone: strings.TrimSpace(*zone), Hours: hours}
	ctx, cancel := context.WithTimeout(context.Background(), localTime)
	defer cancel()

	var res switchCommandResult
	askErr := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, localQueryLog, req, &res)
	if askErr != nil {
		if !isSocketUnavailable(askErr) {
			res = switchCommandResult{Error: fmt.Sprintf("the server did not answer over its local socket: %v", askErr)}
		} else {
			db, errMsg := sys.openOfflineDatabase(ctx, cfg.DataDir, askErr)
			if errMsg != "" {
				res = switchCommandResult{Error: errMsg}
			} else {
				res = applyQueryLogLocal(ctx, db, nil, cfg.Server.Name, sys.now, req, nil)
				_ = db.Close()
			}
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
	target := "server"
	if res.Scope == "zone" {
		target = "zone " + res.Zone
	}
	if _, err := fmt.Fprintf(sys.stdout, "Query log (%s): %s\n", target, formatSwitchText(res.Enabled, res.Until)); err != nil {
		printf(sys.stderr, "%s %s: %v\n", programName, cmdName, err)
		return exitFailure
	}
	return exitOK
}

func runDebugOn(sys *system, args []string) int  { return runDebugToggle(sys, args, true) }
func runDebugOff(sys *system, args []string) int { return runDebugToggle(sys, args, false) }

func runDebugToggle(sys *system, args []string, enable bool) int {
	sub := "off"
	summary := "[--config <file>] [--json]"
	about := "Disable DNS and API debug logging."
	if enable {
		sub = "on"
		summary = "[--config <file>] [--hours <1..72>] [--json]"
		about = "Enable DNS and API debug logging (timed, 1..72 hours, default 1h; secrets are redacted)."
	}
	cmdName := "debug " + sub
	fs := newFlagSet(cmdName, summary, about)
	path := fs.configFlag()
	var hoursFlag *int
	if enable {
		fs.option("--hours <1..72>", "duration in hours (1..72, default 1)")
		hoursFlag = fs.Int("hours", 1, "duration in hours")
	}
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}

	var hours *int
	if enable {
		if *hoursFlag < 1 || *hoursFlag > maxSwitchHours {
			code, _ := fs.fail(sys, fmt.Sprintf("%s %s: --hours must be between 1 and %d\n", programName, cmdName, maxSwitchHours))
			return code
		}
		h := *hoursFlag
		hours = &h
	}

	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s %s: %v\n", programName, cmdName, err)
		return exitFailure
	}
	req := debugRequest{Enabled: enable, Hours: hours}
	ctx, cancel := context.WithTimeout(context.Background(), localTime)
	defer cancel()

	var res switchCommandResult
	askErr := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, localDebug, req, &res)
	if askErr != nil {
		if !isSocketUnavailable(askErr) {
			res = switchCommandResult{Error: fmt.Sprintf("the server did not answer over its local socket: %v", askErr)}
		} else {
			db, errMsg := sys.openOfflineDatabase(ctx, cfg.DataDir, askErr)
			if errMsg != "" {
				res = switchCommandResult{Error: errMsg}
			} else {
				res = applyDebugLocal(ctx, db, nil, cfg.Server.Name, sys.now, req, nil)
				_ = db.Close()
			}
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
	if _, err := fmt.Fprintf(sys.stdout, "Debug logging: %s\n", formatSwitchText(res.Enabled, res.Until)); err != nil {
		printf(sys.stderr, "%s %s: %v\n", programName, cmdName, err)
		return exitFailure
	}
	return exitOK
}

// runBackupCreate creates an encrypted backup now via the running server or offline if stopped.
func runBackupCreate(sys *system, args []string) int {
	fs := newFlagSet("backup create", "[--config <file>] [--json]",
		"Create an encrypted backup locally (and upload to S3 if configured). Works online via udns.sock or offline.")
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
		printf(sys.stderr, "%s backup create: %v\n", programName, err)
		return exitFailure
	}
	if key, ok := cfg.Backup.KeyBytes(); !ok {
		res := backupCreateResult{Error: backup.ErrKeyMissing.Error()}
		if *asJSON {
			return writeJSON(sys, "backup create", res, exitFailure)
		}
		printf(sys.stderr, "%s backup create: %s\n", programName, res.Error)
		return exitFailure
	} else {
		clear(key)
	}
	ctx, cancel := context.WithTimeout(context.Background(), backupLocalTime)
	defer cancel()

	var res backupCreateResult
	askErr := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, localBackupCreate, nil, &res)
	if askErr != nil {
		if !isSocketUnavailable(askErr) {
			res = backupCreateResult{Error: fmt.Sprintf("the server did not answer over its local socket: %v", askErr)}
		} else {
			db, errMsg := sys.openOfflineDatabase(ctx, cfg.DataDir, askErr)
			if errMsg != "" {
				res = backupCreateResult{Error: errMsg}
			} else {
				st := unwrapStore(db)
				if st == nil {
					res = backupCreateResult{Error: "store is unavailable"}
				} else if sched, err := backup.NewScheduler(backup.Options{
					Store:      st,
					DataDir:    cfg.DataDir,
					ServerName: cfg.Server.Name,
					Config:     cfg.Backup,
					Now:        sys.now,
					HTTPClient: sys.backupHTTPClient,
				}); err != nil {
					res = backupCreateResult{Error: err.Error()}
				} else {
					if created, err := sched.Create(ctx); err != nil {
						res = backupCreateResult{Error: err.Error()}
					} else {
						recordBackupCreateAudit(ctx, db, created)
						res = backupCreateResult{Result: created}
					}
					sched.Close()
				}
				_ = db.Close()
			}
		}
	}
	if *asJSON {
		code := exitOK
		if res.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, "backup create", res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s backup create: %s\n", programName, res.Error)
		return exitFailure
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Backup created: %s (%d bytes)\n", res.Result.Path, res.Result.SizeBytes)
	if res.Result.S3Uploaded {
		fmt.Fprintf(&b, "Uploaded to S3: %s\n", res.Result.S3Key)
	} else if res.Result.S3Error != "" {
		fmt.Fprintf(&b, "S3 upload failed (local copy kept): %s\n", res.Result.S3Error)
	}
	if _, err := io.WriteString(sys.stdout, b.String()); err != nil {
		printf(sys.stderr, "%s backup create: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}

// runBackupList lists local backups and, when configured, S3 backups.
func runBackupList(sys *system, args []string) int {
	fs := newFlagSet("backup list", "[--config <file>] [--json]",
		"List encrypted backups stored locally and in S3 (when configured).")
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
		printf(sys.stderr, "%s backup list: %v\n", programName, err)
		return exitFailure
	}
	entries, err := backup.ListLocal(cfg.DataDir)
	if err != nil {
		res := backupListResult{Backups: []backup.BackupEntry{}, Error: err.Error()}
		if *asJSON {
			return writeJSON(sys, "backup list", res, exitFailure)
		}
		printf(sys.stderr, "%s backup list: %v\n", programName, err)
		return exitFailure
	}
	if cfg.Backup.S3.Enabled() {
		ctx, cancel := context.WithTimeout(context.Background(), localTime)
		defer cancel()
		s3c, err := backup.NewS3Client(cfg.Backup.S3, cfg.Server.Name, sys.backupHTTPClient, sys.now)
		if err != nil {
			res := backupListResult{Backups: entries, Error: err.Error()}
			if *asJSON {
				return writeJSON(sys, "backup list", res, exitFailure)
			}
			printf(sys.stderr, "%s backup list: %v\n", programName, err)
			return exitFailure
		}
		s3Entries, err := s3c.ListBackups(ctx)
		if err != nil {
			res := backupListResult{Backups: entries, Error: err.Error()}
			if *asJSON {
				return writeJSON(sys, "backup list", res, exitFailure)
			}
			printf(sys.stderr, "%s backup list: %v\n", programName, err)
			return exitFailure
		}
		entries = append(entries, s3Entries...)
		slices.SortFunc(entries, func(a, b backup.BackupEntry) int {
			if c := cmp.Compare(b.Timestamp.UnixNano(), a.Timestamp.UnixNano()); c != 0 {
				return c
			}
			return cmp.Compare(a.Name, b.Name)
		})
	}
	if entries == nil {
		entries = []backup.BackupEntry{}
	}
	if *asJSON {
		return writeJSON(sys, "backup list", backupListResult{Backups: entries}, exitOK)
	}
	var b strings.Builder
	if len(entries) == 0 {
		b.WriteString("No backups found.\n")
	} else {
		fmt.Fprintf(&b, "%-8s  %-20s  %10s  %s\n", "DEST", "TIMESTAMP", "SIZE", "NAME")
		for _, e := range entries {
			fmt.Fprintf(&b, "%-8s  %-20s  %10d  %s\n",
				e.Destination, e.Timestamp.UTC().Format(time.RFC3339), e.SizeBytes, e.Name)
		}
	}
	if _, err := io.WriteString(sys.stdout, b.String()); err != nil {
		printf(sys.stderr, "%s backup list: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}

// runBackupVerify decrypts and validates a backup file without touching disk.
func runBackupVerify(sys *system, args []string) int {
	fs := newFlagSet("backup verify", "[--config <file>] [--json] <file>",
		"Verify the authenticity, decryption and integrity of an encrypted backup file without writing to disk.")
	fs.argument = "<file>"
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
		printf(sys.stderr, "%s backup verify: %v\n", programName, err)
		return exitFailure
	}
	key, ok := cfg.Backup.KeyBytes()
	if !ok {
		res := backupVerifyResult{File: fs.value, Error: backup.ErrKeyMissing.Error()}
		if *asJSON {
			return writeJSON(sys, "backup verify", res, exitFailure)
		}
		printf(sys.stderr, "%s backup verify: %s\n", programName, res.Error)
		return exitFailure
	}
	defer clear(key)
	info, err := backup.Verify(fs.value, key)
	if err != nil {
		res := backupVerifyResult{File: fs.value, Error: err.Error()}
		if *asJSON {
			return writeJSON(sys, "backup verify", res, exitFailure)
		}
		printf(sys.stderr, "%s backup verify: %v\n", programName, err)
		return exitFailure
	}
	if *asJSON {
		return writeJSON(sys, "backup verify", backupVerifyResult{Valid: true, File: fs.value, Backup: info}, exitOK)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Backup verified: %s\n", fs.value)
	fmt.Fprintf(&b, "Server: %s\n", info.ServerName)
	fmt.Fprintf(&b, "Created: %s\n", info.CreatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "Format: v%d (schema v%d)\n", info.FormatVersion, info.SchemaVersion)
	fmt.Fprintf(&b, "Contents: %d zones, %d rrsets, %d accounts, %d batches (%d bytes)\n",
		info.Zones, info.RRsets, info.Accounts, info.Batches, info.SizeBytes)
	if _, err := io.WriteString(sys.stdout, b.String()); err != nil {
		printf(sys.stderr, "%s backup verify: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}

// runBackupRestore restores either an entire new group (--new-group, offline) or a single zone
// (--zone <zone>, online via udns.sock or offline).
func runBackupRestore(sys *system, args []string) int {
	fs := newFlagSet("backup restore", "[--config <file>] (--new-group | --zone <zone>) [--force] [--json] <file>",
		"Restore a full new server group (--new-group, offline) or a single zone (--zone, online or offline) from an encrypted backup.")
	fs.argument = "<file>"
	path := fs.configFlag()
	fs.option("--new-group", "restore all data into a fresh group with a new server identity (requires server stopped)")
	newGroup := fs.Bool("new-group", false, "restore into a new group")
	fs.option("--zone <zone>", "extract one zone from the backup and apply it as a new edit")
	zone := fs.String("zone", "", "zone to restore")
	fs.option("--force", "allow --new-group to overwrite existing data in data_dir")
	force := fs.Bool("force", false, "overwrite existing data")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}

	zoneName := strings.TrimSpace(*zone)
	if (*newGroup && zoneName != "") || (!*newGroup && zoneName == "") {
		code, _ := fs.fail(sys, fmt.Sprintf("%s backup restore: specify exactly one of --new-group or --zone <zone>\n", programName))
		return code
	}

	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s backup restore: %v\n", programName, err)
		return exitFailure
	}
	key, ok := cfg.Backup.KeyBytes()
	if !ok {
		out := backupRestoreOutput{Mode: restoreMode(*newGroup), File: fs.value, Error: backup.ErrKeyMissing.Error()}
		if *asJSON {
			return writeJSON(sys, "backup restore", out, exitFailure)
		}
		printf(sys.stderr, "%s backup restore: %s\n", programName, out.Error)
		return exitFailure
	}
	defer clear(key)

	absFile, err := filepath.Abs(fs.value)
	if err != nil {
		out := backupRestoreOutput{Mode: restoreMode(*newGroup), File: fs.value, Error: err.Error()}
		if *asJSON {
			return writeJSON(sys, "backup restore", out, exitFailure)
		}
		printf(sys.stderr, "%s backup restore: %v\n", programName, err)
		return exitFailure
	}

	ctx, cancel := context.WithTimeout(context.Background(), backupLocalTime)
	defer cancel()

	if *newGroup {
		res, err := backup.RestoreNewGroup(ctx, absFile, key, cfg.DataDir, *force)
		if err != nil {
			errMsg := err.Error()
			if errors.Is(err, backup.ErrTargetNotEmpty) {
				errMsg = "data_dir already contains data; pass --force to overwrite it"
			}
			out := backupRestoreOutput{Mode: "new-group", File: fs.value, Error: errMsg}
			if *asJSON {
				return writeJSON(sys, "backup restore", out, exitFailure)
			}
			printf(sys.stderr, "%s backup restore: %s\n", programName, errMsg)
			return exitFailure
		}
		out := backupRestoreOutput{Mode: "new-group", File: fs.value, NewGroup: res}
		if *asJSON {
			return writeJSON(sys, "backup restore", out, exitOK)
		}
		if _, err := fmt.Fprintf(sys.stdout, "Restored new group in %s (new server ID: %s; %d zones, %d rrsets, %d accounts).\n",
			cfg.DataDir, res.NewServerID.String(), res.Info.Zones, res.Info.RRsets, res.Info.Accounts); err != nil {
			printf(sys.stderr, "%s backup restore: %v\n", programName, err)
			return exitFailure
		}
		return exitOK
	}

	// Single-zone restore: prefer the live server via udns.sock, fall back to offline store.
	var zres backupRestoreZoneResult
	askErr := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, localBackupRestoreZone,
		backupRestoreZoneRequest{File: absFile, Zone: zoneName}, &zres)
	if askErr != nil {
		if !isSocketUnavailable(askErr) {
			zres = backupRestoreZoneResult{Error: fmt.Sprintf("the server did not answer over its local socket: %v", askErr)}
		} else {
			db, errMsg := sys.openOfflineDatabase(ctx, cfg.DataDir, askErr)
			if errMsg != "" {
				zres = backupRestoreZoneResult{Error: errMsg}
			} else {
				st := unwrapStore(db)
				if st == nil {
					zres = backupRestoreZoneResult{Error: "store is unavailable"}
				} else if restored, err := backup.RestoreZone(ctx, absFile, key, st, zoneName, localOperator); err != nil {
					zres = backupRestoreZoneResult{Error: err.Error()}
				} else {
					_, _ = db.RecordAudit(ctx, store.AuditEntry{
						Origin: string(store.SourceCLI),
						Action: "backup.restore_zone",
						Target: restored.Zone,
						Detail: fmt.Sprintf("restored %d rrsets (%d changes)", restored.RRsetsRestored, restored.ChangesApplied),
					})
					zres = backupRestoreZoneResult{Result: restored}
				}
				_ = db.Close()
			}
		}
	}

	out := backupRestoreOutput{Mode: "zone", File: fs.value, ZoneRestore: zres.Result, Error: zres.Error}
	if *asJSON {
		code := exitOK
		if out.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, "backup restore", out, code)
	}
	if out.Error != "" {
		printf(sys.stderr, "%s backup restore: %s\n", programName, out.Error)
		return exitFailure
	}
	if _, err := fmt.Fprintf(sys.stdout, "Restored zone %s (%d rrsets, %d changes applied).\n",
		out.ZoneRestore.Zone, out.ZoneRestore.RRsetsRestored, out.ZoneRestore.ChangesApplied); err != nil {
		printf(sys.stderr, "%s backup restore: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}

func restoreMode(newGroup bool) string {
	if newGroup {
		return "new-group"
	}
	return "zone"
}

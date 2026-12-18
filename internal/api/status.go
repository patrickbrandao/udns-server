package api

import (
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/geoip"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// status is the schema Status of the contract.
type status struct {
	Server         string      `json:"server"`
	State          string      `json:"state"`
	Since          time.Time   `json:"since"`
	PeersTotal     int         `json:"peers_total"`
	PeersConnected int         `json:"peers_connected"`
	PendingBatches uint64      `json:"pending_batches"`
	MissingSecrets int         `json:"missing_secrets"`
	QueryLog       toggle      `json:"query_log"`
	Debug          toggle      `json:"debug"`
	GeoIP          geoipStatus `json:"geoip"`
	Warnings       []warning   `json:"warnings"`
}

// geoipStatus is the schema GeoipStatus of the contract.
type geoipStatus struct {
	Configured bool       `json:"configured"`
	Loaded     bool       `json:"loaded"`
	UpdatedAt  *time.Time `json:"updated_at"`
}

// toggle is the schema Switch of the contract.
type toggle struct {
	Enabled bool       `json:"enabled"`
	Until   *time.Time `json:"until"`
}

type warning struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// NoAdministrator is the warning of a server where nobody can administer anything.
const NoAdministrator = "There is no active administrator. Set sync.new_group, admin.username and admin.password, with a user " +
	"name that no account has, and restart the server: see docs/accounts.md."

// getStatus says how the server is. When Sync is configured, live synchronization state and warnings
// come from it; otherwise a server with peers is reported as isolated with its local batches pending.
func (a *API) getStatus(r *request) (reply, error) {
	s := status{
		Server:     a.Server,
		State:      string(SyncSynchronized),
		Since:      a.Started.UTC().Truncate(time.Millisecond),
		PeersTotal: a.Peers,
		Warnings:   []warning{},
	}
	var syncWarns []warning
	if a.Sync != nil {
		live := a.Sync.SyncStatus()
		if validSyncState(live.State) {
			s.State = string(live.State)
		} else if live.PeersTotal > 0 {
			s.State = string(SyncIsolated)
		}
		if !live.Since.IsZero() {
			s.Since = live.Since.UTC().Truncate(time.Millisecond)
		}
		s.PeersTotal = max(live.PeersTotal, 0)
		s.PeersConnected = max(live.PeersConnected, 0)
		s.PendingBatches = live.PendingBatches
		syncWarns = syncWarnings(live.Warnings)
	} else if a.Peers > 0 {
		s.State = string(SyncIsolated)
		received, err := a.Store.Received(r)
		if err != nil {
			return reply{}, err
		}
		s.PendingBatches = received[a.Store.ServerID()]
	}
	missing, _, err := a.Store.CountMissingPrivate(r)
	if err != nil {
		return reply{}, err
	}
	s.MissingSecrets = missing
	ql, err := a.Store.GetSwitch(r, store.SwitchQueryLog)
	if err != nil {
		return reply{}, err
	}
	dbg, err := a.Store.GetSwitch(r, store.SwitchDebug)
	if err != nil {
		return reply{}, err
	}
	s.QueryLog = toggle{Enabled: ql.Enabled, Until: ql.Until}
	s.Debug = toggle{Enabled: dbg.Enabled, Until: dbg.Until}
	var gs geoip.Status
	if a.GeoIP != nil {
		gs = a.GeoIP.Status()
	}
	s.GeoIP = geoipStatus{
		Configured: gs.Configured,
		Loaded:     gs.Loaded,
	}
	if gs.Loaded && !gs.UpdatedAt.IsZero() {
		u := gs.UpdatedAt.UTC().Truncate(time.Millisecond)
		s.GeoIP.UpdatedAt = &u
	}
	administrators, err := a.Auth.Administrators(r)
	if err != nil {
		return reply{}, err
	}
	warn := func(code, detail string) {
		if len(s.Warnings) < maxWarnings {
			s.Warnings = append(s.Warnings, warning{code, detail})
		}
	}
	if administrators == 0 {
		warn("no_administrator", NoAdministrator)
	}
	if a.Store.WritesStopped() != nil {
		warn("writes_stopped", "The database accepts no change until the server restarts. Its log has the cause.")
	}
	for _, w := range syncWarns {
		warn(w.Code, w.Detail)
	}
	if a.CertStatus != nil {
		if cs := a.CertStatus(); cs.RenewalFailing {
			warn("certificate_not_renewed", statusErrorDetail("The HTTPS certificate could not be renewed.", cs.LastError))
		}
	}
	if a.BackupStatus == nil {
		warn("backup_disabled", "Automatic backups are not enabled.")
	} else {
		bs := a.BackupStatus()
		switch {
		case !bs.Enabled:
			warn("backup_disabled", "Automatic backups are not enabled.")
		case bs.Failing:
			warn("backup_failed", statusErrorDetail("The last automatic backup failed.", bs.LastError))
		}
	}
	if r.identity.Account.Administrator && a.Store.HasCountryViews() && !gs.Loaded {
		detail := "Country views are configured, but no GeoIP database is loaded. Country conditions will not match."
		if gs.Configured && gs.Err != nil {
			detail = "The configured GeoIP database could not be loaded; country view conditions will not match. The server log has the cause."
		}
		warn("geoip_unavailable", detail)
	}
	return reply{body: s}, nil
}

// statusErrorDetail formats a concise, contract-bounded warning detail.
func statusErrorDetail(prefix, cause string) string {
	cause = strings.TrimSpace(cause)
	if cause == "" {
		return prefix
	}
	const maxCause = 500
	if len(cause) > maxCause {
		cut := maxCause
		for cut > 0 && !utf8.RuneStart(cause[cut]) {
			cut--
		}
		cause = cause[:cut]
		if cause == "" {
			return prefix
		}
	}
	return prefix + " " + cause
}

// counts has how many answers there were with each status.
type counts struct {
	mu       sync.Mutex
	answered map[int]uint64
}

func (c *counts) add(status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.answered == nil {
		c.answered = map[int]uint64{}
	}
	c.answered[status]++
}

// Answers returns how many answers there were with each status.
func (a *API) Answers() map[int]uint64 {
	a.counts.mu.Lock()
	defer a.counts.mu.Unlock()
	out := make(map[int]uint64, len(a.counts.answered))
	for status, n := range a.counts.answered {
		out[status] = n
	}
	return out
}

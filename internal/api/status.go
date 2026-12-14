package api

import (
	"sync"
	"time"
)

// status is the schema Status of the contract.
type status struct {
	Server         string    `json:"server"`
	State          string    `json:"state"`
	Since          time.Time `json:"since"`
	PeersTotal     int       `json:"peers_total"`
	PeersConnected int       `json:"peers_connected"`
	PendingBatches uint64    `json:"pending_batches"`
	MissingSecrets int       `json:"missing_secrets"`
	QueryLog       toggle    `json:"query_log"`
	Debug          toggle    `json:"debug"`
	Warnings       []warning `json:"warnings"`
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

// getStatus says how the server is. Synchronization, the log of queries, the debug mode and the backup come in later
// versions: until then, a server of a group is apart from the others, and everything that it made waits.
func (a *API) getStatus(r *request) (reply, error) {
	s := status{Server: a.Server, State: "synchronized", Since: a.Started.UTC().Truncate(time.Millisecond), PeersTotal: a.Peers, Warnings: []warning{}}
	if a.Peers > 0 {
		s.State = "isolated"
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
	administrators, err := a.Auth.Administrators(r)
	if err != nil {
		return reply{}, err
	}
	warn := func(code, detail string) { s.Warnings = append(s.Warnings, warning{code, detail}) }
	if administrators == 0 {
		warn("no_administrator", NoAdministrator)
	}
	if a.Store.WritesStopped() != nil {
		warn("writes_stopped", "The database accepts no change until the server restarts. Its log has the cause.")
	}
	warn("backup_disabled", "This version of the server makes no backups.")
	return reply{body: s}, nil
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

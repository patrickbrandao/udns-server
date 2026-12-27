package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// SyncState is the synchronization state of a server (SyncState in openapi.yaml).
type SyncState string

const (
	SyncWaiting      SyncState = "waiting"
	SyncSynchronized SyncState = "synchronized"
	SyncDelayed      SyncState = "delayed"
	SyncPartial      SyncState = "partial"
	SyncIsolated     SyncState = "isolated"
)

// SyncWarning is a synchronization warning reported for GET /status or GET /servers.
// Code must be one of the Warning codes in openapi.yaml (for example: "clock_skew",
// "incompatible_version", "duplicate_identity").
type SyncWarning struct {
	Code   string
	Detail string
}

// SyncStatus is the live synchronization status of this server for GET /status.
type SyncStatus struct {
	State          SyncState
	Since          time.Time
	PeersTotal     int
	PeersConnected int
	PendingBatches uint64
	Warnings       []SyncWarning
}

// SyncPeer is the live synchronization state of one server in the group for GET /servers.
type SyncPeer struct {
	ID              string
	State           SyncState // empty when unknown
	Addresses       []string  // optional live addresses; persisted KindServer addresses used if empty
	Software        string    // optional live software version; persisted KindServer software used if empty
	Connected       bool
	Since           time.Time
	LastConfirmedAt time.Time // zero if none
	PendingBatches  uint64
	LagMS           *uint64 // nil if unknown
	Warnings        []SyncWarning
}

// SyncProvider supplies live synchronization state for GET /status and GET /servers.
// When nil on Options, the API reports a standalone or isolated server from configuration and store alone.
type SyncProvider interface {
	SyncStatus() SyncStatus
	SyncPeers() []SyncPeer
}

// ServerData is the public JSON stored in store.KindServer items (Value.Data).
type ServerData struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	Software  string   `json:"software"`
}

const (
	maxServerAddresses = 20
	maxWarnings        = 100
)

// serverView is the schema Server of the contract.
type serverView struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Self            bool       `json:"self"`
	State           *string    `json:"state"`
	Addresses       []string   `json:"addresses"`
	Software        string     `json:"software"`
	Connected       bool       `json:"connected"`
	Since           time.Time  `json:"since"`
	LastConfirmedAt *time.Time `json:"last_confirmed_at"`
	PendingBatches  uint64     `json:"pending_batches"`
	LagMS           *uint64    `json:"lag_ms"`
	Warnings        []warning  `json:"warnings"`
	Version         string     `json:"version"`
}

func validSyncState(s SyncState) bool {
	switch s {
	case SyncWaiting, SyncSynchronized, SyncDelayed, SyncPartial, SyncIsolated:
		return true
	}
	return false
}

var knownWarningCodes = map[string]bool{
	"clock_skew":              true,
	"incompatible_version":    true,
	"duplicate_identity":      true,
	"snapshot_failed":         true,
	"writes_stopped":          true,
	"no_administrator":        true,
	"certificate_not_renewed": true,
	"backup_disabled":         true,
	"backup_failed":           true,
	"geoip_unavailable":       true,
}

func syncWarnings(in []SyncWarning) []warning {
	out := make([]warning, 0, min(len(in), maxWarnings))
	for _, w := range in {
		if !knownWarningCodes[w.Code] {
			continue
		}
		out = append(out, warning(w))
		if len(out) == maxWarnings {
			break
		}
	}
	return out
}

func copyAddresses(in []string) []string {
	n := min(len(in), maxServerAddresses)
	out := make([]string, n)
	copy(out, in[:n])
	return out
}

func (a *API) fallbackSyncState() SyncState {
	if a.Peers > 0 {
		return SyncIsolated
	}
	return SyncSynchronized
}

func (a *API) syncSnapshot() (*SyncStatus, map[string]SyncPeer) {
	if a.Sync == nil {
		return nil, nil
	}
	st := a.Sync.SyncStatus()
	peers := a.Sync.SyncPeers()
	byID := make(map[string]SyncPeer, len(peers))
	for _, p := range peers {
		byID[p.ID] = p
	}
	return &st, byID
}

func (a *API) viewServer(item store.Item, selfID string, selfStatus *SyncStatus, live *SyncPeer) serverView {
	var data ServerData
	_ = json.Unmarshal(item.Value.Data, &data)

	self := item.Key.ID == selfID
	name := data.Name
	if self && name == "" {
		name = a.Server
	}
	addresses := copyAddresses(data.Addresses)
	software := data.Software
	since := instantOf(item.Version)
	if since.IsZero() {
		since = a.Started.UTC().Truncate(time.Millisecond)
	}

	v := serverView{
		ID:        item.Key.ID,
		Name:      name,
		Self:      self,
		Addresses: addresses,
		Software:  software,
		Since:     since,
		Warnings:  []warning{},
		Version:   item.Version.String(),
	}

	switch {
	case live != nil:
		if len(live.Addresses) > 0 {
			v.Addresses = copyAddresses(live.Addresses)
		}
		if live.Software != "" {
			v.Software = live.Software
		}
		if validSyncState(live.State) {
			st := string(live.State)
			v.State = &st
		} else if self && selfStatus != nil && validSyncState(selfStatus.State) {
			st := string(selfStatus.State)
			v.State = &st
		}
		v.Connected = live.Connected
		if !live.Since.IsZero() {
			v.Since = live.Since.UTC().Truncate(time.Millisecond)
		}
		v.LastConfirmedAt = instantOrNull(live.LastConfirmedAt)
		v.PendingBatches = live.PendingBatches
		if live.LagMS != nil {
			lag := *live.LagMS
			v.LagMS = &lag
		}
		v.Warnings = syncWarnings(live.Warnings)
	case self:
		v.Connected = true
		v.Since = a.Started.UTC().Truncate(time.Millisecond)
		state := a.fallbackSyncState()
		if selfStatus != nil {
			if validSyncState(selfStatus.State) {
				state = selfStatus.State
			}
			if !selfStatus.Since.IsZero() {
				v.Since = selfStatus.Since.UTC().Truncate(time.Millisecond)
			}
			v.PendingBatches = selfStatus.PendingBatches
			v.Warnings = syncWarnings(selfStatus.Warnings)
		}
		st := string(state)
		v.State = &st
	}
	return v
}

func serverSortKey(s serverView) string { return s.Name + "\x00" + s.ID }

func (a *API) listServers(r *request) (reply, error) {
	items, err := a.Store.Items(r, store.Query{Kind: store.KindServer})
	if err != nil {
		return reply{}, err
	}
	selfID := a.Store.ServerID().String()
	selfStatus, peers := a.syncSnapshot()
	servers := make([]serverView, 0, len(items))
	for _, item := range items {
		var live *SyncPeer
		if p, ok := peers[item.Key.ID]; ok {
			live = &p
		}
		servers = append(servers, a.viewServer(item, selfID, selfStatus, live))
	}
	slices.SortFunc(servers, func(x, y serverView) int {
		return strings.Compare(serverSortKey(x), serverSortKey(y))
	})
	return listPage(r, servers, serverSortKey, func(s serverView) any { return s })
}

func (a *API) removeServer(r *request) (reply, error) {
	id := r.params[0]
	if !isVersion(id) {
		return reply{}, notFound()
	}
	selfID := a.Store.ServerID().String()
	if id == selfID {
		if err := r.caller.Check(r, auth.Request{Action: auth.ManageServer}); err != nil {
			return reply{}, err
		}
		return reply{}, newProblem("own_server", "A server does not remove itself. Use another one.")
	}
	key := store.Key{Kind: store.KindServer, ID: id}
	_, err := a.Store.Commit(r, r.caller.Edit(store.EditItem{Key: key, Base: r.base}))
	if changed, ok := errors.AsType[*store.ConflictError](err); ok {
		if len(changed.Items) == 0 || changed.Items[0].Current == nil {
			return reply{}, notFound()
		}
		selfStatus, peers := a.syncSnapshot()
		var live *SyncPeer
		if p, ok := peers[id]; ok {
			live = &p
		}
		return reply{}, conflict("server", a.viewServer(*changed.Items[0].Current, selfID, selfStatus, live))
	}
	if errors.Is(err, store.ErrNotExist) {
		return reply{}, notFound()
	}
	if err != nil {
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "server removed", ulog.String("server_id", id))
	a.audit(r, "server.remove", id, "")
	return reply{status: http.StatusNoContent}, nil
}

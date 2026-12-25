package api

import (
	"context"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// TransferController exposes runtime zone transfer actions (resync, manual notify, notify failures)
// implemented by *server.TransferManager (specs/019, D-0062).
type TransferController interface {
	TriggerResync(zone dns.Name)
	ResyncNow(ctx context.Context, zone dns.Name) error
	NotifyZone(ctx context.Context, zone dns.Name) (int, error)
	NotifyFailed(zone dns.Name) int
}

type groupProfileView struct {
	Group            string                        `json:"group"`
	Primaries        []store.PrimaryEndpoint       `json:"primaries,omitempty"`
	AllowNotify      []store.NotifyACLRule         `json:"allow_notify,omitempty"`
	AllowTransfer    []store.TransferACLRule       `json:"allow_transfer,omitempty"`
	ZoneMDValidation string                        `json:"zonemd_validation,omitempty"`
	UpdateForwarding *store.UpdateForwardingPolicy `json:"update_forwarding,omitempty"`
	MinimumRefresh   int                           `json:"minimum_refresh,omitempty"`
	MinRefresh       int                           `json:"min_refresh,omitempty"`
	MaxRefresh       int                           `json:"max_refresh,omitempty"`
	MinRetry         int                           `json:"min_retry,omitempty"`
	MaxRetry         int                           `json:"max_retry,omitempty"`
	MinExpire        int                           `json:"min_expire,omitempty"`
	MaxExpire        int                           `json:"max_expire,omitempty"`
}

type transferConfigView struct {
	AllowTransfer    []store.TransferACLRule       `json:"allow_transfer,omitempty"`
	AlsoNotify       []store.NotifyTarget          `json:"also_notify,omitempty"`
	NotifyZoneNS     bool                          `json:"notify_zone_ns,omitempty"`
	Primaries        []store.PrimaryEndpoint       `json:"primaries,omitempty"`
	AllowNotify      []store.NotifyACLRule         `json:"allow_notify,omitempty"`
	ZoneMDValidation string                        `json:"zonemd_validation,omitempty"`
	UpdateForwarding *store.UpdateForwardingPolicy `json:"update_forwarding,omitempty"`
	MinimumRefresh   int                           `json:"minimum_refresh,omitempty"`
	MinRefresh       int                           `json:"min_refresh,omitempty"`
	MaxRefresh       int                           `json:"max_refresh,omitempty"`
	MinRetry         int                           `json:"min_retry,omitempty"`
	MaxRetry         int                           `json:"max_retry,omitempty"`
	MinExpire        int                           `json:"min_expire,omitempty"`
	MaxExpire        int                           `json:"max_expire,omitempty"`
	GroupProfiles    []groupProfileView            `json:"group_profiles,omitempty"`
	OwnerCatalog     string                        `json:"owner_catalog,omitempty"`
	CatalogUID       string                        `json:"catalog_uid,omitempty"`
}

func toTransferConfigView(cfg *store.ZoneTransferConfig) *transferConfigView {
	if cfg == nil {
		return nil
	}
	v := &transferConfigView{
		AllowTransfer:    cfg.AllowTransfer,
		AlsoNotify:       cfg.AlsoNotify,
		NotifyZoneNS:     cfg.NotifyZoneNS,
		Primaries:        cfg.Primaries,
		AllowNotify:      cfg.AllowNotify,
		ZoneMDValidation: cfg.ZoneMDValidation,
		UpdateForwarding: cfg.UpdateForwarding,
		MinimumRefresh:   cfg.MinimumRefresh,
		MinRefresh:       cfg.MinRefresh,
		MaxRefresh:       cfg.MaxRefresh,
		MinRetry:         cfg.MinRetry,
		MaxRetry:         cfg.MaxRetry,
		MinExpire:        cfg.MinExpire,
		MaxExpire:        cfg.MaxExpire,
		OwnerCatalog:     cfg.OwnerCatalog,
		CatalogUID:       cfg.CatalogUID,
	}
	if len(cfg.GroupProfiles) > 0 {
		v.GroupProfiles = make([]groupProfileView, 0, len(cfg.GroupProfiles))
		for g, p := range cfg.GroupProfiles {
			v.GroupProfiles = append(v.GroupProfiles, groupProfileView{
				Group:            g,
				Primaries:        p.Primaries,
				AllowNotify:      p.AllowNotify,
				AllowTransfer:    p.AllowTransfer,
				ZoneMDValidation: p.ZoneMDValidation,
				UpdateForwarding: p.UpdateForwarding,
				MinimumRefresh:   p.MinimumRefresh,
				MinRefresh:       p.MinRefresh,
				MaxRefresh:       p.MaxRefresh,
				MinRetry:         p.MinRetry,
				MaxRetry:         p.MaxRetry,
				MinExpire:        p.MinExpire,
				MaxExpire:        p.MaxExpire,
			})
		}
		slices.SortFunc(v.GroupProfiles, func(a, b groupProfileView) int { return strings.Compare(a.Group, b.Group) })
	}
	return v
}

type transferStatusView struct {
	Zone             string              `json:"zone"`
	Kind             string              `json:"kind"`
	Serial           uint32              `json:"serial"`
	State            string              `json:"state"`
	LastRefresh      *time.Time          `json:"last_refresh"`
	LastAttempt      *time.Time          `json:"last_attempt"`
	NextRefresh      *time.Time          `json:"next_refresh"`
	ExpireAt         *time.Time          `json:"expire_at"`
	LastError        string              `json:"last_error"`
	ZoneMDStatus     string              `json:"zonemd_status"`
	NotifyFailed     int                 `json:"notify_failed"`
	IXFRDiffs        int                 `json:"ixfr_diffs"`
	IXFROldestSerial uint32              `json:"ixfr_oldest_serial"`
	IXFRNewestSerial uint32              `json:"ixfr_newest_serial"`
	Transfer         *transferConfigView `json:"transfer"`
}

func (a *API) requireWritableZone(r *request) error {
	if z, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone)); ok && z.Kind.IsSecondary() {
		return newProblem("zone_read_only", "This secondary zone is read-only and cannot be edited directly.")
	}
	return nil
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func parseTransferConfigJSON(raw []byte) (*store.ZoneTransferConfig, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var in transferConfigView
	dec := stdjson.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, err
	}
	cfg := &store.ZoneTransferConfig{
		AllowTransfer:    in.AllowTransfer,
		AlsoNotify:       in.AlsoNotify,
		NotifyZoneNS:     in.NotifyZoneNS,
		Primaries:        in.Primaries,
		AllowNotify:      in.AllowNotify,
		ZoneMDValidation: in.ZoneMDValidation,
		UpdateForwarding: in.UpdateForwarding,
		MinimumRefresh:   in.MinimumRefresh,
		MinRefresh:       in.MinRefresh,
		MaxRefresh:       in.MaxRefresh,
		MinRetry:         in.MinRetry,
		MaxRetry:         in.MaxRetry,
		MinExpire:        in.MinExpire,
		MaxExpire:        in.MaxExpire,
		OwnerCatalog:     in.OwnerCatalog,
		CatalogUID:       in.CatalogUID,
	}
	if len(in.GroupProfiles) > 0 {
		cfg.GroupProfiles = make(map[string]store.CatalogGroupProfile, len(in.GroupProfiles))
		for _, gp := range in.GroupProfiles {
			if strings.TrimSpace(gp.Group) == "" {
				return nil, errors.New("group_profiles item requires non-empty group")
			}
			cfg.GroupProfiles[gp.Group] = store.CatalogGroupProfile{
				Primaries:        gp.Primaries,
				AllowNotify:      gp.AllowNotify,
				AllowTransfer:    gp.AllowTransfer,
				ZoneMDValidation: gp.ZoneMDValidation,
				UpdateForwarding: gp.UpdateForwarding,
				MinimumRefresh:   gp.MinimumRefresh,
				MinRefresh:       gp.MinRefresh,
				MaxRefresh:       gp.MaxRefresh,
				MinRetry:         gp.MinRetry,
				MaxRetry:         gp.MaxRetry,
				MinExpire:        gp.MinExpire,
				MaxExpire:        gp.MaxExpire,
			}
		}
	}
	return cfg, nil
}

func (a *API) getZoneTransferStatus(r *request) (reply, error) {
	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	view := transferStatusView{
		Zone:     nameText(zi.Zone),
		Kind:     string(store.NormalizeZoneKind(zi.Kind)),
		Serial:   zi.Serial,
		State:    "active",
		Transfer: toTransferConfigView(zi.Transfer),
	}
	if a.Transfers != nil {
		view.NotifyFailed = a.Transfers.NotifyFailed(zi.Zone)
	}
	if zi.Kind.IsSecondary() {
		st, found, err := a.Store.SecondaryState(r, zi.Zone)
		if err != nil {
			return reply{}, err
		}
		if found {
			view.Serial = st.Serial
			view.State = st.State
			view.LastRefresh = timePtr(st.LastRefresh)
			view.LastAttempt = timePtr(st.LastAttempt)
			view.NextRefresh = timePtr(st.NextRefresh)
			view.ExpireAt = timePtr(st.ExpireAt)
			view.LastError = st.LastError
			view.ZoneMDStatus = st.ZoneMDStatus
		} else {
			view.State = "pending"
		}
	} else {
		cnt, oldest, newest, err := a.Store.IXFRHistorySummary(r, zi.Zone)
		if err != nil {
			return reply{}, err
		}
		view.IXFRDiffs = cnt
		view.IXFROldestSerial = oldest
		view.IXFRNewestSerial = newest
	}
	return reply{body: view, version: zi.Version}, nil
}

func (a *API) setZoneTransfer(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	var transferCfg *store.ZoneTransferConfig
	if raw := f.value("transfer"); raw != nil && raw.Kind() != 'n' {
		cfg, perr := parseTransferConfigJSON(raw)
		if perr != nil {
			f.fail("transfer", "%s", perr.Error())
		} else {
			transferCfg = cfg
		}
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	if err := store.ValidateTransferConfig(zi.Kind, transferCfg); err != nil {
		return reply{}, invalid("invalid_request", fieldFinding("transfer", err.Error()))
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageZone, Zone: r.zone})
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	result, err := a.Store.SetZoneTransferConfig(r, store.ZoneTransferChange{
		Zone:     store.ZoneKey(r.zone),
		Base:     r.base,
		Kind:     zi.Kind,
		Transfer: transferCfg,
		Author:   by.Author,
		Source:   by.Source,
		Allowed:  allowed,
	})
	if err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return reply{}, a.zoneConflict(r)
		}
		return reply{}, err
	}
	zoneName := nameText(r.zone)
	a.security(r, ulog.LevelInfo, "zone transfer configuration updated", ulog.String("zone", zoneName))
	a.audit(r, "zone.transfer", zoneName, string(zi.Kind))

	updated, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		updated = zi
		updated.Version = result.Version
		updated.Transfer = transferCfg
	}
	view, err := a.zoneOf(r, updated, r.role)
	return reply{body: view, version: updated.Version}, err
}

func (a *API) resyncZone(r *request) (reply, error) {
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageZone, Zone: r.zone}); err != nil {
		return reply{}, err
	}
	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	if !zi.Kind.IsSecondary() {
		return reply{}, invalid("invalid_request", finding{Detail: "Only secondary and secondary_catalog zones can be resynchronized."})
	}
	if a.Transfers == nil {
		return reply{}, newProblem("not_ready", "Transfer manager is not active on this server.")
	}
	a.Transfers.TriggerResync(r.zone)
	zoneName := nameText(r.zone)
	a.audit(r, "zone.resync", zoneName, "")
	return a.getZoneTransferStatus(r)
}

func (a *API) notifyZone(r *request) (reply, error) {
	if err := r.caller.Check(r, auth.Request{Action: auth.EditRecords, Zone: r.zone}); err != nil {
		return reply{}, err
	}
	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	if zi.Kind.IsSecondary() {
		return reply{}, newProblem("zone_read_only", "Manual NOTIFY applies only to primary and catalog zones.")
	}
	if a.Transfers == nil {
		return reply{}, newProblem("not_ready", "Transfer manager is not active on this server.")
	}
	sent, err := a.Transfers.NotifyZone(r, r.zone)
	zoneName := nameText(r.zone)
	a.audit(r, "zone.notify", zoneName, fmt.Sprintf("sent=%d", sent))
	body := map[string]any{
		"zone":          zoneName,
		"sent":          sent,
		"notify_failed": a.Transfers.NotifyFailed(r.zone),
	}
	if err != nil {
		body["error"] = err.Error()
	}
	return reply{body: body}, nil
}

func (a *API) listCatalogMembers(r *request) (reply, error) {
	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	if zi.Kind != store.ZoneKindCatalog {
		return reply{}, invalid("invalid_request", finding{Detail: "Zone is not a catalog producer."})
	}
	members := zi.CatalogMembers
	if members == nil {
		members = []store.CatalogMember{}
	}
	return reply{body: map[string]any{
		"items": members,
		"coo":   zi.CatalogCOO,
	}, version: zi.Version}, nil
}

func (a *API) addCatalogMember(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	memberText := f.text("zone", maxNameText)
	group := ""
	if f.has("group") {
		group = f.text("group", 63)
	}
	uid := ""
	if f.has("unique_id") {
		uid = f.text("unique_id", 63)
	}
	var coo *string
	if f.has("coo") {
		v := f.fields["coo"]
		if v.Kind() == 'n' {
			empty := ""
			coo = &empty
		} else {
			c := f.text("coo", maxNameText)
			coo = &c
		}
	}
	memberName, ok := readName(memberText)
	if !ok && memberText != "" {
		f.fail("zone", "Must be the complete name of a zone.")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	zi, exists := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !exists {
		return reply{}, notFound()
	}
	if zi.Kind != store.ZoneKindCatalog {
		return reply{}, invalid("invalid_request", finding{Detail: "Zone is not a catalog producer."})
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.EditRecords, Zone: r.zone})
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	normMember := nameText(memberName)
	next := slices.Clone(zi.CatalogMembers)
	replaced := false
	for i := range next {
		if strings.EqualFold(next[i].Zone, normMember) {
			next[i].Group = group
			if uid != "" {
				next[i].UniqueID = uid
			}
			replaced = true
			break
		}
	}
	if !replaced {
		next = append(next, store.CatalogMember{UniqueID: uid, Zone: normMember, Group: group})
	}
	by := r.caller.Edit()
	if _, err := a.Store.SetCatalogMembers(r, store.CatalogMembersChange{
		Zone:    store.ZoneKey(r.zone),
		Base:    r.base,
		Members: next,
		COO:     coo,
		Author:  by.Author,
		Source:  by.Source,
		Allowed: allowed,
	}); err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return reply{}, a.zoneConflict(r)
		}
		if errors.Is(err, store.ErrInvalidInput) {
			return reply{}, invalid("invalid_request", finding{Detail: err.Error()})
		}
		return reply{}, err
	}
	a.audit(r, "catalog.member.add", nameText(r.zone), normMember)
	return a.listCatalogMembers(r)
}

func (a *API) deleteCatalogMember(r *request) (reply, error) {
	memberParam := r.params[1]
	memberName, ok := readName(memberParam)
	if !ok {
		return reply{}, notFound()
	}
	zi, exists := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !exists {
		return reply{}, notFound()
	}
	if zi.Kind != store.ZoneKindCatalog {
		return reply{}, invalid("invalid_request", finding{Detail: "Zone is not a catalog producer."})
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.EditRecords, Zone: r.zone})
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	normMember := nameText(memberName)
	next := make([]store.CatalogMember, 0, len(zi.CatalogMembers))
	found := false
	for _, m := range zi.CatalogMembers {
		if strings.EqualFold(m.Zone, normMember) {
			found = true
			continue
		}
		next = append(next, m)
	}
	if !found {
		return reply{}, notFound()
	}
	by := r.caller.Edit()
	if _, err := a.Store.SetCatalogMembers(r, store.CatalogMembersChange{
		Zone:    store.ZoneKey(r.zone),
		Base:    r.base,
		Members: next,
		Author:  by.Author,
		Source:  by.Source,
		Allowed: allowed,
	}); err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return reply{}, a.zoneConflict(r)
		}
		return reply{}, err
	}
	a.audit(r, "catalog.member.delete", nameText(r.zone), normMember)
	return reply{status: http.StatusNoContent}, nil
}

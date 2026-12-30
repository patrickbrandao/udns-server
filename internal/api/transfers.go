package api

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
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

func zoneReadOnlyProblem(kind store.ZoneKind) *problem {
	if kind.IsSecondary() {
		return newProblem("zone_read_only", "This secondary zone is read-only and cannot be edited directly.")
	}
	return newProblem("zone_read_only", "Catalog zones are managed via catalog-members and cannot be edited directly.")
}

func (a *API) requireWritableZone(r *request) error {
	if z, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone)); ok && store.NormalizeZoneKind(z.Kind) != store.ZoneKindPrimary {
		return zoneReadOnlyProblem(z.Kind)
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

// transferConfigInput decodes client-supplied ZoneTransferConfigInput without server-managed
// catalog ownership fields (owner_catalog, catalog_uid).
type transferConfigInput struct {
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
}

const (
	maxTransferRules      = 64
	maxTransferPrimaries  = 32
	maxTransferCIDRs      = 256
	maxTransferTSIGKeys   = 64
	maxTransferTransports = 8

	errTransferTSIGKeyInvalid = "Every TSIG key in transfer configuration must belong to this zone and not be restricted to ACME or granular rules."
)

var (
	errTransferUnknownField = errors.New("transfer contains an unknown field")
	errTransferInvalid      = errors.New("transfer configuration has an invalid format")
)

func checkTransferScalar(dec *jsontext.Decoder, want jsontext.Kind) error {
	tok, err := dec.ReadToken()
	if err != nil {
		return errTransferInvalid
	}
	k := tok.Kind()
	if k == 'n' {
		return nil
	}
	if want == 't' {
		if k != 't' && k != 'f' {
			return errTransferInvalid
		}
		return nil
	}
	if k != want {
		return errTransferInvalid
	}
	return nil
}

func checkTransferArray(dec *jsontext.Decoder, limit int, field string, elem func(*jsontext.Decoder) error) error {
	if dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		return err
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '[' {
		return errTransferInvalid
	}
	for count := 0; dec.PeekKind() != ']'; count++ {
		if count >= limit {
			return fmt.Errorf("%s exceeds %d entries", field, limit)
		}
		if err := elem(dec); err != nil {
			return err
		}
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != ']' {
		return errTransferInvalid
	}
	return nil
}

func checkTransferStrings(dec *jsontext.Decoder, limit int, field string) error {
	return checkTransferArray(dec, limit, field, func(d *jsontext.Decoder) error {
		return checkTransferScalar(d, '"')
	})
}

func checkTransferObject(dec *jsontext.Decoder, nullable bool, onField func(key string, d *jsontext.Decoder) error) error {
	if nullable && dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		return err
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return errTransferInvalid
	}
	for count := 0; dec.PeekKind() != '}'; count++ {
		if count >= maxObjectFields {
			return errTransferUnknownField
		}
		keyTok, err := dec.ReadToken()
		if err != nil || keyTok.Kind() != '"' {
			return errTransferInvalid
		}
		if err := onField(keyTok.String(), dec); err != nil {
			return err
		}
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '}' {
		return errTransferInvalid
	}
	return nil
}

func checkTransferACLRule(dec *jsontext.Decoder) error {
	return checkTransferObject(dec, true, func(key string, d *jsontext.Decoder) error {
		switch key {
		case "cidrs":
			return checkTransferStrings(d, maxTransferCIDRs, "allow_transfer cidrs")
		case "tsig_key_names":
			return checkTransferStrings(d, maxTransferTSIGKeys, "allow_transfer tsig_key_names")
		case "transports":
			return checkTransferStrings(d, maxTransferTransports, "allow_transfer transports")
		case "view":
			return checkTransferScalar(d, '"')
		default:
			return errTransferUnknownField
		}
	})
}

func checkNotifyTarget(dec *jsontext.Decoder) error {
	return checkTransferObject(dec, true, func(key string, d *jsontext.Decoder) error {
		switch key {
		case "address", "transport", "tsig_key_name":
			return checkTransferScalar(d, '"')
		case "port":
			return checkTransferScalar(d, '0')
		default:
			return errTransferUnknownField
		}
	})
}

func checkPrimaryEndpoint(dec *jsontext.Decoder) error {
	return checkTransferObject(dec, true, func(key string, d *jsontext.Decoder) error {
		switch key {
		case "address", "transport", "tsig_key_name", "sni", "cert_sha256":
			return checkTransferScalar(d, '"')
		case "port":
			return checkTransferScalar(d, '0')
		default:
			return errTransferUnknownField
		}
	})
}

func checkNotifyACLRule(dec *jsontext.Decoder) error {
	return checkTransferObject(dec, true, func(key string, d *jsontext.Decoder) error {
		switch key {
		case "cidrs":
			return checkTransferStrings(d, maxTransferCIDRs, "allow_notify cidrs")
		case "tsig_key_names":
			return checkTransferStrings(d, maxTransferTSIGKeys, "allow_notify tsig_key_names")
		default:
			return errTransferUnknownField
		}
	})
}

func checkUpdateForwarding(dec *jsontext.Decoder) error {
	return checkTransferObject(dec, true, func(key string, d *jsontext.Decoder) error {
		switch key {
		case "enabled", "require_tsig":
			return checkTransferScalar(d, 't')
		case "allow_cidrs":
			return checkTransferStrings(d, maxTransferCIDRs, "update_forwarding allow_cidrs")
		case "target_primary", "transport":
			return checkTransferScalar(d, '"')
		case "timeout_seconds":
			return checkTransferScalar(d, '0')
		default:
			return errTransferUnknownField
		}
	})
}

func checkTransferConfigObject(dec *jsontext.Decoder, groupProfile bool) error {
	return checkTransferObject(dec, groupProfile, func(key string, d *jsontext.Decoder) error {
		switch key {
		case "primaries":
			return checkTransferArray(d, maxTransferPrimaries, "primaries", checkPrimaryEndpoint)
		case "allow_notify":
			return checkTransferArray(d, maxTransferRules, "allow_notify", checkNotifyACLRule)
		case "allow_transfer":
			return checkTransferArray(d, maxTransferRules, "allow_transfer", checkTransferACLRule)
		case "zonemd_validation":
			return checkTransferScalar(d, '"')
		case "update_forwarding":
			return checkUpdateForwarding(d)
		case "minimum_refresh", "min_refresh", "max_refresh", "min_retry", "max_retry", "min_expire", "max_expire":
			return checkTransferScalar(d, '0')
		case "group":
			if !groupProfile {
				return errTransferUnknownField
			}
			return checkTransferScalar(d, '"')
		case "also_notify":
			if groupProfile {
				return errTransferUnknownField
			}
			return checkTransferArray(d, maxTransferRules, "also_notify", checkNotifyTarget)
		case "notify_zone_ns":
			if groupProfile {
				return errTransferUnknownField
			}
			return checkTransferScalar(d, 't')
		case "group_profiles":
			if groupProfile {
				return errTransferUnknownField
			}
			return checkTransferArray(d, store.MaxTransferGroupProfiles, "group_profiles", func(gd *jsontext.Decoder) error {
				return checkTransferConfigObject(gd, true)
			})
		default:
			return errTransferUnknownField
		}
	})
}

func checkTransferJSON(raw []byte) error {
	dec := jsontext.NewDecoder(bytes.NewBuffer(raw))
	if err := checkTransferConfigObject(dec, false); err != nil {
		return err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return errTransferInvalid
	}
	return nil
}

func parseTransferConfigJSON(raw []byte) (*store.ZoneTransferConfig, error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	if err := checkTransferJSON(raw); err != nil {
		return nil, err
	}
	var in transferConfigInput
	if err := jsonv2.Unmarshal(raw, &in, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, errTransferInvalid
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
	}
	if len(in.GroupProfiles) > store.MaxTransferGroupProfiles {
		return nil, fmt.Errorf("group_profiles exceeds %d entries", store.MaxTransferGroupProfiles)
	}
	if len(in.GroupProfiles) > 0 {
		cfg.GroupProfiles = make(map[string]store.CatalogGroupProfile, len(in.GroupProfiles))
		for _, gp := range in.GroupProfiles {
			if strings.TrimSpace(gp.Group) == "" {
				return nil, errors.New("group_profiles item requires non-empty group")
			}
			if _, dup := cfg.GroupProfiles[gp.Group]; dup {
				return nil, errors.New("group_profiles contains a duplicate group")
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
	if err := r.caller.CheckView(r, r.zone, "", auth.Viewer); err != nil {
		return reply{}, err
	}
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
			view.LastError = cutTo(st.LastError, 1024)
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

func collectTransferTSIGKeyNames(cfg *store.ZoneTransferConfig) []string {
	if cfg == nil {
		return nil
	}
	var names []string
	appendRules := func(rules []store.TransferACLRule) {
		for _, r := range rules {
			for _, k := range r.TSIGKeyNames {
				if strings.TrimSpace(k) != "" {
					names = append(names, k)
				}
			}
		}
	}
	appendNotifyACLs := func(rules []store.NotifyACLRule) {
		for _, r := range rules {
			for _, k := range r.TSIGKeyNames {
				if strings.TrimSpace(k) != "" {
					names = append(names, k)
				}
			}
		}
	}
	appendPrimaries := func(primaries []store.PrimaryEndpoint) {
		for _, p := range primaries {
			if strings.TrimSpace(p.TSIGKeyName) != "" {
				names = append(names, p.TSIGKeyName)
			}
		}
	}
	appendRules(cfg.AllowTransfer)
	for _, n := range cfg.AlsoNotify {
		if strings.TrimSpace(n.TSIGKeyName) != "" {
			names = append(names, n.TSIGKeyName)
		}
	}
	appendPrimaries(cfg.Primaries)
	appendNotifyACLs(cfg.AllowNotify)
	for _, gp := range cfg.GroupProfiles {
		appendRules(gp.AllowTransfer)
		appendPrimaries(gp.Primaries)
		appendNotifyACLs(gp.AllowNotify)
	}
	return names
}

// validateTransferTSIGKeys ensures every TSIG key referenced in cfg exists in zi.Zone
// (or, for a secondary member owned by an existing secondary_catalog, in that owner_catalog)
// and is not restricted to ACME challenges or granular rules (specs/013, specs/019). It never
// queries TSIG keys of unrelated zones so error responses cannot act as a cross-zone existence oracle.
func (a *API) validateTransferTSIGKeys(ctx context.Context, caller *auth.Caller, zi store.ZoneInfo, cfg *store.ZoneTransferConfig) error {
	names := collectTransferTSIGKeyNames(cfg)
	if len(names) == 0 {
		return nil
	}
	allowed := make(map[dns.Name]struct{})
	addZoneKeys := func(z dns.Name, filter map[dns.Name]struct{}) error {
		z = z.Lower()
		items, err := a.Store.Items(ctx, store.Query{Kind: store.KindTSIGKey, Zone: &z})
		if err != nil {
			return err
		}
		for _, item := range items {
			d, ok := decodeTSIGKeyDataStrict(item.Value.Data)
			if !ok || d.Name == "" || d.ACMEOnly || len(d.Rules) > 0 {
				continue
			}
			full, err := dns.ParseName(d.Name + "." + z.String())
			if err != nil {
				continue
			}
			full = full.Lower()
			if full.NumLabels() < 2 || !full.Parent().Equal(z) {
				continue
			}
			if filter != nil {
				if _, ok := filter[full]; !ok {
					continue
				}
			}
			allowed[full] = struct{}{}
		}
		return nil
	}
	if err := addZoneKeys(zi.Zone, nil); err != nil {
		return err
	}
	if zi.Kind == store.ZoneKindSecondary && zi.Transfer != nil && zi.Transfer.OwnerCatalog != "" {
		if catName, err := dns.ParseName(zi.Transfer.OwnerCatalog); err == nil && !catName.IsRoot() {
			catName = catName.Lower()
			if catInfo, ok := a.Store.ZoneInfo(store.ZoneKey(catName)); ok && catInfo.Kind == store.ZoneKindSecondaryCatalog {
				role, rerr := caller.Role(ctx, catName)
				if rerr != nil && !errors.Is(rerr, auth.ErrUnauthenticated) && !errors.Is(rerr, auth.ErrForbidden) &&
					!errors.Is(rerr, auth.ErrNotFound) && !errors.Is(rerr, auth.ErrPasswordChange) {
					return rerr
				}
				var filter map[dns.Name]struct{}
				if rerr != nil || !role.AtLeast(auth.Editor) {
					// Caller cannot inspect the owner catalog's TSIG keys directly: only allow
					// preserving key names already inherited on zi.Transfer to avoid an oracle.
					filter = make(map[dns.Name]struct{})
					for _, prev := range collectTransferTSIGKeyNames(zi.Transfer) {
						if dn, perr := dns.ParseName(strings.TrimSpace(prev)); perr == nil && dn.NumLabels() >= 2 {
							filter[dn.Lower()] = struct{}{}
						}
					}
				}
				if err := addZoneKeys(catName, filter); err != nil {
					return err
				}
			}
		}
	}
	for _, raw := range names {
		dn, err := dns.ParseName(strings.TrimSpace(raw))
		if err != nil || dn.NumLabels() < 2 {
			return invalid("invalid_request", fieldFinding("transfer", errTransferTSIGKeyInvalid))
		}
		if _, ok := allowed[dn.Lower()]; !ok {
			return invalid("invalid_request", fieldFinding("transfer", errTransferTSIGKeyInvalid))
		}
	}
	return nil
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
			f.fail("transfer", "%s", cut(perr.Error()))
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
	// Preserve server-managed catalog ownership metadata (owner_catalog, catalog_uid).
	if zi.Transfer != nil && (zi.Transfer.OwnerCatalog != "" || zi.Transfer.CatalogUID != "") {
		if transferCfg == nil {
			transferCfg = &store.ZoneTransferConfig{}
		}
		transferCfg.OwnerCatalog = zi.Transfer.OwnerCatalog
		transferCfg.CatalogUID = zi.Transfer.CatalogUID
	}
	if err := store.ValidateTransferConfig(zi.Kind, transferCfg); err != nil {
		return reply{}, invalid("invalid_request", fieldFinding("transfer", cut(err.Error())))
	}
	allowed := func(ctx context.Context) error {
		if err := r.caller.Check(ctx, auth.Request{Action: auth.ManageTransfers, Zone: r.zone}); err != nil {
			return err
		}
		curZI, exists := a.Store.ZoneInfo(store.ZoneKey(r.zone))
		if !exists {
			return notFound()
		}
		return a.validateTransferTSIGKeys(ctx, r.caller, curZI, transferCfg)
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
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageTransfers, Zone: r.zone}); err != nil {
		return reply{}, err
	}
	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	if !zi.Kind.IsSecondary() {
		return reply{}, invalid("invalid_request", finding{Detail: "Only secondary and secondary_catalog zones can be resynchronized."})
	}
	if zi.Disabled {
		return reply{}, invalid("invalid_request", finding{Detail: "Disabled zones cannot be resynchronized."})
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
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageTransfers, Zone: r.zone}); err != nil {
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
	if err == nil {
		a.audit(r, "zone.notify", zoneName, fmt.Sprintf("sent=%d", sent))
	}
	body := map[string]any{
		"zone":          zoneName,
		"sent":          sent,
		"notify_failed": a.Transfers.NotifyFailed(r.zone),
	}
	if err != nil {
		body["error"] = cutTo(err.Error(), 1024)
	}
	return reply{body: body}, nil
}

func (a *API) listCatalogMembers(r *request) (reply, error) {
	if err := r.caller.CheckView(r, r.zone, "", auth.Viewer); err != nil {
		return reply{}, err
	}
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
	beforeZone := len(f.findings)
	memberText := f.text("zone", maxNameText)
	memberName, ok := readName(memberText)
	if len(f.findings) == beforeZone && !ok {
		f.fail("zone", "Must be the complete name of a zone.")
	}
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
			return reply{}, invalid("invalid_request", finding{Detail: cut(err.Error())})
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

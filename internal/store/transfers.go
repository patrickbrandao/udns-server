package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

// ZoneKind classifies how a zone is authored and served (specs/019, D-0062).
type ZoneKind string

const (
	ZoneKindPrimary          ZoneKind = "primary"
	ZoneKindSecondary        ZoneKind = "secondary"
	ZoneKindCatalog          ZoneKind = "catalog"
	ZoneKindSecondaryCatalog ZoneKind = "secondary_catalog"
)

// NormalizeZoneKind maps empty string to ZoneKindPrimary for backwards compatibility.
func NormalizeZoneKind(k ZoneKind) ZoneKind {
	if k == "" {
		return ZoneKindPrimary
	}
	return k
}

// ValidZoneKind reports whether k is a known ZoneKind (or empty -> primary).
func ValidZoneKind(k ZoneKind) bool {
	switch NormalizeZoneKind(k) {
	case ZoneKindPrimary, ZoneKindSecondary, ZoneKindCatalog, ZoneKindSecondaryCatalog:
		return true
	default:
		return false
	}
}

// IsSecondary reports whether k is a transferred read-only zone (secondary or secondary_catalog).
func (k ZoneKind) IsSecondary() bool {
	n := NormalizeZoneKind(k)
	return n == ZoneKindSecondary || n == ZoneKindSecondaryCatalog
}

// IsCatalog reports whether k is a catalog zone (producer or consumer).
func (k ZoneKind) IsCatalog() bool {
	n := NormalizeZoneKind(k)
	return n == ZoneKindCatalog || n == ZoneKindSecondaryCatalog
}

// ErrZoneReadOnly is returned when attempting direct RRset, restore, or DNSSEC mutation on a non-primary zone.
var ErrZoneReadOnly = errors.New("zone does not accept direct edits")

// TransferACLRule authorizes outbound AXFR/IXFR/XoT/XoQ transfers for a zone (specs/019).
type TransferACLRule struct {
	CIDRs        []string `json:"cidrs,omitempty"`
	TSIGKeyNames []string `json:"tsig_key_names,omitempty"`
	Transports   []string `json:"transports,omitempty"` // "tcp", "xot", "xoq"
	View         string   `json:"view,omitempty"`
}

// NotifyTarget configures one outbound DNS NOTIFY destination (RFC 1996, specs/019).
type NotifyTarget struct {
	Address     string `json:"address"`
	Port        int    `json:"port,omitempty"`
	Transport   string `json:"transport,omitempty"` // "udp", "tcp", "dot", "doq"
	TSIGKeyName string `json:"tsig_key_name,omitempty"`
}

// PrimaryEndpoint identifies one upstream Primary server for a Secondary zone (specs/019).
type PrimaryEndpoint struct {
	Address     string `json:"address"`
	Port        int    `json:"port,omitempty"`
	Transport   string `json:"transport,omitempty"` // "tcp", "dot", "doq"
	TSIGKeyName string `json:"tsig_key_name,omitempty"`
	SNI         string `json:"sni,omitempty"`
	CertSHA256  string `json:"cert_sha256,omitempty"`
}

// NotifyACLRule authorizes incoming DNS NOTIFY messages for a Secondary zone.
type NotifyACLRule struct {
	CIDRs        []string `json:"cidrs,omitempty"`
	TSIGKeyNames []string `json:"tsig_key_names,omitempty"`
}

// UpdateForwardingPolicy configures RFC 2136 Update Forwarding on a Secondary zone (specs/019).
type UpdateForwardingPolicy struct {
	Enabled        bool     `json:"enabled"`
	AllowCIDRs     []string `json:"allow_cidrs,omitempty"`
	RequireTSIG    bool     `json:"require_tsig,omitempty"`
	TargetPrimary  string   `json:"target_primary,omitempty"`
	Transport      string   `json:"transport,omitempty"` // "tcp", "dot", "doq"
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
}

// CatalogGroupProfile maps an RFC 9432 v2 group name to local Secondary configuration.
type CatalogGroupProfile struct {
	Primaries        []PrimaryEndpoint       `json:"primaries,omitempty"`
	AllowNotify      []NotifyACLRule         `json:"allow_notify,omitempty"`
	AllowTransfer    []TransferACLRule       `json:"allow_transfer,omitempty"`
	ZoneMDValidation string                  `json:"zonemd_validation,omitempty"` // "disabled", "warn", "enforce"
	UpdateForwarding *UpdateForwardingPolicy `json:"update_forwarding,omitempty"`
	MinimumRefresh   int                     `json:"minimum_refresh,omitempty"`
	MinRefresh       int                     `json:"min_refresh,omitempty"`
	MaxRefresh       int                     `json:"max_refresh,omitempty"`
	MinRetry         int                     `json:"min_retry,omitempty"`
	MaxRetry         int                     `json:"max_retry,omitempty"`
	MinExpire        int                     `json:"min_expire,omitempty"`
	MaxExpire        int                     `json:"max_expire,omitempty"`
}

// CatalogMember represents one member zone of a Catalog Producer zone (RFC 9432 v2).
type CatalogMember struct {
	UniqueID string `json:"unique_id"`
	Zone     string `json:"zone"`
	Group    string `json:"group,omitempty"`
}

// ZoneTransferConfig holds all synchronized transfer/secondary/catalog configuration for a zone.
type ZoneTransferConfig struct {
	AllowTransfer    []TransferACLRule              `json:"allow_transfer,omitempty"`
	AlsoNotify       []NotifyTarget                 `json:"also_notify,omitempty"`
	NotifyZoneNS     bool                           `json:"notify_zone_ns,omitempty"`
	Primaries        []PrimaryEndpoint              `json:"primaries,omitempty"`
	AllowNotify      []NotifyACLRule                `json:"allow_notify,omitempty"`
	ZoneMDValidation string                         `json:"zonemd_validation,omitempty"` // "disabled", "warn", "enforce"
	UpdateForwarding *UpdateForwardingPolicy        `json:"update_forwarding,omitempty"`
	MinimumRefresh   int                            `json:"minimum_refresh,omitempty"`
	MinRefresh       int                            `json:"min_refresh,omitempty"`
	MaxRefresh       int                            `json:"max_refresh,omitempty"`
	MinRetry         int                            `json:"min_retry,omitempty"`
	MaxRetry         int                            `json:"max_retry,omitempty"`
	MinExpire        int                            `json:"min_expire,omitempty"`
	MaxExpire        int                            `json:"max_expire,omitempty"`
	GroupProfiles    map[string]CatalogGroupProfile `json:"group_profiles,omitempty"`
	OwnerCatalog     string                         `json:"owner_catalog,omitempty"`
	CatalogUID       string                         `json:"catalog_uid,omitempty"`
}

// Transfer configuration limits aligned with openapi.yaml.
const (
	MaxTransferGroupProfiles = 64
	maxTransferRules         = 64
	maxTransferPrimaries     = 32
	maxTransferCIDRs         = 256
	maxTransferTSIGKeys      = 64
	maxTransferTransports    = 8
	maxTransferPort          = 65535
	maxTransferTimeoutSec    = 300
	maxTransferMinRefresh    = 86400
	maxTransferSOATimer      = 31536000
	maxTransferNameLen       = 255
	maxTransferShortLen      = 63
	maxTransferCertPinLen    = 128
)

// ValidateTransferConfig validates the syntax and constraints of a zone's transfer config.
func ValidateTransferConfig(kind ZoneKind, cfg *ZoneTransferConfig) error {
	if !ValidZoneKind(kind) {
		return fmt.Errorf("invalid zone kind: %w", ErrInvalidInput)
	}
	if cfg == nil {
		return nil
	}
	if err := validateTransferRules(cfg.AllowTransfer); err != nil {
		return err
	}
	if err := validateAlsoNotify(cfg.AlsoNotify); err != nil {
		return err
	}
	if err := validatePrimaries(cfg.Primaries); err != nil {
		return err
	}
	if err := validateNotifyACLs(cfg.AllowNotify); err != nil {
		return err
	}
	if err := validateZoneMDMode(cfg.ZoneMDValidation); err != nil {
		return err
	}
	if err := validateTransferTimers(cfg.MinimumRefresh, cfg.MinRefresh, cfg.MaxRefresh, cfg.MinRetry, cfg.MaxRetry, cfg.MinExpire, cfg.MaxExpire); err != nil {
		return err
	}
	if err := validateUpdateForwarding(cfg.UpdateForwarding); err != nil {
		return err
	}
	if len(cfg.OwnerCatalog) > maxTransferNameLen {
		return fmt.Errorf("owner_catalog exceeds %d characters: %w", maxTransferNameLen, ErrInvalidInput)
	}
	if len(cfg.CatalogUID) > maxTransferShortLen {
		return fmt.Errorf("catalog_uid exceeds %d characters: %w", maxTransferShortLen, ErrInvalidInput)
	}
	if len(cfg.GroupProfiles) > MaxTransferGroupProfiles {
		return fmt.Errorf("group_profiles exceeds %d entries: %w", MaxTransferGroupProfiles, ErrInvalidInput)
	}
	for g, gp := range cfg.GroupProfiles {
		if strings.TrimSpace(g) == "" || len(g) > maxTransferShortLen {
			return fmt.Errorf("group_profiles key must be 1..%d characters: %w", maxTransferShortLen, ErrInvalidInput)
		}
		if err := validateTransferRules(gp.AllowTransfer); err != nil {
			return fmt.Errorf("group_profiles: %w", err)
		}
		if err := validateNotifyACLs(gp.AllowNotify); err != nil {
			return fmt.Errorf("group_profiles: %w", err)
		}
		if err := validatePrimaries(gp.Primaries); err != nil {
			return fmt.Errorf("group_profiles: %w", err)
		}
		if err := validateZoneMDMode(gp.ZoneMDValidation); err != nil {
			return fmt.Errorf("group_profiles: %w", err)
		}
		if err := validateUpdateForwarding(gp.UpdateForwarding); err != nil {
			return fmt.Errorf("group_profiles: %w", err)
		}
		if err := validateTransferTimers(gp.MinimumRefresh, gp.MinRefresh, gp.MaxRefresh, gp.MinRetry, gp.MaxRetry, gp.MinExpire, gp.MaxExpire); err != nil {
			return fmt.Errorf("group_profiles: %w", err)
		}
	}
	return nil
}

func parseValidTransferCIDR(c string) error {
	p, err := netip.ParsePrefix(c)
	if err != nil || !p.IsValid() || p.Addr().Zone() != "" {
		return fmt.Errorf("invalid CIDR prefix: %w", ErrInvalidInput)
	}
	return nil
}

func validateTransferRules(rules []TransferACLRule) error {
	if len(rules) > maxTransferRules {
		return fmt.Errorf("allow_transfer exceeds %d rules: %w", maxTransferRules, ErrInvalidInput)
	}
	for _, r := range rules {
		if len(r.CIDRs) == 0 && len(r.TSIGKeyNames) == 0 {
			return fmt.Errorf("allow_transfer rule requires at least one CIDR or TSIG key: %w", ErrInvalidInput)
		}
		if len(r.CIDRs) > maxTransferCIDRs {
			return fmt.Errorf("allow_transfer cidrs exceeds %d entries: %w", maxTransferCIDRs, ErrInvalidInput)
		}
		for _, c := range r.CIDRs {
			if err := parseValidTransferCIDR(c); err != nil {
				return fmt.Errorf("allow_transfer: %w", err)
			}
		}
		if len(r.TSIGKeyNames) > maxTransferTSIGKeys {
			return fmt.Errorf("allow_transfer tsig_key_names exceeds %d entries: %w", maxTransferTSIGKeys, ErrInvalidInput)
		}
		for _, k := range r.TSIGKeyNames {
			if strings.TrimSpace(k) == "" || len(k) > maxTransferNameLen {
				return fmt.Errorf("allow_transfer tsig_key_name must be 1..%d characters: %w", maxTransferNameLen, ErrInvalidInput)
			}
		}
		if len(r.Transports) > maxTransferTransports {
			return fmt.Errorf("allow_transfer transports exceeds %d entries: %w", maxTransferTransports, ErrInvalidInput)
		}
		for _, tr := range r.Transports {
			switch tr {
			case "tcp", "xot", "xoq":
			default:
				return fmt.Errorf("invalid allow_transfer transport: %w", ErrInvalidInput)
			}
		}
		if len(r.View) > maxTransferShortLen {
			return fmt.Errorf("allow_transfer view exceeds %d characters: %w", maxTransferShortLen, ErrInvalidInput)
		}
	}
	return nil
}

func validateAlsoNotify(targets []NotifyTarget) error {
	if len(targets) > maxTransferRules {
		return fmt.Errorf("also_notify exceeds %d targets: %w", maxTransferRules, ErrInvalidInput)
	}
	for _, n := range targets {
		if strings.TrimSpace(n.Address) == "" || len(n.Address) > maxTransferNameLen {
			return fmt.Errorf("also_notify requires valid address (1..%d chars): %w", maxTransferNameLen, ErrInvalidInput)
		}
		if n.Port < 0 || n.Port > maxTransferPort {
			return fmt.Errorf("also_notify port %d out of range 0..%d: %w", n.Port, maxTransferPort, ErrInvalidInput)
		}
		switch n.Transport {
		case "", "udp", "tcp", "dot", "doq":
		default:
			return fmt.Errorf("invalid also_notify transport: %w", ErrInvalidInput)
		}
		if len(n.TSIGKeyName) > maxTransferNameLen {
			return fmt.Errorf("also_notify tsig_key_name exceeds %d characters: %w", maxTransferNameLen, ErrInvalidInput)
		}
	}
	return nil
}

func validatePrimaries(primaries []PrimaryEndpoint) error {
	if len(primaries) > maxTransferPrimaries {
		return fmt.Errorf("primaries exceeds %d endpoints: %w", maxTransferPrimaries, ErrInvalidInput)
	}
	for _, p := range primaries {
		if strings.TrimSpace(p.Address) == "" || len(p.Address) > maxTransferNameLen {
			return fmt.Errorf("primary endpoint requires valid address (1..%d chars): %w", maxTransferNameLen, ErrInvalidInput)
		}
		if p.Port < 0 || p.Port > maxTransferPort {
			return fmt.Errorf("primary port %d out of range 0..%d: %w", p.Port, maxTransferPort, ErrInvalidInput)
		}
		switch p.Transport {
		case "", "tcp", "dot", "doq":
		default:
			return fmt.Errorf("invalid primary transport: %w", ErrInvalidInput)
		}
		if len(p.TSIGKeyName) > maxTransferNameLen {
			return fmt.Errorf("primary tsig_key_name exceeds %d characters: %w", maxTransferNameLen, ErrInvalidInput)
		}
		if len(p.SNI) > maxTransferNameLen {
			return fmt.Errorf("primary sni exceeds %d characters: %w", maxTransferNameLen, ErrInvalidInput)
		}
		if len(p.CertSHA256) > maxTransferCertPinLen {
			return fmt.Errorf("primary cert_sha256 exceeds %d characters: %w", maxTransferCertPinLen, ErrInvalidInput)
		}
	}
	return nil
}

func validateNotifyACLs(rules []NotifyACLRule) error {
	if len(rules) > maxTransferRules {
		return fmt.Errorf("allow_notify exceeds %d rules: %w", maxTransferRules, ErrInvalidInput)
	}
	for _, r := range rules {
		if len(r.CIDRs) == 0 && len(r.TSIGKeyNames) == 0 {
			return fmt.Errorf("allow_notify rule requires at least one CIDR or TSIG key: %w", ErrInvalidInput)
		}
		if len(r.CIDRs) > maxTransferCIDRs {
			return fmt.Errorf("allow_notify cidrs exceeds %d entries: %w", maxTransferCIDRs, ErrInvalidInput)
		}
		for _, c := range r.CIDRs {
			if err := parseValidTransferCIDR(c); err != nil {
				return fmt.Errorf("allow_notify: %w", err)
			}
		}
		if len(r.TSIGKeyNames) > maxTransferTSIGKeys {
			return fmt.Errorf("allow_notify tsig_key_names exceeds %d entries: %w", maxTransferTSIGKeys, ErrInvalidInput)
		}
		for _, k := range r.TSIGKeyNames {
			if strings.TrimSpace(k) == "" || len(k) > maxTransferNameLen {
				return fmt.Errorf("allow_notify tsig_key_name must be 1..%d characters: %w", maxTransferNameLen, ErrInvalidInput)
			}
		}
	}
	return nil
}

func validateZoneMDMode(mode string) error {
	switch mode {
	case "", "disabled", "warn", "enforce":
		return nil
	default:
		return fmt.Errorf("invalid zonemd_validation mode: %w", ErrInvalidInput)
	}
}

func validateUpdateForwarding(uf *UpdateForwardingPolicy) error {
	if uf == nil {
		return nil
	}
	if uf.Enabled && len(uf.AllowCIDRs) == 0 && !uf.RequireTSIG {
		return fmt.Errorf("update_forwarding enabled requires allow_cidrs or require_tsig: %w", ErrInvalidInput)
	}
	if len(uf.AllowCIDRs) > maxTransferCIDRs {
		return fmt.Errorf("update_forwarding allow_cidrs exceeds %d entries: %w", maxTransferCIDRs, ErrInvalidInput)
	}
	for _, c := range uf.AllowCIDRs {
		if err := parseValidTransferCIDR(c); err != nil {
			return fmt.Errorf("update_forwarding: %w", err)
		}
	}
	if len(uf.TargetPrimary) > maxTransferNameLen {
		return fmt.Errorf("update_forwarding target_primary exceeds %d characters: %w", maxTransferNameLen, ErrInvalidInput)
	}
	switch uf.Transport {
	case "", "tcp", "dot", "doq":
	default:
		return fmt.Errorf("invalid update_forwarding transport: %w", ErrInvalidInput)
	}
	if uf.TimeoutSeconds < 0 || uf.TimeoutSeconds > maxTransferTimeoutSec {
		return fmt.Errorf("update_forwarding timeout_seconds %d out of range 0..%d: %w", uf.TimeoutSeconds, maxTransferTimeoutSec, ErrInvalidInput)
	}
	return nil
}

func validateTransferTimers(minRefLegacy, minRef, maxRef, minRet, maxRet, minExp, maxExp int) error {
	if minRefLegacy < 0 || minRef < 0 || maxRef < 0 ||
		minRet < 0 || maxRet < 0 || minExp < 0 || maxExp < 0 {
		return fmt.Errorf("SOA timer limits must not be negative: %w", ErrInvalidInput)
	}
	if minRefLegacy > maxTransferMinRefresh {
		return fmt.Errorf("minimum_refresh (%d) must not exceed %d: %w", minRefLegacy, maxTransferMinRefresh, ErrInvalidInput)
	}
	for _, pair := range []struct {
		name string
		val  int
	}{
		{"min_refresh", minRef}, {"max_refresh", maxRef},
		{"min_retry", minRet}, {"max_retry", maxRet},
		{"min_expire", minExp}, {"max_expire", maxExp},
	} {
		if pair.val > maxTransferSOATimer {
			return fmt.Errorf("%s (%d) must not exceed %d: %w", pair.name, pair.val, maxTransferSOATimer, ErrInvalidInput)
		}
	}
	if err := validateSOABounds("refresh", max(minRef, minRefLegacy), maxRef); err != nil {
		return err
	}
	if err := validateSOABounds("retry", minRet, maxRet); err != nil {
		return err
	}
	return validateSOABounds("expire", minExp, maxExp)
}

func validateSOABounds(name string, lo, hi int) error {
	if lo > 0 && hi > 0 && lo > hi {
		return fmt.Errorf("min_%s (%d) must not exceed max_%s (%d): %w", name, lo, name, hi, ErrInvalidInput)
	}
	return nil
}

// SecondaryState represents local operational state for a Secondary or SecondaryCatalog zone.
type SecondaryState struct {
	Zone         dns.Name
	Serial       uint32
	State        string // "pending", "active", "expired", "error"
	LastRefresh  time.Time
	LastAttempt  time.Time
	NextRefresh  time.Time
	ExpireAt     time.Time
	LastError    string
	ZoneMDStatus string
	OwnerCatalog string
	CatalogUID   string
	// ExpectedKind, when non-empty, guards SaveSecondaryZoneBuilt/SaveSecondaryStateOnly
	// against concurrent zone kind or catalog ownership changes (returning ErrStaleSecondary).
	ExpectedKind ZoneKind
}

// IXFRDiff stores one local serial transition diff for a Primary/Catalog zone.
type IXFRDiff struct {
	ID         int64
	Zone       dns.Name
	FromSerial uint32
	ToSerial   uint32
	CreatedAt  time.Time
	RefreshSec uint32
	RetrySec   uint32
	Removed    []dns.RRset
	Added      []dns.RRset
}

type storedDiffRRset struct {
	Owner string   `json:"o"`
	Type  uint16   `json:"t"`
	TTL   uint32   `json:"l"`
	RData [][]byte `json:"d"`
}

func encodeDiffRRsets(sets []dns.RRset) ([]byte, error) {
	if len(sets) == 0 {
		return []byte("[]"), nil
	}
	out := make([]storedDiffRRset, len(sets))
	for i, s := range sets {
		raw := rawOf(&s)
		out[i] = storedDiffRRset{
			Owner: s.Name.String(),
			Type:  uint16(s.Type),
			TTL:   raw.TTL,
			RData: raw.Data,
		}
	}
	return json.Marshal(out)
}

func decodeDiffRRsets(data []byte) ([]dns.RRset, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var list []storedDiffRRset
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	out := make([]dns.RRset, 0, len(list))
	for _, it := range list {
		n, err := dns.ParseName(it.Owner)
		if err != nil {
			return nil, err
		}
		rrs, err := dns.NewRRset(n, dns.Type(it.Type), it.TTL, it.RData)
		if err != nil {
			return nil, err
		}
		out = append(out, rrs)
	}
	return out, nil
}

func hasTable(t *txn, table string) (bool, error) {
	var one int
	return t.get("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", []any{table}, &one)
}

func loadLocalSerial(t *txn, zone dns.Name) (uint32, bool, error) {
	ok, err := hasTable(t, "local_zone_serial")
	if err != nil || !ok {
		return 0, false, err
	}
	var serial uint64
	found, err := t.get("SELECT serial FROM local_zone_serial WHERE zone = ?", []any{nameKey(zone)}, &serial)
	if err != nil || !found {
		return 0, false, err
	}
	return uint32(serial & 0xffffffff), true, nil
}

func saveLocalSerial(t *txn, zone dns.Name, serial uint32) error {
	ok, err := hasTable(t, "local_zone_serial")
	if err != nil || !ok {
		return err
	}
	_, err = t.exec(`
		INSERT INTO local_zone_serial (zone, serial) VALUES (?, ?)
		ON CONFLICT(zone) DO UPDATE SET serial = excluded.serial
	`, nameKey(zone), int64(serial))
	return err
}

func deleteLocalSerialAndDiffs(t *txn, zone dns.Name) error {
	zk := nameKey(zone)
	if ok, err := hasTable(t, "local_zone_serial"); err != nil {
		return err
	} else if ok {
		if _, err := t.exec("DELETE FROM local_zone_serial WHERE zone = ?", zk); err != nil {
			return err
		}
	}
	if ok, err := hasTable(t, "local_ixfr_diff"); err != nil {
		return err
	} else if ok {
		if _, err := t.exec("DELETE FROM local_ixfr_diff WHERE zone = ?", zk); err != nil {
			return err
		}
	}
	return nil
}

func deleteLocalIXFRDiffs(t *txn, zone dns.Name) error {
	ok, err := hasTable(t, "local_ixfr_diff")
	if err != nil || !ok {
		return err
	}
	_, err = t.exec("DELETE FROM local_ixfr_diff WHERE zone = ?", nameKey(zone))
	return err
}

func deleteLocalSecondaryTables(t *txn, zone dns.Name) error {
	zk := nameKey(zone)
	if ok, err := hasTable(t, "local_secondary_rrset"); err != nil {
		return err
	} else if ok {
		if _, err := t.exec("DELETE FROM local_secondary_rrset WHERE zone = ?", zk); err != nil {
			return err
		}
	}
	if ok, err := hasTable(t, "local_secondary_state"); err != nil {
		return err
	} else if ok {
		if _, err := t.exec("DELETE FROM local_secondary_state WHERE zone = ?", zk); err != nil {
			return err
		}
	}
	return nil
}

const (
	// maxIXFRDiffsPerZone bounds how many recent IXFR diff rows are kept per zone so rapid
	// edits cannot grow local_ixfr_diff unboundedly between daily Purge runs.
	maxIXFRDiffsPerZone = 64
	// maxIXFRDiffBytesPerZone bounds the aggregate encoded diff payload bytes kept per zone.
	maxIXFRDiffBytesPerZone = 16 << 20
)

func recordIXFRDiff(t *txn, zone dns.Name, before, after *dns.Zone, changed []Key, fromSerial, toSerial uint32, createdMS int64) error {
	if before == nil || after == nil || fromSerial == toSerial || len(changed) == 0 {
		return nil
	}
	ok, err := hasTable(t, "local_ixfr_diff")
	if err != nil || !ok {
		return err
	}
	var removed, added []dns.RRset
	seen := make(map[SetID]struct{}, len(changed)+1)
	checkKey := func(name dns.Name, typ dns.Type) {
		id := SetID{Name: name.Lower(), Type: typ}
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		oldSet, hadOld := before.FindSet(name, typ)
		newSet, hasNew := after.FindSet(name, typ)
		switch {
		case hadOld && !hasNew:
			removed = append(removed, oldSet)
		case !hadOld && hasNew:
			added = append(added, newSet)
		case hadOld && hasNew && !rrsetEqual(oldSet, newSet):
			removed = append(removed, oldSet)
			added = append(added, newSet)
		}
	}
	checkKey(zone, dns.TypeSOA)
	checkKey(zone, dns.TypeZONEMD)
	for _, k := range changed {
		if k.Kind != KindRRset {
			continue
		}
		checkKey(k.Name, k.Type)
	}
	if len(removed) == 0 && len(added) == 0 {
		return nil
	}
	return insertIXFRDiff(t, zone, after, removed, added, fromSerial, toSerial, createdMS)
}

func recordWholeIXFRDiff(t *txn, zone dns.Name, before, after *dns.Zone, fromSerial, toSerial uint32, createdMS int64) error {
	if before == nil || after == nil || fromSerial == toSerial {
		return nil
	}
	ok, err := hasTable(t, "local_ixfr_diff")
	if err != nil || !ok {
		return err
	}
	beforeSets := make(map[SetID]dns.RRset, before.NumSets())
	for i := range before.NumNames() {
		n := before.NameAt(i)
		for j := range n.NumSets() {
			s := n.Set(j)
			beforeSets[SetID{Name: s.Name.Lower(), Type: s.Type}] = s
		}
	}
	var removed, added []dns.RRset
	for i := range after.NumNames() {
		n := after.NameAt(i)
		for j := range n.NumSets() {
			newSet := n.Set(j)
			id := SetID{Name: newSet.Name.Lower(), Type: newSet.Type}
			if oldSet, hadOld := beforeSets[id]; hadOld {
				delete(beforeSets, id)
				if !rrsetEqual(oldSet, newSet) {
					removed = append(removed, oldSet)
					added = append(added, newSet)
				}
			} else {
				added = append(added, newSet)
			}
		}
	}
	if len(beforeSets) > 0 {
		remIDs := make([]SetID, 0, len(beforeSets))
		for id := range beforeSets {
			remIDs = append(remIDs, id)
		}
		slices.SortFunc(remIDs, func(a, b SetID) int { return a.compare(b) })
		for _, id := range remIDs {
			removed = append(removed, beforeSets[id])
		}
	}
	if len(removed) == 0 && len(added) == 0 {
		return deleteLocalIXFRDiffs(t, zone)
	}
	return insertIXFRDiff(t, zone, after, removed, added, fromSerial, toSerial, createdMS)
}

func insertIXFRDiff(t *txn, zone dns.Name, after *dns.Zone, removed, added []dns.RRset, fromSerial, toSerial uint32, createdMS int64) error {
	var refreshSec, retrySec uint32
	if soaSet, hasSOA := after.FindSet(zone, dns.TypeSOA); hasSOA {
		for r := range soaSet.Records() {
			if soa, err := dns.ReadSOA(r.Data); err == nil {
				refreshSec, retrySec = soa.Refresh, soa.Retry
			}
		}
	}
	remBytes, err := encodeDiffRRsets(removed)
	if err != nil {
		return err
	}
	addBytes, err := encodeDiffRRsets(added)
	if err != nil {
		return err
	}
	if int64(len(remBytes)+len(addBytes)) > maxIXFRDiffBytesPerZone {
		return deleteLocalIXFRDiffs(t, zone)
	}
	if _, err := t.exec(`
		INSERT INTO local_ixfr_diff (zone, from_serial, to_serial, created_ms, refresh_sec, retry_sec, removed, added)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, nameKey(zone), int64(fromSerial), int64(toSerial), createdMS, int64(refreshSec), int64(retrySec), remBytes, addBytes); err != nil {
		return err
	}
	return pruneIXFRDiffs(t, zone, maxIXFRDiffsPerZone, maxIXFRDiffBytesPerZone)
}

func pruneIXFRDiffs(t *txn, zone dns.Name, maxRows int, maxBytes int64) error {
	zk := nameKey(zone)
	var kept int
	var totalBytes int64
	var cutoffID int64
	if err := t.each(`
		SELECT id, length(removed) + length(added)
		FROM local_ixfr_diff WHERE zone = ? ORDER BY id DESC
	`, []any{zk}, func(scan func(...any) error) error {
		var id, sz int64
		if err := scan(&id, &sz); err != nil {
			return err
		}
		kept++
		totalBytes += sz
		if (maxRows > 0 && kept > maxRows) || (maxBytes > 0 && totalBytes > maxBytes) {
			cutoffID = id
			return errStop
		}
		return nil
	}); err != nil && !errors.Is(err, errStop) {
		return err
	}
	if cutoffID > 0 {
		_, err := t.exec("DELETE FROM local_ixfr_diff WHERE zone = ? AND id <= ?", zk, cutoffID)
		return err
	}
	return nil
}

func rrsetEqual(a, b dns.RRset) bool {
	if a.TTL != b.TTL || a.Len() != b.Len() || a.Type != b.Type || !a.Name.Equal(b.Name) {
		return false
	}
	ra, rb := rawOf(&a), rawOf(&b)
	if len(ra.Data) != len(rb.Data) {
		return false
	}
	for i := range ra.Data {
		if !bytes.Equal(ra.Data[i], rb.Data[i]) {
			return false
		}
	}
	return true
}

// IXFRDiffs loads a continuous chain of IXFR diffs starting at fromSerial up to the zone's
// current serial. If fromSerial is not covered continuously, continuous is false (caller falls back to AXFR).
func (s *Store) IXFRDiffs(ctx context.Context, zone dns.Name, fromSerial uint32) (diffs []IXFRDiff, continuous bool, err error) {
	zone = zone.Lower()
	zk := nameKey(zone)
	err = s.view(ctx, func(t *txn) error {
		type diffMeta struct {
			id         int64
			fromSerial uint32
			toSerial   uint32
		}
		var metas []diffMeta
		if err := t.each(`
			SELECT id, from_serial, to_serial
			FROM local_ixfr_diff WHERE zone = ? ORDER BY id ASC
		`, []any{zk}, func(scan func(...any) error) error {
			var m diffMeta
			var fs, ts uint64
			if err := scan(&m.id, &fs, &ts); err != nil {
				return err
			}
			m.fromSerial = uint32(fs & 0xffffffff)
			m.toSerial = uint32(ts & 0xffffffff)
			metas = append(metas, m)
			return nil
		}); err != nil {
			return err
		}
		startIdx := -1
		for i := range metas {
			if metas[i].fromSerial == fromSerial {
				startIdx = i
				break
			}
		}
		if startIdx < 0 {
			return nil
		}
		chainMeta := metas[startIdx:]
		for i := 1; i < len(chainMeta); i++ {
			if chainMeta[i].fromSerial != chainMeta[i-1].toSerial {
				return nil
			}
		}
		curSerial := s.ZoneSerial(zone)
		if len(chainMeta) == 0 || chainMeta[len(chainMeta)-1].toSerial != curSerial {
			return nil
		}
		minID := chainMeta[0].id
		loaded := make([]IXFRDiff, 0, len(chainMeta))
		if err := t.each(`
			SELECT id, from_serial, to_serial, created_ms, refresh_sec, retry_sec, removed, added
			FROM local_ixfr_diff WHERE zone = ? AND id >= ? ORDER BY id ASC
		`, []any{zk, minID}, func(scan func(...any) error) error {
			var d IXFRDiff
			var fs, ts, ref, ret uint64
			var createdMS int64
			var remBytes, addBytes []byte
			if err := scan(&d.ID, &fs, &ts, &createdMS, &ref, &ret, &remBytes, &addBytes); err != nil {
				return err
			}
			rem, err := decodeDiffRRsets(remBytes)
			if err != nil {
				return err
			}
			add, err := decodeDiffRRsets(addBytes)
			if err != nil {
				return err
			}
			d.Zone = zone
			d.FromSerial = uint32(fs & 0xffffffff)
			d.ToSerial = uint32(ts & 0xffffffff)
			d.CreatedAt = time.UnixMilli(createdMS).UTC()
			d.RefreshSec = uint32(ref & 0xffffffff)
			d.RetrySec = uint32(ret & 0xffffffff)
			d.Removed = rem
			d.Added = add
			loaded = append(loaded, d)
			return nil
		}); err != nil {
			return err
		}
		diffs = loaded
		continuous = true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return diffs, continuous, nil
}

// IXFRHistorySummary returns the count and oldest/newest serials in local IXFR history for a zone.
func (s *Store) IXFRHistorySummary(ctx context.Context, zone dns.Name) (count int, oldestSerial, newestSerial uint32, err error) {
	err = s.view(ctx, func(t *txn) error {
		return t.each(`
			SELECT from_serial, to_serial FROM local_ixfr_diff WHERE zone = ? ORDER BY id ASC
		`, []any{nameKey(zone.Lower())}, func(scan func(...any) error) error {
			var fs, ts uint64
			if err := scan(&fs, &ts); err != nil {
				return err
			}
			if count == 0 {
				oldestSerial = uint32(fs & 0xffffffff)
			}
			newestSerial = uint32(ts & 0xffffffff)
			count++
			return nil
		})
	})
	return count, oldestSerial, newestSerial, err
}

// ZoneSerial returns the current strictly monotonic SOA serial of zone (or local transferred serial for Secondary).
func (s *Store) ZoneSerial(zone dns.Name) uint32 {
	c := s.copies.Load().zones[ZoneKey(zone)]
	if c == nil {
		return 0
	}
	return c.serial
}

// loadLocalSecondaryState loads only the operational metadata row for a Secondary zone (O(1)),
// without touching local_secondary_rrset.
func loadLocalSecondaryState(t *txn, zone dns.Name) (SecondaryState, bool, error) {
	ok, err := hasTable(t, "local_secondary_state")
	if err != nil || !ok {
		return SecondaryState{}, false, err
	}
	var st SecondaryState
	var serial uint64
	var lastRef, lastAtt, nextRef, expAt int64
	found, err := t.get(`
		SELECT serial, state, last_refresh_ms, last_attempt_ms, next_refresh_ms, expire_at_ms, last_error, zonemd_status, owner_catalog, catalog_uid
		FROM local_secondary_state WHERE zone = ?
	`, []any{nameKey(zone)}, &serial, &st.State, &lastRef, &lastAtt, &nextRef, &expAt, &st.LastError, &st.ZoneMDStatus, &st.OwnerCatalog, &st.CatalogUID)
	if err != nil || !found {
		return SecondaryState{}, false, err
	}
	st.Zone = zone.Lower()
	st.Serial = uint32(serial & 0xffffffff)
	if lastRef > 0 {
		st.LastRefresh = time.UnixMilli(lastRef).UTC()
	}
	if lastAtt > 0 {
		st.LastAttempt = time.UnixMilli(lastAtt).UTC()
	}
	if nextRef > 0 {
		st.NextRefresh = time.UnixMilli(nextRef).UTC()
	}
	if expAt > 0 {
		st.ExpireAt = time.UnixMilli(expAt).UTC()
	}
	return st, true, nil
}

// loadLocalSecondaryRRsets loads all transferred RRsets of a Secondary zone inside a txn.
func loadLocalSecondaryRRsets(t *txn, zone dns.Name) ([]dns.RRset, error) {
	ok, err := hasTable(t, "local_secondary_rrset")
	if err != nil || !ok {
		return nil, err
	}
	var sets []dns.RRset
	err = t.each(`
		SELECT owner, rrtype, ttl, rdata FROM local_secondary_rrset WHERE zone = ?
	`, []any{nameKey(zone)}, func(scan func(...any) error) error {
		var ownerKey []byte
		var rrtype, ttl uint64
		var rdataJSON []byte
		if err := scan(&ownerKey, &rrtype, &ttl, &rdataJSON); err != nil {
			return err
		}
		owner, err := dns.ParseName(string(ownerKey))
		if err != nil {
			return err
		}
		var rdata [][]byte
		if err := json.Unmarshal(rdataJSON, &rdata); err != nil {
			return err
		}
		rrs, err := dns.NewRRset(owner, dns.Type(rrtype&0xffff), uint32(ttl&0x7fffffff), rdata)
		if err != nil {
			return err
		}
		sets = append(sets, rrs)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return sets, nil
}

// loadLocalSecondary loads local operational state and RRsets for a Secondary zone inside a txn.
func loadLocalSecondary(t *txn, zone dns.Name) (SecondaryState, []dns.RRset, bool, error) {
	st, found, err := loadLocalSecondaryState(t, zone)
	if err != nil || !found {
		return SecondaryState{}, nil, false, err
	}
	sets, err := loadLocalSecondaryRRsets(t, zone)
	if err != nil {
		return SecondaryState{}, nil, false, err
	}
	return st, sets, true, nil
}

func saveLocalSecondaryStateTx(t *txn, st SecondaryState) error {
	ms := func(tm time.Time) int64 {
		if tm.IsZero() {
			return 0
		}
		return tm.UTC().UnixMilli()
	}
	stateStr := st.State
	if stateStr == "" {
		stateStr = "pending"
	}
	_, err := t.exec(`
		INSERT INTO local_secondary_state
			(zone, serial, state, last_refresh_ms, last_attempt_ms, next_refresh_ms, expire_at_ms, last_error, zonemd_status, owner_catalog, catalog_uid)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(zone) DO UPDATE SET
			serial = excluded.serial,
			state = excluded.state,
			last_refresh_ms = excluded.last_refresh_ms,
			last_attempt_ms = excluded.last_attempt_ms,
			next_refresh_ms = excluded.next_refresh_ms,
			expire_at_ms = excluded.expire_at_ms,
			last_error = excluded.last_error,
			zonemd_status = excluded.zonemd_status,
			owner_catalog = excluded.owner_catalog,
			catalog_uid = excluded.catalog_uid
	`, nameKey(st.Zone), int64(st.Serial), stateStr, ms(st.LastRefresh), ms(st.LastAttempt), ms(st.NextRefresh), ms(st.ExpireAt),
		st.LastError, st.ZoneMDStatus, st.OwnerCatalog, st.CatalogUID)
	return err
}

// SaveSecondaryZone atomically stores transferred RRsets and operational state for a local
// Secondary zone (outside HLC replication) and swaps the served in-memory snapshot.
func (s *Store) SaveSecondaryZone(ctx context.Context, st SecondaryState, sets []dns.RRset) error {
	st.Zone = st.Zone.Lower()
	var built *dns.Zone
	if len(sets) > 0 {
		built = dnssec.BuildPresigned(st.Zone, sets)
	}
	return s.SaveSecondaryZoneBuilt(ctx, st, sets, built)
}

func validateSecondaryTarget(cur *zoneCopies, st SecondaryState) error {
	if cur == nil {
		return ErrStaleSecondary
	}
	zc, ok := cur.zones[ZoneKey(st.Zone)]
	if !ok || !zc.head.kind.IsSecondary() {
		return ErrStaleSecondary
	}
	if st.ExpectedKind != "" && NormalizeZoneKind(zc.head.kind) != NormalizeZoneKind(st.ExpectedKind) {
		return ErrStaleSecondary
	}
	if st.OwnerCatalog != "" || st.CatalogUID != "" {
		if zc.head.ownerCatalog != st.OwnerCatalog || zc.head.catalogUID != st.CatalogUID {
			return ErrStaleSecondary
		}
	} else if st.ExpectedKind != "" && (zc.head.ownerCatalog != "" || zc.head.catalogUID != "") {
		return ErrStaleSecondary
	}
	return nil
}

// SaveSecondaryZoneBuilt atomically stores transferred RRsets and operational state for a local
// Secondary zone (outside HLC replication) and swaps the served in-memory snapshot using a
// pre-built *dns.Zone (built from sets via dnssec.BuildPresigned) to avoid duplicate zone
// construction. If built is nil and sets is non-empty, it builds the zone from sets.
func (s *Store) SaveSecondaryZoneBuilt(ctx context.Context, st SecondaryState, sets []dns.RRset, built *dns.Zone) error {
	st.Zone = st.Zone.Lower()
	if st.State == "" {
		st.State = "pending"
	}
	zk := nameKey(st.Zone)
	if len(sets) == 0 {
		built = nil
	} else if built == nil || built.Name() != st.Zone {
		built = dnssec.BuildPresigned(st.Zone, sets)
	}
	return s.update(ctx, func(t *txn) error {
		if err := validateSecondaryTarget(s.copies.Load(), st); err != nil {
			return err
		}
		if err := saveLocalSecondaryStateTx(t, st); err != nil {
			return err
		}
		if _, err := t.exec("DELETE FROM local_secondary_rrset WHERE zone = ?", zk); err != nil {
			return err
		}
		for _, rrs := range sets {
			raw := rawOf(&rrs)
			ownerBytes := []byte(rrs.Name.Lower().String())
			if rrs.Type != dns.TypeRRSIG {
				rdataJSON, err := json.Marshal(raw.Data)
				if err != nil {
					return err
				}
				if _, err := t.exec(`
					INSERT INTO local_secondary_rrset (zone, owner, rrtype, covered_type, ttl, rdata)
					VALUES (?, ?, ?, 0, ?, ?)
				`, zk, ownerBytes, int64(rrs.Type), int64(raw.TTL), rdataJSON); err != nil {
					return err
				}
				continue
			}
			// Split RRSIG rows by covered_type (RFC 4034 §3.1) so each covered RRtype
			// preserves its own TTL and 32 KiB RRset budget.
			groups := make(map[uint16][][]byte, 1)
			var order []uint16
			for _, d := range raw.Data {
				var cov uint16
				if len(d) >= 2 {
					cov = binary.BigEndian.Uint16(d[:2])
				}
				if _, ok := groups[cov]; !ok {
					order = append(order, cov)
				}
				groups[cov] = append(groups[cov], d)
			}
			for _, cov := range order {
				rdataJSON, err := json.Marshal(groups[cov])
				if err != nil {
					return err
				}
				if _, err := t.exec(`
					INSERT INTO local_secondary_rrset (zone, owner, rrtype, covered_type, ttl, rdata)
					VALUES (?, ?, ?, ?, ?, ?)
				`, zk, ownerBytes, int64(dns.TypeRRSIG), int64(cov), int64(raw.TTL), rdataJSON); err != nil {
					return err
				}
			}
		}
		t.confirmed = func() { s.swapLocalSecondary(st, built) }
		return nil
	})
}

// SaveSecondaryStateOnly updates local operational state (e.g. last_attempt, last_error, expired)
// without modifying the stored RRsets, updating the served snapshot if the zone became expired.
func (s *Store) SaveSecondaryStateOnly(ctx context.Context, st SecondaryState) error {
	st.Zone = st.Zone.Lower()
	if st.State == "" {
		st.State = "pending"
	}
	return s.update(ctx, func(t *txn) error {
		if err := validateSecondaryTarget(s.copies.Load(), st); err != nil {
			return err
		}
		if err := saveLocalSecondaryStateTx(t, st); err != nil {
			return err
		}
		t.confirmed = func() { s.updateLocalSecondaryStatus(st) }
		return nil
	})
}

// ExpireSecondaryIfDue atomically transitions a Secondary zone's local state from
// "active" to "expired" if its stored ExpireAt is non-zero and <= now and its
// target identity still matches. Preserves the stored serial and timers.
func (s *Store) ExpireSecondaryIfDue(ctx context.Context, target SecondaryState, now time.Time, lastError string) (bool, error) {
	target.Zone = target.Zone.Lower()
	var expired bool
	err := s.update(ctx, func(t *txn) error {
		expired = false
		if err := validateSecondaryTarget(s.copies.Load(), target); err != nil {
			return err
		}
		cur, found, err := loadLocalSecondaryState(t, target.Zone)
		if err != nil {
			return err
		}
		if !found || cur.State != "active" || cur.ExpireAt.IsZero() || now.Before(cur.ExpireAt) {
			return nil
		}
		cur.State = "expired"
		cur.LastError = lastError
		if err := saveLocalSecondaryStateTx(t, cur); err != nil {
			return err
		}
		updated := cur
		t.confirmed = func() { s.updateLocalSecondaryStatus(updated) }
		expired = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return expired, nil
}

// SecondaryState reads the local operational state of a Secondary zone in O(1),
// without reading or decoding local_secondary_rrset.
func (s *Store) SecondaryState(ctx context.Context, zone dns.Name) (SecondaryState, bool, error) {
	var st SecondaryState
	var found bool
	err := s.view(ctx, func(t *txn) error {
		var lerr error
		st, found, lerr = loadLocalSecondaryState(t, zone.Lower())
		return lerr
	})
	return st, found, err
}

// SecondaryRRsets reads all locally stored RRsets of a Secondary zone.
func (s *Store) SecondaryRRsets(ctx context.Context, zone dns.Name) ([]dns.RRset, error) {
	var sets []dns.RRset
	err := s.view(ctx, func(t *txn) error {
		var lerr error
		sets, lerr = loadLocalSecondaryRRsets(t, zone.Lower())
		return lerr
	})
	return sets, err
}

// DeleteLocalSecondary removes local Secondary state and RRsets for zone and clears
// any served secondary copy in memory under the store writer serialization.
func (s *Store) DeleteLocalSecondary(ctx context.Context, zone dns.Name) error {
	z := zone.Lower()
	zk := nameKey(z)
	return s.update(ctx, func(t *txn) error {
		if _, err := t.exec("DELETE FROM local_secondary_rrset WHERE zone = ?", zk); err != nil {
			return err
		}
		if _, err := t.exec("DELETE FROM local_secondary_state WHERE zone = ?", zk); err != nil {
			return err
		}
		t.confirmed = func() { s.clearLocalSecondaryCopy(z) }
		return nil
	})
}

func (s *Store) swapLocalSecondary(st SecondaryState, built *dns.Zone) {
	s.swapCopies(func(zones map[Key]*zoneCopy) bool {
		k := ZoneKey(st.Zone)
		cur, ok := zones[k]
		if !ok || !cur.head.kind.IsSecondary() {
			return false
		}
		cp := *cur
		cp.serial = st.Serial
		cp.secondaryState = st.State
		cp.secondaryExpireAt = st.ExpireAt
		if built != nil {
			cp.zone = built
			cp.served = built
		} else {
			cp.zone, _ = dns.NewZone(st.Zone, nil)
			cp.served = nil
		}
		zones[k] = &cp
		return true
	})
}

func (s *Store) updateLocalSecondaryStatus(st SecondaryState) {
	s.swapCopies(func(zones map[Key]*zoneCopy) bool {
		k := ZoneKey(st.Zone)
		cur, ok := zones[k]
		if !ok || !cur.head.kind.IsSecondary() {
			return false
		}
		cp := *cur
		cp.secondaryState = st.State
		cp.secondaryExpireAt = st.ExpireAt
		if st.Serial != 0 {
			cp.serial = st.Serial
		}
		zones[k] = &cp
		return true
	})
}

func (s *Store) clearLocalSecondaryCopy(zone dns.Name) {
	s.swapCopies(func(zones map[Key]*zoneCopy) bool {
		k := ZoneKey(zone)
		cur, ok := zones[k]
		if !ok || !cur.head.kind.IsSecondary() {
			return false
		}
		cp := *cur
		cp.serial = 0
		cp.secondaryState = "pending"
		cp.secondaryExpireAt = time.Time{}
		cp.zone, _ = dns.NewZone(zone, nil)
		cp.served = nil
		zones[k] = &cp
		return true
	})
}

func (s *Store) swapCopies(mutate func(map[Key]*zoneCopy) bool) {
	cur := s.copies.Load()
	zones := make(map[Key]*zoneCopy, len(cur.zones))
	maps.Copy(zones, cur.zones)
	if !mutate(zones) {
		return
	}
	s.copies.Store(newZoneCopiesWithGroups(zones, cur.groups))
}

// ZoneTransferChange updates a zone's transfer/secondary/catalog configuration.
type ZoneTransferChange struct {
	Zone     Key
	Base     Version
	Kind     ZoneKind // optional; empty keeps existing kind
	Transfer *ZoneTransferConfig
	Author   string
	Source   Source
	Allowed  func(context.Context) error
}

// SetZoneTransferConfig updates the synchronized transfer configuration of a zone.
func (s *Store) SetZoneTransferConfig(ctx context.Context, c ZoneTransferChange) (Result, error) {
	zone := c.Zone.normalized()
	if _, err := zone.check(); err != nil || zone.Kind != KindZone {
		return Result{}, fmt.Errorf("zone transfer config requires a valid zone key: %w", ErrKind)
	}
	if zone.View != "" {
		return Result{}, errors.Join(ErrKind, ErrViewForbiddenType)
	}
	return s.edit(ctx, c.Author, c.Source, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, c.Allowed); err != nil {
			return nil, err
		}
		r, err := ed.load(zone)
		if err != nil {
			return nil, err
		}
		if !r.exists(zone) {
			return nil, fmt.Errorf("%s: %w", zone, ErrNotFound)
		}
		obj := map[string]json.RawMessage{}
		if len(r.value) > 0 {
			if err := json.Unmarshal(r.value, &obj); err != nil {
				return nil, fmt.Errorf("decode zone metadata: %w", ErrCorrupt)
			}
		}
		zd := ParseZoneData(r.value)
		kind := NormalizeZoneKind(zd.Kind)
		if c.Kind != "" {
			kind = NormalizeZoneKind(c.Kind)
		}
		if err := ValidateTransferConfig(kind, c.Transfer); err != nil {
			return nil, err
		}
		if kind == ZoneKindPrimary {
			delete(obj, "kind")
		} else {
			encoded, merr := json.Marshal(kind)
			if merr != nil {
				return nil, merr
			}
			obj["kind"] = encoded
		}
		if c.Transfer == nil {
			delete(obj, "transfer")
		} else {
			encoded, merr := json.Marshal(c.Transfer)
			if merr != nil {
				return nil, merr
			}
			obj["transfer"] = encoded
		}
		data, err := json.Marshal(obj)
		if err != nil {
			return nil, err
		}
		return []EditItem{{
			Key:   zone,
			Base:  c.Base,
			Value: Value{Data: json.RawMessage(data)},
		}}, nil
	})
}

// NewCatalogMemberID generates a cryptographically random RFC 9432 §4.1 unique-id label
// ("m" followed by 16 lowercase hex characters, 64 bits of entropy) for a new catalog member.
func NewCatalogMemberID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return "m" + hex.EncodeToString(b[:])
}

// CatalogMemberID derives a deterministic RFC 9432 v2 unique-id label for a member zone.
func CatalogMemberID(memberZone dns.Name) string {
	h := sha256.Sum256([]byte(memberZone.Lower().String()))
	return "m" + hex.EncodeToString(h[:8])
}

func validateCatalogUniqueID(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("invalid catalog unique-id: %w", ErrInvalidInput)
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("invalid catalog unique-id %q: %w", raw, ErrInvalidInput)
		}
	}
	uid := strings.ToLower(strings.TrimSpace(raw))
	if uid == "" {
		return "", nil
	}
	if len(uid) > maxTransferShortLen || strings.Contains(uid, ".") {
		return "", fmt.Errorf("invalid catalog unique-id %q: %w", uid, ErrInvalidInput)
	}
	for i := range len(uid) {
		c := uid[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return "", fmt.Errorf("invalid catalog unique-id %q: %w", uid, ErrInvalidInput)
		}
	}
	if uid[0] == '-' || uid[len(uid)-1] == '-' {
		return "", fmt.Errorf("invalid catalog unique-id %q: %w", uid, ErrInvalidInput)
	}
	return uid, nil
}

func validateCatalogGroup(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("invalid catalog group: %w", ErrInvalidInput)
	}
	for _, r := range raw {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			return "", fmt.Errorf("invalid catalog group %q: %w", raw, ErrInvalidInput)
		}
	}
	grp := strings.TrimSpace(raw)
	if len(grp) > maxTransferShortLen {
		return "", fmt.Errorf("invalid catalog group %q: %w", grp, ErrInvalidInput)
	}
	return grp, nil
}

// BuildCatalogRRsets builds the RFC 9432 v2 RRsets for a Catalog Producer zone (kind: catalog).
// Produces SOA, NS invalid. (TTL 0), version.<cat> TXT "2", <uid>.zones.<cat> PTR <member>.,
// optional group.<uid>.zones.<cat> TXT "<group>", and optional coo.<cat> PTR <coo>.
func BuildCatalogRRsets(catalog dns.Name, members []CatalogMember, coo string, mname, rname string) ([]dns.RRset, error) {
	catalog = catalog.Lower()
	if mname == "" {
		mname = "invalid."
	}
	if rname == "" {
		rname = "invalid."
	}
	soa, err := dns.ParseRRset(catalog, dns.TypeSOA, 3600, []string{mname + " " + rname + " 1 3600 600 2147483646 0"}, catalog)
	if err != nil {
		return nil, err
	}
	ns, err := dns.ParseRRset(catalog, dns.TypeNS, 0, []string{"invalid."}, catalog)
	if err != nil {
		return nil, err
	}
	verName, err := dns.ParseRelativeName("version", catalog)
	if err != nil {
		return nil, fmt.Errorf("catalog zone name %q too long for version record: %w", catalog.String(), ErrInvalidInput)
	}
	verTXT, err := dns.ParseRRset(verName, dns.TypeTXT, 0, []string{`"2"`}, catalog)
	if err != nil {
		return nil, err
	}
	sets := []dns.RRset{soa, ns, verTXT}

	if coo != "" {
		cooTarget, err := dns.ParseName(coo)
		if err != nil {
			return nil, fmt.Errorf("invalid coo %q: %w", coo, ErrInvalidInput)
		}
		cooName, err := dns.ParseRelativeName("coo", catalog)
		if err != nil {
			return nil, fmt.Errorf("catalog zone name %q too long for coo record: %w", catalog.String(), ErrInvalidInput)
		}
		cooPTR, err := dns.ParseRRset(cooName, dns.TypePTR, 0, []string{cooTarget.Lower().String()}, catalog)
		if err != nil {
			return nil, err
		}
		sets = append(sets, cooPTR)
	}

	seenZones := make(map[string]bool, len(members))
	seenUIDs := make(map[string]bool, len(members))
	for _, m := range members {
		mz, err := dns.ParseName(m.Zone)
		if err != nil || mz.IsRoot() {
			return nil, fmt.Errorf("invalid catalog member zone %q: %w", m.Zone, ErrInvalidInput)
		}
		mzStr := mz.Lower().String()
		if seenZones[mzStr] {
			return nil, fmt.Errorf("duplicate catalog member %q: %w", mzStr, ErrInvalidInput)
		}
		seenZones[mzStr] = true
		uid, err := validateCatalogUniqueID(m.UniqueID)
		if err != nil {
			return nil, err
		}
		if uid == "" {
			uid = CatalogMemberID(mz)
		}
		if seenUIDs[uid] {
			return nil, fmt.Errorf("duplicate catalog unique-id %q: %w", uid, ErrInvalidInput)
		}
		seenUIDs[uid] = true
		grp, err := validateCatalogGroup(m.Group)
		if err != nil {
			return nil, err
		}
		ptrName, err := dns.ParseRelativeName(uid+".zones", catalog)
		if err != nil {
			return nil, fmt.Errorf("invalid catalog unique-id %q: %w", uid, ErrInvalidInput)
		}
		ptrSet, err := dns.ParseRRset(ptrName, dns.TypePTR, 0, []string{mzStr}, catalog)
		if err != nil {
			return nil, err
		}
		sets = append(sets, ptrSet)
		if grp != "" {
			grpName, err := dns.ParseRelativeName("group."+uid+".zones", catalog)
			if err != nil {
				return nil, fmt.Errorf("catalog group record name exceeds maximum DNS name length for unique-id %q: %w", uid, ErrInvalidInput)
			}
			// Encode TXT character-string directly in wire format so quotes or backslashes in grp
			// cannot split character-strings or cause text-parser injection.
			txtWire := make([]byte, 1+len(grp))
			txtWire[0] = byte(len(grp)) //nolint:gosec // G115: len(grp) <= maxTransferShortLen (63)
			copy(txtWire[1:], grp)
			grpSet, err := dns.NewRRset(grpName, dns.TypeTXT, 0, [][]byte{txtWire})
			if err != nil {
				return nil, err
			}
			sets = append(sets, grpSet)
		}
	}
	return sets, nil
}

// CatalogMembersChange replaces the member list (and optional coo) of a Catalog Producer zone.
type CatalogMembersChange struct {
	Zone    Key
	Base    Version
	Members []CatalogMember
	COO     *string // nil preserves existing COO; non-nil replaces it
	Author  string
	Source  Source
	Allowed func(context.Context) error
}

// SetCatalogMembers updates a Catalog Producer zone's member list and atomically reconciles
// its RFC 9432 v2 RRsets (PTR, group TXT, version TXT, optional coo PTR).
func (s *Store) SetCatalogMembers(ctx context.Context, c CatalogMembersChange) (Result, error) {
	zone := c.Zone.normalized()
	if _, err := zone.check(); err != nil || zone.Kind != KindZone || zone.View != "" {
		return Result{}, fmt.Errorf("catalog members require a default zone key: %w", ErrKind)
	}
	return s.edit(ctx, c.Author, c.Source, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, c.Allowed); err != nil {
			return nil, err
		}
		r, err := ed.load(zone)
		if err != nil {
			return nil, err
		}
		if !r.exists(zone) {
			return nil, fmt.Errorf("%s: %w", zone, ErrNotFound)
		}
		obj := map[string]json.RawMessage{}
		if len(r.value) > 0 {
			if err := json.Unmarshal(r.value, &obj); err != nil {
				return nil, fmt.Errorf("decode zone metadata: %w", ErrCorrupt)
			}
		}
		zd := ParseZoneData(r.value)
		if NormalizeZoneKind(zd.Kind) != ZoneKindCatalog {
			return nil, fmt.Errorf("zone %s is not a catalog producer: %w", zone.Zone, ErrInvalidInput)
		}
		coo := zd.CatalogCOO
		if c.COO != nil {
			coo = strings.TrimSpace(*c.COO)
		}
		existingUIDs := make(map[string]string, len(zd.CatalogMembers))
		for _, em := range zd.CatalogMembers {
			z := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(em.Zone)), ".")
			uid := strings.ToLower(strings.TrimSpace(em.UniqueID))
			if z != "" && uid != "" {
				existingUIDs[z] = uid
			}
		}
		usedUIDs := make(map[string]bool, len(c.Members))
		for _, m := range c.Members {
			uid, err := validateCatalogUniqueID(m.UniqueID)
			if err != nil {
				return nil, err
			}
			if uid != "" {
				usedUIDs[uid] = true
			}
		}
		normalized := make([]CatalogMember, len(c.Members))
		for i, m := range c.Members {
			mz, err := dns.ParseName(m.Zone)
			if err != nil || mz.IsRoot() {
				return nil, fmt.Errorf("invalid catalog member zone %q: %w", m.Zone, ErrInvalidInput)
			}
			mzPlain := strings.TrimSuffix(mz.Lower().String(), ".")
			uid, err := validateCatalogUniqueID(m.UniqueID)
			if err != nil {
				return nil, err
			}
			grp, err := validateCatalogGroup(m.Group)
			if err != nil {
				return nil, err
			}
			if uid == "" {
				if prev := existingUIDs[mzPlain]; prev != "" && !usedUIDs[prev] {
					uid = prev
				} else {
					uid = NewCatalogMemberID()
					for usedUIDs[uid] {
						uid = NewCatalogMemberID()
					}
				}
				usedUIDs[uid] = true
			}
			normalized[i] = CatalogMember{
				UniqueID: uid,
				Zone:     mzPlain,
				Group:    grp,
			}
		}
		slices.SortFunc(normalized, func(a, b CatalogMember) int {
			return strings.Compare(a.Zone, b.Zone)
		})
		desiredSets, err := BuildCatalogRRsets(zone.Zone, normalized, coo, "", "")
		if err != nil {
			return nil, err
		}
		desiredMap := make(map[SetID]dns.RRset, len(desiredSets))
		for _, ds := range desiredSets {
			desiredMap[SetID{Name: ds.Name.Lower(), Type: ds.Type}] = ds
		}

		// Load current RRsets in the catalog zone so we can delete removed member PTR/TXT records
		// and preserve existing Base versions and custom apex SOA parameters.
		existing := make(map[SetID]Item)
		if err := s.eachRRset(ed.t, zone.setsQuery(), func(it Item) {
			if it.Active {
				existing[SetID{Name: it.Key.Name.Lower(), Type: it.Key.Type}] = it
			}
		}); err != nil {
			return nil, err
		}

		soaID := SetID{Name: zone.Zone.Lower(), Type: dns.TypeSOA}
		if exSOA, ok := existing[soaID]; ok && exSOA.Value.RRset != nil && exSOA.Value.RRset.Len() == 1 {
			validSOA := false
			for rec := range exSOA.Value.RRset.Records() {
				if _, serr := dns.ReadSOA(rec.Data); serr == nil {
					validSOA = true
				}
			}
			if validSOA {
				desiredMap[soaID] = *exSOA.Value.RRset
			}
		}

		if len(normalized) == 0 {
			delete(obj, "catalog_members")
		} else {
			encoded, merr := json.Marshal(normalized)
			if merr != nil {
				return nil, merr
			}
			obj["catalog_members"] = encoded
		}
		if coo == "" {
			delete(obj, "catalog_coo")
		} else {
			encoded, merr := json.Marshal(coo)
			if merr != nil {
				return nil, merr
			}
			obj["catalog_coo"] = encoded
		}
		data, err := json.Marshal(obj)
		if err != nil {
			return nil, err
		}
		items := []EditItem{{
			Key:   zone,
			Base:  c.Base,
			Value: Value{Data: json.RawMessage(data)},
		}}
		for id, ds := range desiredMap {
			rrCopy := ds
			var base Version
			if ex, ok := existing[id]; ok {
				base = ex.Version
				if ex.Value.RRset != nil && rrsetEqual(*ex.Value.RRset, ds) {
					continue
				}
			}
			items = append(items, EditItem{
				Key:   RRsetKey(zone.Zone, ds.Name, ds.Type),
				Base:  base,
				Value: Value{RRset: &rrCopy},
			})
		}
		for id, ex := range existing {
			if _, keep := desiredMap[id]; !keep {
				items = append(items, EditItem{
					Key:  ex.Key,
					Base: ex.Version,
				})
			}
		}
		return items, nil
	})
}

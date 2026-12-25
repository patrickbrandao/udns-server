package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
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

// ErrZoneReadOnly is returned when attempting direct RRset/DNSSEC mutation on a secondary zone.
var ErrZoneReadOnly = errors.New("secondary zone is read-only")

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

// ValidateTransferConfig validates the syntax and constraints of a zone's transfer config.
func ValidateTransferConfig(kind ZoneKind, cfg *ZoneTransferConfig) error {
	if !ValidZoneKind(kind) {
		return fmt.Errorf("invalid zone kind %q: %w", kind, ErrInvalidInput)
	}
	if cfg == nil {
		return nil
	}
	for _, r := range cfg.AllowTransfer {
		if len(r.CIDRs) == 0 && len(r.TSIGKeyNames) == 0 {
			return fmt.Errorf("allow_transfer rule requires at least one CIDR or TSIG key: %w", ErrInvalidInput)
		}
		for _, c := range r.CIDRs {
			if _, err := netip.ParsePrefix(c); err != nil {
				return fmt.Errorf("invalid allow_transfer CIDR %q: %w", c, ErrInvalidInput)
			}
		}
		for _, tr := range r.Transports {
			switch tr {
			case "tcp", "xot", "xoq":
			default:
				return fmt.Errorf("invalid allow_transfer transport %q: %w", tr, ErrInvalidInput)
			}
		}
	}
	for _, n := range cfg.AlsoNotify {
		if strings.TrimSpace(n.Address) == "" {
			return fmt.Errorf("also_notify requires address: %w", ErrInvalidInput)
		}
		switch n.Transport {
		case "", "udp", "tcp", "dot", "doq":
		default:
			return fmt.Errorf("invalid also_notify transport %q: %w", n.Transport, ErrInvalidInput)
		}
	}
	for _, p := range cfg.Primaries {
		if strings.TrimSpace(p.Address) == "" {
			return fmt.Errorf("primary endpoint requires address: %w", ErrInvalidInput)
		}
		switch p.Transport {
		case "", "tcp", "dot", "doq":
		default:
			return fmt.Errorf("invalid primary transport %q: %w", p.Transport, ErrInvalidInput)
		}
	}
	for _, r := range cfg.AllowNotify {
		for _, c := range r.CIDRs {
			if _, err := netip.ParsePrefix(c); err != nil {
				return fmt.Errorf("invalid allow_notify CIDR %q: %w", c, ErrInvalidInput)
			}
		}
	}
	switch cfg.ZoneMDValidation {
	case "", "disabled", "warn", "enforce":
	default:
		return fmt.Errorf("invalid zonemd_validation %q: %w", cfg.ZoneMDValidation, ErrInvalidInput)
	}
	if err := validateSOABounds("refresh", max(cfg.MinRefresh, cfg.MinimumRefresh), cfg.MaxRefresh); err != nil {
		return err
	}
	if cfg.MinimumRefresh < 0 || cfg.MinRefresh < 0 || cfg.MaxRefresh < 0 ||
		cfg.MinRetry < 0 || cfg.MaxRetry < 0 || cfg.MinExpire < 0 || cfg.MaxExpire < 0 {
		return fmt.Errorf("SOA timer limits must not be negative: %w", ErrInvalidInput)
	}
	if err := validateSOABounds("retry", cfg.MinRetry, cfg.MaxRetry); err != nil {
		return err
	}
	if err := validateSOABounds("expire", cfg.MinExpire, cfg.MaxExpire); err != nil {
		return err
	}
	for g, gp := range cfg.GroupProfiles {
		if gp.MinimumRefresh < 0 || gp.MinRefresh < 0 || gp.MaxRefresh < 0 ||
			gp.MinRetry < 0 || gp.MaxRetry < 0 || gp.MinExpire < 0 || gp.MaxExpire < 0 {
			return fmt.Errorf("group %q SOA timer limits must not be negative: %w", g, ErrInvalidInput)
		}
		if err := validateSOABounds("refresh", max(gp.MinRefresh, gp.MinimumRefresh), gp.MaxRefresh); err != nil {
			return err
		}
		if err := validateSOABounds("retry", gp.MinRetry, gp.MaxRetry); err != nil {
			return err
		}
		if err := validateSOABounds("expire", gp.MinExpire, gp.MaxExpire); err != nil {
			return err
		}
	}
	if cfg.UpdateForwarding != nil {
		for _, c := range cfg.UpdateForwarding.AllowCIDRs {
			if _, err := netip.ParsePrefix(c); err != nil {
				return fmt.Errorf("invalid update_forwarding CIDR %q: %w", c, ErrInvalidInput)
			}
		}
		switch cfg.UpdateForwarding.Transport {
		case "", "tcp", "dot", "doq":
		default:
			return fmt.Errorf("invalid update_forwarding transport %q: %w", cfg.UpdateForwarding.Transport, ErrInvalidInput)
		}
	}
	return nil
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
	for _, k := range changed {
		if k.Kind != KindRRset {
			continue
		}
		checkKey(k.Name, k.Type)
	}
	if len(removed) == 0 && len(added) == 0 {
		return nil
	}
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
	_, err = t.exec(`
		INSERT INTO local_ixfr_diff (zone, from_serial, to_serial, created_ms, refresh_sec, retry_sec, removed, added)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, nameKey(zone), int64(fromSerial), int64(toSerial), createdMS, int64(refreshSec), int64(retrySec), remBytes, addBytes)
	return err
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
	var all []IXFRDiff
	err = s.view(ctx, func(t *txn) error {
		return t.each(`
			SELECT id, from_serial, to_serial, created_ms, refresh_sec, retry_sec, removed, added
			FROM local_ixfr_diff WHERE zone = ? ORDER BY id ASC
		`, []any{nameKey(zone)}, func(scan func(...any) error) error {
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
			all = append(all, d)
			return nil
		})
	})
	if err != nil {
		return nil, false, err
	}
	startIdx := -1
	for i := range all {
		if all[i].FromSerial == fromSerial {
			startIdx = i
			break
		}
	}
	if startIdx < 0 {
		return nil, false, nil
	}
	chain := all[startIdx:]
	for i := 1; i < len(chain); i++ {
		if chain[i].FromSerial != chain[i-1].ToSerial {
			return nil, false, nil
		}
	}
	curSerial := s.ZoneSerial(zone)
	if len(chain) == 0 || chain[len(chain)-1].ToSerial != curSerial {
		return nil, false, nil
	}
	return chain, true, nil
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

// loadLocalSecondary loads local operational state and RRsets for a Secondary zone inside a txn.
func loadLocalSecondary(t *txn, zone dns.Name) (SecondaryState, []dns.RRset, bool, error) {
	ok, err := hasTable(t, "local_secondary_state")
	if err != nil || !ok {
		return SecondaryState{}, nil, false, err
	}
	var st SecondaryState
	var serial uint64
	var lastRef, lastAtt, nextRef, expAt int64
	found, err := t.get(`
		SELECT serial, state, last_refresh_ms, last_attempt_ms, next_refresh_ms, expire_at_ms, last_error, zonemd_status, owner_catalog, catalog_uid
		FROM local_secondary_state WHERE zone = ?
	`, []any{nameKey(zone)}, &serial, &st.State, &lastRef, &lastAtt, &nextRef, &expAt, &st.LastError, &st.ZoneMDStatus, &st.OwnerCatalog, &st.CatalogUID)
	if err != nil || !found {
		return SecondaryState{}, nil, false, err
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
	return st, sets, true, err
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
	zk := nameKey(st.Zone)
	var built *dns.Zone
	if len(sets) > 0 {
		built, _ = dns.NewZone(st.Zone, sets)
	}
	err := s.write(ctx, func(t *txn) error {
		if err := saveLocalSecondaryStateTx(t, st); err != nil {
			return err
		}
		if _, err := t.exec("DELETE FROM local_secondary_rrset WHERE zone = ?", zk); err != nil {
			return err
		}
		for _, rrs := range sets {
			raw := rawOf(&rrs)
			rdataJSON, err := json.Marshal(raw.Data)
			if err != nil {
				return err
			}
			if _, err := t.exec(`
				INSERT INTO local_secondary_rrset (zone, owner, rrtype, ttl, rdata)
				VALUES (?, ?, ?, ?, ?)
			`, zk, []byte(rrs.Name.Lower().String()), int64(rrs.Type), int64(raw.TTL), rdataJSON); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.swapLocalSecondary(st, built)
	return nil
}

// SaveSecondaryStateOnly updates local operational state (e.g. last_attempt, last_error, expired)
// without modifying the stored RRsets, updating the served snapshot if the zone became expired.
func (s *Store) SaveSecondaryStateOnly(ctx context.Context, st SecondaryState) error {
	st.Zone = st.Zone.Lower()
	if err := s.write(ctx, func(t *txn) error {
		return saveLocalSecondaryStateTx(t, st)
	}); err != nil {
		return err
	}
	s.updateLocalSecondaryStatus(st)
	return nil
}

// SecondaryState reads the local operational state of a Secondary zone.
func (s *Store) SecondaryState(ctx context.Context, zone dns.Name) (SecondaryState, bool, error) {
	var st SecondaryState
	var found bool
	err := s.view(ctx, func(t *txn) error {
		var lerr error
		st, _, found, lerr = loadLocalSecondary(t, zone.Lower())
		return lerr
	})
	return st, found, err
}

// SecondaryRRsets reads all locally stored RRsets of a Secondary zone.
func (s *Store) SecondaryRRsets(ctx context.Context, zone dns.Name) ([]dns.RRset, error) {
	var sets []dns.RRset
	err := s.view(ctx, func(t *txn) error {
		var lerr error
		_, sets, _, lerr = loadLocalSecondary(t, zone.Lower())
		return lerr
	})
	return sets, err
}

// DeleteLocalSecondary removes local Secondary state and RRsets for zone.
func (s *Store) DeleteLocalSecondary(ctx context.Context, zone dns.Name) error {
	zk := nameKey(zone.Lower())
	return s.write(ctx, func(t *txn) error {
		if _, err := t.exec("DELETE FROM local_secondary_rrset WHERE zone = ?", zk); err != nil {
			return err
		}
		_, err := t.exec("DELETE FROM local_secondary_state WHERE zone = ?", zk)
		return err
	})
}

func (s *Store) swapLocalSecondary(st SecondaryState, built *dns.Zone) {
	s.swapCopies(func(zones map[Key]*zoneCopy) {
		k := ZoneKey(st.Zone)
		cur, ok := zones[k]
		if !ok {
			return
		}
		cp := *cur
		cp.serial = st.Serial
		cp.secondaryState = st.State
		cp.secondaryExpireAt = st.ExpireAt
		if built != nil {
			cp.zone = built
			cp.served = built
		}
		zones[k] = &cp
	})
}

func (s *Store) updateLocalSecondaryStatus(st SecondaryState) {
	s.swapCopies(func(zones map[Key]*zoneCopy) {
		k := ZoneKey(st.Zone)
		cur, ok := zones[k]
		if !ok {
			return
		}
		cp := *cur
		cp.secondaryState = st.State
		cp.secondaryExpireAt = st.ExpireAt
		if st.Serial != 0 {
			cp.serial = st.Serial
		}
		zones[k] = &cp
	})
}

func (s *Store) swapCopies(mutate func(map[Key]*zoneCopy)) {
	cur := s.copies.Load()
	zones := make(map[Key]*zoneCopy, len(cur.zones))
	maps.Copy(zones, cur.zones)
	mutate(zones)
	s.copies.Store(newZoneCopies(zones))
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
		zd := ParseZoneData(r.value)
		kind := NormalizeZoneKind(zd.Kind)
		if c.Kind != "" {
			kind = NormalizeZoneKind(c.Kind)
		}
		if err := ValidateTransferConfig(kind, c.Transfer); err != nil {
			return nil, err
		}
		zd.Kind = kind
		if zd.Kind == ZoneKindPrimary {
			zd.Kind = "" // omit default "primary" in JSON for compactness
		}
		zd.Transfer = c.Transfer
		return []EditItem{{
			Key:   zone,
			Base:  c.Base,
			Value: Value{Data: EncodeZoneData(zd)},
		}}, nil
	})
}

// CatalogMemberID derives a deterministic RFC 9432 v2 unique-id label for a member zone.
func CatalogMemberID(memberZone dns.Name) string {
	h := sha256.Sum256([]byte(memberZone.Lower().String()))
	return "m" + hex.EncodeToString(h[:8])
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
		return nil, err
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
			return nil, err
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
		uid := strings.ToLower(strings.TrimSpace(m.UniqueID))
		if uid == "" {
			uid = CatalogMemberID(mz)
		}
		if seenUIDs[uid] {
			return nil, fmt.Errorf("duplicate catalog unique-id %q: %w", uid, ErrInvalidInput)
		}
		seenUIDs[uid] = true
		ptrName, err := dns.ParseRelativeName(uid+".zones", catalog)
		if err != nil {
			return nil, fmt.Errorf("invalid catalog unique-id %q: %w", uid, ErrInvalidInput)
		}
		ptrSet, err := dns.ParseRRset(ptrName, dns.TypePTR, 0, []string{mzStr}, catalog)
		if err != nil {
			return nil, err
		}
		sets = append(sets, ptrSet)
		if grp := strings.TrimSpace(m.Group); grp != "" {
			grpName, err := dns.ParseRelativeName("group."+uid+".zones", catalog)
			if err != nil {
				return nil, err
			}
			grpSet, err := dns.ParseRRset(grpName, dns.TypeTXT, 0, []string{`"` + grp + `"`}, catalog)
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
		zd := ParseZoneData(r.value)
		if NormalizeZoneKind(zd.Kind) != ZoneKindCatalog {
			return nil, fmt.Errorf("zone %s is not a catalog producer: %w", zone.Zone, ErrInvalidInput)
		}
		coo := zd.CatalogCOO
		if c.COO != nil {
			coo = strings.TrimSpace(*c.COO)
		}
		normalized := make([]CatalogMember, len(c.Members))
		for i, m := range c.Members {
			mz, err := dns.ParseName(m.Zone)
			if err != nil || mz.IsRoot() {
				return nil, fmt.Errorf("invalid catalog member zone %q: %w", m.Zone, ErrInvalidInput)
			}
			uid := strings.ToLower(strings.TrimSpace(m.UniqueID))
			if uid == "" {
				uid = CatalogMemberID(mz)
			}
			normalized[i] = CatalogMember{
				UniqueID: uid,
				Zone:     strings.TrimSuffix(mz.Lower().String(), "."),
				Group:    strings.TrimSpace(m.Group),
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
		// and preserve existing Base versions for updated sets.
		existing := make(map[SetID]Item)
		if err := s.eachRRset(ed.t, zone.setsQuery(), func(it Item) {
			if it.Active {
				existing[SetID{Name: it.Key.Name.Lower(), Type: it.Key.Type}] = it
			}
		}); err != nil {
			return nil, err
		}

		zd.CatalogMembers = normalized
		zd.CatalogCOO = coo
		items := []EditItem{{
			Key:   zone,
			Base:  c.Base,
			Value: Value{Data: EncodeZoneData(zd)},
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

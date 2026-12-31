package store

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Kind is a kind of item: what has a version of its own (specs/007).
type Kind string

// Kinds of items, with the fields of Key that identify each one.
const (
	KindZone                   Kind = "zone"                // Zone, View
	KindRRset                  Kind = "rrset"               // Zone, View, Name, Type
	KindDNSSECKey              Kind = "dnssec-key"          // Zone, View, ID
	KindDNSSEC                 Kind = "dnssec"              // Zone, View, ID: what is wanted of DNSSEC in the zone; see Store.ChangeDNSSEC
	KindTSIGKey                Kind = "tsig-key"            // Zone, View, Account (who created it), ID
	KindPermission             Kind = "permission"          // Zone, View, Account
	KindScopedPermission       Kind = "scoped-permission"   // Zone, Account (views live inside JSON payload; View == "", specs/022)
	KindAccount                Kind = "account"             // Account
	KindToken                  Kind = "token"               // Account, ID
	KindServer                 Kind = "server"              // ID
	KindRecordGroup            Kind = "record-group"        // ID (group name, specs/021)
	KindGroupRRset             Kind = "group-rrset"         // ID (group name), Name (relative owner), Type (specs/021)
	KindGroupPermission        Kind = "group-permission"    // Account, ID (group name, specs/022)
	KindTenant                 Kind = "tenant"              // ID (tenant slug, specs/022)
	KindTenantMember           Kind = "tenant-member"       // Account, ID (tenant slug, specs/022)
	KindGenerateRule           Kind = "generate-rule"       // Zone, View, ID (specs/023, D-0072)
	KindManagedKey             Kind = "managed-key"         // Zone (optional; empty for global), ID = key_id (specs/025, D-0074)
	KindManagedKeyVersion      Kind = "managed-key-version" // Zone (optional; empty for global), ID = key_id:version, private (specs/025, D-0074)
	KindZoneCertificate        Kind = "zone-cert"           // Zone, ID = cert_id (specs/025, D-0074)
	KindZoneCertificateVersion Kind = "zone-cert-version"   // Zone, ID = cert_id:version (specs/025, D-0074)
	KindZoneCertAccount        Kind = "zone-cert-account"   // ID = profile_name, private (specs/025, D-0074)
)

// kindFields says which fields of Key a kind has, and what else is particular to it.
type kindFields struct {
	zone, optionalZone, account, id, group bool
	// owner: other items belong to it, and deleting it deletes them.
	owner bool
	// content: it changes what the zone answers, and so its serial.
	content bool
	// groupContent: it changes what a record group answers, and so its newest version and linked zones.
	groupContent bool
	// private: it may have a private part. If a later version gave one to another kind, the servers of
	// the version before would refuse its batches.
	private bool
}

var kinds = map[Kind]kindFields{
	KindZone:                   {zone: true, owner: true, content: true},
	KindRRset:                  {zone: true, content: true},
	KindDNSSECKey:              {zone: true, id: true, content: true, private: true},
	KindDNSSEC:                 {zone: true, id: true, content: true},
	KindTSIGKey:                {zone: true, account: true, id: true, private: true},
	KindPermission:             {zone: true, account: true},
	KindScopedPermission:       {zone: true, account: true},
	KindAccount:                {account: true, owner: true, private: true},
	KindToken:                  {account: true, id: true, private: true},
	KindServer:                 {id: true},
	KindRecordGroup:            {id: true, group: true, owner: true, groupContent: true},
	KindGroupRRset:             {id: true, group: true, groupContent: true},
	KindGroupPermission:        {account: true, id: true, group: true},
	KindTenant:                 {id: true},
	KindTenantMember:           {account: true, id: true},
	KindGenerateRule:           {zone: true, id: true, content: true},
	KindManagedKey:             {zone: true, optionalZone: true, id: true},
	KindManagedKeyVersion:      {zone: true, optionalZone: true, id: true, private: true},
	KindZoneCertificate:        {zone: true, id: true},
	KindZoneCertificateVersion: {zone: true, id: true},
	KindZoneCertAccount:        {id: true, private: true},
}

// KindMinProtocolVersion returns the minimum P2P synchronization wire protocol version
// required to receive and apply items of kind k (specs/008, specs/022, specs/023, specs/025, D-0034, D-0070, D-0072, D-0074).
func KindMinProtocolVersion(k Kind) int {
	switch k {
	case KindManagedKey, KindManagedKeyVersion, KindZoneCertificate, KindZoneCertificateVersion, KindZoneCertAccount:
		return 5
	case KindGenerateRule:
		return 4
	case KindScopedPermission, KindGroupPermission, KindTenant, KindTenantMember:
		return 3
	default:
		return 2
	}
}

// BatchMinProtocolVersion returns the minimum P2P synchronization wire protocol version
// required to receive and apply all changes in b (specs/008, specs/022, D-0034, D-0070).
func BatchMinProtocolVersion(b Batch) int {
	minVer := 2
	for _, c := range b.Changes {
		if v := KindMinProtocolVersion(c.Key.Kind); v > minVer {
			minVer = v
		}
	}
	return minVer
}

// Key identifies an item. Only the fields of its kind are set; see the kinds. Two keys of the
// same item are == once their names are in lower case, as in every key that the store returns.
type Key struct {
	Kind    Kind
	Zone    dns.Name
	View    string   // empty for the default view
	Name    dns.Name // full, not relative to the zone
	Type    dns.Type
	Account string
	ID      string
}

// ZoneKey returns the key of a zone in the default view.
func ZoneKey(zone dns.Name) Key { return Key{Kind: KindZone, Zone: zone.Lower()} }

// RRsetKey returns the key of a set of records in the default view.
func RRsetKey(zone, name dns.Name, t dns.Type) Key {
	return Key{Kind: KindRRset, Zone: zone.Lower(), Name: name.Lower(), Type: t}
}

// RecordGroupKey returns the key of a Record Group (specs/021, D-0069).
func RecordGroupKey(name string) Key { return Key{Kind: KindRecordGroup, ID: name} }

// GroupRRsetKey returns the key of an RRset belonging to a Record Group (specs/021, D-0069).
// relOwner is the relative owner produced by dns.ParseGroupOwner (dns.Name{} for "@").
func GroupRRsetKey(group string, relOwner dns.Name, t dns.Type) Key {
	return Key{Kind: KindGroupRRset, ID: group, Name: relOwner.Lower(), Type: t}
}

// ValidTenantSlug reports whether s is a valid Tenant slug identifier matching
// ^[a-z0-9][a-z0-9_-]{0,62}$ (specs/022 §2, D-0070).
func ValidTenantSlug(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	c0 := s[0]
	if (c0 < 'a' || c0 > 'z') && (c0 < '0' || c0 > '9') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ScopedPermissionKey returns the key of a granular zone/view permission (specs/022, D-0070).
// Views are stored inside the JSON payload; Key.View is always empty.
func ScopedPermissionKey(zone dns.Name, account string) Key {
	return Key{Kind: KindScopedPermission, Zone: zone.Lower(), Account: account}
}

// GroupPermissionKey returns the key of a per-Record-Group permission (specs/022, D-0070).
func GroupPermissionKey(account, group string) Key {
	return Key{Kind: KindGroupPermission, Account: account, ID: group}
}

// TenantKey returns the key of a Tenant definition (specs/022, D-0070).
func TenantKey(slug string) Key {
	return Key{Kind: KindTenant, ID: slug}
}

// TenantMemberKey returns the key of a Tenant membership for account (specs/022, D-0070).
func TenantMemberKey(account, tenant string) Key {
	return Key{Kind: KindTenantMember, Account: account, ID: tenant}
}

// GenerateRuleKey returns the key of a dynamic $GENERATE rule (specs/023, D-0072).
// view is empty for the default view.
func GenerateRuleKey(zone dns.Name, view, id string) Key {
	return Key{Kind: KindGenerateRule, Zone: zone.Lower(), View: view, ID: id}
}

// ValidManagedKeyID reports whether s matches ^[a-z0-9][a-z0-9_-]{0,62}$ (specs/025 §2).
func ValidManagedKeyID(s string) bool {
	return ValidTenantSlug(s)
}

// ValidZoneCertProfileName reports whether s matches ^[a-z0-9][a-z0-9_-]{0,62}$ (specs/025 §5).
func ValidZoneCertProfileName(s string) bool {
	return ValidTenantSlug(s)
}

// ValidZoneCertID reports whether s matches ^[a-z0-9][a-z0-9_.-]{0,127}$ (specs/025 §3).
func ValidZoneCertID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	c0 := s[0]
	if (c0 < 'a' || c0 > 'z') && (c0 < '0' || c0 > '9') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// FormatVersionedID returns "<base>:<version>" for versioned key/certificate item IDs.
func FormatVersionedID(base string, version uint64) string {
	return fmt.Sprintf("%s:%d", base, version)
}

// ParseVersionedID parses "<base>:<version>" where validBase(base) is true and version is a
// canonical positive decimal integer (>= 1, without leading zeros).
func ParseVersionedID(id string, validBase func(string) bool) (base string, version uint64, ok bool) {
	colon := strings.IndexByte(id, ':')
	if colon <= 0 || colon == len(id)-1 {
		return "", 0, false
	}
	base = id[:colon]
	verStr := id[colon+1:]
	if validBase == nil || !validBase(base) {
		return "", 0, false
	}
	if len(verStr) == 0 || len(verStr) > 20 || verStr[0] < '1' || verStr[0] > '9' {
		return "", 0, false
	}
	var v uint64
	for i := 0; i < len(verStr); i++ {
		c := verStr[i]
		if c < '0' || c > '9' {
			return "", 0, false
		}
		d := uint64(c - '0')
		if v > (math.MaxUint64-d)/10 {
			return "", 0, false
		}
		v = v*10 + d
	}
	return base, v, true
}

// ManagedKeyKey returns the key of an identified private key (specs/025 §2, D-0074).
// Pass dns.Name{} for global/tenant-scoped keys not owned by a specific zone.
func ManagedKeyKey(zone dns.Name, keyID string) Key {
	return Key{Kind: KindManagedKey, Zone: zone.Lower(), ID: keyID}
}

// ManagedKeyVersionKey returns the key of one numbered version of an identified private key
// (specs/025 §2, D-0074). Pass dns.Name{} for global keys.
func ManagedKeyVersionKey(zone dns.Name, keyID string, version uint64) Key {
	return Key{Kind: KindManagedKeyVersion, Zone: zone.Lower(), ID: FormatVersionedID(keyID, version)}
}

// ZoneCertificateKey returns the key of a zone or per-record certificate (specs/025 §3, D-0074).
func ZoneCertificateKey(zone dns.Name, certID string) Key {
	return Key{Kind: KindZoneCertificate, Zone: zone.Lower(), ID: certID}
}

// ZoneCertificateVersionKey returns the key of one numbered certificate version (specs/025 §6, D-0074).
func ZoneCertificateVersionKey(zone dns.Name, certID string, version uint64) Key {
	return Key{Kind: KindZoneCertificateVersion, Zone: zone.Lower(), ID: FormatVersionedID(certID, version)}
}

// ZoneCertAccountKey returns the key of a shared ACME account for profile (specs/025 §5, D-0074).
func ZoneCertAccountKey(profile string) Key {
	return Key{Kind: KindZoneCertAccount, ID: profile}
}

// hasZoneOwner reports whether k belongs to a specific zone owner (false for global optional-zone items).
func (k Key) hasZoneOwner() bool {
	f := kinds[k.Kind]
	return f.zone && (!f.optionalZone || !k.Zone.IsRoot())
}

// String describes the item, for messages.
func (k Key) String() string {
	parts := []string{string(k.Kind)}
	f := kinds[k.Kind]
	if k.Kind == KindRRset {
		parts = append(parts, k.Name.String(), k.Type.String(), "of zone")
	}
	if k.Kind == KindGroupRRset {
		parts = append(parts, dns.FormatGroupOwner(k.Name), k.Type.String(), "of group")
	}
	if f.zone {
		if f.optionalZone && k.Zone.IsRoot() {
			parts = append(parts, "global")
		} else {
			parts = append(parts, k.Zone.String())
		}
	}
	if k.View != "" {
		parts = append(parts, "view", k.View)
	}
	if f.account {
		parts = append(parts, k.Account)
	}
	if f.id {
		parts = append(parts, k.ID)
	}
	return strings.Join(parts, " ")
}

// zoneKey returns the key of the zone that the item belongs to, or is; accountKey the one of
// the account; groupKey the one of the record group.
func (k Key) zoneKey() Key { return Key{Kind: KindZone, Zone: k.Zone, View: k.View} }

func (k Key) accountKey() Key { return Key{Kind: KindAccount, Account: k.Account} }

func (k Key) groupKey() Key { return Key{Kind: KindRecordGroup, ID: k.ID} }

// owners returns the keys of the items that this one belongs to.
func (k Key) owners() []Key {
	f := kinds[k.Kind]
	if f.owner {
		return nil
	}
	var out []Key
	if k.hasZoneOwner() {
		out = append(out, k.zoneKey())
	}
	if f.account {
		out = append(out, k.accountKey())
	}
	if f.group {
		out = append(out, k.groupKey())
	}
	return out
}

func (k Key) normalized() Key {
	k.Zone, k.Name = k.Zone.Lower(), k.Name.Lower()
	return k
}

// itemArgs are the columns of the key in the table item, rrsetArgs in the table rrset,
// groupRRsetArgs in the table group_rrset, and changeArgs in the table change.
func (k Key) itemArgs() []any {
	return []any{string(k.Kind), nameKey(k.Zone), k.View, k.Account, k.ID}
}

func (k Key) rrsetArgs() []any {
	return []any{nameKey(k.Zone), k.View, nameKey(k.Name), int64(k.Type)}
}

func (k Key) groupRRsetArgs() []any {
	return []any{k.ID, nameKey(k.Name), int64(k.Type)}
}

func (k Key) changeArgs() []any {
	return append(k.rrsetArgs(), string(k.Kind), k.Account, k.ID)
}

var (
	idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// check returns which field of the key is wrong, and why. It looks at nothing but the key.
func (k Key) check() (field string, err error) {
	f, known := kinds[k.Kind]
	hasNameType := k.Kind == KindRRset || k.Kind == KindGroupRRset
	switch {
	case !known:
		return "kind", ErrKind
	case !f.zone && !k.Zone.IsRoot(), !hasNameType && (!k.Name.IsRoot() || k.Type != 0),
		!f.account && k.Account != "", !f.id && k.ID != "", !f.zone && k.View != "":
		return "", ErrKeyFields
	case k.Kind == KindScopedPermission && k.View != "":
		return "view", ErrKeyFields
	case (k.Kind == KindManagedKey || k.Kind == KindManagedKeyVersion ||
		k.Kind == KindZoneCertificate || k.Kind == KindZoneCertificateVersion) && k.View != "":
		return "view", ErrKeyFields
	case (k.Kind == KindZoneCertificate || k.Kind == KindZoneCertificateVersion) && k.Zone.IsRoot():
		return "zone", ErrKeyFields
	case k.View != "" && !ValidViewName(k.View):
		return "view", ErrText
	case f.account && !plainText(k.Account):
		return "account", ErrText
	case f.group && !dns.ValidRecordGroupName(k.ID):
		return "id", dns.ErrGroupName
	case (k.Kind == KindTenant || k.Kind == KindTenantMember) && !ValidTenantSlug(k.ID):
		return "id", ErrText
	case k.Kind == KindManagedKey && !ValidManagedKeyID(k.ID):
		return "id", ErrText
	case k.Kind == KindManagedKeyVersion:
		if _, _, ok := ParseVersionedID(k.ID, ValidManagedKeyID); !ok {
			return "id", ErrText
		}
		return "", nil
	case k.Kind == KindZoneCertificate && !ValidZoneCertID(k.ID):
		return "id", ErrText
	case k.Kind == KindZoneCertificateVersion:
		if _, _, ok := ParseVersionedID(k.ID, ValidZoneCertID); !ok {
			return "id", ErrText
		}
		return "", nil
	case k.Kind == KindZoneCertAccount && !ValidZoneCertProfileName(k.ID):
		return "id", ErrText
	case f.id && !f.group && k.Kind != KindTenant && k.Kind != KindTenantMember &&
		k.Kind != KindManagedKey && k.Kind != KindManagedKeyVersion &&
		k.Kind != KindZoneCertificate && k.Kind != KindZoneCertificateVersion &&
		k.Kind != KindZoneCertAccount && !idPattern.MatchString(k.ID):
		return "id", ErrText
	case k.Kind == KindRRset:
		if !k.Name.IsSubdomainOf(k.Zone) {
			return "name", dns.ErrOutOfZone
		}
		if k.Type == 0 { // reserved; in Query, it means any type
			return "type", dns.ErrRRsetType
		}
		return "", nil
	case k.Kind == KindGroupRRset:
		if k.Type == 0 {
			return "type", dns.ErrRRsetType
		}
		return "", nil
	}
	return "", nil
}

// plainText accepts what may be shown in one line: the name of an account, or an author.
func plainText(s string) bool {
	return s != "" && len(s) <= 255 && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

// Value is the content of an item: a set of records, or a JSON object for the other kinds. The
// zero value means that the item does not exist.
type Value struct {
	// RRset is the set of records, or nil if this version of the program does not accept it: then
	// Rejected says why. The serial of a SOA record is zero, except in an Item: the server sets it.
	RRset *dns.RRset
	// Raw is the same set as the server that made it wrote it, in every value that the store
	// returns. Store.Apply uses it, when there, and not RRset: what came from another server goes
	// on as it came.
	Raw *RawRRset
	// Rejected is the reason why a set made by another server, of another version of the program
	// (D-0034), is kept but not used here. It is found again each time the value is read, so a
	// later version that accepts the set uses it.
	Rejected error
	// Meta is optional synchronized metadata for a KindRRset (disabled, comment, expires_at,
	// auto_hints, weights; D-0008, D-0057). Nil when the RRset has no metadata.
	Meta *RRsetMeta

	Data json.RawMessage
}

// RawRRset is the TTL of a set, the data of its records (which may not be valid), and optional
// raw JSON metadata (preserving unknown fields from newer versions per D-0034).
type RawRRset struct {
	TTL  uint32
	Data [][]byte
	Meta json.RawMessage
}

// IsZero reports whether the item does not exist.
func (v Value) IsZero() bool {
	return v.RRset == nil && v.Raw == nil && v.Data == nil && (v.Meta == nil || v.Meta.IsZero())
}

// acceptRRset checks a set against the rules of this version of the program that concern the
// set alone, whatever else the zone has. Other versions may have others. The rules of the zone as
// a whole are in dns.NewZone.
func acceptRRset(k Key, raw RawRRset) (dns.RRset, error) {
	switch k.Type {
	case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY, dns.TypeNSEC3, dns.TypeNSEC3PARAM:
		return dns.RRset{}, ErrTypeOfServer
	}
	if k.View != "" && k.Type == dns.TypeSOA {
		return dns.RRset{}, ErrViewForbiddenType
	}
	if err := dns.CheckPlace(k.Zone, k.Name, k.Type); err != nil {
		return dns.RRset{}, err
	}
	return dns.NewRRset(k.Name, k.Type, raw.TTL, raw.Data)
}

// encode returns the value of the item k as it is in the database: JSON, or the TTL and then
// each record, after its length. It is nil if the item does not exist. It refuses only what has
// no such form, or is not of the item.
func (v Value) encode(k Key) ([]byte, error) {
	raw := v.Raw
	switch {
	case v.IsZero():
		return nil, nil
	case k.Kind != KindRRset:
		if v.RRset != nil || raw != nil || (v.Meta != nil && !v.Meta.IsZero()) {
			return nil, ErrValueKind
		}
		if !utf8.Valid(v.Data) || !json.Valid(v.Data) || bytes.TrimLeft(v.Data, " \t\r\n")[0] != '{' {
			return nil, ErrData
		}
		return v.Data, nil
	case v.Data != nil:
		return nil, ErrValueKind
	case raw == nil:
		if v.RRset == nil {
			return nil, ErrValueKind
		}
		if !v.RRset.Name.Equal(k.Name) || v.RRset.Type != k.Type {
			return nil, ErrValueKey
		}
		raw = rawOf(v.RRset)
	}
	out := binary.BigEndian.AppendUint32(nil, raw.TTL)
	for _, d := range raw.Data {
		if len(d) > math.MaxUint16 {
			return nil, ErrRecordSize
		}
		out = binary.BigEndian.AppendUint16(out, uint16(len(d))) //nolint:gosec // G115: checked above
		out = append(out, d...)
	}
	return out, nil
}

// encodeMeta returns the compact JSON string of RRset metadata for the database, or empty string.
func (v Value) encodeMeta(k Key) (string, error) {
	if v.IsZero() {
		return "", nil
	}
	if k.Kind != KindRRset {
		if v.Meta != nil && !v.Meta.IsZero() {
			return "", ErrValueKind
		}
		return "", nil
	}
	if v.Raw != nil && len(v.Raw.Meta) > 0 {
		return compactMetaJSON(v.Raw.Meta)
	}
	if v.Meta != nil && !v.Meta.IsZero() {
		return string(EncodeRRsetMeta(*v.Meta)), nil
	}
	return "", nil
}

func rawOf(set *dns.RRset) *RawRRset {
	raw := &RawRRset{TTL: set.TTL}
	for r := range set.Records() {
		raw.Data = append(raw.Data, r.Data)
	}
	return raw
}

// decodeWithMeta reads what encode and encodeMeta wrote for the item k.
func (s *Store) decodeWithMeta(k Key, b []byte, meta string) (Value, error) {
	if b == nil {
		return Value{}, nil
	}
	if k.Kind != KindRRset {
		return Value{Data: b}, nil
	}
	raw, ok := splitRRset(b)
	if !ok {
		return Value{}, fmt.Errorf("%w: %s is not valid", ErrCorrupt, k)
	}
	if meta != "" {
		raw.Meta = json.RawMessage(meta)
	}
	return s.read(k, raw), nil
}

// read returns the value of a set, used or not by this version of the program.
func (s *Store) read(k Key, raw RawRRset) Value {
	var metaPtr *RRsetMeta
	if len(raw.Meta) > 0 {
		if m := ParseRRsetMeta(raw.Meta); !m.IsZero() {
			metaPtr = &m
		}
	}
	set, err := s.accept(k, raw)
	if err != nil {
		return Value{Raw: &raw, Rejected: err, Meta: metaPtr}
	}
	return Value{RRset: &set, Raw: &raw, Meta: metaPtr}
}

// edited checks a new value given by a user of this server, with all the rules, and returns it
// as it is kept: the serial of the SOA zero, the JSON without spaces.
func (s *Store) edited(k Key, v Value) (Value, error) {
	var metaRaw json.RawMessage
	if k.Kind == KindRRset {
		switch {
		case v.Meta != nil:
			if v.Meta.Disabled && isApexProtected(k.Zone, k.Name, k.Type) {
				return Value{}, ErrDisableApex
			}
			if v.Raw != nil && len(v.Raw.Meta) > 0 {
				compacted, err := compactMetaJSON(v.Raw.Meta)
				if err != nil {
					return Value{}, err
				}
				merged, err := mergeRRsetMetaJSON(compacted, *v.Meta)
				if err != nil {
					return Value{}, err
				}
				metaRaw = merged
			} else {
				metaRaw = EncodeRRsetMeta(*v.Meta)
			}
		case v.Raw != nil && len(v.Raw.Meta) > 0:
			compacted, err := compactMetaJSON(v.Raw.Meta)
			if err != nil {
				return Value{}, err
			}
			metaRaw = json.RawMessage(compacted)
		}
		if len(metaRaw) > 0 {
			m := ParseRRsetMeta(metaRaw)
			if m.Disabled && isApexProtected(k.Zone, k.Name, k.Type) {
				return Value{}, ErrDisableApex
			}
		}
	}
	if v.RRset != nil {
		v.Raw = nil // the user may have changed RRset only
	}
	b, err := v.encode(k)
	if err != nil || b == nil {
		return Value{}, err
	}
	if k.Kind != KindRRset {
		switch {
		case k.Kind == KindZone && k.View != "":
			vd, err := ParseViewData(b)
			if err != nil {
				return Value{}, err
			}
			enc, err := mergeViewDataJSON(b, vd)
			if err != nil {
				return Value{}, err
			}
			return Value{Data: enc}, nil
		case k.Kind == KindZone && k.View == "":
			zd := ParseZoneData(b)
			if zd.TenantID != "" && !ValidTenantSlug(zd.TenantID) {
				return Value{}, fmt.Errorf("invalid tenant_id %q: %w", zd.TenantID, ErrInvalidInput)
			}
			if len(zd.RecordGroups) > 0 {
				if err := validateRecordGroupList(zd.RecordGroups); err != nil {
					return Value{}, err
				}
				if kind := NormalizeZoneKind(zd.Kind); kind != ZoneKindPrimary {
					return Value{}, fmt.Errorf("%s (%s): %w", k, kind, ErrZoneReadOnly)
				}
				if zd.AliasOf != "" {
					return Value{}, ErrAliasReadOnly
				}
			}
		case k.Kind == KindRecordGroup:
			trimmed := bytes.TrimLeft(b, " \t\r\n")
			if len(trimmed) == 0 || trimmed[0] != '{' || !utf8.Valid(b) {
				return Value{}, ErrData
			}
			var gd RecordGroupData
			if err := json.Unmarshal(b, &gd); err != nil {
				return Value{}, ErrData
			}
			if err := ValidateRecordGroupData(gd); err != nil {
				return Value{}, err
			}
		case k.Kind == KindGroupRRset:
			gd, err := ParseGroupRRsetData(b)
			if err != nil {
				return Value{}, err
			}
			// AllowApexNS is enforced against the owning Record Group in editor.run
			// (where the group's resulting metadata in the same transaction is known).
			if err := validateGroupRRsetData(k.Name, k.Type, gd, true); err != nil {
				return Value{}, err
			}
		case k.Kind == KindGenerateRule:
			gr, err := ParseGenerateRule(b)
			if err != nil {
				return Value{}, err
			}
			norm, _, err := normalizeAndCompileGenerateRule(k.Zone, k.View, k.ID, gr)
			if err != nil {
				return Value{}, err
			}
			enc, err := mergeGenerateRuleJSON(b, norm)
			if err != nil {
				return Value{}, err
			}
			return Value{Data: enc}, nil
		}
		var out bytes.Buffer
		err := json.Compact(&out, b)
		return Value{Data: out.Bytes()}, err
	}
	raw, _ := splitRRset(b)
	raw.Meta = metaRaw
	if v = s.read(k, raw); v.Rejected != nil {
		return Value{}, v.Rejected
	}
	if k.Type == dns.TypeSOA {
		v = s.withSerial(k, v, 0)
	}
	canonRaw := rawOf(v.RRset) // in the order of the set
	canonRaw.Meta = metaRaw
	v.Raw = canonRaw
	return v, nil
}

// withSerial returns the value of a SOA record with another serial.
func (s *Store) withSerial(k Key, v Value, serial uint32) Value {
	if v.RRset == nil {
		return v
	}
	raw := rawOf(v.RRset)
	if v.Raw != nil && len(v.Raw.Meta) > 0 {
		raw.Meta = bytes.Clone(v.Raw.Meta)
	}
	for i, d := range raw.Data {
		if soa, err := dns.ReadSOA(d); err == nil {
			soa.Serial = serial
			raw.Data[i] = soa.AppendData(nil)
		}
	}
	out := s.read(k, *raw)
	if out.Meta == nil && v.Meta != nil && !v.Meta.IsZero() {
		cp := cloneRRsetMeta(*v.Meta)
		out.Meta = &cp
	}
	return out
}

func splitRRset(b []byte) (raw RawRRset, ok bool) {
	if len(b) < 4 {
		return RawRRset{}, false
	}
	raw.TTL, b = binary.BigEndian.Uint32(b), b[4:]
	for len(b) >= 2 {
		size := 2 + int(binary.BigEndian.Uint16(b))
		if size > len(b) {
			return RawRRset{}, false
		}
		raw.Data = append(raw.Data, b[2:size])
		b = b[size:]
	}
	return raw, len(b) == 0
}

// Private is the part of an item that must never be in the history, in an answer or in a log:
// the key of TSIG or DNSSEC, the hash of a password or of a token, an e-mail address. However it is
// printed or encoded, also inside another value, what comes out is hiddenPrivate. Only Reveal gives
// the content.
type Private []byte

const hiddenPrivate = "[private]"

// Reveal returns the content, for who uses it and for the messages to the other servers, which go
// in an encrypted channel (specs/008). It must go nowhere else.
func (p Private) Reveal() []byte { return p }

// Format writes the same for every private part, whatever the verb.
func (Private) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(hiddenPrivate)) }

// LogValue does the same in log/slog.
func (Private) LogValue() slog.Value { return slog.StringValue(hiddenPrivate) }

// MarshalText does the same in JSON and in the other encodings that take a text.
func (Private) MarshalText() ([]byte, error) { return []byte(hiddenPrivate), nil }

// UnmarshalText always fails: otherwise what MarshalText wrote would be read as a private part.
func (*Private) UnmarshalText([]byte) error {
	return errors.New("a private part is not read from a text; see Private.Reveal")
}

// privateRef ties the encrypted private part to its item.
func (k Key) privateRef() secretRef {
	return secretRef{kind: string(k.Kind), id: []string{string(nameKey(k.Zone)), k.View, k.Account, k.ID}}
}

// nameKey returns a name as it is in the database: its labels in lower case, from the last to
// the first, each ended by a zero byte, so that the order of the bytes is the canonical order of
// names. Inside a label, the bytes 0 and 1 are written as 1 1 and 1 2. The root is empty, not nil.
func nameKey(n dns.Name) []byte {
	wire := n.Lower().AppendWire(nil)
	out := make([]byte, 0, len(wire))
	var starts []int
	for i := 0; wire[i] != 0; i += 1 + int(wire[i]) {
		starts = append(starts, i)
	}
	for i := len(starts) - 1; i >= 0; i-- {
		label := wire[starts[i]+1:]
		for _, c := range label[:wire[starts[i]]] {
			if c <= 1 {
				out = append(out, 1)
				c++
			}
			out = append(out, c)
		}
		out = append(out, 0)
	}
	return out
}

// nameOf reads what nameKey writes.
func nameOf(key []byte) (dns.Name, error) {
	var buf [2 * dns.MaxNameLen]byte // filled from the end
	start := len(buf) - 1            // the zero of the root
	var label []byte
	for i := 0; i < len(key); i++ {
		switch c := key[i]; {
		case c == 1 && i+1 < len(key):
			i++
			label = append(label, key[i]-1)
		case c != 0:
			label = append(label, c)
		default:
			if start -= len(label) + 1; start < 0 || len(label) == 0 {
				return dns.Name{}, errNameKey
			}
			buf[start] = byte(min(len(label), 255))
			copy(buf[start+1:], label)
			label = label[:0]
		}
	}
	// The data of a PTR record is a name alone: this reads it, with its checks.
	name, ok := dns.DataTarget(dns.TypePTR, buf[start:])
	if !ok || len(label) > 0 {
		return dns.Name{}, errNameKey
	}
	return name, nil
}

var errNameKey = fmt.Errorf("%w: a name is not valid", ErrCorrupt)

// nameColumn scans a column with a name into a dns.Name.
type nameColumn struct{ name *dns.Name }

func (c nameColumn) Scan(src any) (err error) {
	b, _ := src.([]byte)
	*c.name, err = nameOf(b)
	return err
}

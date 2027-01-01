package store

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Default identifiers for zone primary certificates and managed keys (specs/025 §2, §3).
const (
	DefaultZoneCertID   = "default"
	DefaultManagedKeyID = "default"
)

// ManagedKeyVersionStatus describes the lifecycle state of a numbered ManagedKey version (specs/025 §2, §6).
type ManagedKeyVersionStatus string

const (
	ManagedKeyStatusStaged      ManagedKeyVersionStatus = "staged"
	ManagedKeyStatusActive      ManagedKeyVersionStatus = "active"
	ManagedKeyStatusRetired     ManagedKeyVersionStatus = "retired"
	ManagedKeyStatusCompromised ManagedKeyVersionStatus = "compromised"
)

// Valid reports whether s is a recognized ManagedKeyVersionStatus.
func (s ManagedKeyVersionStatus) Valid() bool {
	switch s {
	case ManagedKeyStatusStaged, ManagedKeyStatusActive, ManagedKeyStatusRetired, ManagedKeyStatusCompromised:
		return true
	}
	return false
}

// ZoneCertScope distinguishes the zone-wide certificate from per-record certificates (specs/025 §3).
type ZoneCertScope string

const (
	ZoneCertScopeZone   ZoneCertScope = "zone"
	ZoneCertScopeRecord ZoneCertScope = "record"
)

// Valid reports whether s is a recognized ZoneCertScope.
func (s ZoneCertScope) Valid() bool {
	return s == ZoneCertScopeZone || s == ZoneCertScopeRecord
}

// ZoneCertMode distinguishes ACME-managed certificates from manually uploaded ones (specs/025 §3).
type ZoneCertMode string

const (
	ZoneCertModeACME   ZoneCertMode = "acme"
	ZoneCertModeManual ZoneCertMode = "manual"
)

// Valid reports whether m is a recognized ZoneCertMode.
func (m ZoneCertMode) Valid() bool {
	return m == ZoneCertModeACME || m == ZoneCertModeManual
}

// ZoneCertStatus describes the operational state of a zone or per-record certificate (specs/025 §6).
type ZoneCertStatus string

const (
	ZoneCertStatusDisabled            ZoneCertStatus = "disabled"
	ZoneCertStatusWaitingDelegation   ZoneCertStatus = "waiting_delegation"
	ZoneCertStatusIssuing             ZoneCertStatus = "issuing"
	ZoneCertStatusActive              ZoneCertStatus = "active"
	ZoneCertStatusRenewing            ZoneCertStatus = "renewing"
	ZoneCertStatusError               ZoneCertStatus = "error"
	ZoneCertStatusCAABlocked          ZoneCertStatus = "caa_blocked"
	ZoneCertStatusPausedRecordDeleted ZoneCertStatus = "paused_record_deleted"
)

// Valid reports whether s is a recognized ZoneCertStatus.
func (s ZoneCertStatus) Valid() bool {
	switch s {
	case ZoneCertStatusDisabled, ZoneCertStatusWaitingDelegation, ZoneCertStatusIssuing,
		ZoneCertStatusActive, ZoneCertStatusRenewing, ZoneCertStatusError,
		ZoneCertStatusCAABlocked, ZoneCertStatusPausedRecordDeleted:
		return true
	}
	return false
}

// ManagedKeyData is the public synchronized JSON payload of a KindManagedKey item (specs/025 §2, §6).
type ManagedKeyData struct {
	Algorithm          string     `json:"algorithm,omitempty"`
	KeyBits            int        `json:"key_bits,omitempty"`
	Usage              string     `json:"usage,omitempty"`
	Description        string     `json:"description,omitempty"`
	CurrentVersion     uint64     `json:"current_version,omitempty"`
	NextVersion        uint64     `json:"next_version,omitempty"`
	RotateOnRenew      bool       `json:"rotate_on_renew,omitempty"`
	Bindings           []string   `json:"bindings,omitempty"`
	OwnerRecord        string     `json:"owner_record,omitempty"`
	CreatedAt          *time.Time `json:"created_at,omitempty"`
	UpdatedAt          *time.Time `json:"updated_at,omitempty"`
	LastRotatedAt      *time.Time `json:"last_rotated_at,omitempty"`
	LastRotationReason string     `json:"last_rotation_reason,omitempty"`
}

// ManagedKeyVersionData is the public synchronized JSON payload of a KindManagedKeyVersion item (specs/025 §2, §6).
type ManagedKeyVersionData struct {
	KeyID            string                  `json:"key_id,omitempty"`
	Version          uint64                  `json:"version,omitempty"`
	Algorithm        string                  `json:"algorithm,omitempty"`
	KeyBits          int                     `json:"key_bits,omitempty"`
	Status           ManagedKeyVersionStatus `json:"status,omitempty"`
	PublicKeyPEM     string                  `json:"public_key_pem,omitempty"`
	PublicKeySHA256  string                  `json:"public_key_sha256,omitempty"`
	PrivateKeySHA256 string                  `json:"private_key_sha256,omitempty"`
	Imported         bool                    `json:"imported,omitempty"`
	RotationReason   string                  `json:"rotation_reason,omitempty"`
	CreatedAt        *time.Time              `json:"created_at,omitempty"`
	ActivatedAt      *time.Time              `json:"activated_at,omitempty"`
	ReplacedAt       *time.Time              `json:"replaced_at,omitempty"`
	CompromisedAt    *time.Time              `json:"compromised_at,omitempty"`
}

// ManagedKeyVersionPrivate is the encrypted secret payload stored in Private of KindManagedKeyVersion (specs/025 §6, D-0035).
// Callers must invoke Clear() as soon as the private key material is no longer needed (D-0064).
type ManagedKeyVersionPrivate struct {
	PKCS8DER  []byte `json:"pkcs8_der,omitempty"`
	PKCS8PEM  []byte `json:"pkcs8_pem,omitempty"`
	PQCFormat string `json:"pqc_format,omitempty"`
}

// Clear zeroes all in-memory private key byte buffers (D-0064).
func (p *ManagedKeyVersionPrivate) Clear() {
	if p == nil {
		return
	}
	clear(p.PKCS8DER)
	clear(p.PKCS8PEM)
	p.PKCS8DER = nil
	p.PKCS8PEM = nil
}

// ZoneCertHashes stores the six SHA-256 digests of the five certificate artifacts plus bundle_sha256 (specs/025 §6).
type ZoneCertHashes struct {
	PrivateKeySHA256   string `json:"private_key_sha256,omitempty"`
	PublicKeySHA256    string `json:"public_key_sha256,omitempty"`
	CertificateSHA256  string `json:"certificate_sha256,omitempty"`
	IntermediateSHA256 string `json:"intermediate_sha256,omitempty"`
	FullchainSHA256    string `json:"fullchain_sha256,omitempty"`
	BundleSHA256       string `json:"bundle_sha256,omitempty"`
}

// IsZero reports whether h contains no digests.
func (h ZoneCertHashes) IsZero() bool {
	return h.PrivateKeySHA256 == "" && h.PublicKeySHA256 == "" && h.CertificateSHA256 == "" &&
		h.IntermediateSHA256 == "" && h.FullchainSHA256 == "" && h.BundleSHA256 == ""
}

// ZoneCertARIWindow stores the ACME Renewal Information (RFC 9773) suggested window for a certificate (specs/025 §4, §6).
type ZoneCertARIWindow struct {
	Start          time.Time  `json:"start"`
	End            time.Time  `json:"end"`
	ExplanationURL string     `json:"explanation_url,omitempty"`
	SelectedAt     *time.Time `json:"selected_at,omitempty"`
	CertID         string     `json:"cert_id,omitempty"`
	FetchedAt      *time.Time `json:"fetched_at,omitempty"`
	RetryAfter     *time.Time `json:"retry_after,omitempty"`
}

// ZoneCertificateData is the public synchronized JSON payload of a KindZoneCertificate item (specs/025 §3, §6).
type ZoneCertificateData struct {
	CertID                string             `json:"cert_id,omitempty"`
	Scope                 ZoneCertScope      `json:"scope,omitempty"`
	RecordName            string             `json:"record_name,omitempty"`
	Mode                  ZoneCertMode       `json:"mode,omitempty"`
	Enabled               bool               `json:"enabled,omitempty"`
	DNS01Enabled          bool               `json:"dns01_enabled,omitempty"`
	Profile               string             `json:"profile,omitempty"`
	ACMEProfile           string             `json:"acme_profile,omitempty"`
	IncludeApex           *bool              `json:"include_apex,omitempty"`
	IncludeWildcard       *bool              `json:"include_wildcard,omitempty"`
	ExtraSANs             []string           `json:"extra_sans,omitempty"`
	KeyZone               string             `json:"key_zone,omitempty"`
	KeyIsGlobal           bool               `json:"key_is_global,omitempty"`
	KeyID                 string             `json:"key_id,omitempty"`
	KeyVersion            uint64             `json:"key_version,omitempty"`
	KeyAlgorithm          string             `json:"key_algorithm,omitempty"`
	RotateOnRenew         *bool              `json:"rotate_on_renew,omitempty"`
	Status                ZoneCertStatus     `json:"status,omitempty"`
	CurrentVersion        uint64             `json:"current_version,omitempty"`
	NextVersion           uint64             `json:"next_version,omitempty"`
	SANs                  []string           `json:"sans,omitempty"`
	Issuer                string             `json:"issuer,omitempty"`
	Serial                string             `json:"serial,omitempty"`
	NotBefore             *time.Time         `json:"not_before,omitempty"`
	NotAfter              *time.Time         `json:"not_after,omitempty"`
	Hashes                *ZoneCertHashes    `json:"hashes,omitempty"`
	ETag                  string             `json:"etag,omitempty"`
	LastError             string             `json:"last_error,omitempty"`
	LastErrorCode         string             `json:"last_error_code,omitempty"`
	FailureCount          int                `json:"failure_count,omitempty"`
	LastAttemptAt         *time.Time         `json:"last_attempt_at,omitempty"`
	NextAttemptAt         *time.Time         `json:"next_attempt_at,omitempty"`
	ARIWindow             *ZoneCertARIWindow `json:"ari_window,omitempty"`
	NextARICheckAt        *time.Time         `json:"next_ari_check_at,omitempty"`
	PendingOrderURL       string             `json:"pending_order_url,omitempty"`
	PendingOrderPhase     string             `json:"pending_order_phase,omitempty"`
	PendingOrderExpiresAt *time.Time         `json:"pending_order_expires_at,omitempty"`
	PendingKeyVersion     uint64             `json:"pending_key_version,omitempty"`
	CreatedAt             *time.Time         `json:"created_at,omitempty"`
	UpdatedAt             *time.Time         `json:"updated_at,omitempty"`
}

// EffectiveIncludeApex returns IncludeApex when set, defaulting to true for zone-scoped certificates.
func (d ZoneCertificateData) EffectiveIncludeApex() bool {
	if d.IncludeApex != nil {
		return *d.IncludeApex
	}
	return d.Scope == "" || d.Scope == ZoneCertScopeZone
}

// EffectiveIncludeWildcard returns IncludeWildcard when set, defaulting to true for zone-scoped certificates.
func (d ZoneCertificateData) EffectiveIncludeWildcard() bool {
	if d.IncludeWildcard != nil {
		return *d.IncludeWildcard
	}
	return d.Scope == "" || d.Scope == ZoneCertScopeZone
}

// EffectiveRotateOnRenew returns RotateOnRenew when set, defaulting to false (specs/025 §2).
func (d ZoneCertificateData) EffectiveRotateOnRenew() bool {
	if d.RotateOnRenew != nil {
		return *d.RotateOnRenew
	}
	return false
}

// ZoneCertificateVersionData is the public synchronized JSON payload of a KindZoneCertificateVersion item (specs/025 §6).
type ZoneCertificateVersionData struct {
	CertID           string         `json:"cert_id,omitempty"`
	Version          uint64         `json:"version,omitempty"`
	Mode             ZoneCertMode   `json:"mode,omitempty"`
	Profile          string         `json:"profile,omitempty"`
	ACMEProfile      string         `json:"acme_profile,omitempty"`
	KeyZone          string         `json:"key_zone,omitempty"`
	KeyIsGlobal      bool           `json:"key_is_global,omitempty"`
	KeyID            string         `json:"key_id,omitempty"`
	KeyVersion       uint64         `json:"key_version,omitempty"`
	KeyAlgorithm     string         `json:"key_algorithm,omitempty"`
	SANs             []string       `json:"sans,omitempty"`
	Issuer           string         `json:"issuer,omitempty"`
	Subject          string         `json:"subject,omitempty"`
	Serial           string         `json:"serial,omitempty"`
	NotBefore        *time.Time     `json:"not_before,omitempty"`
	NotAfter         *time.Time     `json:"not_after,omitempty"`
	CertPEM          string         `json:"cert_pem,omitempty"`
	ChainPEM         string         `json:"chain_pem,omitempty"`
	FullchainPEM     string         `json:"fullchain_pem,omitempty"`
	PublicKeyPEM     string         `json:"public_key_pem,omitempty"`
	Hashes           ZoneCertHashes `json:"hashes,omitempty"`
	ETag             string         `json:"etag,omitempty"`
	OrderURL         string         `json:"order_url,omitempty"`
	CertURL          string         `json:"cert_url,omitempty"`
	ARICertID        string         `json:"ari_cert_id,omitempty"`
	IssuedAt         *time.Time     `json:"issued_at,omitempty"`
	ReplacedAt       *time.Time     `json:"replaced_at,omitempty"`
	RevokedAt        *time.Time     `json:"revoked_at,omitempty"`
	RevocationReason string         `json:"revocation_reason,omitempty"`
}

// ZoneCertAccountData is the public synchronized JSON payload of a KindZoneCertAccount item (specs/025 §5, §6).
type ZoneCertAccountData struct {
	Profile     string     `json:"profile,omitempty"`
	Directory   string     `json:"directory,omitempty"`
	AccountURL  string     `json:"account_url,omitempty"`
	Email       string     `json:"email,omitempty"`
	Algorithm   string     `json:"algorithm,omitempty"`
	Thumbprint  string     `json:"thumbprint,omitempty"`
	EABKeyID    string     `json:"eab_key_id,omitempty"`
	KeyVersion  uint64     `json:"key_version,omitempty"`
	CreatedAt   *time.Time `json:"created_at,omitempty"`
	UpdatedAt   *time.Time `json:"updated_at,omitempty"`
	KeyRolledAt *time.Time `json:"key_rolled_at,omitempty"`
}

// ZoneCertAccountPrivate is the encrypted secret payload stored in Private of KindZoneCertAccount (specs/025 §5, D-0035).
// Callers must invoke Clear() as soon as the private key material is no longer needed (D-0064).
type ZoneCertAccountPrivate struct {
	PKCS8DER []byte `json:"pkcs8_der,omitempty"`
	PKCS8PEM []byte `json:"pkcs8_pem,omitempty"`
}

// Clear zeroes all in-memory private key byte buffers (D-0064).
func (p *ZoneCertAccountPrivate) Clear() {
	if p == nil {
		return
	}
	clear(p.PKCS8DER)
	clear(p.PKCS8PEM)
	p.PKCS8DER = nil
	p.PKCS8PEM = nil
}

// ManagedKeyRecord is a decoded KindManagedKey item read on demand from SQLite.
type ManagedKeyRecord struct {
	Key     Key
	Version Version
	Zone    dns.Name
	KeyID   string
	Data    ManagedKeyData
}

// ManagedKeyVersionRecord is a decoded KindManagedKeyVersion item read on demand from SQLite
// without decrypting its private part.
type ManagedKeyVersionRecord struct {
	Key            Key
	Version        Version
	Zone           dns.Name
	KeyID          string
	KeyVersion     uint64
	PrivateMissing bool
	Data           ManagedKeyVersionData
}

// ZoneCertificateRecord is a decoded KindZoneCertificate item read on demand from SQLite.
type ZoneCertificateRecord struct {
	Key     Key
	Version Version
	Zone    dns.Name
	CertID  string
	Data    ZoneCertificateData
}

// ZoneCertificateVersionRecord is a decoded KindZoneCertificateVersion item read on demand from SQLite.
type ZoneCertificateVersionRecord struct {
	Key         Key
	Version     Version
	Zone        dns.Name
	CertID      string
	CertVersion uint64
	Data        ZoneCertificateVersionData
}

// ZoneCertAccountRecord is a decoded KindZoneCertAccount item read on demand from SQLite
// without decrypting its private part.
type ZoneCertAccountRecord struct {
	Key            Key
	Version        Version
	Profile        string
	PrivateMissing bool
	Data           ZoneCertAccountData
}

func encodeCompactJSON(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

func normalizeUTC(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// ValidateManagedKeyData checks structural fields of ManagedKeyData.
func ValidateManagedKeyData(d ManagedKeyData) error {
	if d.KeyBits < 0 {
		return fmt.Errorf("managed key key_bits must not be negative: %w", ErrInvalidInput)
	}
	return nil
}

// ParseManagedKeyData decodes KindManagedKey JSON (ignoring unknown fields per D-0034).
func ParseManagedKeyData(raw []byte) (ManagedKeyData, error) {
	if len(raw) == 0 {
		return ManagedKeyData{}, nil
	}
	var d ManagedKeyData
	if err := json.Unmarshal(raw, &d); err != nil {
		return ManagedKeyData{}, fmt.Errorf("decode managed-key: %w", ErrData)
	}
	d.CreatedAt = normalizeUTC(d.CreatedAt)
	d.UpdatedAt = normalizeUTC(d.UpdatedAt)
	d.LastRotatedAt = normalizeUTC(d.LastRotatedAt)
	return d, nil
}

// EncodeManagedKeyData validates and encodes ManagedKeyData as compact JSON.
func EncodeManagedKeyData(d ManagedKeyData) (json.RawMessage, error) {
	if err := ValidateManagedKeyData(d); err != nil {
		return nil, err
	}
	d.CreatedAt = normalizeUTC(d.CreatedAt)
	d.UpdatedAt = normalizeUTC(d.UpdatedAt)
	d.LastRotatedAt = normalizeUTC(d.LastRotatedAt)
	return encodeCompactJSON(d)
}

// ValidateManagedKeyVersionData checks structural fields of ManagedKeyVersionData.
func ValidateManagedKeyVersionData(d ManagedKeyVersionData) error {
	if d.KeyID != "" && !ValidManagedKeyID(d.KeyID) {
		return fmt.Errorf("invalid managed key id %q: %w", d.KeyID, ErrInvalidInput)
	}
	if d.KeyBits < 0 {
		return fmt.Errorf("managed key version key_bits must not be negative: %w", ErrInvalidInput)
	}
	if d.Status != "" && !d.Status.Valid() {
		return fmt.Errorf("invalid managed key version status %q: %w", d.Status, ErrInvalidInput)
	}
	return nil
}

// ParseManagedKeyVersionData decodes KindManagedKeyVersion JSON (ignoring unknown fields per D-0034).
func ParseManagedKeyVersionData(raw []byte) (ManagedKeyVersionData, error) {
	if len(raw) == 0 {
		return ManagedKeyVersionData{}, nil
	}
	var d ManagedKeyVersionData
	if err := json.Unmarshal(raw, &d); err != nil {
		return ManagedKeyVersionData{}, fmt.Errorf("decode managed-key-version: %w", ErrData)
	}
	d.CreatedAt = normalizeUTC(d.CreatedAt)
	d.ActivatedAt = normalizeUTC(d.ActivatedAt)
	d.ReplacedAt = normalizeUTC(d.ReplacedAt)
	d.CompromisedAt = normalizeUTC(d.CompromisedAt)
	return d, nil
}

// EncodeManagedKeyVersionData validates and encodes ManagedKeyVersionData as compact JSON.
func EncodeManagedKeyVersionData(d ManagedKeyVersionData) (json.RawMessage, error) {
	if err := ValidateManagedKeyVersionData(d); err != nil {
		return nil, err
	}
	d.CreatedAt = normalizeUTC(d.CreatedAt)
	d.ActivatedAt = normalizeUTC(d.ActivatedAt)
	d.ReplacedAt = normalizeUTC(d.ReplacedAt)
	d.CompromisedAt = normalizeUTC(d.CompromisedAt)
	return encodeCompactJSON(d)
}

func marshalPrivateJSON(v any) (Private, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		clear(raw)
		return nil, err
	}
	return Private(raw), nil
}

// MarshalManagedKeyVersionPrivate serializes a ManagedKeyVersionPrivate into Private bytes.
// Callers should clear the returned Private slice once committed.
func MarshalManagedKeyVersionPrivate(p ManagedKeyVersionPrivate) (Private, error) {
	if len(p.PKCS8DER) == 0 && len(p.PKCS8PEM) == 0 {
		return nil, fmt.Errorf("managed key private payload is empty: %w", ErrInvalidInput)
	}
	return marshalPrivateJSON(p)
}

// UnmarshalManagedKeyVersionPrivate decodes a ManagedKeyVersionPrivate from Private bytes.
// Callers must invoke Clear() on the returned struct when done (D-0064).
func UnmarshalManagedKeyVersionPrivate(priv Private) (ManagedKeyVersionPrivate, error) {
	raw := priv.Reveal()
	if len(raw) == 0 {
		return ManagedKeyVersionPrivate{}, fmt.Errorf("managed key private payload is empty: %w", ErrData)
	}
	var p ManagedKeyVersionPrivate
	if err := json.Unmarshal(raw, &p); err != nil {
		return ManagedKeyVersionPrivate{}, fmt.Errorf("decode managed-key-version private: %w", ErrData)
	}
	return p, nil
}

// ValidateZoneCertificateData checks structural fields of ZoneCertificateData.
func ValidateZoneCertificateData(d ZoneCertificateData) error {
	if d.CertID != "" && !ValidZoneCertID(d.CertID) {
		return fmt.Errorf("invalid cert_id %q: %w", d.CertID, ErrInvalidInput)
	}
	if d.Scope != "" && !d.Scope.Valid() {
		return fmt.Errorf("invalid certificate scope %q: %w", d.Scope, ErrInvalidInput)
	}
	if d.Mode != "" && !d.Mode.Valid() {
		return fmt.Errorf("invalid certificate mode %q: %w", d.Mode, ErrInvalidInput)
	}
	if d.Status != "" && !d.Status.Valid() {
		return fmt.Errorf("invalid certificate status %q: %w", d.Status, ErrInvalidInput)
	}
	if d.KeyID != "" && !ValidManagedKeyID(d.KeyID) {
		return fmt.Errorf("invalid key_id %q: %w", d.KeyID, ErrInvalidInput)
	}
	if d.Profile != "" && !ValidZoneCertProfileName(d.Profile) {
		return fmt.Errorf("invalid profile %q: %w", d.Profile, ErrInvalidInput)
	}
	if d.FailureCount < 0 {
		return fmt.Errorf("failure_count must not be negative: %w", ErrInvalidInput)
	}
	return nil
}

// ParseZoneCertificateData decodes KindZoneCertificate JSON (ignoring unknown fields per D-0034).
func ParseZoneCertificateData(raw []byte) (ZoneCertificateData, error) {
	if len(raw) == 0 {
		return ZoneCertificateData{}, nil
	}
	var d ZoneCertificateData
	if err := json.Unmarshal(raw, &d); err != nil {
		return ZoneCertificateData{}, fmt.Errorf("decode zone-cert: %w", ErrData)
	}
	d.NotBefore = normalizeUTC(d.NotBefore)
	d.NotAfter = normalizeUTC(d.NotAfter)
	d.LastAttemptAt = normalizeUTC(d.LastAttemptAt)
	d.NextAttemptAt = normalizeUTC(d.NextAttemptAt)
	d.NextARICheckAt = normalizeUTC(d.NextARICheckAt)
	d.PendingOrderExpiresAt = normalizeUTC(d.PendingOrderExpiresAt)
	d.CreatedAt = normalizeUTC(d.CreatedAt)
	d.UpdatedAt = normalizeUTC(d.UpdatedAt)
	if d.ARIWindow != nil {
		d.ARIWindow.Start = d.ARIWindow.Start.UTC()
		d.ARIWindow.End = d.ARIWindow.End.UTC()
		d.ARIWindow.SelectedAt = normalizeUTC(d.ARIWindow.SelectedAt)
		d.ARIWindow.FetchedAt = normalizeUTC(d.ARIWindow.FetchedAt)
		d.ARIWindow.RetryAfter = normalizeUTC(d.ARIWindow.RetryAfter)
	}
	return d, nil
}

// EncodeZoneCertificateData validates and encodes ZoneCertificateData as compact JSON.
func EncodeZoneCertificateData(d ZoneCertificateData) (json.RawMessage, error) {
	if err := ValidateZoneCertificateData(d); err != nil {
		return nil, err
	}
	d.NotBefore = normalizeUTC(d.NotBefore)
	d.NotAfter = normalizeUTC(d.NotAfter)
	d.LastAttemptAt = normalizeUTC(d.LastAttemptAt)
	d.NextAttemptAt = normalizeUTC(d.NextAttemptAt)
	d.NextARICheckAt = normalizeUTC(d.NextARICheckAt)
	d.PendingOrderExpiresAt = normalizeUTC(d.PendingOrderExpiresAt)
	d.CreatedAt = normalizeUTC(d.CreatedAt)
	d.UpdatedAt = normalizeUTC(d.UpdatedAt)
	if d.ARIWindow != nil {
		cp := *d.ARIWindow
		cp.Start = cp.Start.UTC()
		cp.End = cp.End.UTC()
		cp.SelectedAt = normalizeUTC(cp.SelectedAt)
		cp.FetchedAt = normalizeUTC(cp.FetchedAt)
		cp.RetryAfter = normalizeUTC(cp.RetryAfter)
		d.ARIWindow = &cp
	}
	return encodeCompactJSON(d)
}

// ValidateZoneCertificateVersionData checks structural fields of ZoneCertificateVersionData.
func ValidateZoneCertificateVersionData(d ZoneCertificateVersionData) error {
	if d.CertID != "" && !ValidZoneCertID(d.CertID) {
		return fmt.Errorf("invalid cert_id %q: %w", d.CertID, ErrInvalidInput)
	}
	if d.Mode != "" && !d.Mode.Valid() {
		return fmt.Errorf("invalid certificate mode %q: %w", d.Mode, ErrInvalidInput)
	}
	if d.KeyID != "" && !ValidManagedKeyID(d.KeyID) {
		return fmt.Errorf("invalid key_id %q: %w", d.KeyID, ErrInvalidInput)
	}
	if d.Profile != "" && !ValidZoneCertProfileName(d.Profile) {
		return fmt.Errorf("invalid profile %q: %w", d.Profile, ErrInvalidInput)
	}
	return nil
}

// ParseZoneCertificateVersionData decodes KindZoneCertificateVersion JSON (ignoring unknown fields per D-0034).
func ParseZoneCertificateVersionData(raw []byte) (ZoneCertificateVersionData, error) {
	if len(raw) == 0 {
		return ZoneCertificateVersionData{}, nil
	}
	var d ZoneCertificateVersionData
	if err := json.Unmarshal(raw, &d); err != nil {
		return ZoneCertificateVersionData{}, fmt.Errorf("decode zone-cert-version: %w", ErrData)
	}
	d.NotBefore = normalizeUTC(d.NotBefore)
	d.NotAfter = normalizeUTC(d.NotAfter)
	d.IssuedAt = normalizeUTC(d.IssuedAt)
	d.ReplacedAt = normalizeUTC(d.ReplacedAt)
	d.RevokedAt = normalizeUTC(d.RevokedAt)
	return d, nil
}

// EncodeZoneCertificateVersionData validates and encodes ZoneCertificateVersionData as compact JSON.
func EncodeZoneCertificateVersionData(d ZoneCertificateVersionData) (json.RawMessage, error) {
	if err := ValidateZoneCertificateVersionData(d); err != nil {
		return nil, err
	}
	d.NotBefore = normalizeUTC(d.NotBefore)
	d.NotAfter = normalizeUTC(d.NotAfter)
	d.IssuedAt = normalizeUTC(d.IssuedAt)
	d.ReplacedAt = normalizeUTC(d.ReplacedAt)
	d.RevokedAt = normalizeUTC(d.RevokedAt)
	return encodeCompactJSON(d)
}

// ValidateZoneCertAccountData checks structural fields of ZoneCertAccountData.
func ValidateZoneCertAccountData(d ZoneCertAccountData) error {
	if d.Profile != "" && !ValidZoneCertProfileName(d.Profile) {
		return fmt.Errorf("invalid profile %q: %w", d.Profile, ErrInvalidInput)
	}
	return nil
}

// ParseZoneCertAccountData decodes KindZoneCertAccount JSON (ignoring unknown fields per D-0034).
func ParseZoneCertAccountData(raw []byte) (ZoneCertAccountData, error) {
	if len(raw) == 0 {
		return ZoneCertAccountData{}, nil
	}
	var d ZoneCertAccountData
	if err := json.Unmarshal(raw, &d); err != nil {
		return ZoneCertAccountData{}, fmt.Errorf("decode zone-cert-account: %w", ErrData)
	}
	d.CreatedAt = normalizeUTC(d.CreatedAt)
	d.UpdatedAt = normalizeUTC(d.UpdatedAt)
	d.KeyRolledAt = normalizeUTC(d.KeyRolledAt)
	return d, nil
}

// EncodeZoneCertAccountData validates and encodes ZoneCertAccountData as compact JSON.
func EncodeZoneCertAccountData(d ZoneCertAccountData) (json.RawMessage, error) {
	if err := ValidateZoneCertAccountData(d); err != nil {
		return nil, err
	}
	d.CreatedAt = normalizeUTC(d.CreatedAt)
	d.UpdatedAt = normalizeUTC(d.UpdatedAt)
	d.KeyRolledAt = normalizeUTC(d.KeyRolledAt)
	return encodeCompactJSON(d)
}

// MarshalZoneCertAccountPrivate serializes a ZoneCertAccountPrivate into Private bytes.
// Callers should clear the returned Private slice once committed.
func MarshalZoneCertAccountPrivate(p ZoneCertAccountPrivate) (Private, error) {
	if len(p.PKCS8DER) == 0 && len(p.PKCS8PEM) == 0 {
		return nil, fmt.Errorf("zone cert account private payload is empty: %w", ErrInvalidInput)
	}
	return marshalPrivateJSON(p)
}

// UnmarshalZoneCertAccountPrivate decodes a ZoneCertAccountPrivate from Private bytes.
// Callers must invoke Clear() on the returned struct when done (D-0064).
func UnmarshalZoneCertAccountPrivate(priv Private) (ZoneCertAccountPrivate, error) {
	raw := priv.Reveal()
	if len(raw) == 0 {
		return ZoneCertAccountPrivate{}, fmt.Errorf("zone cert account private payload is empty: %w", ErrData)
	}
	var p ZoneCertAccountPrivate
	if err := json.Unmarshal(raw, &p); err != nil {
		return ZoneCertAccountPrivate{}, fmt.Errorf("decode zone-cert-account private: %w", ErrData)
	}
	return p, nil
}

// ManagedKeyEditItem builds an EditItem for committing a KindManagedKey.
func ManagedKeyEditItem(zone dns.Name, keyID string, data ManagedKeyData, base Version) (EditItem, error) {
	k := ManagedKeyKey(zone, keyID)
	if _, err := k.check(); err != nil {
		return EditItem{}, err
	}
	raw, err := EncodeManagedKeyData(data)
	if err != nil {
		return EditItem{}, err
	}
	return EditItem{Key: k, Base: base, Value: Value{Data: raw}}, nil
}

// ManagedKeyVersionEditItem builds an EditItem for committing a KindManagedKeyVersion.
// When priv is non-nil, it encodes the private payload into EditItem.Private; when nil,
// an existing private payload is preserved on update (same semantics as EditItem.Private).
func ManagedKeyVersionEditItem(zone dns.Name, keyID string, version uint64, data ManagedKeyVersionData, priv *ManagedKeyVersionPrivate, base Version) (EditItem, error) {
	k := ManagedKeyVersionKey(zone, keyID, version)
	if _, err := k.check(); err != nil {
		return EditItem{}, err
	}
	if data.KeyID == "" {
		data.KeyID = keyID
	}
	if data.Version == 0 {
		data.Version = version
	}
	raw, err := EncodeManagedKeyVersionData(data)
	if err != nil {
		return EditItem{}, err
	}
	var privBytes Private
	if priv != nil {
		privBytes, err = MarshalManagedKeyVersionPrivate(*priv)
		if err != nil {
			return EditItem{}, err
		}
	}
	return EditItem{Key: k, Base: base, Value: Value{Data: raw}, Private: privBytes}, nil
}

// ZoneCertificateEditItem builds an EditItem for committing a KindZoneCertificate.
func ZoneCertificateEditItem(zone dns.Name, certID string, data ZoneCertificateData, base Version) (EditItem, error) {
	k := ZoneCertificateKey(zone, certID)
	if _, err := k.check(); err != nil {
		return EditItem{}, err
	}
	if data.CertID == "" {
		data.CertID = certID
	}
	raw, err := EncodeZoneCertificateData(data)
	if err != nil {
		return EditItem{}, err
	}
	return EditItem{Key: k, Base: base, Value: Value{Data: raw}}, nil
}

// ZoneCertificateVersionEditItem builds an EditItem for committing a KindZoneCertificateVersion.
func ZoneCertificateVersionEditItem(zone dns.Name, certID string, version uint64, data ZoneCertificateVersionData, base Version) (EditItem, error) {
	k := ZoneCertificateVersionKey(zone, certID, version)
	if _, err := k.check(); err != nil {
		return EditItem{}, err
	}
	if data.CertID == "" {
		data.CertID = certID
	}
	if data.Version == 0 {
		data.Version = version
	}
	raw, err := EncodeZoneCertificateVersionData(data)
	if err != nil {
		return EditItem{}, err
	}
	return EditItem{Key: k, Base: base, Value: Value{Data: raw}}, nil
}

// ZoneCertAccountEditItem builds an EditItem for committing a KindZoneCertAccount.
func ZoneCertAccountEditItem(profile string, data ZoneCertAccountData, priv *ZoneCertAccountPrivate, base Version) (EditItem, error) {
	k := ZoneCertAccountKey(profile)
	if _, err := k.check(); err != nil {
		return EditItem{}, err
	}
	if data.Profile == "" {
		data.Profile = profile
	}
	raw, err := EncodeZoneCertAccountData(data)
	if err != nil {
		return EditItem{}, err
	}
	var privBytes Private
	if priv != nil {
		privBytes, err = MarshalZoneCertAccountPrivate(*priv)
		if err != nil {
			return EditItem{}, err
		}
	}
	return EditItem{Key: k, Base: base, Value: Value{Data: raw}, Private: privBytes}, nil
}

// On-demand SQLite read methods (RNF-01: zero RAM added to zoneCopies / DNS hot path).

// GetManagedKey reads one KindManagedKey on demand from SQLite (pass dns.Name{} for global keys).
func (s *Store) GetManagedKey(ctx context.Context, zone dns.Name, keyID string) (ManagedKeyRecord, error) {
	k := ManagedKeyKey(zone, keyID)
	it, err := s.Item(ctx, k)
	if err != nil {
		return ManagedKeyRecord{}, err
	}
	data, err := ParseManagedKeyData(it.Value.Data)
	if err != nil {
		return ManagedKeyRecord{}, err
	}
	return ManagedKeyRecord{
		Key:     it.Key,
		Version: it.Version,
		Zone:    it.Key.Zone,
		KeyID:   it.Key.ID,
		Data:    data,
	}, nil
}

// ListManagedKeys lists KindManagedKey items on demand from SQLite.
// Pass zone == nil to list all managed keys (global and all live zones),
// &dns.Name{} to list only global keys, or &z to list keys belonging to zone z.
func (s *Store) ListManagedKeys(ctx context.Context, zone *dns.Name) ([]ManagedKeyRecord, error) {
	q := Query{Kind: KindManagedKey}
	if zone != nil {
		z := zone.Lower()
		q.Zone = &z
	}
	items, err := s.Items(ctx, q)
	if err != nil {
		return nil, err
	}
	out := make([]ManagedKeyRecord, 0, len(items))
	for _, it := range items {
		data, err := ParseManagedKeyData(it.Value.Data)
		if err != nil {
			return nil, err
		}
		out = append(out, ManagedKeyRecord{
			Key:     it.Key,
			Version: it.Version,
			Zone:    it.Key.Zone,
			KeyID:   it.Key.ID,
			Data:    data,
		})
	}
	return out, nil
}

// GetManagedKeyVersion reads one KindManagedKeyVersion on demand from SQLite without decrypting its private part.
func (s *Store) GetManagedKeyVersion(ctx context.Context, zone dns.Name, keyID string, version uint64) (ManagedKeyVersionRecord, error) {
	k := ManagedKeyVersionKey(zone, keyID, version)
	it, err := s.Item(ctx, k)
	if err != nil {
		return ManagedKeyVersionRecord{}, err
	}
	data, err := ParseManagedKeyVersionData(it.Value.Data)
	if err != nil {
		return ManagedKeyVersionRecord{}, err
	}
	return ManagedKeyVersionRecord{
		Key:            it.Key,
		Version:        it.Version,
		Zone:           it.Key.Zone,
		KeyID:          keyID,
		KeyVersion:     version,
		PrivateMissing: it.PrivateMissing,
		Data:           data,
	}, nil
}

// GetManagedKeyVersionPrivate decrypts and decodes the private key payload of one KindManagedKeyVersion on demand.
// The raw decrypted Private buffer is zeroed before returning; callers must invoke Clear() on the returned struct (D-0064).
func (s *Store) GetManagedKeyVersionPrivate(ctx context.Context, zone dns.Name, keyID string, version uint64) (ManagedKeyVersionPrivate, error) {
	k := ManagedKeyVersionKey(zone, keyID, version)
	priv, err := s.Private(ctx, k)
	if err != nil {
		return ManagedKeyVersionPrivate{}, err
	}
	defer clear(priv.Reveal())
	return UnmarshalManagedKeyVersionPrivate(priv)
}

// ListManagedKeyVersions lists all retained versions of (zone, keyID) sorted by KeyVersion ascending.
func (s *Store) ListManagedKeyVersions(ctx context.Context, zone dns.Name, keyID string) ([]ManagedKeyVersionRecord, error) {
	if !ValidManagedKeyID(keyID) {
		return nil, fmt.Errorf("invalid key_id %q: %w", keyID, ErrText)
	}
	z := zone.Lower()
	prefix := keyID + ":"
	var out []ManagedKeyVersionRecord
	err := s.view(ctx, func(t *txn) error {
		var where condition
		where.and("i.kind = ?", string(KindManagedKeyVersion))
		where.and("i.value IS NOT NULL")
		where.and("i.zone = ? AND i.view = ''", nameKey(z))
		if !z.IsRoot() {
			where.and(zoneExists)
		}
		where.and("i.id >= ? AND i.id < ?", prefix, keyID+";")
		query := where.limited(
			"SELECT i.id, i.version, i.value, i.private_missing FROM item AS i",
			"i.id", 0,
		)
		return t.each(query, where.args, func(scan func(...any) error) error {
			var id string
			var ver Version
			var raw []byte
			var privMissing bool
			if err := scan(&id, &ver, &raw, &privMissing); err != nil {
				return dbError("read managed-key-version", err)
			}
			base, keyVer, ok := ParseVersionedID(id, ValidManagedKeyID)
			if !ok || base != keyID {
				return nil
			}
			data, err := ParseManagedKeyVersionData(raw)
			if err != nil {
				return err
			}
			out = append(out, ManagedKeyVersionRecord{
				Key:            ManagedKeyVersionKey(z, keyID, keyVer),
				Version:        ver,
				Zone:           z,
				KeyID:          keyID,
				KeyVersion:     keyVer,
				PrivateMissing: privMissing,
				Data:           data,
			})
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b ManagedKeyVersionRecord) int {
		return cmp.Compare(a.KeyVersion, b.KeyVersion)
	})
	return out, nil
}

// DefaultZoneCertSummary holds only the two scalar UI summary flags for a zone's
// default certificate (id == DefaultZoneCertID). Certificates, keys, and history
// remain exclusively on disk in SQLite.
type DefaultZoneCertSummary struct {
	DNS01Enabled bool
	Status       ZoneCertStatus
}

// DefaultZoneCertSummary returns the cached summary for zone's default certificate
// (id == DefaultZoneCertID). The lookup is lock-free and never touches SQLite.
func (s *Store) DefaultZoneCertSummary(zone dns.Name) (DefaultZoneCertSummary, bool) {
	m := s.defaultCertSummaries.Load()
	if m == nil {
		return DefaultZoneCertSummary{}, false
	}
	var buf [dns.MaxNameLen]byte
	summary, ok := (*m)[string(zone.Lower().AppendWire(buf[:0]))]
	return summary, ok
}

func defaultZoneCertSummaryKey(zone dns.Name) string {
	var buf [dns.MaxNameLen]byte
	return string(zone.Lower().AppendWire(buf[:0]))
}

type defaultZoneCertSummaryJSON struct {
	Enabled      bool           `json:"enabled"`
	DNS01Enabled bool           `json:"dns01_enabled"`
	Mode         ZoneCertMode   `json:"mode"`
	Status       ZoneCertStatus `json:"status"`
}

func parseDefaultZoneCertSummary(raw []byte) (DefaultZoneCertSummary, bool) {
	if len(raw) == 0 {
		return DefaultZoneCertSummary{}, true
	}
	var d defaultZoneCertSummaryJSON
	if err := json.Unmarshal(raw, &d); err != nil {
		return DefaultZoneCertSummary{}, false
	}
	return DefaultZoneCertSummary{
		DNS01Enabled: d.DNS01Enabled || (d.Enabled && d.Mode == ZoneCertModeACME),
		Status:       d.Status,
	}, true
}

func (s *Store) storeDefaultZoneCertSummaries(m map[string]DefaultZoneCertSummary) {
	if len(m) == 0 {
		s.defaultCertSummaries.Store(nil)
		return
	}
	s.defaultCertSummaries.Store(&m)
}

func (s *Store) loadDefaultZoneCertSummaries(t *txn) (map[string]DefaultZoneCertSummary, error) {
	var out map[string]DefaultZoneCertSummary
	err := t.each(
		`SELECT i.zone, i.value
		 FROM item AS i
		 JOIN item AS o
		   ON o.kind = 'zone' AND o.zone = i.zone AND o.view = '' AND o.account = '' AND o.id = ''
		   AND o.created <> zeroblob(16)
		 WHERE i.kind = ? AND i.view = '' AND i.account = '' AND i.id = ? AND i.value IS NOT NULL`,
		[]any{string(KindZoneCertificate), DefaultZoneCertID},
		func(scan func(...any) error) error {
			var zone dns.Name
			var value []byte
			if err := scan(nameColumn{&zone}, &value); err != nil {
				return dbError("load default zone certificate summaries", err)
			}
			summary, ok := parseDefaultZoneCertSummary(value)
			if !ok {
				return nil
			}
			if out == nil {
				out = make(map[string]DefaultZoneCertSummary)
			}
			out[defaultZoneCertSummaryKey(zone)] = summary
			return nil
		},
	)
	return out, err
}

func queryDefaultZoneCertSummary(t *txn, zone dns.Name) (DefaultZoneCertSummary, bool, error) {
	var value []byte
	found, err := t.get(
		`SELECT i.value
		 FROM item AS i
		 JOIN item AS o
		   ON o.kind = 'zone' AND o.zone = i.zone AND o.view = '' AND o.account = '' AND o.id = ''
		   AND o.created <> zeroblob(16)
		 WHERE i.kind = ? AND i.zone = ? AND i.view = '' AND i.account = '' AND i.id = ? AND i.value IS NOT NULL`,
		[]any{string(KindZoneCertificate), nameKey(zone), DefaultZoneCertID},
		&value,
	)
	if err != nil || !found {
		return DefaultZoneCertSummary{}, false, err
	}
	summary, ok := parseDefaultZoneCertSummary(value)
	return summary, ok, nil
}

// nextDefaultZoneCertSummaries computes the copy-on-write next summary map for zones in dirty.
// When dirty is empty or no summary changed, it returns (nil, false, nil) with zero allocations.
func (s *Store) nextDefaultZoneCertSummaries(t *txn, dirty map[dns.Name]struct{}) (map[string]DefaultZoneCertSummary, bool, error) {
	if len(dirty) == 0 {
		return nil, false, nil
	}
	var cur map[string]DefaultZoneCertSummary
	if ptr := s.defaultCertSummaries.Load(); ptr != nil {
		cur = *ptr
	}
	var next map[string]DefaultZoneCertSummary
	ensureNext := func() {
		if next != nil {
			return
		}
		if len(cur) > 0 {
			next = maps.Clone(cur)
		} else {
			next = make(map[string]DefaultZoneCertSummary, len(dirty))
		}
	}
	changed := false
	for z := range dirty {
		key := defaultZoneCertSummaryKey(z)
		summary, exists, err := queryDefaultZoneCertSummary(t, z)
		if err != nil {
			return nil, false, err
		}
		prev, hadPrev := cur[key]
		switch {
		case !exists && !hadPrev:
			continue
		case !exists && hadPrev:
			ensureNext()
			delete(next, key)
			changed = true
		case exists && hadPrev && prev == summary:
			continue
		default:
			ensureNext()
			next[key] = summary
			changed = true
		}
	}
	if !changed {
		return nil, false, nil
	}
	if len(next) == 0 {
		return nil, true, nil
	}
	return next, true, nil
}

// GetZoneCertificate reads one KindZoneCertificate on demand from SQLite.
func (s *Store) GetZoneCertificate(ctx context.Context, zone dns.Name, certID string) (ZoneCertificateRecord, error) {
	k := ZoneCertificateKey(zone, certID)
	it, err := s.Item(ctx, k)
	if err != nil {
		return ZoneCertificateRecord{}, err
	}
	data, err := ParseZoneCertificateData(it.Value.Data)
	if err != nil {
		return ZoneCertificateRecord{}, err
	}
	return ZoneCertificateRecord{
		Key:     it.Key,
		Version: it.Version,
		Zone:    it.Key.Zone,
		CertID:  it.Key.ID,
		Data:    data,
	}, nil
}

// ListZoneCertificates lists KindZoneCertificate items on demand from SQLite.
// Pass zone == nil to list certificates across all live zones, or &z for one zone.
func (s *Store) ListZoneCertificates(ctx context.Context, zone *dns.Name) ([]ZoneCertificateRecord, error) {
	q := Query{Kind: KindZoneCertificate}
	if zone != nil {
		z := zone.Lower()
		q.Zone = &z
	}
	items, err := s.Items(ctx, q)
	if err != nil {
		return nil, err
	}
	out := make([]ZoneCertificateRecord, 0, len(items))
	for _, it := range items {
		data, err := ParseZoneCertificateData(it.Value.Data)
		if err != nil {
			return nil, err
		}
		out = append(out, ZoneCertificateRecord{
			Key:     it.Key,
			Version: it.Version,
			Zone:    it.Key.Zone,
			CertID:  it.Key.ID,
			Data:    data,
		})
	}
	return out, nil
}

// GetZoneCertificateVersion reads one KindZoneCertificateVersion on demand from SQLite.
func (s *Store) GetZoneCertificateVersion(ctx context.Context, zone dns.Name, certID string, version uint64) (ZoneCertificateVersionRecord, error) {
	k := ZoneCertificateVersionKey(zone, certID, version)
	it, err := s.Item(ctx, k)
	if err != nil {
		return ZoneCertificateVersionRecord{}, err
	}
	data, err := ParseZoneCertificateVersionData(it.Value.Data)
	if err != nil {
		return ZoneCertificateVersionRecord{}, err
	}
	return ZoneCertificateVersionRecord{
		Key:         it.Key,
		Version:     it.Version,
		Zone:        it.Key.Zone,
		CertID:      certID,
		CertVersion: version,
		Data:        data,
	}, nil
}

// ListZoneCertificateVersions lists all retained versions of (zone, certID) sorted by CertVersion ascending.
func (s *Store) ListZoneCertificateVersions(ctx context.Context, zone dns.Name, certID string) ([]ZoneCertificateVersionRecord, error) {
	if zone.IsRoot() {
		return nil, ErrKeyFields
	}
	if !ValidZoneCertID(certID) {
		return nil, fmt.Errorf("invalid cert_id %q: %w", certID, ErrText)
	}
	z := zone.Lower()
	prefix := certID + ":"
	var out []ZoneCertificateVersionRecord
	err := s.view(ctx, func(t *txn) error {
		var where condition
		where.and("i.kind = ?", string(KindZoneCertificateVersion))
		where.and("i.value IS NOT NULL")
		where.and("i.zone = ? AND i.view = ''", nameKey(z))
		where.and(zoneExists)
		where.and("i.id >= ? AND i.id < ?", prefix, certID+";")
		query := where.limited(
			"SELECT i.id, i.version, i.value FROM item AS i",
			"i.id", 0,
		)
		return t.each(query, where.args, func(scan func(...any) error) error {
			var id string
			var ver Version
			var raw []byte
			if err := scan(&id, &ver, &raw); err != nil {
				return dbError("read zone-cert-version", err)
			}
			base, certVer, ok := ParseVersionedID(id, ValidZoneCertID)
			if !ok || base != certID {
				return nil
			}
			data, err := ParseZoneCertificateVersionData(raw)
			if err != nil {
				return err
			}
			out = append(out, ZoneCertificateVersionRecord{
				Key:         ZoneCertificateVersionKey(z, certID, certVer),
				Version:     ver,
				Zone:        z,
				CertID:      certID,
				CertVersion: certVer,
				Data:        data,
			})
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b ZoneCertificateVersionRecord) int {
		return cmp.Compare(a.CertVersion, b.CertVersion)
	})
	return out, nil
}

// GetZoneCertAccount reads one KindZoneCertAccount on demand from SQLite without decrypting its private part.
func (s *Store) GetZoneCertAccount(ctx context.Context, profile string) (ZoneCertAccountRecord, error) {
	k := ZoneCertAccountKey(profile)
	it, err := s.Item(ctx, k)
	if err != nil {
		return ZoneCertAccountRecord{}, err
	}
	data, err := ParseZoneCertAccountData(it.Value.Data)
	if err != nil {
		return ZoneCertAccountRecord{}, err
	}
	return ZoneCertAccountRecord{
		Key:            it.Key,
		Version:        it.Version,
		Profile:        it.Key.ID,
		PrivateMissing: it.PrivateMissing,
		Data:           data,
	}, nil
}

// GetZoneCertAccountPrivate decrypts and decodes the private ACME account key for profile on demand.
// The raw decrypted Private buffer is zeroed before returning; callers must invoke Clear() on the returned struct (D-0064).
func (s *Store) GetZoneCertAccountPrivate(ctx context.Context, profile string) (ZoneCertAccountPrivate, error) {
	k := ZoneCertAccountKey(profile)
	priv, err := s.Private(ctx, k)
	if err != nil {
		return ZoneCertAccountPrivate{}, err
	}
	defer clear(priv.Reveal())
	return UnmarshalZoneCertAccountPrivate(priv)
}

// ListZoneCertAccounts lists all KindZoneCertAccount items on demand from SQLite.
func (s *Store) ListZoneCertAccounts(ctx context.Context) ([]ZoneCertAccountRecord, error) {
	items, err := s.Items(ctx, Query{Kind: KindZoneCertAccount})
	if err != nil {
		return nil, err
	}
	out := make([]ZoneCertAccountRecord, 0, len(items))
	for _, it := range items {
		data, err := ParseZoneCertAccountData(it.Value.Data)
		if err != nil {
			return nil, err
		}
		out = append(out, ZoneCertAccountRecord{
			Key:            it.Key,
			Version:        it.Version,
			Profile:        it.Key.ID,
			PrivateMissing: it.PrivateMissing,
			Data:           data,
		})
	}
	return out, nil
}

// CountZoneCertificates returns the number of live KindZoneCertificate items in zone
// (excluding disabled certificates when activeOnly is true). It queries SQLite on demand.
func (s *Store) CountZoneCertificates(ctx context.Context, zone dns.Name, activeOnly bool) (int, error) {
	if zone.IsRoot() {
		return 0, ErrKeyFields
	}
	z := zone.Lower()
	if !activeOnly {
		var count int
		err := s.view(ctx, func(t *txn) error {
			_, err := t.get(
				"SELECT count(*) FROM item AS i WHERE i.kind = ? AND i.zone = ? AND i.view = '' AND i.value IS NOT NULL AND "+zoneExists,
				[]any{string(KindZoneCertificate), nameKey(z)},
				&count,
			)
			return err
		})
		return count, err
	}
	certs, err := s.ListZoneCertificates(ctx, &z)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, c := range certs {
		if IsActiveZoneCert(c.Data) {
			count++
		}
	}
	return count, nil
}

// CountTenantZoneCertificates returns the number of live KindZoneCertificate items across all zones
// belonging to tenantSlug (counting only active/enabled certificates when activeOnly is true).
// Used to enforce TenantQuotas.MaxZoneCertificates (specs/022 §2, specs/025 §8.B) with zero RAM overhead.
func (s *Store) CountTenantZoneCertificates(ctx context.Context, tenantSlug string, activeOnly bool) (int, error) {
	if tenantSlug == "" {
		return 0, nil
	}
	c := s.copies.Load()
	if c == nil {
		return 0, nil
	}
	tenantZones := make(map[dns.Name]struct{})
	for k, zc := range c.zones {
		if k.View == "" && zc.head.tenantID == tenantSlug {
			tenantZones[k.Zone.Lower()] = struct{}{}
		}
	}
	if len(tenantZones) == 0 {
		return 0, nil
	}
	all, err := s.ListZoneCertificates(ctx, nil)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, cert := range all {
		if _, ok := tenantZones[cert.Zone.Lower()]; !ok {
			continue
		}
		if activeOnly && !IsActiveZoneCert(cert.Data) {
			continue
		}
		count++
	}
	return count, nil
}

// IsActiveZoneCert reports whether a zone or per-record certificate counts as active
// (enabled for ACME, or a non-disabled manual certificate with an issued current version).
func IsActiveZoneCert(d ZoneCertificateData) bool {
	if d.Enabled {
		return true
	}
	return d.Mode == ZoneCertModeManual && d.CurrentVersion > 0 && d.Status != ZoneCertStatusDisabled
}

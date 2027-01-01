package auth

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// KeyPolicy configures private-key download, export, and certificate authorization controls
// across specs/020 and specs/025 (specs/025 §8.A, D-0074).
type KeyPolicy struct {
	// RequireReauthForDownload requires recent web session password confirmation
	// (within ReauthWindow) before downloading/exporting private keys (default false).
	RequireReauthForDownload bool
	// RequireEncryptedExport requires a passphrase (>= 12 chars) and PBES2 encryption
	// on private-key exports (default false).
	RequireEncryptedExport bool
	// ZoneCertRequireSpecialCapability requires explicit download_zone_certificates: true
	// on all API/MCP tokens, including admins and editors (default false).
	ZoneCertRequireSpecialCapability bool
	// RequireSpecialTokenCapability requires manage_keys / export_private_keys on API/MCP
	// tokens for DNSSEC, TSIG, server TLS, and system keys of specs/020 (default true).
	RequireSpecialTokenCapability bool
	// MCPZoneCertificatesPrivateKey allows authorized MCP tokens to download private keys
	// of zone/record certificates and managed keys of specs/025 (default true).
	MCPZoneCertificatesPrivateKey bool
}

// DefaultKeyPolicy returns the specs/025 §8.A defaults (D-0074).
func DefaultKeyPolicy() KeyPolicy {
	return KeyPolicy{
		RequireReauthForDownload:         false,
		RequireEncryptedExport:           false,
		ZoneCertRequireSpecialCapability: false,
		RequireSpecialTokenCapability:    true,
		MCPZoneCertificatesPrivateKey:    true,
	}
}

// KeyPolicyFromConfig constructs a KeyPolicy from validated server configuration
// (specs/016, specs/025 §8.A, D-0074).
func KeyPolicyFromConfig(keys config.KeysConfig, mcp config.MCPConfig) KeyPolicy {
	return KeyPolicy{
		RequireReauthForDownload:         keys.RequireReauthForDownload,
		RequireEncryptedExport:           keys.RequireEncryptedExport,
		ZoneCertRequireSpecialCapability: keys.ZoneCertRequireSpecialCapability,
		RequireSpecialTokenCapability:    keys.RequireSpecialTokenCapability,
		MCPZoneCertificatesPrivateKey:    mcp.ZoneCertificatesPrivateKey,
	}
}

// KeyPolicy returns the active KeyPolicy of the Manager. Safe for concurrent use.
func (m *Manager) KeyPolicy() KeyPolicy {
	m.policyMu.RLock()
	defer m.policyMu.RUnlock()
	return m.keyPolicy
}

// SetKeyPolicy updates the Manager's active KeyPolicy. Safe for concurrent use.
func (m *Manager) SetKeyPolicy(p KeyPolicy) {
	m.policyMu.Lock()
	m.keyPolicy = p
	m.policyMu.Unlock()
}

// RequiresEncryptedExport reports whether private-key exports require passphrase encryption
// under the active KeyPolicy (default false, specs/025 §8.A).
func (m *Manager) RequiresEncryptedExport() bool {
	return m.KeyPolicy().RequireEncryptedExport
}

// MCPZoneCertificatesPrivateKeyAllowed reports whether MCP tokens are allowed to download
// private keys of zone/record certificates and managed keys of specs/025 (default true).
func (m *Manager) MCPZoneCertificatesPrivateKeyAllowed() bool {
	return m.KeyPolicy().MCPZoneCertificatesPrivateKey
}

// RequiresReauth reports whether c must have a recent web session password confirmation
// before downloading or exporting private keys. Returns true only for web sessions when
// KeyPolicy.RequireReauthForDownload is true (specs/025 §8.A).
func (m *Manager) RequiresReauth(ctx context.Context, c *Caller) (bool, error) {
	if c == nil || c.manager != m {
		return false, ErrUnauthenticated
	}
	g, err := c.grant(ctx)
	if err != nil {
		return false, err
	}
	if !g.session {
		return false, nil
	}
	return m.KeyPolicy().RequireReauthForDownload, nil
}

// RequiresReauth reports whether the caller must confirm its password before downloading
// or exporting private keys under its Manager's KeyPolicy.
func (c *Caller) RequiresReauth(ctx context.Context) (bool, error) {
	if c == nil || c.manager == nil {
		return false, ErrUnauthenticated
	}
	return c.manager.RequiresReauth(ctx, c)
}

// CanManageKeys020 checks whether c's credential satisfies the specs/020 key lifecycle
// credential gate under KeyPolicy.RequireSpecialTokenCapability (specs/020 §6, specs/025 §8.A).
// Always blocks TSIG keys, ACMEOnly/Rules/Views/Certificates-restricted tokens, and Viewer tokens.
func (m *Manager) CanManageKeys020(ctx context.Context, c *Caller) error {
	if c == nil || c.manager != m {
		return ErrUnauthenticated
	}
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	if !g.hasManageKeys() {
		return ErrForbidden
	}
	if !g.session && !g.operator && !g.scope.Role.AtLeast(Editor) {
		return ErrForbidden
	}
	if g.session && !g.account.Administrator && !g.hasAnyZoneRole(Editor) {
		return ErrForbidden
	}
	return nil
}

// CanExportPrivateKeys020 checks whether c's credential satisfies the specs/020 private-key
// export credential gate under KeyPolicy.RequireSpecialTokenCapability and
// KeyPolicy.RequireReauthForDownload (specs/020 §6, specs/025 §8.A).
func (m *Manager) CanExportPrivateKeys020(ctx context.Context, c *Caller) error {
	if c == nil || c.manager != m {
		return ErrUnauthenticated
	}
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	if !g.hasExportPrivateKeys() {
		return ErrForbidden
	}
	if !g.session && !g.operator && !g.scope.Role.AtLeast(Editor) {
		return ErrForbidden
	}
	if g.session && !g.account.Administrator && !g.hasAnyZoneRole(Editor) {
		return ErrForbidden
	}
	if g.session && g.policy.RequireReauthForDownload && !g.reauthValid {
		return ErrReauthRequired
	}
	return nil
}

// CanManageKeys020 delegates to Manager.CanManageKeys020.
func (c *Caller) CanManageKeys020(ctx context.Context) error {
	if c == nil || c.manager == nil {
		return ErrUnauthenticated
	}
	return c.manager.CanManageKeys020(ctx, c)
}

// CanExportPrivateKeys020 delegates to Manager.CanExportPrivateKeys020.
func (c *Caller) CanExportPrivateKeys020(ctx context.Context) error {
	if c == nil || c.manager == nil {
		return ErrUnauthenticated
	}
	return c.manager.CanExportPrivateKeys020(ctx, c)
}

// CanReadCertificateScope reports whether the caller's token Certificates allowlist permits
// accessing the certificate identified by (certID, recordFQDN). Always returns true for web
// sessions, local operator, and tokens without a Scope.Certificates allowlist (specs/025 §8.B).
func (m *Manager) CanReadCertificateScope(ctx context.Context, c *Caller, certID string, recordFQDN dns.Name) (bool, error) {
	if c == nil || c.manager != m {
		return false, ErrUnauthenticated
	}
	g, err := c.grant(ctx)
	if err != nil {
		return false, err
	}
	if g.session || g.operator || len(g.scope.Certificates) == 0 {
		return true, nil
	}
	return scopeAllowsRecordCert(g.scope, certID, recordFQDN), nil
}

// CanReadCertificateScope delegates to Manager.CanReadCertificateScope.
func (c *Caller) CanReadCertificateScope(ctx context.Context, certID string, recordFQDN dns.Name) (bool, error) {
	if c == nil || c.manager == nil {
		return false, ErrUnauthenticated
	}
	return c.manager.CanReadCertificateScope(ctx, c, certID, recordFQDN)
}

// CanManageZoneCertificate checks whether c may configure, renew, revoke, upload, or delete
// the zone-wide certificate (and zone certificate settings) of zone (specs/025 §8.B).
func (m *Manager) CanManageZoneCertificate(ctx context.Context, c *Caller, zone dns.Name) error {
	if c == nil || c.manager != m {
		return ErrUnauthenticated
	}
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	return g.canManageZoneCertificate(zone)
}

// CanManageZoneCertificate delegates to Manager.CanManageZoneCertificate.
func (c *Caller) CanManageZoneCertificate(ctx context.Context, zone dns.Name) error {
	if c == nil || c.manager == nil {
		return ErrUnauthenticated
	}
	return c.manager.CanManageZoneCertificate(ctx, c, zone)
}

// CanDownloadZoneCertificate checks whether c may download the private key (or full bundle)
// of a zone-level certificate certID in zone (specs/025 §8.A, §8.B).
func (m *Manager) CanDownloadZoneCertificate(ctx context.Context, c *Caller, zone dns.Name, certID string) error {
	if c == nil || c.manager != m {
		return ErrUnauthenticated
	}
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	return g.canDownloadZoneCertificate(zone, certID, g.isMCP || c.source == store.SourceMCP)
}

// CanDownloadZoneCertificate delegates to Manager.CanDownloadZoneCertificate.
func (c *Caller) CanDownloadZoneCertificate(ctx context.Context, zone dns.Name, certID string) error {
	if c == nil || c.manager == nil {
		return ErrUnauthenticated
	}
	return c.manager.CanDownloadZoneCertificate(ctx, c, zone, certID)
}

// CanManageRecordCertificate checks whether c may manage a per-record certificate for
// recordFQDN in zone, either via zone-level manage_certificates or via editor self-service
// on @default when zoneDNS01Enabled is true (specs/025 §3.B, §8.B).
func (m *Manager) CanManageRecordCertificate(ctx context.Context, c *Caller, zone, recordFQDN dns.Name, zoneDNS01Enabled bool) error {
	if c == nil || c.manager != m {
		return ErrUnauthenticated
	}
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	return g.canManageRecordCertificate(zone, recordFQDN, zoneDNS01Enabled)
}

// CanManageRecordCertificate delegates to Manager.CanManageRecordCertificate.
func (c *Caller) CanManageRecordCertificate(ctx context.Context, zone, recordFQDN dns.Name, zoneDNS01Enabled bool) error {
	if c == nil || c.manager == nil {
		return ErrUnauthenticated
	}
	return c.manager.CanManageRecordCertificate(ctx, c, zone, recordFQDN, zoneDNS01Enabled)
}

// CanDownloadRecordCertificate checks whether c may download the private key of a per-record
// certificate (recordFQDN, certID) in zone, either via zone-level download permission or via
// record self-service when zoneDNS01Enabled is true (specs/025 §3.B, §8.A, §8.B).
func (m *Manager) CanDownloadRecordCertificate(ctx context.Context, c *Caller, zone, recordFQDN dns.Name, certID string, zoneDNS01Enabled bool) error {
	if c == nil || c.manager != m {
		return ErrUnauthenticated
	}
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	return g.canDownloadRecordCertificate(zone, recordFQDN, certID, zoneDNS01Enabled, g.isMCP || c.source == store.SourceMCP)
}

// CanDownloadRecordCertificate delegates to Manager.CanDownloadRecordCertificate.
func (c *Caller) CanDownloadRecordCertificate(ctx context.Context, zone, recordFQDN dns.Name, certID string, zoneDNS01Enabled bool) error {
	if c == nil || c.manager == nil {
		return ErrUnauthenticated
	}
	return c.manager.CanDownloadRecordCertificate(ctx, c, zone, recordFQDN, certID, zoneDNS01Enabled)
}

// CanManageZoneManagedKey checks whether c may create, import, update, rotate, or delete a
// zone-scoped managed key (keyID) in zone, supporting record self-service when ownerRecordFQDN
// is set and zoneDNS01Enabled is true (specs/025 §2, §3.B, §8.B).
func (m *Manager) CanManageZoneManagedKey(ctx context.Context, c *Caller, zone dns.Name, keyID string, ownerRecordFQDN dns.Name, zoneDNS01Enabled bool) error {
	if c == nil || c.manager != m {
		return ErrUnauthenticated
	}
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	normKeyID, validKeyID := normalizeManagedKeyID(keyID)
	err = g.canManageZoneCertificate(zone)
	if err == nil {
		if !validKeyID {
			return ErrForbidden
		}
		return nil
	}
	if !errors.Is(err, ErrForbidden) || ownerRecordFQDN.IsRoot() {
		return err
	}
	if !validKeyID || normKeyID == store.DefaultManagedKeyID {
		return ErrForbidden
	}
	return g.canManageRecordCertificate(zone, ownerRecordFQDN, zoneDNS01Enabled)
}

// CanManageZoneManagedKey delegates to Manager.CanManageZoneManagedKey.
func (c *Caller) CanManageZoneManagedKey(ctx context.Context, zone dns.Name, keyID string, ownerRecordFQDN dns.Name, zoneDNS01Enabled bool) error {
	if c == nil || c.manager == nil {
		return ErrUnauthenticated
	}
	return c.manager.CanManageZoneManagedKey(ctx, c, zone, keyID, ownerRecordFQDN, zoneDNS01Enabled)
}

// CanDownloadZoneManagedKey checks whether c may download the private key material of a
// zone-scoped managed key (keyID) in zone, supporting record self-service when ownerRecordFQDN
// is set and zoneDNS01Enabled is true (specs/025 §2, §3.B, §8.A, §8.B).
func (m *Manager) CanDownloadZoneManagedKey(ctx context.Context, c *Caller, zone dns.Name, keyID string, ownerRecordFQDN dns.Name, zoneDNS01Enabled bool) error {
	if c == nil || c.manager != m {
		return ErrUnauthenticated
	}
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	isMCP := g.isMCP || c.source == store.SourceMCP
	normKeyID, validKeyID := normalizeManagedKeyID(keyID)
	err = g.canDownloadZoneCertificate(zone, normKeyID, isMCP)
	if err == nil {
		if !validKeyID {
			return ErrForbidden
		}
		return nil
	}
	if !errors.Is(err, ErrForbidden) || ownerRecordFQDN.IsRoot() {
		return err
	}
	if !validKeyID || normKeyID == store.DefaultManagedKeyID {
		return ErrForbidden
	}
	return g.canDownloadRecordCertificate(zone, ownerRecordFQDN, normKeyID, zoneDNS01Enabled, isMCP)
}

// CanDownloadZoneManagedKey delegates to Manager.CanDownloadZoneManagedKey.
func (c *Caller) CanDownloadZoneManagedKey(ctx context.Context, zone dns.Name, keyID string, ownerRecordFQDN dns.Name, zoneDNS01Enabled bool) error {
	if c == nil || c.manager == nil {
		return ErrUnauthenticated
	}
	return c.manager.CanDownloadZoneManagedKey(ctx, c, zone, keyID, ownerRecordFQDN, zoneDNS01Enabled)
}

// CanManageGlobalManagedKey checks whether c may create, import, rotate, or delete
// global managed keys in the vault (unrestricted Global Administrator, specs/025 §2).
func (m *Manager) CanManageGlobalManagedKey(ctx context.Context, c *Caller) error {
	if c == nil || c.manager != m {
		return ErrUnauthenticated
	}
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	if !g.isUnrestrictedGlobalAdmin() {
		return ErrForbidden
	}
	return nil
}

// CanManageGlobalManagedKey delegates to Manager.CanManageGlobalManagedKey.
func (c *Caller) CanManageGlobalManagedKey(ctx context.Context) error {
	if c == nil || c.manager == nil {
		return ErrUnauthenticated
	}
	return c.manager.CanManageGlobalManagedKey(ctx, c)
}

// CanDownloadGlobalManagedKey checks whether c may download the private key material of
// a global managed key, enforcing KeyPolicy (RequireReauthForDownload,
// ZoneCertRequireSpecialCapability, and MCPZoneCertificatesPrivateKey) (specs/025 §2, §8.A).
func (m *Manager) CanDownloadGlobalManagedKey(ctx context.Context, c *Caller) error {
	if c == nil || c.manager != m {
		return ErrUnauthenticated
	}
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	if !g.isUnrestrictedGlobalAdmin() {
		return ErrForbidden
	}
	if (g.isMCP || c.source == store.SourceMCP) && !g.policy.MCPZoneCertificatesPrivateKey {
		return ErrForbidden
	}
	if g.session {
		if g.policy.RequireReauthForDownload && !g.reauthValid {
			return ErrReauthRequired
		}
		return nil
	}
	if g.operator {
		return nil
	}
	if g.policy.ZoneCertRequireSpecialCapability && !tokenHasDownloadZoneCerts(g.scope) {
		return ErrForbidden
	}
	return nil
}

// CanDownloadGlobalManagedKey delegates to Manager.CanDownloadGlobalManagedKey.
func (c *Caller) CanDownloadGlobalManagedKey(ctx context.Context) error {
	if c == nil || c.manager == nil {
		return ErrUnauthenticated
	}
	return c.manager.CanDownloadGlobalManagedKey(ctx, c)
}

func (g *grant) canManageZoneCertificate(zone dns.Name) error {
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	if g.role(zone).rank() == 0 {
		return ErrNotFound
	}
	if g.tsigKey || g.scope.ACMEOnly || len(g.scope.Rules) > 0 || len(g.scope.Views) > 0 || len(g.scope.Certificates) > 0 {
		return ErrForbidden
	}
	ev := g.evalAccountZone(zone)
	if len(ev.recordRules) > 0 {
		return ErrForbidden
	}
	if g.viewRole(zone, "").rank() == 0 {
		return ErrViewAccessDenied
	}
	if !g.zoneCapabilities(zone).ManageCertificates {
		return ErrForbidden
	}
	return nil
}

func (g *grant) canDownloadZoneCertificate(zone dns.Name, certID string, isMCP bool) error {
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	if g.role(zone).rank() == 0 {
		return ErrNotFound
	}
	if g.tsigKey || g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
		return ErrForbidden
	}
	if isMCP && !g.policy.MCPZoneCertificatesPrivateKey {
		return ErrForbidden
	}
	if !g.session && !g.operator && len(g.scope.Certificates) > 0 {
		if !scopeAllowsCert(g.scope, certID) {
			return ErrForbidden
		}
	}
	ev := g.evalAccountZone(zone)
	if len(ev.recordRules) > 0 {
		return ErrForbidden
	}
	if g.viewRole(zone, "").rank() == 0 {
		return ErrViewAccessDenied
	}
	return g.canDownloadZoneCertificateNoAllowlist(zone, ev)
}

func (g *grant) canManageRecordCertificate(zone, recordFQDN dns.Name, zoneDNS01Enabled bool) error {
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	if g.role(zone).rank() == 0 {
		return ErrNotFound
	}
	if g.tsigKey || g.scope.ACMEOnly {
		return ErrForbidden
	}
	defRole := g.viewRole(zone, "")
	if defRole.rank() == 0 {
		return ErrViewAccessDenied
	}
	// Zone-level manage_certificates takes precedence (unless token restricts Certificates
	// to a list that excludes this record).
	ev := g.evalAccountZone(zone)
	if len(ev.recordRules) == 0 && len(g.scope.Rules) == 0 && len(g.scope.Views) == 0 && g.zoneCapabilities(zone).ManageCertificates {
		if !g.session && !g.operator && len(g.scope.Certificates) > 0 {
			if recordFQDN.IsRoot() || !scopeAllowsCert(g.scope, recordFQDN.Lower().String()) {
				return ErrForbidden
			}
		}
		return nil
	}
	// Self-service per-record path (specs/025 §3.B, §8.B).
	if !zoneDNS01Enabled {
		return ErrForbidden
	}
	if !validSelfServiceRecordFQDN(zone, recordFQDN) {
		return ErrForbidden
	}
	if !defRole.AtLeast(Editor) {
		return ErrForbidden
	}
	if len(ev.recordRules) > 0 && !matchesAnyRuleForFQDN(ev.recordRules, recordFQDN) {
		return ErrForbidden
	}
	if len(g.scope.Rules) > 0 && !matchesAnyRuleForFQDN(g.scope.Rules, recordFQDN) {
		return ErrForbidden
	}
	if !g.session && !g.operator && len(g.scope.Certificates) > 0 {
		if !scopeAllowsCert(g.scope, recordFQDN.Lower().String()) {
			return ErrForbidden
		}
	}
	return nil
}

func (g *grant) canDownloadRecordCertificate(zone, recordFQDN dns.Name, certID string, zoneDNS01Enabled, isMCP bool) error {
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	if g.role(zone).rank() == 0 {
		return ErrNotFound
	}
	if g.tsigKey || g.scope.ACMEOnly {
		return ErrForbidden
	}
	if isMCP && !g.policy.MCPZoneCertificatesPrivateKey {
		return ErrForbidden
	}
	if !g.session && !g.operator && len(g.scope.Certificates) > 0 {
		if !scopeAllowsRecordCert(g.scope, certID, recordFQDN) {
			return ErrForbidden
		}
	}
	defRole := g.viewRole(zone, "")
	if defRole.rank() == 0 {
		return ErrViewAccessDenied
	}
	// First check zone-level download permission (when neither account nor token uses record rules).
	ev := g.evalAccountZone(zone)
	if len(ev.recordRules) == 0 && len(g.scope.Rules) == 0 {
		err := g.canDownloadZoneCertificateNoAllowlist(zone, ev)
		if err == nil || errors.Is(err, ErrReauthRequired) {
			return err
		}
	}
	// Self-service per-record download path (specs/025 §3.B, §8.A, §8.B).
	if !zoneDNS01Enabled {
		return ErrForbidden
	}
	if !validSelfServiceRecordFQDN(zone, recordFQDN) {
		return ErrForbidden
	}
	acctDefRole := accountDefaultViewRole(ev)
	if !acctDefRole.AtLeast(Editor) {
		return ErrForbidden
	}
	if len(ev.recordRules) > 0 && !matchesAnyRuleForFQDN(ev.recordRules, recordFQDN) {
		return ErrForbidden
	}
	if len(g.scope.Rules) > 0 && !matchesAnyRuleForFQDN(g.scope.Rules, recordFQDN) {
		return ErrForbidden
	}
	if g.operator {
		return nil
	}
	if g.session {
		if g.policy.RequireReauthForDownload && !g.reauthValid {
			return ErrReauthRequired
		}
		return nil
	}
	// API / MCP token self-service download
	tokHasSpecial := tokenHasDownloadZoneCerts(g.scope)
	if len(g.scope.Views) > 0 && !tokHasSpecial {
		return ErrForbidden
	}
	if len(g.scope.Capabilities) > 0 && !tokHasSpecial {
		return ErrForbidden
	}
	if g.policy.ZoneCertRequireSpecialCapability {
		if !tokHasSpecial {
			return ErrForbidden
		}
		return nil
	}
	if g.scope.Role == Viewer {
		if !tokHasSpecial {
			return ErrForbidden
		}
		return nil
	}
	if !defRole.AtLeast(Editor) {
		return ErrForbidden
	}
	return nil
}

func (g *grant) canDownloadZoneCertificateNoAllowlist(zone dns.Name, ev zoneEval) error {
	if g.operator {
		return nil
	}
	accountHasDownload := ev.caps.DownloadCertificates || ev.caps.ManageCertificates
	if g.session {
		if !accountHasDownload {
			return ErrForbidden
		}
		if g.policy.RequireReauthForDownload && !g.reauthValid {
			return ErrReauthRequired
		}
		return nil
	}
	if !accountHasDownload {
		return ErrForbidden
	}
	tokHasSpecial := tokenHasDownloadZoneCerts(g.scope)
	if len(g.scope.Views) > 0 && !tokHasSpecial {
		return ErrForbidden
	}
	if g.policy.ZoneCertRequireSpecialCapability {
		if !tokHasSpecial {
			return ErrForbidden
		}
		return nil
	}
	if g.scope.Role == Viewer {
		if !tokHasSpecial {
			return ErrForbidden
		}
		return nil
	}
	if !g.scope.Role.AtLeast(Editor) {
		return ErrForbidden
	}
	if len(g.scope.Capabilities) > 0 {
		if tokHasSpecial || g.zoneCapabilities(zone).DownloadCertificates {
			return nil
		}
		return ErrForbidden
	}
	return nil
}

func accountDefaultViewRole(ev zoneEval) Role {
	if ev.viewsMode == ViewsModeExplicit {
		return ev.views[DefaultViewKey]
	}
	return ev.baseRole
}

// validSelfServiceRecordFQDN reports whether recordFQDN is eligible for per-record
// self-service certificates inside zone: must be a non-root proper subdomain of zone
// (never the zone apex, never a wildcard like *.example.com, never an ACME validation
// label like _acme-challenge or _validation-persist, never outside zone).
func validSelfServiceRecordFQDN(zone, recordFQDN dns.Name) bool {
	if zone.IsRoot() || recordFQDN.IsRoot() {
		return false
	}
	z := zone.Lower()
	r := recordFQDN.Lower()
	if r.Equal(z) || !r.IsSubdomainOf(z) || hasWildcardLabel(r) || hasACMEChallengeLabel(r) {
		return false
	}
	return true
}

func hasACMEChallengeLabel(n dns.Name) bool {
	for wire := n.Lower().AppendWire(nil); len(wire) > 1; {
		l := int(wire[0])
		label := string(wire[1 : 1+l])
		if label == "_acme-challenge" ||
			strings.HasPrefix(label, "_acme-challenge_") ||
			label == "_validation-persist" ||
			strings.HasPrefix(label, "_validation-persist_") {
			return true
		}
		wire = wire[1+l:]
	}
	return false
}

// isSelfServiceCertRuleType reports whether t is a host/service RRtype eligible for
// per-record self-service certificates (specs/025 §3.B): A, AAAA, CNAME, SVCB, HTTPS.
func isSelfServiceCertRuleType(t dns.Type) bool {
	switch t {
	case dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeSVCB, dns.TypeHTTPS:
		return true
	default:
		return false
	}
}

// matchesAnyRuleForFQDN reports whether at least one granular rule in rules with an
// eligible host/service RRtype (A, AAAA, CNAME, SVCB, HTTPS) matches fqdn (specs/025 §3.B).
func matchesAnyRuleForFQDN(rules []Rule, fqdn dns.Name) bool {
	if fqdn.IsRoot() || hasWildcardLabel(fqdn) || hasACMEChallengeLabel(fqdn) {
		return false
	}
	target := fqdn.Lower()
	for _, rule := range rules {
		hasEligibleType := false
		for _, typ := range rule.Types {
			if isSelfServiceCertRuleType(typ) {
				hasEligibleType = true
				break
			}
		}
		if !hasEligibleType {
			continue
		}
		_, base, wildcard, err := ParseRulePattern(rule.Pattern)
		if err != nil {
			continue
		}
		if wildcard {
			if target.IsSubdomainOf(base) && !target.Equal(base) {
				return true
			}
			continue
		}
		if target.Equal(base) {
			return true
		}
	}
	return false
}

// normalizeManagedKeyID validates and canonicalizes a zone managed key ID
// (specs/025 §2: ^[a-z0-9][a-z0-9_-]{0,62}$ after lowercasing; rejects empty or whitespace).
func normalizeManagedKeyID(raw string) (string, bool) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", false
	}
	norm := strings.ToLower(raw)
	if !store.ValidManagedKeyID(norm) {
		return "", false
	}
	return norm, true
}

func tokenHasDownloadZoneCerts(s Scope) bool {
	return s.DownloadZoneCertificates ||
		slices.Contains(s.Capabilities, "download_zone_certificates") ||
		slices.Contains(s.Capabilities, "download_certificates")
}

// parseCertID validates and canonicalizes a certificate ID or FQDN for Scope.Certificates
// (specs/025 §3: ^[a-z0-9][a-z0-9_.-]{0,127}$ after lowercasing and trimming an optional trailing dot).
func parseCertID(raw string) (string, bool) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", false
	}
	norm := strings.TrimSuffix(strings.ToLower(raw), ".")
	if len(norm) == 0 || len(norm) > 128 || strings.Contains(norm, "..") {
		return "", false
	}
	for i := 0; i < len(norm); i++ {
		c := norm[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlnum {
			return "", false
		}
		if !isAlnum && c != '_' && c != '-' && c != '.' {
			return "", false
		}
	}
	return norm, true
}

func scopeAllowsCert(s Scope, certID string) bool {
	if len(s.Certificates) == 0 {
		return true
	}
	norm, ok := parseCertID(certID)
	if !ok {
		return false
	}
	return slices.Contains(s.Certificates, norm)
}

func scopeAllowsRecordCert(s Scope, certID string, recordFQDN dns.Name) bool {
	if len(s.Certificates) == 0 {
		return true
	}
	if !recordFQDN.IsRoot() {
		return scopeAllowsCert(s, recordFQDN.Lower().String())
	}
	if certID != "" {
		return scopeAllowsCert(s, certID)
	}
	return false
}

func checkScopeCertificates(s Scope) error {
	if s.ACMEOnly {
		if s.DownloadZoneCertificates {
			return field("download_zone_certificates", ErrRulesWithACME)
		}
		if len(s.Certificates) > 0 {
			return field("certificates", ErrRulesWithACME)
		}
		return nil
	}
	if len(s.Certificates) > MaxTokenCertificates {
		return field("certificates", ErrTooManyCertificates)
	}
	for i, raw := range s.Certificates {
		if _, ok := parseCertID(raw); !ok {
			return &FieldError{Field: "certificates", Err: ErrCertificateID, Index: i}
		}
	}
	return nil
}

func (m *Manager) checkScopeDownloadZoneCertificates(all *grant, s Scope) error {
	if !tokenHasDownloadZoneCerts(s) {
		return nil
	}
	if all.account.Administrator {
		return nil
	}
	if !s.AllZones && len(s.Zones) == 0 {
		return field("download_zone_certificates", ErrCapabilityAbove)
	}

	// Normalize certificate allowlist if provided.
	var normCerts []string
	for _, raw := range s.Certificates {
		norm, ok := parseCertID(raw)
		if !ok {
			return field("certificates", ErrCertificateID)
		}
		if !slices.Contains(normCerts, norm) {
			normCerts = append(normCerts, norm)
		}
	}

	if s.AllZones {
		// Account holds zone-level download_certificates on at least one zone (without record_rules or token rules)?
		if len(s.Rules) == 0 {
			for z := range all.account.permissions {
				if accountHasZoneLevelDownloadCert(all, z) {
					return nil
				}
			}
			for _, zi := range m.store.ZoneInfos() {
				if accountHasZoneLevelDownloadCert(all, zi.Zone) {
					return nil
				}
			}
		}
		// Otherwise, allow only if every listed certificate is eligible for account self-service
		// in some zone accessible to the account (and token rules, if any, also allow it).
		if len(normCerts) == 0 {
			return field("download_zone_certificates", ErrCapabilityAbove)
		}
		for _, cid := range normCerts {
			fqdn, err := dns.ParseName(cid)
			if err != nil || fqdn.IsRoot() {
				return field("download_zone_certificates", ErrCapabilityAbove)
			}
			if !m.accountHasSelfServiceOnAnyZone(all, fqdn, s.Rules) {
				return field("download_zone_certificates", ErrCapabilityAbove)
			}
		}
		return nil
	}

	// Specific s.Zones: each zone must either grant zone-level download_certificates
	// or have explicit self-service record certificates in normCerts.
	var selfServiceZones []dns.Name
	hasZoneLevelZone := false
	for _, z := range s.Zones {
		if len(s.Rules) == 0 && accountHasZoneLevelDownloadCert(all, z) {
			hasZoneLevelZone = true
			continue
		}
		selfServiceZones = append(selfServiceZones, z.Lower())
	}
	if len(selfServiceZones) == 0 {
		return nil
	}
	if len(normCerts) == 0 {
		return field("download_zone_certificates", ErrCapabilityAbove)
	}
	// Every cert in normCerts must be covered either by a zone where the account has
	// zone-level download_certificates or by self-service in one of selfServiceZones,
	// AND every selfServiceZone must have at least one eligible cert.
	coveredSelfZone := make(map[dns.Name]bool, len(selfServiceZones))
	for _, cid := range normCerts {
		if cid == store.DefaultZoneCertID {
			if hasZoneLevelZone {
				continue
			}
			// "default" cannot be granted via self-service on zones that lack zone-level download_certificates.
			return field("download_zone_certificates", ErrCapabilityAbove)
		}
		fqdn, err := dns.ParseName(cid)
		if err != nil || fqdn.IsRoot() {
			// A non-FQDN slug cannot be granted via self-service on a zone
			// that lacks zone-level download_certificates.
			return field("download_zone_certificates", ErrCapabilityAbove)
		}
		matched := false
		for _, z := range s.Zones {
			zl := z.Lower()
			if !fqdn.IsSubdomainOf(zl) {
				continue
			}
			if len(s.Rules) == 0 && accountHasZoneLevelDownloadCert(all, zl) {
				matched = true
				break
			}
			if accountCanSelfServiceRecord(all, zl, fqdn, s.Rules) {
				matched = true
				coveredSelfZone[zl] = true
				break
			}
		}
		if !matched {
			return field("download_zone_certificates", ErrCapabilityAbove)
		}
	}
	for _, zl := range selfServiceZones {
		if !coveredSelfZone[zl] {
			return field("download_zone_certificates", ErrCapabilityAbove)
		}
	}
	return nil
}

func accountHasZoneLevelDownloadCert(all *grant, zone dns.Name) bool {
	if !all.scope.hasZone(zone) {
		return false
	}
	ev := all.evalAccountZone(zone)
	if len(ev.recordRules) > 0 {
		return false
	}
	if accountDefaultViewRole(ev).rank() == 0 {
		return false
	}
	return ev.caps.DownloadCertificates || ev.caps.ManageCertificates
}

func (m *Manager) accountHasSelfServiceOnAnyZone(all *grant, fqdn dns.Name, tokenRules []Rule) bool {
	for z := range all.account.permissions {
		if accountCanSelfServiceRecord(all, z, fqdn, tokenRules) {
			return true
		}
	}
	for _, zi := range m.store.ZoneInfos() {
		if accountCanSelfServiceRecord(all, zi.Zone, fqdn, tokenRules) {
			return true
		}
	}
	return false
}

func accountCanSelfServiceRecord(all *grant, zone, fqdn dns.Name, tokenRules []Rule) bool {
	if !validSelfServiceRecordFQDN(zone, fqdn) {
		return false
	}
	ev := all.evalAccountZone(zone)
	if !accountDefaultViewRole(ev).AtLeast(Editor) {
		return false
	}
	if len(ev.recordRules) > 0 && !matchesAnyRuleForFQDN(ev.recordRules, fqdn) {
		return false
	}
	if len(tokenRules) > 0 && !matchesAnyRuleForFQDN(tokenRules, fqdn) {
		return false
	}
	return true
}

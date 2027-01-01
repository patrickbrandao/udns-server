package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestZoneCapabilitiesF23AndRetrocompat(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA)
	x.addAccount("admin", true)
	x.addAccount("zadmin-legacy", false)
	x.addAccount("zadmin-restricted", false)
	x.addAccount("editor-legacy", false)
	x.addAccount("editor-mc", false)
	x.addAccount("viewer-dl", false)
	x.addAccount("viewer-plain", false)
	ctx := t.Context()
	admin := x.caller(x.login("admin"))

	// 1. Defaults & implication helpers.
	zaDef := DefaultZoneCapabilities(ZoneAdmin)
	if !zaDef.ManageCertificates || !zaDef.DownloadCertificates {
		t.Fatalf("zone_admin default must enable ManageCertificates and DownloadCertificates: %+v", zaDef)
	}
	// Saving zone_admin and editor with default F23 capabilities must omit manage_certificates
	// and download_certificates from KindScopedPermission JSON to preserve v0.19.x rolling upgrade (D-0034).
	x.addAccount("zadmin-def-scoped", false)
	x.addAccount("editor-def-scoped", false)
	must[Permission](t)(x.SetZonePermission(ctx, admin, "zadmin-def-scoped", zoneA, PermissionInput{
		Role: ZoneAdmin,
	}, store.Version{}))
	rawZADef := must[store.Item](t)(x.store.Item(ctx, store.ScopedPermissionKey(zoneA, "zadmin-def-scoped")))
	if strings.Contains(string(rawZADef.Value.Data), "manage_certificates") || strings.Contains(string(rawZADef.Value.Data), "download_certificates") {
		t.Fatalf("zone_admin default KindScopedPermission must omit F23 caps for v0.19.x compat: %s", rawZADef.Value.Data)
	}
	must[Permission](t)(x.SetZonePermission(ctx, admin, "editor-def-scoped", zoneA, PermissionInput{
		Role:        Editor,
		RecordRules: []Rule{{Pattern: "web.a.example", Types: []dns.Type{dns.TypeA}}},
	}, store.Version{}))
	rawEdDef := must[store.Item](t)(x.store.Item(ctx, store.ScopedPermissionKey(zoneA, "editor-def-scoped")))
	if strings.Contains(string(rawEdDef.Value.Data), "manage_certificates") || strings.Contains(string(rawEdDef.Value.Data), "download_certificates") {
		t.Fatalf("editor default KindScopedPermission must omit F23 caps for v0.19.x compat: %s", rawEdDef.Value.Data)
	}
	edDef := DefaultZoneCapabilities(Editor)
	if edDef.ManageCertificates || edDef.DownloadCertificates {
		t.Fatalf("editor default must disable ManageCertificates and DownloadCertificates: %+v", edDef)
	}
	vwDef := DefaultZoneCapabilities(Viewer)
	if vwDef.ManageCertificates || vwDef.DownloadCertificates {
		t.Fatalf("viewer default must disable ManageCertificates and DownloadCertificates: %+v", vwDef)
	}
	// ManageCertificates implies DownloadCertificates in Has, Union, Intersect, CapabilitiesFromNames.
	mcOnly := ZoneCapabilities{ManageCertificates: true}
	if !mcOnly.Has("manage_certificates") || !mcOnly.Has("download_certificates") || !mcOnly.Has("download_zone_certificates") {
		t.Fatalf("ManageCertificates must imply download_certificates: %+v", mcOnly)
	}
	if u := (ZoneCapabilities{}).Union(mcOnly); !u.ManageCertificates || !u.DownloadCertificates {
		t.Fatalf("Union with ManageCertificates must set DownloadCertificates: %+v", u)
	}
	if inter := mcOnly.Intersect(ZoneCapabilities{DownloadCertificates: true}); inter.ManageCertificates || !inter.DownloadCertificates {
		t.Fatalf("Intersect(mcOnly, dlOnly) = %+v, want DownloadCertificates=true only", inter)
	}
	if fromName := CapabilitiesFromNames([]string{"manage_certificates"}); !fromName.ManageCertificates || !fromName.DownloadCertificates {
		t.Fatalf("CapabilitiesFromNames([manage_certificates]) = %+v", fromName)
	}
	if fromDL := CapabilitiesFromNames([]string{"download_zone_certificates"}); fromDL.ManageCertificates || !fromDL.DownloadCertificates {
		t.Fatalf("CapabilitiesFromNames([download_zone_certificates]) = %+v", fromDL)
	}
	if !ValidCapabilityName("manage_certificates") || !ValidCapabilityName("download_certificates") || !ValidCapabilityName("download_zone_certificates") {
		t.Fatal("F23 capability names must be valid")
	}

	// 2. D-0034 JSON retrocompatibility: legacy F19 KindScopedPermission for zone_admin without
	// manage_certificates / download_certificates must default both to true!
	legacyZAJSON := `{"role":"zone_admin","views_mode":"all","capabilities":{"manage_dnssec":true,"manage_views":true,"manage_transfers":true,"manage_tsig":true,"manage_groups_binding":true,"manage_generate":true,"manage_options":true}}`
	must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(store.EditItem{
		Key:   store.ScopedPermissionKey(zoneA, "zadmin-legacy"),
		Value: store.Value{Data: json.RawMessage(legacyZAJSON)},
	})))
	pLegacyZA := must[Permission](t)(x.Permission(ctx, admin, "zadmin-legacy", zoneA))
	if !pLegacyZA.Capabilities.ManageCertificates || !pLegacyZA.Capabilities.DownloadCertificates {
		t.Fatalf("legacy zone_admin KindScopedPermission must default F23 caps to true: %+v", pLegacyZA.Capabilities)
	}

	// Legacy F19 KindScopedPermission for editor without F23 fields defaults both to false.
	legacyEdJSON := `{"role":"editor","views_mode":"all","capabilities":{"manage_dnssec":true,"manage_tsig":true,"manage_groups_binding":true}}`
	must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(store.EditItem{
		Key:   store.ScopedPermissionKey(zoneA, "editor-legacy"),
		Value: store.Value{Data: json.RawMessage(legacyEdJSON)},
	})))
	pLegacyEd := must[Permission](t)(x.Permission(ctx, admin, "editor-legacy", zoneA))
	if pLegacyEd.Capabilities.ManageCertificates || pLegacyEd.Capabilities.DownloadCertificates {
		t.Fatalf("legacy editor KindScopedPermission must default F23 caps to false: %+v", pLegacyEd.Capabilities)
	}

	// 3. zone_admin can explicitly restrict manage_certificates=false & download_certificates=false.
	restrictedCaps := DefaultZoneCapabilities(ZoneAdmin)
	restrictedCaps.ManageCertificates = false
	restrictedCaps.DownloadCertificates = false
	pRestr := must[Permission](t)(x.SetZonePermission(ctx, admin, "zadmin-restricted", zoneA, PermissionInput{
		Role:         ZoneAdmin,
		Capabilities: &restrictedCaps,
	}, store.Version{}))
	if pRestr.Capabilities.ManageCertificates || pRestr.Capabilities.DownloadCertificates {
		t.Fatalf("explicitly restricted zone_admin caps = %+v, want both false", pRestr.Capabilities)
	}
	// Reload via reader to verify explicit false persisted (not defaulted back to true).
	pRestrReload := must[Permission](t)(x.Permission(ctx, admin, "zadmin-restricted", zoneA))
	if pRestrReload.Capabilities.ManageCertificates || pRestrReload.Capabilities.DownloadCertificates {
		t.Fatalf("reloaded restricted zone_admin caps = %+v, want both false", pRestrReload.Capabilities)
	}

	// 4. Editor with ManageCertificates=true implicitly gets DownloadCertificates=true.
	pEdMC := must[Permission](t)(x.SetZonePermission(ctx, admin, "editor-mc", zoneA, PermissionInput{
		Role:         Editor,
		Capabilities: &ZoneCapabilities{ManageCertificates: true, DownloadCertificates: false},
	}, store.Version{}))
	if !pEdMC.Capabilities.ManageCertificates || !pEdMC.Capabilities.DownloadCertificates {
		t.Fatalf("editor with ManageCertificates=true must imply DownloadCertificates=true: %+v", pEdMC.Capabilities)
	}

	// 5. Viewer can be granted DownloadCertificates=true, but NOT ManageCertificates or other caps.
	pVwDL := must[Permission](t)(x.SetZonePermission(ctx, admin, "viewer-dl", zoneA, PermissionInput{
		Role:         Viewer,
		Capabilities: &ZoneCapabilities{DownloadCertificates: true},
	}, store.Version{}))
	if pVwDL.Capabilities.ManageCertificates || !pVwDL.Capabilities.DownloadCertificates {
		t.Fatalf("viewer with DownloadCertificates=true got %+v", pVwDL.Capabilities)
	}
	_, err := x.SetZonePermission(ctx, admin, "viewer-plain", zoneA, PermissionInput{
		Role:         Viewer,
		Capabilities: &ZoneCapabilities{ManageCertificates: true},
	}, store.Version{})
	wantField(t, err, "capabilities", ErrCapabilitiesRole)

	_, err = x.SetZonePermission(ctx, admin, "viewer-plain", zoneA, PermissionInput{
		Role:         None,
		ViewsMode:    ViewsModeExplicit,
		Views:        map[string]Role{"internal": Viewer},
		Capabilities: &ZoneCapabilities{DownloadCertificates: true},
	}, store.Version{})
	wantField(t, err, "capabilities", ErrCapabilitiesRole)

	// Corrupt persisted KindScopedPermission for viewer with manage_certificates=true fails closed.
	corruptVwJSON := `{"role":"viewer","views_mode":"all","capabilities":{"manage_certificates":true,"download_certificates":true}}`
	must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(store.EditItem{
		Key:   store.ScopedPermissionKey(zoneA, "viewer-plain"),
		Value: store.Value{Data: json.RawMessage(corruptVwJSON)},
	})))
	if _, err := x.Permission(ctx, admin, "viewer-plain", zoneA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("corrupt viewer manage_certificates must fail closed, got %v", err)
	}
	// Corrupt persisted KindScopedPermission for none with download_certificates=true fails closed.
	corruptNoneJSON := `{"role":"none","views_mode":"explicit","views":{"internal":"viewer"},"capabilities":{"download_certificates":true}}`
	must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(store.EditItem{
		Key:   store.ScopedPermissionKey(zoneA, "viewer-plain"),
		Base:  must[store.Item](t)(x.store.Item(ctx, store.ScopedPermissionKey(zoneA, "viewer-plain"))).Version,
		Value: store.Value{Data: json.RawMessage(corruptNoneJSON)},
	})))
	if _, err := x.Permission(ctx, admin, "viewer-plain", zoneA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("corrupt none download_certificates must fail closed, got %v", err)
	}
}

func TestTenantMaxZoneCertificatesQuota(t *testing.T) {
	x := newTester(t)
	x.addAccount("admin", true)
	x.addAccount("ta", false)
	x.addAccount("temp-ta", false)
	ctx := t.Context()
	admin := x.caller(x.login("admin"))

	// Reject negative and above-max quota values.
	_, err := x.CreateTenant(ctx, admin, TenantInput{
		Slug:   "bad-neg",
		Name:   "Bad",
		Quotas: TenantQuotas{MaxZoneCertificates: -1},
	})
	wantField(t, err, "quotas", ErrQuota)
	_, err = x.CreateTenant(ctx, admin, TenantInput{
		Slug:   "bad-max",
		Name:   "Bad",
		Quotas: TenantQuotas{MaxZoneCertificates: MaxTenantQuotaValue + 1},
	})
	wantField(t, err, "quotas", ErrQuota)

	// Valid tenant with MaxZoneCertificates = 2.
	ten := must[Tenant](t)(x.CreateTenant(ctx, admin, TenantInput{
		Slug:   "acme-co",
		Name:   "Acme Co",
		Quotas: TenantQuotas{MaxZones: 10, MaxZoneCertificates: 2},
	}))
	if ten.Quotas.MaxZoneCertificates != 2 {
		t.Fatalf("MaxZoneCertificates = %d, want 2", ten.Quotas.MaxZoneCertificates)
	}
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "acme-co", "ta", TenantAdmin, store.Version{}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "acme-co", "temp-ta", TenantAdmin, store.Version{}))

	// Create zone assigned to tenant acme-co and a non-tenant zone.
	x.addZone(zoneA, zoneB)
	zaItem := must[store.Item](t)(x.store.Item(ctx, store.ZoneKey(zoneA)))
	must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(
		store.EditItem{Key: store.ZoneKey(zoneA), Base: zaItem.Version, Value: store.Value{Data: json.RawMessage(`{"tenant_id":"acme-co"}`)}},
	)))

	taCaller := x.caller(x.login("ta"))
	if err := taCaller.CheckTenantZoneCertificateQuota(ctx, zoneA, 0); err != nil {
		t.Fatalf("quota 0/2 failed: %v", err)
	}
	if err := taCaller.CheckTenantZoneCertificateQuota(ctx, zoneA, 1); err != nil {
		t.Fatalf("quota 1/2 failed: %v", err)
	}
	wantError(t, taCaller.CheckTenantZoneCertificateQuota(ctx, zoneA, 2), ErrQuotaExceeded)
	wantError(t, taCaller.CheckTenantZoneCertificateQuota(ctx, zoneA, int(^uint(0)>>1)), ErrQuotaExceeded)
	wantField(t, taCaller.CheckTenantZoneCertificateQuota(ctx, zoneA, -1), "quotas", ErrQuota)
	wantField(t, admin.CheckTenantZoneCertificateQuota(ctx, zoneA, -5), "quotas", ErrQuota)
	// Non-tenant zone has no tenant quota.
	if err := taCaller.CheckTenantZoneCertificateQuota(ctx, zoneB, 999); err != nil {
		t.Fatalf("non-tenant zone failed: %v", err)
	}
	// Global Admin bypasses tenant quota.
	if err := admin.CheckTenantZoneCertificateQuota(ctx, zoneA, 100); err != nil {
		t.Fatalf("global admin must bypass tenant quota: %v", err)
	}

	// Update quota to 0 (unlimited) -> now allowed.
	must[Tenant](t)(x.UpdateTenant(ctx, admin, "acme-co", ten.Version, TenantInput{
		Name:   "Acme Co",
		Quotas: TenantQuotas{MaxZones: 10, MaxZoneCertificates: 0},
	}))
	if err := taCaller.CheckTenantZoneCertificateQuota(ctx, zoneA, 500); err != nil {
		t.Fatalf("unlimited quota (0) failed: %v", err)
	}

	// Temporary password session -> ErrPasswordChange.
	_, _, err = x.ResetPassword(ctx, admin, "temp-ta")
	if err != nil {
		t.Fatal(err)
	}
	tmpPwd, _, err := x.ResetPassword(ctx, admin, "temp-ta")
	if err != nil {
		t.Fatal(err)
	}
	tmpSess := must[Session](t)(x.Login(ctx, "temp-ta", tmpPwd, someone)).Value
	wantError(t, x.caller(tmpSess).CheckTenantZoneCertificateQuota(ctx, zoneA, 0), ErrPasswordChange)
}

func TestTokenScopeDownloadZoneCertificatesAndValidation(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA, zoneB)
	x.addAccount("admin", true)
	x.addAccount("zadmin", false)
	x.addAccount("zadmin-nocert", false)
	x.addAccount("ed-plain", false)
	x.addAccount("ed-mail", false)
	x.addAccount("ed-viewonly", false)
	x.addAccount("vw-plain", false)
	x.addAccount("vw-dl", false)
	ctx := t.Context()
	admin := x.caller(x.login("admin"))

	must[Permission](t)(x.SetZonePermission(ctx, admin, "zadmin", zoneA, PermissionInput{Role: ZoneAdmin}, store.Version{}))
	noCertCaps := DefaultZoneCapabilities(ZoneAdmin)
	noCertCaps.ManageCertificates = false
	noCertCaps.DownloadCertificates = false
	must[Permission](t)(x.SetZonePermission(ctx, admin, "zadmin-nocert", zoneA, PermissionInput{
		Role: ZoneAdmin, Capabilities: &noCertCaps,
	}, store.Version{}))
	x.permit("ed-plain", zoneA, Editor)
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ed-mail", zoneA, PermissionInput{
		Role:        Editor,
		RecordRules: []Rule{{Pattern: "mail.a.example", Types: []dns.Type{dns.TypeA, dns.TypeAAAA}}},
	}, store.Version{}))
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ed-viewonly", zoneA, PermissionInput{
		Role:      Editor,
		ViewsMode: ViewsModeExplicit,
		Views:     map[string]Role{DefaultViewKey: None, "internal": Editor},
	}, store.Version{}))
	x.permit("vw-plain", zoneA, Viewer)
	must[Permission](t)(x.SetZonePermission(ctx, admin, "vw-dl", zoneA, PermissionInput{
		Role:         Viewer,
		Capabilities: &ZoneCapabilities{DownloadCertificates: true},
	}, store.Version{}))

	// 1. Default token omits download_zone_certificates and certificates in JSON (D-0034).
	defCaller, defTok, _ := x.token("admin", NewToken{
		Name:  "default-tok",
		Scope: Scope{Role: Administrator, AllZones: true},
	})
	if defTok.Scope.DownloadZoneCertificates || len(defTok.Scope.Certificates) != 0 {
		t.Fatalf("default token scope unexpected: %+v", defTok.Scope)
	}
	rawDef := must[store.Item](t)(x.store.Item(ctx, tokenKey("admin", defTok.ID)))
	if strings.Contains(string(rawDef.Value.Data), "download_zone_certificates") || strings.Contains(string(rawDef.Value.Data), "certificates") {
		t.Fatalf("default token JSON must omit F23 fields: %s", rawDef.Value.Data)
	}
	defIdent := must[Identity](t)(defCaller.Identity(ctx))
	if defIdent.DownloadZoneCertificates || defIdent.HasCertificates {
		t.Fatalf("default token identity unexpected: %+v", defIdent)
	}

	// 2. Reject ACMEOnly combined with DownloadZoneCertificates or Certificates.
	_, _, err := x.CreateToken(ctx, admin, NewToken{
		Name:  "bad-acme-dl",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true, DownloadZoneCertificates: true},
	})
	wantField(t, err, "download_zone_certificates", ErrRulesWithACME)

	_, _, err = x.CreateToken(ctx, admin, NewToken{
		Name:  "bad-acme-certs",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true, Certificates: []string{"default"}},
	})
	wantField(t, err, "certificates", ErrRulesWithACME)

	// Reject ManageKeys / ExportPrivateKeys combined with Certificates (consistent with runtime).
	_, _, err = x.CreateToken(ctx, admin, NewToken{
		Name:  "bad-mk-certs",
		Scope: Scope{Role: Administrator, Zones: []dns.Name{zoneA}, ManageKeys: true, Certificates: []string{"default"}},
	})
	wantField(t, err, "manage_keys", ErrKeyScopeCertificates)
	_, _, err = x.CreateToken(ctx, admin, NewToken{
		Name:  "bad-ek-certs",
		Scope: Scope{Role: Administrator, Zones: []dns.Name{zoneA}, ExportPrivateKeys: true, Certificates: []string{"default"}},
	})
	wantField(t, err, "export_private_keys", ErrKeyScopeCertificates)

	// 3. Validate Certificates entries (reject wildcard, invalid chars, whitespace, "..", > MaxTokenCertificates).
	for i, bad := range []string{"", " default", "*.a.example", "a..example", "-leading", "UPPER/bad", strings.Repeat("a", 129)} {
		_, _, err := x.CreateToken(ctx, admin, NewToken{
			Name:  fmt.Sprintf("bad-cert-%d", i),
			Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true, Certificates: []string{bad}},
		})
		wantField(t, err, "certificates", ErrCertificateID)
	}
	tooMany := make([]string, MaxTokenCertificates+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("cert-%d", i)
	}
	_, _, err = x.CreateToken(ctx, admin, NewToken{
		Name:  "too-many-certs",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true, Certificates: tooMany},
	})
	wantField(t, err, "certificates", ErrTooManyCertificates)

	// 4. Normalize & deduplicate Certificates (trailing dot + uppercase) and sync Capabilities -> DownloadZoneCertificates.
	capCaller, capTok, _ := x.token("admin", NewToken{
		Name: "cap-sync",
		Scope: Scope{
			Role:         Viewer,
			Zones:        []dns.Name{zoneA},
			Capabilities: []string{"download_zone_certificates"},
			Certificates: []string{"Mail.A.Example.", "default", "mail.a.example"},
		},
	})
	if !capTok.Scope.DownloadZoneCertificates || !slices.Equal(capTok.Scope.Certificates, []string{"default", "mail.a.example"}) {
		t.Fatalf("synced token scope = %+v", capTok.Scope)
	}
	capIdent := must[Identity](t)(capCaller.Identity(ctx))
	if !capIdent.DownloadZoneCertificates || !capIdent.HasCertificates {
		t.Fatalf("synced token identity = %+v", capIdent)
	}

	// Viewer token with manage_certificates capability must be rejected.
	_, _, err = x.CreateToken(ctx, admin, NewToken{
		Name:  "bad-vw-mc",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, Capabilities: []string{"manage_certificates"}},
	})
	wantField(t, err, "capabilities", ErrCapabilitiesRole)

	// 5. No privilege escalation (D-0021) when creating download_zone_certificates tokens.
	vwPlainSess := x.caller(x.login("vw-plain"))
	_, _, err = x.CreateToken(ctx, vwPlainSess, NewToken{
		Name:  "vw-plain-dl",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true},
	})
	wantField(t, err, "download_zone_certificates", ErrCapabilityAbove)

	// Viewer WITH download_certificates CAN create Viewer token with download_zone_certificates.
	_, vwDLTok, _ := x.token("vw-dl", NewToken{
		Name:  "vw-dl-tok",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true, Certificates: []string{"default"}},
	})
	if !vwDLTok.Scope.DownloadZoneCertificates {
		t.Fatal("vw-dl token should have DownloadZoneCertificates=true")
	}
	// AllZones on vw-dl also succeeds because account has download_certificates on zoneA.
	_, vwDLAllTok, _ := x.token("vw-dl", NewToken{
		Name:  "vw-dl-all",
		Scope: Scope{Role: Viewer, AllZones: true, DownloadZoneCertificates: true},
	})
	if !vwDLAllTok.Scope.DownloadZoneCertificates {
		t.Fatal("vw-dl AllZones token should succeed")
	}

	// zone_admin with default caps CAN create Viewer download token; restricted zone_admin CANNOT (without self-service cert).
	_, zaTok, _ := x.token("zadmin", NewToken{
		Name:  "za-dl",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true, Certificates: []string{"default"}},
	})
	if !zaTok.Scope.DownloadZoneCertificates {
		t.Fatal("zadmin download token should succeed")
	}
	zaNoCertSess := x.caller(x.login("zadmin-nocert"))
	_, _, err = x.CreateToken(ctx, zaNoCertSess, NewToken{
		Name:  "za-nocert-dl",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true},
	})
	wantField(t, err, "download_zone_certificates", ErrCapabilityAbove)

	// Plain editor WITHOUT Certificates CANNOT create unrestricted zone download token.
	edPlainSess := x.caller(x.login("ed-plain"))
	_, _, err = x.CreateToken(ctx, edPlainSess, NewToken{
		Name:  "ed-plain-zone-dl",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true},
	})
	wantField(t, err, "download_zone_certificates", ErrCapabilityAbove)
	// Plain editor CAN create self-service record download token for a subdomain of zoneA!
	_, edSubTok, _ := x.token("ed-plain", NewToken{
		Name:  "ed-plain-sub-dl",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true, Certificates: []string{"app.a.example"}},
	})
	if !edSubTok.Scope.DownloadZoneCertificates {
		t.Fatal("ed-plain self-service subdomain token should succeed")
	}

	// Record-rules editor (mail.a.example) CAN create download token ONLY for mail.a.example (never default/apex/other).
	edMailSess := x.caller(x.login("ed-mail"))
	_, edMailTok, _ := x.token("ed-mail", NewToken{
		Name:  "ed-mail-ok",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true, Certificates: []string{"mail.a.example"}},
	})
	if !edMailTok.Scope.DownloadZoneCertificates || !slices.Equal(edMailTok.Scope.Certificates, []string{"mail.a.example"}) {
		t.Fatalf("ed-mail token = %+v", edMailTok.Scope)
	}
	// Also works with AllZones when every listed cert is allowed by self-service.
	_, edMailAllTok, _ := x.token("ed-mail", NewToken{
		Name:  "ed-mail-allzones-ok",
		Scope: Scope{Role: Viewer, AllZones: true, DownloadZoneCertificates: true, Certificates: []string{"mail.a.example"}},
	})
	if !edMailAllTok.Scope.DownloadZoneCertificates {
		t.Fatal("ed-mail AllZones self-service token should succeed")
	}
	for _, badCerts := range [][]string{nil, {"default"}, {"a.example"}, {"other.a.example"}, {"mail.a.example", "other.a.example"}} {
		_, _, err := x.CreateToken(ctx, edMailSess, NewToken{
			Name:  fmt.Sprintf("ed-mail-bad-%v", badCerts),
			Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true, Certificates: badCerts},
		})
		wantField(t, err, "download_zone_certificates", ErrCapabilityAbove)
	}
	// AllZones with disallowed cert fails.
	_, _, err = x.CreateToken(ctx, edMailSess, NewToken{
		Name:  "ed-mail-allzones-bad",
		Scope: Scope{Role: Viewer, AllZones: true, DownloadZoneCertificates: true, Certificates: []string{"other.a.example"}},
	})
	wantField(t, err, "download_zone_certificates", ErrCapabilityAbove)

	// View-only editor (@default=none, internal=editor) CANNOT create download_zone_certificates token.
	edViewOnlySess := x.caller(x.login("ed-viewonly"))
	_, _, err = x.CreateToken(ctx, edViewOnlySess, NewToken{
		Name:  "ed-viewonly-bad",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true, Certificates: []string{"mail.a.example"}},
	})
	wantField(t, err, "download_zone_certificates", ErrCapabilityAbove)

	// Group-only token (no zones) cannot have download_zone_certificates.
	must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(
		store.EditItem{Key: store.RecordGroupKey("grp1"), Value: store.Value{Data: json.RawMessage(`{"name":"grp1"}`)}},
	)))
	must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "ed-plain", "grp1", GroupEditor, store.Version{}))
	_, _, err = x.CreateToken(ctx, edPlainSess, NewToken{
		Name:  "grp-only-dl",
		Scope: Scope{Role: Editor, RecordGroups: []string{"grp1"}, DownloadZoneCertificates: true},
	})
	wantField(t, err, "download_zone_certificates", ErrCapabilityAbove)

	// Record-rules editor who ALSO has DownloadCertificates/ManageCertificates on zoneA STILL
	// cannot create a download_zone_certificates token without explicit self-service Certificates
	// or with "default" (Baixo #8).
	x.addAccount("ed-mail-dlcap", false)
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ed-mail-dlcap", zoneA, PermissionInput{
		Role:         Editor,
		Capabilities: &ZoneCapabilities{DownloadCertificates: true, ManageCertificates: true},
		RecordRules:  []Rule{{Pattern: "mail.a.example", Types: []dns.Type{dns.TypeA}}},
	}, store.Version{}))
	edMailDLCapSess := x.caller(x.login("ed-mail-dlcap"))
	for _, tc := range []struct {
		name     string
		allZones bool
		certs    []string
	}{
		{"zone-no-certs", false, nil},
		{"zone-default", false, []string{"default"}},
		{"allzones-no-certs", true, nil},
		{"allzones-default", true, []string{"default"}},
	} {
		sc := Scope{Role: Viewer, DownloadZoneCertificates: true, Certificates: tc.certs}
		if tc.allZones {
			sc.AllZones = true
		} else {
			sc.Zones = []dns.Name{zoneA}
		}
		_, _, err := x.CreateToken(ctx, edMailDLCapSess, NewToken{Name: "ed-mail-dlcap-" + tc.name, Scope: sc})
		wantField(t, err, "download_zone_certificates", ErrCapabilityAbove)
	}
	_, edMailDLCapOK, _ := x.token("ed-mail-dlcap", NewToken{
		Name:  "ed-mail-dlcap-ok",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true, Certificates: []string{"mail.a.example"}},
	})
	if !edMailDLCapOK.Scope.DownloadZoneCertificates {
		t.Fatal("ed-mail-dlcap self-service token for mail.a.example should succeed")
	}

	// 6. Corrupt persisted tokens fail closed on decode (D-0034).
	for i, badJSON := range []string{
		`{"name":"c1","role":"editor","all_zones":true,"zones":[],"acme_only":true,"download_zone_certificates":true}`,
		`{"name":"c2","role":"editor","all_zones":true,"zones":[],"acme_only":true,"certificates":["default"]}`,
		`{"name":"c3","role":"viewer","all_zones":true,"zones":[],"certificates":["*.a.example"]}`,
		`{"name":"c4","role":"administrator","all_zones":true,"zones":[],"manage_keys":true,"certificates":["default"]}`,
		`{"name":"c5","role":"administrator","all_zones":true,"zones":[],"export_private_keys":true,"certificates":["default"]}`,
	} {
		id, val := newTokenValue()
		dig := digestOf(val)
		must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(store.EditItem{
			Key:     tokenKey("admin", id),
			Value:   store.Value{Data: json.RawMessage(badJSON)},
			Private: dig[:],
		})))
		if _, err := x.Token(ctx, val, store.SourceAPI); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("corrupt token %d: got %v, want ErrUnauthenticated", i, err)
		}
	}
}

func TestKeyPolicyAndZoneCertAuthorizationMatrix(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA, zoneB)
	x.addAccount("admin", true)
	x.addAccount("zadmin", false)
	x.addAccount("zadmin-nodl", false)
	x.addAccount("ed-plain", false)
	x.addAccount("ed-mc", false)
	x.addAccount("ed-dl", false)
	x.addAccount("ed-mail", false)
	x.addAccount("ed-wild", false)
	x.addAccount("ed-viewonly", false)
	x.addAccount("vw-plain", false)
	x.addAccount("vw-dl", false)
	x.addAccount("outsider", false)
	ctx := t.Context()
	admin := x.caller(x.login("admin"))

	// Verify default KeyPolicy exact values (specs/025 §8.A, D-0074).
	defPol := DefaultKeyPolicy()
	if defPol.RequireReauthForDownload || defPol.RequireEncryptedExport || defPol.ZoneCertRequireSpecialCapability ||
		!defPol.RequireSpecialTokenCapability || !defPol.MCPZoneCertificatesPrivateKey {
		t.Fatalf("DefaultKeyPolicy unexpected: %+v", defPol)
	}
	if x.KeyPolicy() != defPol {
		t.Fatalf("initial Manager.KeyPolicy = %+v, want %+v", x.KeyPolicy(), defPol)
	}
	if x.RequiresEncryptedExport() {
		t.Fatal("default RequiresEncryptedExport must be false")
	}
	if !x.MCPZoneCertificatesPrivateKeyAllowed() {
		t.Fatal("default MCPZoneCertificatesPrivateKeyAllowed must be true")
	}
	fromCfg := KeyPolicyFromConfig(config.KeysConfig{
		RequireReauthForDownload:         true,
		RequireEncryptedExport:           true,
		ZoneCertRequireSpecialCapability: true,
		RequireSpecialTokenCapability:    false,
	}, config.MCPConfig{
		ZoneCertificatesPrivateKey: false,
	})
	if !fromCfg.RequireReauthForDownload || !fromCfg.RequireEncryptedExport || !fromCfg.ZoneCertRequireSpecialCapability ||
		fromCfg.RequireSpecialTokenCapability || fromCfg.MCPZoneCertificatesPrivateKey {
		t.Fatalf("KeyPolicyFromConfig unexpected: %+v", fromCfg)
	}

	// Setup permissions across roles.
	must[Permission](t)(x.SetZonePermission(ctx, admin, "zadmin", zoneA, PermissionInput{Role: ZoneAdmin}, store.Version{}))
	noDL := DefaultZoneCapabilities(ZoneAdmin)
	noDL.ManageCertificates = false
	noDL.DownloadCertificates = false
	must[Permission](t)(x.SetZonePermission(ctx, admin, "zadmin-nodl", zoneA, PermissionInput{
		Role: ZoneAdmin, Capabilities: &noDL,
	}, store.Version{}))
	x.permit("ed-plain", zoneA, Editor)
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ed-mc", zoneA, PermissionInput{
		Role: Editor, Capabilities: &ZoneCapabilities{ManageCertificates: true},
	}, store.Version{}))
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ed-dl", zoneA, PermissionInput{
		Role: Editor, Capabilities: &ZoneCapabilities{DownloadCertificates: true},
	}, store.Version{}))
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ed-mail", zoneA, PermissionInput{
		Role:        Editor,
		RecordRules: []Rule{{Pattern: "mail.a.example", Types: []dns.Type{dns.TypeA, dns.TypeAAAA}}},
	}, store.Version{}))
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ed-wild", zoneA, PermissionInput{
		Role:        Editor,
		RecordRules: []Rule{{Pattern: "*.apps.a.example", Types: []dns.Type{dns.TypeA}}},
	}, store.Version{}))
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ed-viewonly", zoneA, PermissionInput{
		Role:      Editor,
		ViewsMode: ViewsModeExplicit,
		Views:     map[string]Role{DefaultViewKey: None, "internal": Editor},
	}, store.Version{}))
	x.permit("vw-plain", zoneA, Viewer)
	must[Permission](t)(x.SetZonePermission(ctx, admin, "vw-dl", zoneA, PermissionInput{
		Role:         Viewer,
		Capabilities: &ZoneCapabilities{DownloadCertificates: true},
	}, store.Version{}))

	// Sessions
	zaSess := x.caller(x.login("zadmin"))
	zaNoDLSess := x.caller(x.login("zadmin-nodl"))
	edPlainSess := x.caller(x.login("ed-plain"))
	edMCSess := x.caller(x.login("ed-mc"))
	edDLSess := x.caller(x.login("ed-dl"))
	edMailSess := x.caller(x.login("ed-mail"))
	edWildSess := x.caller(x.login("ed-wild"))
	edViewOnlySess := x.caller(x.login("ed-viewonly"))
	vwPlainSess := x.caller(x.login("vw-plain"))
	vwDLSess := x.caller(x.login("vw-dl"))
	outsiderSess := x.caller(x.login("outsider"))

	// Tokens (API and MCP)
	adminTok, _, adminTokVal := x.token("admin", NewToken{Name: "adm-tok", Scope: Scope{Role: Administrator, AllZones: true}})
	adminMCP := must[*Caller](t)(x.Token(ctx, adminTokVal, store.SourceMCP))
	adminDLTok, _, adminDLVal := x.token("admin", NewToken{
		Name:  "adm-dl-tok",
		Scope: Scope{Role: Administrator, AllZones: true, DownloadZoneCertificates: true},
	})
	adminDLMCP := must[*Caller](t)(x.Token(ctx, adminDLVal, store.SourceMCP))
	acmeTok, _, _ := x.token("admin", NewToken{
		Name:  "acme-tok",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true},
	})
	zaTok, _, _ := x.token("zadmin", NewToken{Name: "za-tok", Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{zoneA}}})
	zaViewerPlainTok, _, _ := x.token("zadmin", NewToken{Name: "za-vw-plain", Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}}})
	zaViewerDLTok, _, _ := x.token("zadmin", NewToken{
		Name:  "za-vw-dl",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true, Certificates: []string{"default"}},
	})
	edDLTok, _, _ := x.token("ed-dl", NewToken{Name: "ed-dl-tok", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}}})
	edMailTok, _, _ := x.token("ed-mail", NewToken{Name: "ed-mail-tok", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}}})
	edMailViewerDLTok, _, _ := x.token("ed-mail", NewToken{
		Name:  "ed-mail-vw-dl",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true, Certificates: []string{"mail.a.example"}},
	})
	edMailRestrictedTok, _, _ := x.token("ed-plain", NewToken{
		Name: "ed-plain-rule-tok",
		Scope: Scope{
			Role:  Editor,
			Zones: []dns.Name{zoneA},
			Rules: []Rule{{Pattern: "mail.a.example", Types: []dns.Type{dns.TypeA}}},
		},
	})
	vwDLTok, _, _ := x.token("vw-dl", NewToken{
		Name:  "vw-dl-tok",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true},
	})
	vwDLPlainTok, _, _ := x.token("vw-dl", NewToken{
		Name:  "vw-dl-plain-tok",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}},
	})
	tsigCaller := x.Key("admin", Scope{Role: Administrator, AllZones: true, DownloadZoneCertificates: true})

	mailFQDN := mustName("mail.a.example.")
	otherFQDN := mustName("other.a.example.")
	wildFQDN := mustName("*.a.example.")
	appFQDN := mustName("api.apps.a.example.")

	// --- MODE 1: Default KeyPolicy (simplified: no reauth, no passphrase, no special zone-cert cap, MCP enabled) ---
	if req, err := x.RequiresReauth(ctx, admin); err != nil || req {
		t.Fatalf("default RequiresReauth(web session) = (%v, %v), want (false, nil)", req, err)
	}
	if req, err := adminTok.RequiresReauth(ctx); err != nil || req {
		t.Fatalf("default RequiresReauth(token) = (%v, %v), want (false, nil)", req, err)
	}
	if _, err := x.RequiresReauth(ctx, nil); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("nil caller RequiresReauth = %v, want ErrUnauthenticated", err)
	}

	// Zone certificate management checks.
	for _, tc := range []struct {
		name string
		c    *Caller
		want error
	}{
		{"admin-sess", admin, nil},
		{"operator", x.Operator(), nil},
		{"admin-tok", adminTok, nil},
		{"za-sess", zaSess, nil},
		{"za-tok", zaTok, nil},
		{"ed-mc-sess", edMCSess, nil},
		{"za-nodl-sess", zaNoDLSess, ErrForbidden},
		{"ed-plain-sess", edPlainSess, ErrForbidden},
		{"ed-dl-sess", edDLSess, ErrForbidden},
		{"ed-mail-sess", edMailSess, ErrForbidden},
		{"ed-viewonly-sess", edViewOnlySess, ErrViewAccessDenied},
		{"vw-plain-sess", vwPlainSess, ErrForbidden},
		{"vw-dl-sess", vwDLSess, ErrForbidden},
		{"za-vw-dl-tok", zaViewerDLTok, ErrForbidden},
		{"acme-tok", acmeTok, ErrForbidden},
		{"tsig", tsigCaller, ErrForbidden},
		{"outsider", outsiderSess, ErrNotFound},
	} {
		t.Run("default-manage-zone-"+tc.name, func(t *testing.T) {
			wantError(t, tc.c.CanManageZoneCertificate(ctx, zoneA), tc.want)
		})
	}

	// Zone certificate download checks (default mode: no reauth for sessions, no special cap for non-viewer tokens).
	for _, tc := range []struct {
		name   string
		c      *Caller
		certID string
		want   error
	}{
		{"admin-sess-no-reauth", admin, "default", nil},
		{"operator", x.Operator(), "default", nil},
		{"admin-tok", adminTok, "default", nil},
		{"admin-mcp", adminMCP, "default", nil},
		{"za-sess", zaSess, "default", nil},
		{"za-tok", zaTok, "default", nil},
		{"za-vw-plain-tok", zaViewerPlainTok, "default", ErrForbidden},
		{"za-vw-dl-tok-allowed", zaViewerDLTok, "default", nil},
		{"za-vw-dl-tok-denied-other", zaViewerDLTok, "mail.a.example", ErrForbidden},
		{"ed-mc-sess", edMCSess, "default", nil},
		{"ed-dl-sess", edDLSess, "default", nil},
		{"ed-dl-tok", edDLTok, "default", nil},
		{"ed-plain-sess", edPlainSess, "default", ErrForbidden},
		{"ed-mail-sess", edMailSess, "default", ErrForbidden},
		{"ed-viewonly-sess", edViewOnlySess, "default", ErrViewAccessDenied},
		{"za-nodl-sess", zaNoDLSess, "default", ErrForbidden},
		{"vw-plain-sess", vwPlainSess, "default", ErrForbidden},
		{"vw-dl-sess", vwDLSess, "default", nil},
		{"vw-dl-tok", vwDLTok, "default", nil},
		{"vw-dl-plain-tok", vwDLPlainTok, "default", ErrForbidden},
		{"acme-tok", acmeTok, "default", ErrForbidden},
		{"tsig", tsigCaller, "default", ErrForbidden},
		{"outsider", outsiderSess, "default", ErrNotFound},
	} {
		t.Run("default-download-zone-"+tc.name, func(t *testing.T) {
			wantError(t, tc.c.CanDownloadZoneCertificate(ctx, zoneA, tc.certID), tc.want)
		})
	}

	// Self-service per-record certificate checks (specs/025 §3.B, §8.B).
	for _, tc := range []struct {
		name     string
		c        *Caller
		fqdn     dns.Name
		dns01    bool
		wantMng  error
		wantDown error
	}{
		{"admin-dns01-off", admin, mailFQDN, false, nil, nil},
		{"ed-mail-own-dns01-on", edMailSess, mailFQDN, true, nil, nil},
		{"ed-mail-own-dns01-off", edMailSess, mailFQDN, false, ErrForbidden, ErrForbidden},
		{"ed-mail-other-host", edMailSess, otherFQDN, true, ErrForbidden, ErrForbidden},
		{"ed-mail-wildcard", edMailSess, wildFQDN, true, ErrForbidden, ErrForbidden},
		{"ed-mail-apex", edMailSess, zoneA, true, ErrForbidden, ErrForbidden},
		{"ed-mail-wrong-zone", edMailSess, mustName("mail.b.example."), true, ErrForbidden, ErrForbidden},
		{"ed-wild-matching-sub", edWildSess, appFQDN, true, nil, nil},
		{"ed-wild-base-denied", edWildSess, mustName("apps.a.example."), true, ErrForbidden, ErrForbidden},
		{"ed-wild-wildcard-denied", edWildSess, mustName("*.apps.a.example."), true, ErrForbidden, ErrForbidden},
		{"ed-plain-sub-dns01-on", edPlainSess, mailFQDN, true, nil, nil},
		{"ed-plain-apex-denied", edPlainSess, zoneA, true, ErrForbidden, ErrForbidden},
		{"ed-plain-wildcard-denied", edPlainSess, wildFQDN, true, ErrForbidden, ErrForbidden},
		{"ed-plain-rule-tok-mail", edMailRestrictedTok, mailFQDN, true, nil, nil},
		{"ed-plain-rule-tok-other", edMailRestrictedTok, otherFQDN, true, ErrForbidden, ErrForbidden},
		{"ed-mail-tok-default-mode", edMailTok, mailFQDN, true, nil, nil},
		{"ed-mail-vw-dl-tok-mail", edMailViewerDLTok, mailFQDN, true, ErrForbidden, nil},
		{"ed-mail-vw-dl-tok-other", edMailViewerDLTok, otherFQDN, true, ErrForbidden, ErrForbidden},
		{"ed-viewonly-denied", edViewOnlySess, mailFQDN, true, ErrViewAccessDenied, ErrViewAccessDenied},
		{"vw-plain-denied", vwPlainSess, mailFQDN, true, ErrForbidden, ErrForbidden},
		{"vw-dl-download-only", vwDLSess, mailFQDN, true, ErrForbidden, nil},
		{"acme-tok-denied", acmeTok, mailFQDN, true, ErrForbidden, ErrForbidden},
		{"outsider-not-found", outsiderSess, mailFQDN, true, ErrNotFound, ErrNotFound},
	} {
		t.Run("record-self-service-"+tc.name, func(t *testing.T) {
			wantError(t, tc.c.CanManageRecordCertificate(ctx, zoneA, tc.fqdn, tc.dns01), tc.wantMng)
			wantError(t, tc.c.CanDownloadRecordCertificate(ctx, zoneA, tc.fqdn, tc.fqdn.Lower().String(), tc.dns01), tc.wantDown)
		})
	}

	// Managed keys (zone, record-owned zone key, global) in default mode.
	wantError(t, zaSess.CanManageZoneManagedKey(ctx, zoneA, "default", dns.Name{}, false), nil)
	wantError(t, zaSess.CanDownloadZoneManagedKey(ctx, zoneA, "default", dns.Name{}, false), nil)
	wantError(t, zaSess.CanManageZoneManagedKey(ctx, zoneA, "", dns.Name{}, false), ErrForbidden)
	wantError(t, zaSess.CanManageZoneManagedKey(ctx, zoneA, "../bad", dns.Name{}, false), ErrForbidden)
	wantError(t, zaSess.CanDownloadZoneManagedKey(ctx, zoneA, "", dns.Name{}, false), ErrForbidden)
	wantError(t, zaSess.CanDownloadZoneManagedKey(ctx, zoneA, "bad/key", dns.Name{}, false), ErrForbidden)
	wantError(t, edMailSess.CanManageZoneManagedKey(ctx, zoneA, "default", dns.Name{}, true), ErrForbidden)
	// Alto #1: keyID == "default" (and uppercase / empty / invalid) MUST NEVER fall back to record self-service!
	wantError(t, edMailSess.CanManageZoneManagedKey(ctx, zoneA, store.DefaultManagedKeyID, mailFQDN, true), ErrForbidden)
	wantError(t, edMailSess.CanManageZoneManagedKey(ctx, zoneA, "DEFAULT", mailFQDN, true), ErrForbidden)
	wantError(t, edMailSess.CanManageZoneManagedKey(ctx, zoneA, "", mailFQDN, true), ErrForbidden)
	wantError(t, edMailSess.CanManageZoneManagedKey(ctx, zoneA, "bad/key", mailFQDN, true), ErrForbidden)
	wantError(t, edMailSess.CanDownloadZoneManagedKey(ctx, zoneA, store.DefaultManagedKeyID, mailFQDN, true), ErrForbidden)
	wantError(t, edMailSess.CanDownloadZoneManagedKey(ctx, zoneA, "DEFAULT", mailFQDN, true), ErrForbidden)
	wantError(t, edMailSess.CanDownloadZoneManagedKey(ctx, zoneA, "", mailFQDN, true), ErrForbidden)
	wantError(t, edMailSess.CanDownloadZoneManagedKey(ctx, zoneA, "bad/key", mailFQDN, true), ErrForbidden)
	wantError(t, edMailViewerDLTok.CanDownloadZoneManagedKey(ctx, zoneA, store.DefaultManagedKeyID, mailFQDN, true), ErrForbidden)
	wantError(t, edMailViewerDLTok.CanDownloadZoneManagedKey(ctx, zoneA, "DEFAULT", mailFQDN, true), ErrForbidden)
	wantError(t, edMailViewerDLTok.CanDownloadZoneManagedKey(ctx, zoneA, "", mailFQDN, true), ErrForbidden)
	zaMailOnlyTok, _, _ := x.token("zadmin", NewToken{
		Name:  "za-mail-only-cert-tok",
		Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{zoneA}, DownloadZoneCertificates: true, Certificates: []string{"mail.a.example"}},
	})
	wantError(t, zaMailOnlyTok.CanManageZoneManagedKey(ctx, zoneA, store.DefaultManagedKeyID, mailFQDN, true), ErrForbidden)
	wantError(t, zaMailOnlyTok.CanDownloadZoneManagedKey(ctx, zoneA, store.DefaultManagedKeyID, mailFQDN, true), ErrForbidden)
	wantError(t, zaMailOnlyTok.CanDownloadZoneManagedKey(ctx, zoneA, "mail-key", mailFQDN, true), nil)
	wantError(t, edMailSess.CanManageZoneManagedKey(ctx, zoneA, "mail-key", mailFQDN, true), nil)
	wantError(t, edMailSess.CanDownloadZoneManagedKey(ctx, zoneA, "mail-key", mailFQDN, true), nil)
	wantError(t, edMailSess.CanManageZoneManagedKey(ctx, zoneA, "mail-key", otherFQDN, true), ErrForbidden)
	wantError(t, edMailViewerDLTok.CanDownloadZoneManagedKey(ctx, zoneA, "mail-key", mailFQDN, true), nil)
	wantError(t, edMailViewerDLTok.CanDownloadZoneManagedKey(ctx, zoneA, "default", dns.Name{}, true), ErrForbidden)
	wantError(t, outsiderSess.CanManageZoneManagedKey(ctx, zoneA, "mail-key", mailFQDN, true), ErrNotFound)
	wantError(t, edViewOnlySess.CanDownloadZoneManagedKey(ctx, zoneA, "mail-key", mailFQDN, true), ErrViewAccessDenied)

	// Alto #2: self-service rules allow ONLY A, AAAA, CNAME, SVCB, HTTPS (never TXT/MX/CAA/NS)
	// and block ACME validation prefixes (_acme-challenge, _acme-challenge_*, _validation-persist).
	x.addAccount("ed-txt-wild", false)
	x.addAccount("ed-txt-exact", false)
	x.addAccount("ed-https-exact", false)
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ed-txt-wild", zoneA, PermissionInput{
		Role:        Editor,
		RecordRules: []Rule{{Pattern: "*.a.example", Types: []dns.Type{dns.TypeTXT}}},
	}, store.Version{}))
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ed-txt-exact", zoneA, PermissionInput{
		Role:        Editor,
		RecordRules: []Rule{{Pattern: "mail.a.example", Types: []dns.Type{dns.TypeTXT, dns.TypeMX, dns.TypeCAA}}},
	}, store.Version{}))
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ed-https-exact", zoneA, PermissionInput{
		Role:        Editor,
		RecordRules: []Rule{{Pattern: "svc.a.example", Types: []dns.Type{dns.TypeHTTPS}}},
	}, store.Version{}))
	edTXTWildSess := x.caller(x.login("ed-txt-wild"))
	edTXTExactSess := x.caller(x.login("ed-txt-exact"))
	edHTTPSExactSess := x.caller(x.login("ed-https-exact"))
	wantError(t, edTXTWildSess.CanManageRecordCertificate(ctx, zoneA, mailFQDN, true), ErrForbidden)
	wantError(t, edTXTWildSess.CanDownloadRecordCertificate(ctx, zoneA, mailFQDN, "mail.a.example", true), ErrForbidden)
	wantError(t, edTXTExactSess.CanManageRecordCertificate(ctx, zoneA, mailFQDN, true), ErrForbidden)
	wantError(t, edTXTExactSess.CanDownloadRecordCertificate(ctx, zoneA, mailFQDN, "mail.a.example", true), ErrForbidden)
	wantError(t, edHTTPSExactSess.CanManageRecordCertificate(ctx, zoneA, mustName("svc.a.example."), true), nil)
	wantError(t, edHTTPSExactSess.CanDownloadRecordCertificate(ctx, zoneA, mustName("svc.a.example."), "svc.a.example", true), nil)
	for _, acmeName := range []string{
		"_acme-challenge.mail.a.example.",
		"sub._acme-challenge.mail.a.example.",
		"_acme-challenge_acct1.mail.a.example.",
		"_validation-persist.mail.a.example.",
		"_validation-persist_v1.mail.a.example.",
	} {
		n := mustName(acmeName)
		wantError(t, edPlainSess.CanManageRecordCertificate(ctx, zoneA, n, true), ErrForbidden)
		wantError(t, edPlainSess.CanDownloadRecordCertificate(ctx, zoneA, n, n.Lower().String(), true), ErrForbidden)
	}

	// Médio #5 (task 162) + Front C Médio #2 (task 175): view-restricted tokens (len(Views) > 0)
	// without download_zone_certificates MUST NOT download zone "default" cert OR per-record
	// self-service certs, while keeping permission when download_zone_certificates: true + @default access.
	zaViewNoDLTok, _, _ := x.token("zadmin", NewToken{
		Name:  "za-view-nodl",
		Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{zoneA}, Views: map[dns.Name][]string{zoneA: {DefaultViewKey}}},
	})
	zaViewWithDLTok, _, _ := x.token("zadmin", NewToken{
		Name:  "za-view-withdl",
		Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{zoneA}, Views: map[dns.Name][]string{zoneA: {DefaultViewKey}}, DownloadZoneCertificates: true},
	})
	wantError(t, zaViewNoDLTok.CanManageZoneCertificate(ctx, zoneA), ErrForbidden)
	wantError(t, zaViewNoDLTok.CanDownloadZoneCertificate(ctx, zoneA, "default"), ErrForbidden)
	wantError(t, zaViewNoDLTok.CanDownloadRecordCertificate(ctx, zoneA, mailFQDN, "mail.a.example", false), ErrForbidden)
	wantError(t, zaViewNoDLTok.CanDownloadRecordCertificate(ctx, zoneA, mailFQDN, "mail.a.example", true), ErrForbidden)
	wantError(t, zaViewWithDLTok.CanDownloadZoneCertificate(ctx, zoneA, "default"), nil)
	wantError(t, zaViewWithDLTok.CanDownloadRecordCertificate(ctx, zoneA, mailFQDN, "mail.a.example", false), nil)

	// Médio #3 baseline: Check(DownloadZoneCertificates) with MCP allowed in default mode.
	wantError(t, adminMCP.Check(ctx, Request{Action: DownloadZoneCertificates, Zone: zoneA}), nil)

	wantError(t, admin.CanManageGlobalManagedKey(ctx), nil)
	wantError(t, admin.CanDownloadGlobalManagedKey(ctx), nil)
	wantError(t, x.Operator().CanDownloadGlobalManagedKey(ctx), nil)
	wantError(t, adminTok.CanManageGlobalManagedKey(ctx), nil)
	wantError(t, adminTok.CanDownloadGlobalManagedKey(ctx), nil)
	wantError(t, adminMCP.CanDownloadGlobalManagedKey(ctx), nil)
	wantError(t, zaSess.CanManageGlobalManagedKey(ctx), ErrForbidden)
	wantError(t, zaSess.CanDownloadGlobalManagedKey(ctx), ErrForbidden)
	wantError(t, acmeTok.CanManageGlobalManagedKey(ctx), ErrForbidden)

	// --- MODE 2: Hardened KeyPolicy (each flag enabled and tested!) ---
	hardened := KeyPolicy{
		RequireReauthForDownload:         true,
		RequireEncryptedExport:           true,
		ZoneCertRequireSpecialCapability: true,
		RequireSpecialTokenCapability:    true,
		MCPZoneCertificatesPrivateKey:    false,
	}
	x.SetKeyPolicy(hardened)

	if !x.RequiresEncryptedExport() {
		t.Fatal("hardened RequiresEncryptedExport must be true")
	}
	if x.MCPZoneCertificatesPrivateKeyAllowed() {
		t.Fatal("hardened MCPZoneCertificatesPrivateKeyAllowed must be false")
	}
	if req, err := x.RequiresReauth(ctx, admin); err != nil || !req {
		t.Fatalf("hardened RequiresReauth(web session) = (%v, %v), want (true, nil)", req, err)
	}
	if req, err := x.RequiresReauth(ctx, adminTok); err != nil || req {
		t.Fatalf("hardened RequiresReauth(API token) = (%v, %v), want (false, nil)", req, err)
	}
	if req, err := x.RequiresReauth(ctx, x.Operator()); err != nil || req {
		t.Fatalf("hardened RequiresReauth(operator) = (%v, %v), want (false, nil)", req, err)
	}

	// Web sessions without reauth now receive ErrReauthRequired on all 025 private-key downloads.
	wantError(t, admin.CanDownloadZoneCertificate(ctx, zoneA, "default"), ErrReauthRequired)
	wantError(t, zaSess.CanDownloadZoneCertificate(ctx, zoneA, "default"), ErrReauthRequired)
	wantError(t, edMailSess.CanDownloadRecordCertificate(ctx, zoneA, mailFQDN, "mail.a.example", true), ErrReauthRequired)
	wantError(t, edMailSess.CanDownloadZoneManagedKey(ctx, zoneA, "mail-key", mailFQDN, true), ErrReauthRequired)
	wantError(t, admin.CanDownloadGlobalManagedKey(ctx), ErrReauthRequired)

	// After Reauthenticate, web sessions succeed!
	must[time.Time](t)(x.Reauthenticate(ctx, admin, secret(testPassword), someone))
	must[time.Time](t)(x.Reauthenticate(ctx, edMailSess, secret(testPassword), someone))
	wantError(t, admin.CanDownloadZoneCertificate(ctx, zoneA, "default"), nil)
	wantError(t, admin.CanDownloadGlobalManagedKey(ctx), nil)
	wantError(t, edMailSess.CanDownloadRecordCertificate(ctx, zoneA, mailFQDN, "mail.a.example", true), nil)
	wantError(t, edMailSess.CanDownloadZoneManagedKey(ctx, zoneA, "mail-key", mailFQDN, true), nil)

	// ZoneCertRequireSpecialCapability=true blocks tokens WITHOUT DownloadZoneCertificates (even admin/zone_admin/editor
	// and even an admin token with ExportPrivateKeys: true — Médio #4!).
	adminExport020Tok, _, _ := x.token("admin", NewToken{
		Name:  "adm-export-020-only",
		Scope: Scope{Role: Administrator, AllZones: true, ExportPrivateKeys: true},
	})
	wantError(t, adminTok.CanDownloadZoneCertificate(ctx, zoneA, "default"), ErrForbidden)
	wantError(t, zaTok.CanDownloadZoneCertificate(ctx, zoneA, "default"), ErrForbidden)
	wantError(t, edDLTok.CanDownloadZoneCertificate(ctx, zoneA, "default"), ErrForbidden)
	wantError(t, edMailTok.CanDownloadRecordCertificate(ctx, zoneA, mailFQDN, "mail.a.example", true), ErrForbidden)
	wantError(t, adminTok.CanDownloadGlobalManagedKey(ctx), ErrForbidden)
	wantError(t, adminExport020Tok.CanDownloadGlobalManagedKey(ctx), ErrForbidden)

	// Tokens WITH DownloadZoneCertificates=true still succeed over API!
	wantError(t, adminDLTok.CanDownloadZoneCertificate(ctx, zoneA, "default"), nil)
	wantError(t, adminDLTok.CanDownloadGlobalManagedKey(ctx), nil)
	wantError(t, zaViewerDLTok.CanDownloadZoneCertificate(ctx, zoneA, "default"), nil)
	wantError(t, edMailViewerDLTok.CanDownloadRecordCertificate(ctx, zoneA, mailFQDN, "mail.a.example", true), nil)

	// MCPZoneCertificatesPrivateKey=false blocks ALL MCP tokens (even admin with DownloadZoneCertificates=true!),
	// including via Caller.Check(Request{Action: DownloadZoneCertificates}) (Médio #3).
	wantError(t, adminMCP.CanDownloadZoneCertificate(ctx, zoneA, "default"), ErrForbidden)
	wantError(t, adminDLMCP.CanDownloadZoneCertificate(ctx, zoneA, "default"), ErrForbidden)
	wantError(t, adminDLMCP.Check(ctx, Request{Action: DownloadZoneCertificates, Zone: zoneA}), ErrForbidden)
	wantError(t, adminMCP.Check(ctx, Request{Action: DownloadZoneCertificates, Zone: zoneA}), ErrForbidden)
	wantError(t, adminDLMCP.CanDownloadRecordCertificate(ctx, zoneA, mailFQDN, "mail.a.example", true), ErrForbidden)
	wantError(t, adminDLMCP.CanDownloadZoneManagedKey(ctx, zoneA, "default", dns.Name{}, true), ErrForbidden)
	wantError(t, adminDLMCP.CanDownloadGlobalManagedKey(ctx), ErrForbidden)

	// Verify Caller.Edit / requestOf for F23 store kinds.
	if r := requestOf(store.EditItem{Key: store.ZoneCertificateKey(zoneA, "default")}); r.Action != ManageZoneCertificates || r.Zone != zoneA {
		t.Fatalf("requestOf(KindZoneCertificate) = %+v", r)
	}
	if r := requestOf(store.EditItem{Key: store.ZoneCertificateVersionKey(zoneA, "default", 1)}); r.Action != ManageZoneCertificates || r.Zone != zoneA {
		t.Fatalf("requestOf(KindZoneCertificateVersion) = %+v", r)
	}
	if r := requestOf(store.EditItem{Key: store.ManagedKeyKey(zoneA, "default")}); r.Action != ManageZoneCertificates || r.Zone != zoneA {
		t.Fatalf("requestOf(zone KindManagedKey) = %+v", r)
	}
	if r := requestOf(store.EditItem{Key: store.ManagedKeyKey(dns.Name{}, "global-k")}); r.Action != ManageZoneCertAccounts {
		t.Fatalf("requestOf(global KindManagedKey) = %+v", r)
	}
	if r := requestOf(store.EditItem{Key: store.ZoneCertAccountKey("letsencrypt")}); r.Action != ManageZoneCertAccounts {
		t.Fatalf("requestOf(KindZoneCertAccount) = %+v", r)
	}
	wantError(t, admin.Check(ctx, Request{Action: ManageZoneCertificates, Zone: zoneA}), nil)
	wantError(t, admin.Check(ctx, Request{Action: DownloadZoneCertificates, Zone: zoneA}), nil)
	wantError(t, admin.Check(ctx, Request{Action: ManageZoneCertAccounts}), nil)
	wantError(t, zaSess.Check(ctx, Request{Action: ManageZoneCertAccounts}), ErrForbidden)

	// Concurrent SetKeyPolicy / KeyPolicy / CanDownloadZoneCertificate safety under -race.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 25 {
				if (id+j)%2 == 0 {
					x.SetKeyPolicy(DefaultKeyPolicy())
				} else {
					x.SetKeyPolicy(hardened)
				}
				_ = x.KeyPolicy()
				_ = adminDLTok.CanDownloadZoneCertificate(ctx, zoneA, "default")
			}
		}(i)
	}
	wg.Wait()
}

func TestKeyPolicyManagerOptionsAndNilCallers(t *testing.T) {
	s, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	custom := KeyPolicy{
		RequireReauthForDownload:         false,
		RequireEncryptedExport:           true,
		ZoneCertRequireSpecialCapability: true,
		RequireSpecialTokenCapability:    false,
		MCPZoneCertificatesPrivateKey:    false,
	}
	m := New(s, Options{KeyPolicy: &custom})
	defer m.Close()

	if got := m.KeyPolicy(); got != custom {
		t.Fatalf("Options.KeyPolicy = %+v, want %+v", got, custom)
	}
	ctx := t.Context()
	var nilCaller *Caller
	wantError(t, nilCaller.CanManageKeys020(ctx), ErrUnauthenticated)
	wantError(t, nilCaller.CanExportPrivateKeys020(ctx), ErrUnauthenticated)
	wantError(t, nilCaller.CanManageZoneCertificate(ctx, zoneA), ErrUnauthenticated)
	wantError(t, nilCaller.CanDownloadZoneCertificate(ctx, zoneA, "default"), ErrUnauthenticated)
	wantError(t, nilCaller.CanManageRecordCertificate(ctx, zoneA, mustName("a.a.example."), true), ErrUnauthenticated)
	wantError(t, nilCaller.CanDownloadRecordCertificate(ctx, zoneA, mustName("a.a.example."), "a.a.example", true), ErrUnauthenticated)
	wantError(t, nilCaller.CanManageZoneManagedKey(ctx, zoneA, "k", dns.Name{}, true), ErrUnauthenticated)
	wantError(t, nilCaller.CanDownloadZoneManagedKey(ctx, zoneA, "k", dns.Name{}, true), ErrUnauthenticated)
	wantError(t, nilCaller.CanManageGlobalManagedKey(ctx), ErrUnauthenticated)
	wantError(t, nilCaller.CanDownloadGlobalManagedKey(ctx), ErrUnauthenticated)
	if _, err := nilCaller.RequiresReauth(ctx); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("nilCaller.RequiresReauth = %v, want ErrUnauthenticated", err)
	}
	wantError(t, m.CanManageZoneCertificate(ctx, nil, zoneA), ErrUnauthenticated)
	wantError(t, m.CanDownloadZoneCertificate(ctx, nil, zoneA, "default"), ErrUnauthenticated)
	wantError(t, m.CanManageRecordCertificate(ctx, nil, zoneA, mustName("a.a.example."), true), ErrUnauthenticated)
	wantError(t, m.CanDownloadRecordCertificate(ctx, nil, zoneA, mustName("a.a.example."), "a.a.example", true), ErrUnauthenticated)
	wantError(t, m.CanManageZoneManagedKey(ctx, nil, zoneA, "k", dns.Name{}, true), ErrUnauthenticated)
	wantError(t, m.CanDownloadZoneManagedKey(ctx, nil, zoneA, "k", dns.Name{}, true), ErrUnauthenticated)
	wantError(t, m.CanManageGlobalManagedKey(ctx, nil), ErrUnauthenticated)
	wantError(t, m.CanDownloadGlobalManagedKey(ctx, nil), ErrUnauthenticated)
	wantError(t, m.CanManageKeys020(ctx, nil), ErrUnauthenticated)
	wantError(t, m.CanExportPrivateKeys020(ctx, nil), ErrUnauthenticated)
}

func TestFrontCZoneCertSelfServiceGatesScopeAndMixedZones(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA, zoneB)
	x.addAccount("admin", true)
	x.addAccount("mixed", false)
	x.addAccount("ed-only", false)
	ctx := t.Context()
	admin := x.caller(x.login("admin"))

	// mixed: zone_admin on zoneA (zone-level download_certificates), editor with record_rules on zoneB.
	must[Permission](t)(x.SetZonePermission(ctx, admin, "mixed", zoneA, PermissionInput{Role: ZoneAdmin}, store.Version{}))
	must[Permission](t)(x.SetZonePermission(ctx, admin, "mixed", zoneB, PermissionInput{
		Role:        Editor,
		RecordRules: []Rule{{Pattern: "mail.b.example", Types: []dns.Type{dns.TypeA}}},
	}, store.Version{}))
	// ed-only: plain editor on zoneA with named view + capabilities.
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ed-only", zoneA, PermissionInput{
		Role:         Editor,
		Capabilities: &ZoneCapabilities{ManageTSIG: true},
	}, store.Version{}))

	mailA := mustName("mail.a.example.")
	mailB := mustName("mail.b.example.")

	// [Médio #2] Token with role=editor + capabilities=[manage_tsig] (without download_certificates/download_zone_certificates)
	// must be refused for self-service per-record certificate download!
	edCapsTok, _, _ := x.token("ed-only", NewToken{
		Name: "ed-caps-tsig",
		Scope: Scope{
			Role:         Editor,
			Zones:        []dns.Name{zoneA},
			Capabilities: []string{"manage_tsig"},
		},
	})
	wantError(t, edCapsTok.CanDownloadRecordCertificate(ctx, zoneA, mailA, "mail.a.example", true), ErrForbidden)

	// Token with role=editor + explicit views (without download_zone_certificates) must also be refused!
	edViewsTok, _, _ := x.token("ed-only", NewToken{
		Name: "ed-views-only",
		Scope: Scope{
			Role:  Editor,
			Zones: []dns.Name{zoneA},
			Views: map[dns.Name][]string{zoneA: {DefaultViewKey}},
		},
	})
	wantError(t, edViewsTok.CanDownloadRecordCertificate(ctx, zoneA, mailA, "mail.a.example", true), ErrForbidden)

	// With download_zone_certificates=true + Certificates allowlist, both views and capabilities tokens succeed for the allowed record!
	edViewsDLTok, _, _ := x.token("ed-only", NewToken{
		Name: "ed-views-dl",
		Scope: Scope{
			Role:                     Editor,
			Zones:                    []dns.Name{zoneA},
			Views:                    map[dns.Name][]string{zoneA: {DefaultViewKey}},
			DownloadZoneCertificates: true,
			Certificates:             []string{"mail.a.example"},
		},
	})
	wantError(t, edViewsDLTok.CanDownloadRecordCertificate(ctx, zoneA, mailA, "mail.a.example", true), nil)

	// [Médio #5] scopeAllowsRecordCert must strictly match recordFQDN when valid non-root (ignoring divergent certID).
	if ok, err := edViewsDLTok.CanReadCertificateScope(ctx, "mail.a.example", mustName("other.a.example.")); err != nil || ok {
		t.Fatalf("CanReadCertificateScope with divergent certID/recordFQDN = (%v, %v), want (false, nil)", ok, err)
	}
	wantError(t, edViewsDLTok.CanDownloadRecordCertificate(ctx, zoneA, mustName("other.a.example."), "mail.a.example", true), ErrForbidden)
	// When recordFQDN is root (zone-level cert), certID is checked normally.
	if ok, err := edViewsDLTok.CanReadCertificateScope(ctx, "mail.a.example", dns.Name{}); err != nil || !ok {
		t.Fatalf("CanReadCertificateScope with root recordFQDN = (%v, %v), want (true, nil)", ok, err)
	}

	// [Baixo #8] Mixed zones (zoneA zone-level download + zoneB self-service) accept certificates: ["default", "mail.b.example"]!
	mixedSess := x.caller(x.login("mixed"))
	mixedTok, _, _ := x.token("mixed", NewToken{
		Name: "mixed-default-and-self",
		Scope: Scope{
			Role:                     Viewer,
			Zones:                    []dns.Name{zoneA, zoneB},
			DownloadZoneCertificates: true,
			Certificates:             []string{store.DefaultZoneCertID, "mail.b.example"},
		},
	})
	wantError(t, mixedTok.CanDownloadZoneCertificate(ctx, zoneA, store.DefaultZoneCertID), nil)
	wantError(t, mixedTok.CanDownloadRecordCertificate(ctx, zoneB, mailB, "mail.b.example", true), nil)
	wantError(t, mixedTok.CanDownloadZoneCertificate(ctx, zoneB, store.DefaultZoneCertID), ErrForbidden)

	// Mixed zones with ONLY ["default"] still fail because zoneB has no covered self-service cert.
	_, _, err := x.CreateToken(ctx, mixedSess, NewToken{
		Name: "mixed-default-only",
		Scope: Scope{
			Role:                     Viewer,
			Zones:                    []dns.Name{zoneA, zoneB},
			DownloadZoneCertificates: true,
			Certificates:             []string{store.DefaultZoneCertID},
		},
	})
	wantField(t, err, "download_zone_certificates", ErrCapabilityAbove)

	// Self-service-only zone (zoneB alone) with ["default", "mail.b.example"] still fails because no zone grants zone-level download.
	_, _, err = x.CreateToken(ctx, mixedSess, NewToken{
		Name: "self-only-with-default",
		Scope: Scope{
			Role:                     Viewer,
			Zones:                    []dns.Name{zoneB},
			DownloadZoneCertificates: true,
			Certificates:             []string{store.DefaultZoneCertID, "mail.b.example"},
		},
	})
	wantField(t, err, "download_zone_certificates", ErrCapabilityAbove)
}

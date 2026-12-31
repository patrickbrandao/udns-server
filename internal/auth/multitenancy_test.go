package auth

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func (x *tester) addTenantZone(zone dns.Name, tenantID string) {
	x.t.Helper()
	payload, err := json.Marshal(store.ZoneData{TenantID: tenantID})
	if err != nil {
		x.t.Fatal(err)
	}
	soaData := must[[]byte](x.t)(dns.ParseData(dns.TypeSOA, "ns.example.net. admin.example.net. 1 3600 600 86400 300", zone))
	soa := must[dns.RRset](x.t)(dns.NewRRset(zone, dns.TypeSOA, 300, [][]byte{soaData}))
	nsData := must[[]byte](x.t)(dns.ParseData(dns.TypeNS, "ns.example.net.", zone))
	ns := must[dns.RRset](x.t)(dns.NewRRset(zone, dns.TypeNS, 300, [][]byte{nsData}))
	must[store.Result](x.t)(x.store.Commit(x.t.Context(), x.Operator().Edit(
		store.EditItem{Key: store.ZoneKey(zone), Value: store.Value{Data: payload}},
		store.EditItem{Key: store.RRsetKey(zone, zone, dns.TypeSOA), Value: store.Value{RRset: &soa}},
		store.EditItem{Key: store.RRsetKey(zone, zone, dns.TypeNS), Value: store.Value{RRset: &ns}},
	)))
}

func (x *tester) addGroup(name, tenantID string) {
	x.t.Helper()
	must[store.Result](x.t)(x.store.CreateRecordGroup(x.t.Context(), store.CreateRecordGroupRequest{
		Author:   "operator",
		Source:   store.SourceCLI,
		Name:     name,
		TenantID: tenantID,
	}))
}

func (x *tester) addView(zone dns.Name, view string, priority int) {
	x.t.Helper()
	data := must[[]byte](x.t)(json.Marshal(store.ViewData{Priority: priority, Networks: []string{"192.0.2.0/24"}}))
	must[store.Result](x.t)(x.store.Commit(x.t.Context(), x.Operator().Edit(
		store.EditItem{Key: store.ZoneViewKey(zone, view), Value: store.Value{Data: data}},
	)))
}

func TestCapabilitiesAndRoleHelpers(t *testing.T) {
	adminCaps := DefaultZoneCapabilities(Administrator)
	zaCaps := DefaultZoneCapabilities(ZoneAdmin)
	edCaps := DefaultZoneCapabilities(Editor)
	vwCaps := DefaultZoneCapabilities(Viewer)
	noneCaps := DefaultZoneCapabilities(None)

	if adminCaps != zaCaps || !zaCaps.Any() || !zaCaps.ManageDNSSEC || !zaCaps.ManageViews ||
		!zaCaps.ManageTransfers || !zaCaps.ManageTSIG || !zaCaps.ManageGroupsBinding ||
		!zaCaps.ManageGenerate || !zaCaps.ManageOptions || !zaCaps.ManageCertificates || !zaCaps.DownloadCertificates {
		t.Fatalf("unexpected zone_admin default caps: %+v", zaCaps)
	}
	if !edCaps.ManageTSIG || !edCaps.ManageGroupsBinding || edCaps.ManageDNSSEC || edCaps.ManageViews ||
		edCaps.ManageTransfers || edCaps.ManageGenerate || edCaps.ManageOptions ||
		edCaps.ManageCertificates || edCaps.DownloadCertificates {
		t.Fatalf("unexpected editor default caps: %+v", edCaps)
	}
	if vwCaps.Any() || noneCaps.Any() {
		t.Fatalf("viewer/none must have empty default caps: %+v %+v", vwCaps, noneCaps)
	}

	allNames := []string{
		"manage_dnssec", "manage_views", "manage_transfers", "manage_tsig",
		"manage_groups_binding", "manage_generate", "manage_options",
		"manage_certificates", "download_certificates",
	}
	for _, n := range allNames {
		if !ValidCapabilityName(n) || !zaCaps.Has(n) {
			t.Fatalf("capability %q should be valid and enabled on zone_admin", n)
		}
	}
	if ValidCapabilityName("unknown_future_cap") || zaCaps.Has("unknown_future_cap") {
		t.Fatal("unknown capability must be rejected / false")
	}

	parsed := CapabilitiesFromNames(append(slices.Clone(allNames), "future_f20_cap"))
	if parsed != zaCaps {
		t.Fatalf("CapabilitiesFromNames = %+v, want %+v", parsed, zaCaps)
	}
	if u := edCaps.Union(ZoneCapabilities{ManageDNSSEC: true}); !u.ManageDNSSEC || !u.ManageTSIG || u.ManageViews {
		t.Fatalf("Union unexpected: %+v", u)
	}
	if inter := zaCaps.Intersect(edCaps); inter != edCaps {
		t.Fatalf("Intersect = %+v, want %+v", inter, edCaps)
	}

	if !GroupAdmin.AtLeast(GroupEditor) || !GroupEditor.AtLeast(GroupViewer) || GroupViewer.AtLeast(GroupEditor) || GroupNone.AtLeast(GroupViewer) {
		t.Fatal("GroupRole.AtLeast ordering broken")
	}
	if lowerGroup(GroupAdmin, GroupViewer) != GroupViewer || higherGroup(GroupViewer, GroupEditor) != GroupEditor {
		t.Fatal("lowerGroup/higherGroup broken")
	}
	if roleToGroupRole(Administrator) != GroupAdmin || roleToGroupRole(ZoneAdmin) != GroupAdmin ||
		roleToGroupRole(Editor) != GroupEditor || roleToGroupRole(Viewer) != GroupViewer || roleToGroupRole(None) != GroupNone {
		t.Fatal("roleToGroupRole mapping broken")
	}

	if !TenantAdmin.AtLeast(TenantEditor) || !TenantEditor.AtLeast(TenantViewer) || TenantViewer.AtLeast(TenantEditor) || TenantRole("").AtLeast(TenantViewer) {
		t.Fatal("TenantRole.AtLeast broken")
	}
	if TenantAdmin.ZoneRole() != ZoneAdmin || TenantEditor.ZoneRole() != Editor || TenantViewer.ZoneRole() != Viewer || TenantRole("").ZoneRole() != "" {
		t.Fatal("TenantRole.ZoneRole broken")
	}
	if TenantAdmin.GroupRole() != GroupAdmin || TenantEditor.GroupRole() != GroupEditor || TenantViewer.GroupRole() != GroupViewer || TenantRole("").GroupRole() != GroupNone {
		t.Fatal("TenantRole.GroupRole broken")
	}
}

func TestScopedPermissionSegregatedStorageAndFailClosed(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addZone(zoneA, zoneB)
	x.addView(zoneA, "internal", 10)
	x.addView(zoneA, "external", 20)
	x.addAccount("admin", true)
	x.addAccount("alice", false)
	admin := x.caller(x.login("admin"))

	// 1. Simple all-views editor stores ONLY KindPermission (legacy compatible).
	p1 := must[Permission](t)(x.SetZonePermission(ctx, admin, "alice", zoneA, PermissionInput{
		Role:      Editor,
		ViewsMode: ViewsModeAll,
	}, store.Version{}))
	if p1.Role != Editor || p1.ViewsMode != ViewsModeAll {
		t.Fatalf("p1 = %+v", p1)
	}
	if _, err := x.store.Item(ctx, permissionKey("alice", zoneA)); err != nil {
		t.Fatalf("expected legacy KindPermission item, got %v", err)
	}
	if _, err := x.store.Item(ctx, store.ScopedPermissionKey(zoneA, "alice")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected no KindScopedPermission for simple perm, got %v", err)
	}

	// 2. Upgrading to explicit views MUST delete legacy KindPermission first and write KindScopedPermission (D-0034, D-0070).
	p2 := must[Permission](t)(x.SetZonePermission(ctx, admin, "alice", zoneA, PermissionInput{
		Role:      None,
		ViewsMode: ViewsModeExplicit,
		Views: map[string]Role{
			DefaultViewKey: None,
			"internal":     Editor,
		},
	}, p1.Version))
	if _, err := x.store.Item(ctx, permissionKey("alice", zoneA)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("legacy KindPermission MUST be deleted on scoped upgrade (fail-closed D-0034), got %v", err)
	}
	if _, err := x.store.Item(ctx, store.ScopedPermissionKey(zoneA, "alice")); err != nil {
		t.Fatalf("expected KindScopedPermission after upgrade, got %v", err)
	}

	// Verify single Permission read and conflict on stale version.
	gotP := must[Permission](t)(x.Permission(ctx, admin, "alice", zoneA))
	if gotP.Version != p2.Version || gotP.ViewsMode != ViewsModeExplicit || gotP.Views["internal"] != Editor {
		t.Fatalf("Permission read = %+v", gotP)
	}
	if _, err := x.SetZonePermission(ctx, admin, "alice", zoneA, PermissionInput{Role: Viewer}, p1.Version); err == nil {
		t.Fatal("expected conflict on stale version")
	}

	// 3. Downgrading back to simple legacy permission removes KindScopedPermission and writes KindPermission.
	p3 := must[Permission](t)(x.SetZonePermission(ctx, admin, "alice", zoneA, PermissionInput{
		Role:      Viewer,
		ViewsMode: ViewsModeAll,
	}, p2.Version))
	if _, err := x.store.Item(ctx, store.ScopedPermissionKey(zoneA, "alice")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected KindScopedPermission removed after downgrade, got %v", err)
	}
	if _, err := x.store.Item(ctx, permissionKey("alice", zoneA)); err != nil {
		t.Fatalf("expected KindPermission restored after downgrade, got %v", err)
	}

	// 4. Corrupt KindScopedPermission in SQLite alongside a legacy KindPermission MUST fail closed (wiping legacy perm!).
	must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(store.EditItem{
		Key:   store.ScopedPermissionKey(zoneA, "alice"),
		Value: store.Value{Data: []byte(`{"role":"invalid_corrupt"}`)},
	})))
	alice := x.caller(x.login("alice"))
	if role := must[Role](t)(alice.Role(ctx, zoneA)); role != "" {
		t.Fatalf("corrupt KindScopedPermission must fail closed, got role %q", role)
	}

	// Clean up corrupt scoped item by overwriting with zone_admin + custom caps + record_rules.
	caps := ZoneCapabilities{ManageDNSSEC: true, ManageOptions: true, ManageTSIG: true}
	scItem := must[store.Item](t)(x.store.Item(ctx, store.ScopedPermissionKey(zoneA, "alice")))
	p4 := must[Permission](t)(x.SetZonePermission(ctx, admin, "alice", zoneA, PermissionInput{
		Role:         ZoneAdmin,
		ViewsMode:    ViewsModeAll,
		Capabilities: &caps,
		RecordRules:  []Rule{{Pattern: "*.sub." + strings.TrimSuffix(zoneA.String(), "."), Types: []dns.Type{dns.TypeA}}},
	}, scItem.Version))
	if p4.Role != ZoneAdmin || !p4.Capabilities.ManageDNSSEC || p4.Capabilities.ManageViews || len(p4.RecordRules) != 1 {
		t.Fatalf("p4 = %+v", p4)
	}

	// DeletePermission removes scoped permission; deleting again returns ErrNotFound.
	if err := x.DeletePermission(ctx, admin, "alice", zoneA, p4.Version); err != nil {
		t.Fatalf("DeletePermission scoped: %v", err)
	}
	wantError(t, x.DeletePermission(ctx, admin, "alice", zoneA, store.Version{}), ErrNotFound)
	wantError(t, func() error { _, err := x.Permission(ctx, admin, "alice", zoneA); return err }(), ErrNotFound)
	_ = p3
}

func TestZonePermissionValidationErrors(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addZone(zoneA)
	x.addAccount("admin", true)
	x.addAccount("bob", false)
	admin := x.caller(x.login("admin"))

	cases := []struct {
		name  string
		in    PermissionInput
		field string
		err   error
	}{
		{"bad_role", PermissionInput{Role: Administrator}, "role", ErrRole},
		{"bad_views_mode", PermissionInput{Role: Editor, ViewsMode: "weird"}, "views_mode", ErrViewsMode},
		{"none_with_all", PermissionInput{Role: None, ViewsMode: ViewsModeAll}, "views_mode", ErrViewsMode},
		{"views_with_all", PermissionInput{Role: Editor, ViewsMode: ViewsModeAll, Views: map[string]Role{"internal": Editor}}, "views", ErrViewsNotAllowed},
		{"explicit_empty", PermissionInput{Role: Editor, ViewsMode: ViewsModeExplicit}, "views", ErrViewsRequired},
		{"explicit_bad_view_name", PermissionInput{Role: Editor, ViewsMode: ViewsModeExplicit, Views: map[string]Role{"BAD!": Editor}}, "views", ErrViewName},
		{"explicit_bad_view_role", PermissionInput{Role: Editor, ViewsMode: ViewsModeExplicit, Views: map[string]Role{"internal": ZoneAdmin}}, "views", ErrRole},
		{"none_all_views_none", PermissionInput{Role: None, ViewsMode: ViewsModeExplicit, Views: map[string]Role{DefaultViewKey: None, "internal": None}}, "views", ErrViewsRequired},
		{"caps_on_viewer", PermissionInput{Role: Viewer, Capabilities: &ZoneCapabilities{ManageDNSSEC: true}}, "capabilities", ErrCapabilitiesRole},
		{"caps_on_none", PermissionInput{Role: None, ViewsMode: ViewsModeExplicit, Views: map[string]Role{"internal": Editor}, Capabilities: &ZoneCapabilities{ManageViews: true}}, "capabilities", ErrCapabilitiesRole},
		{"rule_bad_pattern", PermissionInput{Role: Editor, RecordRules: []Rule{{Pattern: "bad..name", Types: []dns.Type{dns.TypeA}}}}, "record_rules", ErrRulePattern},
		{"rule_outside_zone", PermissionInput{Role: Editor, RecordRules: []Rule{{Pattern: "www.b.example", Types: []dns.Type{dns.TypeA}}}}, "record_rules", ErrRuleZone},
		{"rule_empty_types", PermissionInput{Role: Editor, RecordRules: []Rule{{Pattern: "www.a.example"}}}, "record_rules", ErrRuleTypes},
		{"rule_bad_type", PermissionInput{Role: Editor, RecordRules: []Rule{{Pattern: "www.a.example", Types: []dns.Type{dns.Type(255)}}}}, "record_rules", ErrRuleTypes},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := x.SetZonePermission(ctx, admin, "bob", zoneA, tc.in, store.Version{})
			wantField(t, err, tc.field, tc.err)
		})
	}
	// Too many rules
	tooMany := make([]Rule, MaxRules+1)
	for i := range tooMany {
		tooMany[i] = Rule{Pattern: "www.a.example", Types: []dns.Type{dns.TypeA}}
	}
	_, err := x.SetZonePermission(ctx, admin, "bob", zoneA, PermissionInput{Role: Editor, RecordRules: tooMany}, store.Version{})
	wantField(t, err, "record_rules", ErrTooManyRules)

	// Nonexistent zone returns field("zone", ErrNoZone) for global admin
	_, err = x.SetZonePermission(ctx, admin, "bob", mustName("missing.example."), PermissionInput{Role: Viewer}, store.Version{})
	wantField(t, err, "zone", ErrNoZone)
}

func TestGranularViewPermissionsCapabilitiesAndRecordRules(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addZone(zoneA)
	x.addView(zoneA, "internal", 10)
	x.addView(zoneA, "readonly", 20)
	x.addView(zoneA, "external", 30)
	x.addAccount("admin", true)
	x.addAccount("viewop", false)
	x.addAccount("zadmin", false)
	x.addAccount("ruleed", false)
	admin := x.caller(x.login("admin"))

	// View-only operator: @default=none, internal=editor, readonly=viewer, external omitted (fail-closed).
	must[Permission](t)(x.SetZonePermission(ctx, admin, "viewop", zoneA, PermissionInput{
		Role:      None,
		ViewsMode: ViewsModeExplicit,
		Views: map[string]Role{
			DefaultViewKey: None,
			"internal":     Editor,
			"readonly":     Viewer,
		},
	}, store.Version{}))

	// ZoneAdmin with all defaults.
	must[Permission](t)(x.SetZonePermission(ctx, admin, "zadmin", zoneA, PermissionInput{
		Role:      ZoneAdmin,
		ViewsMode: ViewsModeAll,
	}, store.Version{}))

	// Account-level record_rules editor.
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ruleed", zoneA, PermissionInput{
		Role:        Editor,
		ViewsMode:   ViewsModeAll,
		RecordRules: []Rule{{Pattern: "*.app.a.example", Types: []dns.Type{dns.TypeA, dns.TypeTXT}}},
	}, store.Version{}))

	viewop := x.caller(x.login("viewop"))
	zadmin := x.caller(x.login("zadmin"))
	ruleed := x.caller(x.login("ruleed"))

	// Verify viewop view roles and anti-oracle vs view_access_denied.
	if r := must[Role](t)(viewop.ViewRole(ctx, zoneA, "")); r != "" {
		t.Fatalf("@default role = %q, want empty", r)
	}
	if r := must[Role](t)(viewop.ViewRole(ctx, zoneA, "internal")); r != Editor {
		t.Fatalf("internal role = %q, want editor", r)
	}
	if r := must[Role](t)(viewop.ViewRole(ctx, zoneA, "readonly")); r != Viewer {
		t.Fatalf("readonly role = %q, want viewer", r)
	}
	if r := must[Role](t)(viewop.ViewRole(ctx, zoneA, "external")); r != "" {
		t.Fatalf("external role = %q, want empty", r)
	}

	wantError(t, viewop.CheckView(ctx, zoneA, "", Viewer), ErrViewAccessDenied)
	wantError(t, viewop.CheckView(ctx, zoneA, "", Editor), ErrViewAccessDenied)
	wantError(t, viewop.CheckView(ctx, zoneA, "external", Viewer), ErrNotFound)
	wantError(t, viewop.CheckView(ctx, zoneA, "readonly", Editor), ErrForbidden)
	if err := viewop.CheckView(ctx, zoneA, "readonly", Viewer); err != nil {
		t.Fatalf("readonly viewer: %v", err)
	}
	if err := viewop.CheckView(ctx, zoneA, "internal", Editor); err != nil {
		t.Fatalf("internal editor: %v", err)
	}

	// ZoneSummary reports visible=true, defRole="", accessibleViews=[internal readonly].
	vis, defRole, accViews, caps, err := viewop.ZoneSummary(ctx, zoneA, []string{"internal", "readonly", "external"})
	if err != nil || !vis || defRole != "" || !slices.Equal(accViews, []string{"internal", "readonly"}) || caps.Any() {
		t.Fatalf("ZoneSummary = vis:%v def:%q views:%v caps:%+v err:%v", vis, defRole, accViews, caps, err)
	}
	// If only external exists, zone becomes invisible to viewop!
	vis2, _, _, _, err := viewop.ZoneSummary(ctx, zoneA, []string{"external"})
	if err != nil || vis2 {
		t.Fatalf("ZoneSummary(external only) = vis:%v err:%v, want false", vis2, err)
	}

	// AllowedViewFunc
	avFn := must[func(string) bool](t)(viewop.AllowedViewFunc(ctx, zoneA))
	if avFn("") || !avFn("internal") || !avFn("readonly") || avFn("external") {
		t.Fatal("AllowedViewFunc mismatch for viewop")
	}

	// View-only editor can bind groups in internal, NOT in external/default, and CANNOT ManageViews/ManageDNSSEC/ManageOptions.
	if err := viewop.Check(ctx, Request{Action: ManageGroupsBinding, Zone: zoneA, View: "internal"}); err != nil {
		t.Fatalf("viewop ManageGroupsBinding(internal): %v", err)
	}
	wantError(t, viewop.Check(ctx, Request{Action: ManageGroupsBinding, Zone: zoneA, View: ""}), ErrViewAccessDenied)
	wantError(t, viewop.Check(ctx, Request{Action: ManageGroupsBinding, Zone: zoneA, View: "external"}), ErrNotFound)
	wantError(t, viewop.Check(ctx, Request{Action: ManageViews, Zone: zoneA}), ErrForbidden)
	wantError(t, viewop.Check(ctx, Request{Action: ManageDNSSEC, Zone: zoneA}), ErrForbidden)
	wantError(t, viewop.Check(ctx, Request{Action: ManageTransfers, Zone: zoneA}), ErrForbidden)
	wantError(t, viewop.Check(ctx, Request{Action: ManageOptions, Zone: zoneA}), ErrForbidden)
	wantError(t, viewop.Check(ctx, Request{Action: ManageGenerate, Zone: zoneA}), ErrForbidden)
	wantError(t, viewop.Check(ctx, Request{Action: ReadTSIGKeys, Zone: zoneA}), ErrForbidden)
	wantError(t, viewop.Check(ctx, Request{Action: ManageZone, Zone: zoneA}), ErrForbidden)

	// ZoneAdmin passes all zone capability actions, fails ManageZone (delete zone) and ManageServer.
	for _, act := range []Action{ManageDNSSEC, ManageViews, ManageTransfers, ManageTSIGKeys, ReadTSIGKeys, ManageGroupsBinding, ManageGenerate, ManageOptions} {
		if err := zadmin.Check(ctx, Request{Action: act, Zone: zoneA}); err != nil {
			t.Errorf("zone_admin action %d failed: %v", act, err)
		}
	}
	wantError(t, zadmin.Check(ctx, Request{Action: ManageZone, Zone: zoneA}), ErrForbidden)
	wantError(t, zadmin.Check(ctx, Request{Action: ManageServer}), ErrForbidden)

	// Account-level record_rules enforcement.
	if hr := must[bool](t)(ruleed.HasRecordRules(ctx, zoneA)); !hr {
		t.Fatal("expected HasRecordRules == true")
	}
	if hr := must[bool](t)(zadmin.HasRecordRules(ctx, zoneA)); hr {
		t.Fatal("expected HasRecordRules == false for zadmin")
	}
	if err := ruleed.Check(ctx, Request{Action: EditRecords, Zone: zoneA, Name: mustName("web.app.a.example."), Type: dns.TypeA}); err != nil {
		t.Fatalf("ruleed matching record failed: %v", err)
	}
	wantError(t, ruleed.Check(ctx, Request{Action: EditRecords, Zone: zoneA, Name: mustName("web.app.a.example."), Type: dns.TypeMX}), ErrForbidden)
	wantError(t, ruleed.Check(ctx, Request{Action: EditRecords, Zone: zoneA, Name: mustName("other.a.example."), Type: dns.TypeA}), ErrForbidden)
	wantError(t, ruleed.Check(ctx, Request{Action: ManageGroupsBinding, Zone: zoneA}), ErrForbidden)
}

func TestRecordGroupPermissions(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addZone(zoneA)
	x.addGroup("std-web", "")
	x.addGroup("secret-grp", "")
	x.addAccount("admin", true)
	x.addAccount("gviewer", false)
	x.addAccount("geditor", false)
	x.addAccount("gadmin", false)
	x.addAccount("zoneonly", false)
	admin := x.caller(x.login("admin"))

	x.permit("zoneonly", zoneA, Editor)

	// Validation errors.
	_, err := x.SetGroupPermission(ctx, admin, "gviewer", "std-web", GroupNone, store.Version{})
	wantField(t, err, "role", ErrRole)
	_, err = x.SetGroupPermission(ctx, admin, "gviewer", "BAD GROUP!", GroupViewer, store.Version{})
	wantField(t, err, "group", ErrGroupName)
	_, err = x.SetGroupPermission(ctx, admin, "gviewer", "no-such-group", GroupViewer, store.Version{})
	wantField(t, err, "group", ErrNoGroup)

	// Grant group roles.
	gvPerm := must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "gviewer", "std-web", GroupViewer, store.Version{}))
	must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "geditor", "std-web", GroupEditor, store.Version{}))
	must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "gadmin", "std-web", GroupAdmin, store.Version{}))

	// List & single get.
	list := must[[]GroupPermission](t)(x.GroupPermissions(ctx, admin, "gviewer"))
	if len(list) != 1 || list[0].Group != "std-web" || list[0].Role != GroupViewer {
		t.Fatalf("GroupPermissions = %+v", list)
	}
	got := must[GroupPermission](t)(x.GroupPermission(ctx, admin, "gviewer", "std-web"))
	if got.Version != gvPerm.Version {
		t.Fatalf("GroupPermission version mismatch")
	}
	wantError(t, func() error { _, e := x.GroupPermission(ctx, admin, "gviewer", "secret-grp"); return e }(), ErrNotFound)

	// Zone-only editor has ZERO implicit group access in F19 (specs/022 §1.C).
	zoneOnly := x.caller(x.login("zoneonly"))
	if zoneOnly.CanSeeGroup(ctx, "std-web") {
		t.Fatal("zone-only editor must NOT implicitly see record groups in F19")
	}
	wantError(t, zoneOnly.Check(ctx, Request{Action: ReadRecordGroup, Group: "std-web"}), ErrNotFound)
	wantError(t, zoneOnly.Check(ctx, Request{Action: EditRecordGroup, Group: "std-web"}), ErrNotFound)
	wantError(t, zoneOnly.Check(ctx, Request{Action: ManageRecordGroup, Group: "std-web"}), ErrNotFound)
	if has := must[bool](t)(zoneOnly.HasAnyGroupRole(ctx, GroupViewer)); has {
		t.Fatal("zone-only editor must have HasAnyGroupRole == false")
	}

	// Matrix across GroupViewer, GroupEditor, GroupAdmin.
	gviewer := x.caller(x.login("gviewer"))
	geditor := x.caller(x.login("geditor"))
	gadmin := x.caller(x.login("gadmin"))

	if err := gviewer.Check(ctx, Request{Action: ReadRecordGroup, Group: "std-web"}); err != nil {
		t.Fatalf("gviewer ReadRecordGroup: %v", err)
	}
	wantError(t, gviewer.Check(ctx, Request{Action: EditRecordGroup, Group: "std-web"}), ErrForbidden)
	wantError(t, gviewer.Check(ctx, Request{Action: ManageRecordGroup, Group: "std-web"}), ErrForbidden)
	wantError(t, gviewer.Check(ctx, Request{Action: ReadRecordGroup, Group: "secret-grp"}), ErrNotFound)

	if err := geditor.Check(ctx, Request{Action: EditRecordGroup, Group: "std-web"}); err != nil {
		t.Fatalf("geditor EditRecordGroup: %v", err)
	}
	wantError(t, geditor.Check(ctx, Request{Action: ManageRecordGroup, Group: "std-web"}), ErrForbidden)
	if has := must[bool](t)(geditor.HasAnyGroupRole(ctx, GroupEditor)); !has {
		t.Fatal("expected geditor HasAnyGroupRole(GroupEditor) == true")
	}

	if err := gadmin.Check(ctx, Request{Action: ManageRecordGroup, Group: "std-web"}); err != nil {
		t.Fatalf("gadmin ManageRecordGroup: %v", err)
	}
	if has := must[bool](t)(gadmin.HasAnyGroupRole(ctx, GroupAdmin)); !has {
		t.Fatal("expected gadmin HasAnyGroupRole(GroupAdmin) == true")
	}

	// Delete group permission.
	if err := x.DeleteGroupPermission(ctx, admin, "gviewer", "std-web", gvPerm.Version); err != nil {
		t.Fatalf("DeleteGroupPermission: %v", err)
	}
	wantError(t, x.DeleteGroupPermission(ctx, admin, "gviewer", "std-web", store.Version{}), ErrNotFound)
	if gviewer.CanSeeGroup(ctx, "std-web") {
		t.Fatal("gviewer still sees std-web after DeleteGroupPermission")
	}
}

func TestTenantsMembersQuotasAndTenantAdminBoundaries(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addAccount("admin", true)
	x.addAccount("ta", false)
	x.addAccount("tmember", false)
	x.addAccount("outsider", false)
	admin := x.caller(x.login("admin"))

	// Validation errors on CreateTenant.
	_, err := x.CreateTenant(ctx, admin, TenantInput{Slug: "BAD SLUG", Name: "Ok"})
	wantField(t, err, "slug", ErrTenantSlug)
	_, err = x.CreateTenant(ctx, admin, TenantInput{Slug: "acme", Name: "  "})
	wantField(t, err, "name", ErrTenantName)
	_, err = x.CreateTenant(ctx, admin, TenantInput{Slug: "acme", Name: "Acme", Description: "bad\x00desc"})
	wantField(t, err, "description", ErrTenantDescription)
	_, err = x.CreateTenant(ctx, admin, TenantInput{Slug: "acme", Name: "Acme", Quotas: TenantQuotas{MaxZones: -1}})
	wantField(t, err, "quotas", ErrQuota)
	_, err = x.CreateTenant(ctx, admin, TenantInput{Slug: "acme", Name: "Acme", Quotas: TenantQuotas{MaxViewsPerZone: store.MaxViewsPerZone + 1}})
	wantField(t, err, "quotas", ErrQuota)
	_, err = x.CreateTenant(ctx, admin, TenantInput{Slug: "acme", Name: "Acme", AllowedZoneSuffixes: []string{"."}})
	wantField(t, err, "allowed_zone_suffixes", ErrZoneSuffix)

	// Create two tenants: acme (with quotas & suffixes) and beta.
	acme := must[Tenant](t)(x.CreateTenant(ctx, admin, TenantInput{
		Slug:        "acme",
		Name:        "Acme Corp",
		Description: "Customer A",
		Quotas: TenantQuotas{
			MaxZones:        1,
			MaxRRsets:       3,
			MaxRecordGroups: 1,
			MaxViewsPerZone: 1,
		},
		AllowedZoneSuffixes: []string{"acme.example."},
	}))
	beta := must[Tenant](t)(x.CreateTenant(ctx, admin, TenantInput{
		Slug: "beta",
		Name: "Beta Corp",
	}))
	// Duplicate slug fails with ErrExists.
	_, err = x.CreateTenant(ctx, admin, TenantInput{Slug: "acme", Name: "Dup"})
	wantField(t, err, "slug", ErrExists)

	// Update tenant.
	acme = must[Tenant](t)(x.UpdateTenant(ctx, admin, "acme", acme.Version, TenantInput{
		Name:                "Acme Corporation",
		Description:         "Updated",
		Quotas:              acme.Quotas,
		AllowedZoneSuffixes: []string{"acme.example"},
	}))
	if acme.Name != "Acme Corporation" || !slices.Equal(acme.AllowedZoneSuffixes, []string{"acme.example"}) {
		t.Fatalf("updated acme = %+v", acme)
	}

	// TenantExists / TenantMemberCount / Tenants.
	if ok := must[bool](t)(x.TenantExists(ctx, "acme")); !ok {
		t.Fatal("expected acme to exist")
	}
	if ok := must[bool](t)(x.TenantExists(ctx, "no-such")); ok {
		t.Fatal("expected no-such not to exist")
	}

	// Add members: ta=tenant_admin, tmember=tenant_viewer in acme; outsider=tenant_admin in beta.
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "acme", "ta", TenantAdmin, store.Version{}))
	tmMember := must[TenantMember](t)(x.SetTenantMember(ctx, admin, "acme", "tmember", TenantViewer, store.Version{}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "beta", "outsider", TenantAdmin, store.Version{}))
	if cnt := must[int](t)(x.TenantMemberCount(ctx, "acme")); cnt != 2 {
		t.Fatalf("TenantMemberCount(acme) = %d, want 2", cnt)
	}

	// Create tenant zones & groups.
	acmeZone := mustName("app.acme.example.")
	betaZone := mustName("app.beta.example.")
	x.addTenantZone(acmeZone, "acme")
	x.addTenantZone(betaZone, "beta")
	x.addZone(zoneA) // global zone (no tenant)
	x.addGroup("acme-grp", "acme")
	x.addGroup("beta-grp", "beta")
	x.addView(acmeZone, "corp", 10)

	ta := x.caller(x.login("ta"))
	tmember := x.caller(x.login("tmember"))
	outsider := x.caller(x.login("outsider"))

	// Tenant listing & read isolation.
	taTenants := must[[]Tenant](t)(x.Tenants(ctx, ta))
	if len(taTenants) != 1 || taTenants[0].Slug != "acme" {
		t.Fatalf("ta Tenants = %+v, want [acme]", taTenants)
	}
	gotAcme, memCnt, err := x.Tenant(ctx, ta, "acme")
	if err != nil || gotAcme.Slug != "acme" || memCnt != 2 {
		t.Fatalf("ta Tenant(acme) = %+v cnt=%d err=%v", gotAcme, memCnt, err)
	}
	wantError(t, func() error { _, _, e := x.Tenant(ctx, ta, "beta"); return e }(), ErrNotFound)
	if isTA := must[bool](t)(ta.IsAnyTenantAdmin(ctx)); !isTA {
		t.Fatal("expected ta IsAnyTenantAdmin == true")
	}
	if isTA := must[bool](t)(tmember.IsAnyTenantAdmin(ctx)); isTA {
		t.Fatal("expected tmember IsAnyTenantAdmin == false")
	}
	if ownTenants := must[[]MeTenant](t)(ta.Tenants(ctx)); len(ownTenants) != 1 || ownTenants[0].Role != TenantAdmin {
		t.Fatalf("ta.Tenants() = %+v", ownTenants)
	}

	// D-0070: tenant_admin NEVER creates, edits, or deletes global accounts, nor alters global admin membership
	// or attaches non-member accounts (returns ErrNotFound indistinguishably to avoid existence oracles).
	wantError(t, func() error {
		_, e := x.CreateAccount(ctx, ta, NewAccount{Name: "illegal", Password: secret(testPassword)})
		return e
	}(), ErrForbidden)
	wantError(t, func() error {
		_, e := x.SetTenantMember(ctx, ta, "acme", "admin", TenantAdmin, store.Version{})
		return e
	}(), ErrNotFound)
	wantError(t, func() error {
		_, e := x.SetTenantMember(ctx, ta, "beta", "tmember", TenantViewer, store.Version{})
		return e
	}(), ErrNotFound)

	// tenant_admin CAN manage existing non-admin members and permissions within own tenant!
	mems := must[[]TenantMember](t)(x.TenantMembers(ctx, ta, "acme"))
	if len(mems) != 2 {
		t.Fatalf("ta TenantMembers(acme) = %+v", mems)
	}
	oneMem := must[TenantMember](t)(x.TenantMember(ctx, ta, "acme", "tmember"))
	if oneMem.Role != TenantViewer {
		t.Fatalf("ta TenantMember = %+v", oneMem)
	}
	tmMember = must[TenantMember](t)(x.SetTenantMember(ctx, ta, "acme", "tmember", TenantEditor, tmMember.Version))
	if tmMember.Role != TenantEditor {
		t.Fatalf("upgraded member = %+v", tmMember)
	}

	// tenant_admin CAN set granular zone & group perms on own tenant member + resource, NEVER on outsider or beta!
	_, err = x.SetZonePermission(ctx, ta, "tmember", acmeZone, PermissionInput{
		Role:      None,
		ViewsMode: ViewsModeExplicit,
		Views:     map[string]Role{DefaultViewKey: None, "corp": Viewer},
	}, store.Version{})
	if err != nil {
		t.Fatalf("ta SetZonePermission in own tenant: %v", err)
	}
	// Cross-tenant & global boundaries -> ErrNotFound!
	wantError(t, func() error {
		_, e := x.SetZonePermission(ctx, ta, "outsider", acmeZone, PermissionInput{Role: Viewer}, store.Version{})
		return e
	}(), ErrNotFound)
	wantError(t, func() error {
		_, e := x.SetZonePermission(ctx, ta, "tmember", betaZone, PermissionInput{Role: Viewer}, store.Version{})
		return e
	}(), ErrNotFound)
	wantError(t, func() error {
		_, e := x.SetZonePermission(ctx, ta, "tmember", zoneA, PermissionInput{Role: Viewer}, store.Version{})
		return e
	}(), ErrNotFound)
	wantError(t, func() error {
		_, e := x.SetGroupPermission(ctx, ta, "tmember", "beta-grp", GroupViewer, store.Version{})
		return e
	}(), ErrNotFound)
	gp := must[GroupPermission](t)(x.SetGroupPermission(ctx, ta, "tmember", "acme-grp", GroupEditor, store.Version{}))
	if gp.Role != GroupEditor {
		t.Fatalf("ta SetGroupPermission = %+v", gp)
	}
	// Permissions list as ta sees only own-tenant perms.
	if ps := must[[]Permission](t)(x.Permissions(ctx, ta, "tmember")); len(ps) != 1 || !ps[0].Zone.Equal(acmeZone) {
		t.Fatalf("ta Permissions(tmember) = %+v", ps)
	}
	if gps := must[[]GroupPermission](t)(x.GroupPermissions(ctx, ta, "tmember")); len(gps) != 1 || gps[0].Group != "acme-grp" {
		t.Fatalf("ta GroupPermissions(tmember) = %+v", gps)
	}

	// Effective permission calculation: tmember is TenantEditor in acme, BUT has direct views_mode="explicit"
	// restricting acmeZone to corp=viewer and @default=none -> explicit restriction MUST win (specs/022 §2)!
	wantError(t, tmember.CheckView(ctx, acmeZone, "", Viewer), ErrViewAccessDenied)
	if r := must[Role](t)(tmember.ViewRole(ctx, acmeZone, "corp")); r != Viewer {
		t.Fatalf("explicit view override must restrict TenantEditor to viewer on corp, got %q", r)
	}
	// On acme-grp, tmember inherits GroupEditor (and has direct GroupEditor).
	if err := tmember.Check(ctx, Request{Action: EditRecordGroup, Group: "acme-grp"}); err != nil {
		t.Fatalf("tmember EditRecordGroup(acme-grp): %v", err)
	}
	// ta (TenantAdmin) has ManageZone (delete zone), ManageDNSSEC, ManageViews on acmeZone, NOT on betaZone!
	if err := ta.Check(ctx, Request{Action: ManageZone, Zone: acmeZone}); err != nil {
		t.Fatalf("ta ManageZone(acmeZone): %v", err)
	}
	wantError(t, ta.Check(ctx, Request{Action: ManageZone, Zone: betaZone}), ErrNotFound)
	wantError(t, outsider.Check(ctx, Request{Action: SeeZone, Zone: acmeZone}), ErrNotFound)

	// Quotas and AllowedZoneSuffixes checks.
	// acme already has 1 zone (MaxZones=1), 2 RRsets (MaxRRsets=3), 1 group (MaxRecordGroups=1), 1 view (MaxViewsPerZone=1).
	wantError(t, ta.CheckTenantZoneCreate(ctx, "acme", []dns.Name{mustName("evil.other.net.")}, 2), ErrZoneSuffixForbidden)
	wantError(t, ta.CheckTenantZoneCreate(ctx, "acme", []dns.Name{mustName("z2.acme.example.")}, 2), ErrQuotaExceeded)
	wantError(t, ta.CheckTenantZoneCreate(ctx, "beta", []dns.Name{mustName("z2.beta.example.")}, 2), ErrForbidden)
	wantError(t, ta.CheckTenantGroupCreate(ctx, "acme", "acme-grp-2"), ErrQuotaExceeded)
	wantError(t, ta.CheckTenantViewCreate(ctx, acmeZone, 1), ErrQuotaExceeded)
	wantError(t, ta.CheckTenantRRsetQuota(ctx, "acme", 2), ErrQuotaExceeded) // 2 + 2 = 4 > 3
	if err := ta.CheckTenantRRsetQuota(ctx, "acme", 1); err != nil {         // 2 + 1 = 3 <= 3
		t.Fatalf("expected RRset quota within limit, got %v", err)
	}
	// Global Admin bypasses quotas, but nonexistent tenant returns field("tenant_id", ErrNoTenant).
	if err := admin.CheckTenantZoneCreate(ctx, "acme", []dns.Name{mustName("any.other.net.")}, 100); err != nil {
		t.Fatalf("global admin should bypass tenant quotas: %v", err)
	}
	wantField(t, admin.CheckTenantZoneCreate(ctx, "missing-tenant", []dns.Name{mustName("x.example.")}, 2), "tenant_id", ErrNoTenant)
	wantField(t, admin.CheckTenantGroupCreate(ctx, "missing-tenant", "g1"), "tenant_id", ErrNoTenant)

	// DeleteTenant: refuses ErrTenantInUse when zones/groups/members exist.
	wantError(t, x.DeleteTenant(ctx, admin, "acme", acme.Version, false), ErrTenantInUse)
	wantError(t, x.DeleteTenant(ctx, admin, "acme", acme.Version, true), ErrTenantInUse) // still has zones & groups!

	// Delete beta's zone and group -> beta still has member "outsider" -> force=false refuses ErrTenantInUse, force=true succeeds!
	x.deleteZone(betaZone)
	bGrp, _ := x.store.RecordGroup("beta-grp")
	must[store.Result](t)(x.store.DeleteRecordGroup(ctx, store.DeleteRecordGroupRequest{
		Author: "operator", Source: store.SourceCLI, Name: "beta-grp", Base: bGrp.Version,
	}))
	wantError(t, x.DeleteTenant(ctx, admin, "beta", beta.Version, false), ErrTenantInUse)
	if err := x.DeleteTenant(ctx, admin, "beta", beta.Version, true); err != nil {
		t.Fatalf("DeleteTenant(beta, force=true): %v", err)
	}
	if ok := must[bool](t)(x.TenantExists(ctx, "beta")); ok {
		t.Fatal("beta should be deleted")
	}

	// DeleteTenantMember by ta on own tenant.
	if err := x.DeleteTenantMember(ctx, ta, "acme", "tmember", tmMember.Version); err != nil {
		t.Fatalf("DeleteTenantMember: %v", err)
	}
	wantError(t, x.DeleteTenantMember(ctx, ta, "acme", "tmember", store.Version{}), ErrNotFound)
}

func TestExtendedTokenScopesViewsGroupsCapabilities(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addZone(zoneA, zoneB)
	x.addView(zoneA, "internal", 10)
	x.addView(zoneA, "external", 20)
	x.addGroup("grp-a", "")
	x.addGroup("grp-b", "")
	x.addAccount("admin", true)
	x.addAccount("dev", false)
	admin := x.caller(x.login("admin"))

	must[Permission](t)(x.SetZonePermission(ctx, admin, "dev", zoneA, PermissionInput{
		Role:      ZoneAdmin,
		ViewsMode: ViewsModeAll,
	}, store.Version{}))
	must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "dev", "grp-a", GroupEditor, store.Version{}))
	must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "dev", "grp-b", GroupViewer, store.Version{}))

	// 1. View-restricted token on zoneA (only "internal").
	viewTok, tokMeta, _ := x.token("dev", NewToken{
		Name: "view-internal",
		Scope: Scope{
			Role:  Editor,
			Zones: []dns.Name{zoneA},
			Views: map[dns.Name][]string{zoneA: {"internal"}},
		},
	})
	if len(tokMeta.Scope.Views[zoneA]) != 1 || tokMeta.Scope.Views[zoneA][0] != "internal" {
		t.Fatalf("stored token views = %+v", tokMeta.Scope.Views)
	}
	id := must[Identity](t)(viewTok.Identity(ctx))
	if !id.HasViews {
		t.Fatal("expected Identity.HasViews == true")
	}
	if err := viewTok.CheckView(ctx, zoneA, "internal", Editor); err != nil {
		t.Fatalf("viewTok internal editor: %v", err)
	}
	wantError(t, viewTok.CheckView(ctx, zoneA, "", Viewer), ErrViewAccessDenied)
	wantError(t, viewTok.CheckView(ctx, zoneA, "external", Viewer), ErrNotFound)
	// View-restricted token has no group access unless granted.
	wantError(t, viewTok.Check(ctx, Request{Action: ReadRecordGroup, Group: "grp-a"}), ErrNotFound)

	// 2. Group-only token (no zones at all!).
	grpTok, grpMeta, _ := x.token("dev", NewToken{
		Name: "group-only",
		Scope: Scope{
			Role:         Editor,
			RecordGroups: []string{"grp-a"},
		},
	})
	if !slices.Equal(grpMeta.Scope.RecordGroups, []string{"grp-a"}) {
		t.Fatalf("stored token record_groups = %+v", grpMeta.Scope.RecordGroups)
	}
	gid := must[Identity](t)(grpTok.Identity(ctx))
	if gid.Account.Name != "dev" || gid.HasViews {
		t.Fatalf("unexpected group-only token identity: %+v", gid)
	}
	if err := grpTok.Check(ctx, Request{Action: EditRecordGroup, Group: "grp-a"}); err != nil {
		t.Fatalf("grpTok EditRecordGroup(grp-a): %v", err)
	}
	wantError(t, grpTok.Check(ctx, Request{Action: ReadRecordGroup, Group: "grp-b"}), ErrNotFound)
	wantError(t, grpTok.Check(ctx, Request{Action: SeeZone, Zone: zoneA}), ErrNotFound)

	// 3. AllRecordGroups token intersects with account group roles (Editor on grp-a, Viewer on grp-b).
	allGrpTok, _, _ := x.token("dev", NewToken{
		Name: "all-groups",
		Scope: Scope{
			Role:            Editor,
			AllRecordGroups: true,
		},
	})
	if err := allGrpTok.Check(ctx, Request{Action: EditRecordGroup, Group: "grp-a"}); err != nil {
		t.Fatalf("allGrpTok edit grp-a: %v", err)
	}
	if err := allGrpTok.Check(ctx, Request{Action: ReadRecordGroup, Group: "grp-b"}); err != nil {
		t.Fatalf("allGrpTok read grp-b: %v", err)
	}
	wantError(t, allGrpTok.Check(ctx, Request{Action: EditRecordGroup, Group: "grp-b"}), ErrForbidden)

	// 4. Capability opt-in token (with zone_admin role + only manage_dnssec capability).
	capTok, capMeta, _ := x.token("dev", NewToken{
		Name: "dnssec-cap",
		Scope: Scope{
			Role:         ZoneAdmin,
			Zones:        []dns.Name{zoneA},
			Capabilities: []string{"manage_dnssec"},
		},
	})
	if !slices.Equal(capMeta.Scope.Capabilities, []string{"manage_dnssec"}) {
		t.Fatalf("stored capabilities = %+v", capMeta.Scope.Capabilities)
	}
	if err := capTok.Check(ctx, Request{Action: ManageDNSSEC, Zone: zoneA}); err != nil {
		t.Fatalf("capTok ManageDNSSEC: %v", err)
	}
	wantError(t, capTok.Check(ctx, Request{Action: ManageViews, Zone: zoneA}), ErrForbidden)
	wantError(t, capTok.Check(ctx, Request{Action: ManageOptions, Zone: zoneA}), ErrForbidden)

	// 5. Token scope validation errors.
	devSess := x.caller(x.login("dev"))
	// Invalid view name
	_, _, err := x.CreateToken(ctx, devSess, NewToken{
		Name:  "bad-view",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, Views: map[dns.Name][]string{zoneA: {"BAD!"}}},
	})
	wantField(t, err, "views", ErrViewName)
	// View zone not in token Zones
	_, _, err = x.CreateToken(ctx, devSess, NewToken{
		Name:  "bad-view-zone",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, Views: map[dns.Name][]string{zoneB: {"internal"}}},
	})
	wantField(t, err, "views", ErrNoZone)
	// Invalid group name
	_, _, err = x.CreateToken(ctx, devSess, NewToken{
		Name:  "bad-grp",
		Scope: Scope{Role: Viewer, RecordGroups: []string{"BAD!"}},
	})
	wantField(t, err, "record_groups", ErrGroupName)
	// Unknown capability rejected at creation
	_, _, err = x.CreateToken(ctx, devSess, NewToken{
		Name:  "bad-cap",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, Capabilities: []string{"no_such_cap"}},
	})
	wantField(t, err, "capabilities", ErrCapability)
	// ACMEOnly cannot combine with views / record_groups / capabilities
	_, _, err = x.CreateToken(ctx, devSess, NewToken{
		Name:  "acme-views",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true, Views: map[dns.Name][]string{zoneA: {"internal"}}},
	})
	wantField(t, err, "acme_only", ErrRulesWithACME)
	_, _, err = x.CreateToken(ctx, devSess, NewToken{
		Name:  "acme-grps",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true, AllRecordGroups: true},
	})
	wantField(t, err, "acme_only", ErrRulesWithACME)
	_, _, err = x.CreateToken(ctx, devSess, NewToken{
		Name:  "acme-caps",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true, Capabilities: []string{"manage_dnssec"}},
	})
	wantField(t, err, "acme_only", ErrRulesWithACME)
	// Empty scope (no zones and no groups) rejected
	_, _, err = x.CreateToken(ctx, devSess, NewToken{
		Name:  "empty-scope",
		Scope: Scope{Role: Viewer},
	})
	wantField(t, err, "zones", ErrZones)
}

func TestF19CoverageEdgeCasesAndCorruptData(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addZone(zoneA, zoneB)
	x.addView(zoneA, "internal", 10)
	x.addGroup("grp-a", "")
	x.addGroup("grp-b", "")
	x.addAccount("admin", true)
	x.addAccount("ta", false)
	x.addAccount("bob", false)
	x.addAccount("plain", false)
	admin := x.caller(x.login("admin"))

	// WaitError.Error() + higher() helper.
	if msg := (&WaitError{}).Error(); msg == "" {
		t.Fatal("empty WaitError.Error")
	}
	if higher(Viewer, Editor) != Editor || higher(ZoneAdmin, Viewer) != ZoneAdmin {
		t.Fatal("higher() helper mismatch")
	}

	// Create tenant, assign ta=tenant_admin, bob=tenant_viewer, and tenant resources.
	tn := must[Tenant](t)(x.CreateTenant(ctx, admin, TenantInput{
		Slug:                "corp",
		Name:                "Corp",
		Quotas:              TenantQuotas{MaxZones: 5, MaxRRsets: 50, MaxRecordGroups: 5, MaxViewsPerZone: 2},
		AllowedZoneSuffixes: []string{"corp.example"},
	}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "corp", "ta", TenantAdmin, store.Version{}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "corp", "bob", TenantViewer, store.Version{}))
	corpZone := mustName("one.corp.example.")
	x.addTenantZone(corpZone, "corp")
	x.addGroup("corp-g", "corp")

	ta := x.caller(x.login("ta"))
	bob := x.caller(x.login("bob"))
	plain := x.caller(x.login("plain"))

	// AccessibleGroupCount & IsTenantAdmin & GroupRole.
	if cnt := must[int](t)(admin.AccessibleGroupCount(ctx)); cnt != 3 {
		t.Fatalf("admin AccessibleGroupCount = %d, want 3", cnt)
	}
	if cnt := must[int](t)(ta.AccessibleGroupCount(ctx)); cnt != 1 {
		t.Fatalf("ta AccessibleGroupCount = %d, want 1", cnt)
	}
	if cnt := must[int](t)(plain.AccessibleGroupCount(ctx)); cnt != 0 {
		t.Fatalf("plain AccessibleGroupCount = %d, want 0", cnt)
	}
	if ok := must[bool](t)(ta.IsTenantAdmin(ctx, "corp")); !ok {
		t.Fatal("expected ta IsTenantAdmin(corp) == true")
	}
	if ok := must[bool](t)(bob.IsTenantAdmin(ctx, "corp")); ok {
		t.Fatal("expected bob IsTenantAdmin(corp) == false")
	}
	if ok := must[bool](t)(admin.IsTenantAdmin(ctx, "corp")); ok {
		t.Fatal("expected global admin without tenant membership to have IsTenantAdmin(corp) == false")
	}
	if gr := must[GroupRole](t)(ta.GroupRole(ctx, "corp-g")); gr != GroupAdmin {
		t.Fatalf("ta GroupRole(corp-g) = %q, want group_admin", gr)
	}
	if gr := must[GroupRole](t)(plain.GroupRole(ctx, "corp-g")); gr != GroupNone {
		t.Fatalf("plain GroupRole(corp-g) = %q, want none", gr)
	}

	// ManageTenants, ManageTenantMembers, CreateZone, EditRecordGroup/ManageRecordGroup collection checks.
	if err := admin.Check(ctx, Request{Action: ManageTenants}); err != nil {
		t.Fatalf("admin ManageTenants: %v", err)
	}
	wantError(t, ta.Check(ctx, Request{Action: ManageTenants}), ErrForbidden)
	if err := ta.Check(ctx, Request{Action: ManageTenantMembers, TenantID: "corp"}); err != nil {
		t.Fatalf("ta ManageTenantMembers(corp): %v", err)
	}
	if err := ta.Check(ctx, Request{Action: ManageTenantMembers}); err != nil {
		t.Fatalf("ta ManageTenantMembers(any): %v", err)
	}
	wantError(t, ta.Check(ctx, Request{Action: ManageTenantMembers, TenantID: "missing"}), ErrForbidden)
	wantError(t, bob.Check(ctx, Request{Action: ManageTenantMembers, TenantID: "corp"}), ErrForbidden)
	if err := ta.Check(ctx, Request{Action: CreateZone, Zone: mustName("two.corp.example."), TenantID: "corp"}); err != nil {
		t.Fatalf("ta CreateZone: %v", err)
	}
	wantError(t, bob.Check(ctx, Request{Action: CreateZone, Zone: mustName("two.corp.example."), TenantID: "corp"}), ErrForbidden)
	if err := ta.Check(ctx, Request{Action: ManageRecordGroup, TenantID: "corp"}); err != nil {
		t.Fatalf("ta ManageRecordGroup(corp): %v", err)
	}
	if err := ta.Check(ctx, Request{Action: ManageRecordGroup}); err != nil {
		t.Fatalf("ta ManageRecordGroup(any): %v", err)
	}
	wantError(t, plain.Check(ctx, Request{Action: ManageRecordGroup}), ErrForbidden)
	if err := ta.Check(ctx, Request{Action: EditRecordGroup}); err != nil {
		t.Fatalf("ta EditRecordGroup(any): %v", err)
	}
	wantError(t, plain.Check(ctx, Request{Action: EditRecordGroup}), ErrForbidden)

	// Token scope edge cases: AllRecordGroups + RecordGroups conflict, empty view list, capability above account,
	// capability on viewer role, role above account, unknown capability preserved in stored JSON.
	must[Permission](t)(x.SetZonePermission(ctx, admin, "bob", zoneA, PermissionInput{Role: Editor}, store.Version{}))
	bobSess := x.caller(x.login("bob"))
	_, _, err := x.CreateToken(ctx, bobSess, NewToken{
		Name:  "grp-conflict",
		Scope: Scope{Role: Viewer, AllRecordGroups: true, RecordGroups: []string{"corp-g"}},
	})
	wantField(t, err, "record_groups", ErrGroupConflict)
	_, _, err = x.CreateToken(ctx, bobSess, NewToken{
		Name:  "empty-views",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, Views: map[dns.Name][]string{zoneA: {}}},
	})
	wantField(t, err, "views", ErrViewName)
	_, _, err = x.CreateToken(ctx, bobSess, NewToken{
		Name:  "cap-above",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, Capabilities: []string{"manage_dnssec"}},
	})
	wantField(t, err, "capabilities", ErrCapabilityAbove)
	_, _, err = x.CreateToken(ctx, bobSess, NewToken{
		Name:  "cap-on-viewer",
		Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, Capabilities: []string{"manage_tsig"}},
	})
	wantField(t, err, "capabilities", ErrCapabilitiesRole)
	_, _, err = x.CreateToken(ctx, bobSess, NewToken{
		Name:  "role-above-group",
		Scope: Scope{Role: ZoneAdmin, RecordGroups: []string{"corp-g"}},
	})
	wantField(t, err, "role", ErrRoleAbove)

	// ACME token and token-session boundary checks on Tenant / Permission / GroupPermission write APIs.
	adminTok, _, _ := x.token("admin", NewToken{Name: "adm-tok", Scope: Scope{Role: Administrator, AllZones: true}})
	acmeTok, _, _ := x.token("admin", NewToken{Name: "acme-tok", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true}})
	taTok, _, _ := x.token("ta", NewToken{Name: "ta-tok", Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{corpZone}, RecordGroups: []string{"corp-g"}}})
	taAllTok, _, _ := x.token("ta", NewToken{Name: "ta-all-tok", Scope: Scope{Role: ZoneAdmin, AllZones: true, AllRecordGroups: true}})

	wantError(t, func() error { _, e := x.Tenants(ctx, acmeTok); return e }(), ErrForbidden)
	wantError(t, func() error { _, _, e := x.Tenant(ctx, acmeTok, "corp"); return e }(), ErrForbidden)
	wantError(t, func() error { _, _, e := x.Tenant(ctx, admin, "BAD!"); return e }(), ErrNotFound)
	wantError(t, func() error { _, _, e := x.Tenant(ctx, admin, "missing"); return e }(), ErrNotFound)
	wantError(t, func() error { _, e := x.CreateTenant(ctx, adminTok, TenantInput{Slug: "t2", Name: "T2"}); return e }(), ErrForbidden)
	wantError(t, func() error { _, e := x.UpdateTenant(ctx, admin, "BAD!", tn.Version, TenantInput{Name: "X"}); return e }(), ErrNotFound)
	wantError(t, func() error {
		_, e := x.UpdateTenant(ctx, admin, "missing", tn.Version, TenantInput{Name: "X"})
		return e
	}(), ErrNotFound)
	wantError(t, func() error { _, e := x.UpdateTenant(ctx, ta, "corp", tn.Version, TenantInput{Name: "X"}); return e }(), ErrForbidden)
	wantError(t, x.DeleteTenant(ctx, admin, "BAD!", tn.Version, false), ErrNotFound)
	wantError(t, x.DeleteTenant(ctx, admin, "missing", tn.Version, false), ErrNotFound)
	wantError(t, x.DeleteTenant(ctx, ta, "corp", tn.Version, false), ErrForbidden)

	// Clean empty tenant create + delete without force.
	emptyT := must[Tenant](t)(x.CreateTenant(ctx, admin, TenantInput{Slug: "empty-t", Name: "Empty"}))
	if err := x.DeleteTenant(ctx, admin, "empty-t", emptyT.Version, false); err != nil {
		t.Fatalf("DeleteTenant(empty-t): %v", err)
	}

	// Tenant member validation & boundaries.
	wantError(t, func() error { _, e := x.TenantMembers(ctx, admin, "BAD!"); return e }(), ErrNotFound)
	wantError(t, func() error { _, e := x.TenantMembers(ctx, admin, "missing"); return e }(), ErrNotFound)
	wantError(t, func() error { _, e := x.TenantMembers(ctx, bob, "corp"); return e }(), ErrForbidden)
	wantError(t, func() error { _, e := x.TenantMember(ctx, admin, "BAD!", "bob"); return e }(), ErrNotFound)
	wantError(t, func() error { _, e := x.TenantMember(ctx, admin, "corp", "ghost"); return e }(), ErrNotFound)
	wantError(t, func() error {
		_, e := x.SetTenantMember(ctx, admin, "BAD!", "bob", TenantViewer, store.Version{})
		return e
	}(), ErrNotFound)
	_, err = x.SetTenantMember(ctx, admin, "corp", "bob", TenantRole("bad"), store.Version{})
	wantField(t, err, "role", ErrRole)
	wantError(t, func() error {
		_, e := x.SetTenantMember(ctx, admin, "corp", "ghost", TenantViewer, store.Version{})
		return e
	}(), ErrNotFound)
	wantError(t, func() error {
		_, e := x.SetTenantMember(ctx, taTok, "corp", "bob", TenantViewer, store.Version{})
		return e
	}(), ErrForbidden)
	wantError(t, x.DeleteTenantMember(ctx, admin, "BAD!", "bob", store.Version{}), ErrNotFound)
	wantError(t, x.DeleteTenantMember(ctx, admin, "corp", "ghost", store.Version{}), ErrNotFound)
	// Global admin member in corp is invisible/untouchable to ta (ErrNotFound, no 403/404 oracle)!
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "corp", "admin", TenantAdmin, store.Version{}))
	wantError(t, x.DeleteTenantMember(ctx, ta, "corp", "admin", store.Version{}), ErrNotFound)

	// Permission / GroupPermission write via token refused (D-0053); invalid/missing resources refused cleanly.
	wantError(t, func() error {
		_, e := x.SetZonePermission(ctx, adminTok, "bob", zoneA, PermissionInput{Role: Viewer}, store.Version{})
		return e
	}(), ErrForbidden)
	wantError(t, func() error {
		_, e := x.SetZonePermission(ctx, taTok, "bob", corpZone, PermissionInput{Role: Viewer}, store.Version{})
		return e
	}(), ErrForbidden)
	wantError(t, func() error {
		_, e := x.SetZonePermission(ctx, plain, "bob", zoneA, PermissionInput{Role: Viewer}, store.Version{})
		return e
	}(), ErrForbidden)
	wantError(t, func() error { _, e := x.Permission(ctx, ta, "bob", mustName("missing.example.")); return e }(), ErrNotFound)
	wantError(t, x.DeletePermission(ctx, ta, "bob", mustName("missing.example."), store.Version{}), ErrNotFound)
	wantError(t, func() error { _, e := x.GroupPermission(ctx, admin, "bob", "BAD!"); return e }(), ErrNotFound)
	wantError(t, func() error { _, e := x.GroupPermission(ctx, ta, "bob", "missing-grp"); return e }(), ErrNotFound)
	wantError(t, func() error {
		_, e := x.SetGroupPermission(ctx, ta, "bob", "missing-grp", GroupViewer, store.Version{})
		return e
	}(), ErrNotFound)
	wantError(t, x.DeleteGroupPermission(ctx, admin, "bob", "BAD!", store.Version{}), ErrNotFound)
	wantError(t, x.DeleteGroupPermission(ctx, ta, "bob", "missing-grp", store.Version{}), ErrNotFound)

	// CheckTenant* edge cases (token scopes, valid view create, empty/zero RRsets, ACME refusal).
	wantError(t, acmeTok.CheckTenantZoneCreate(ctx, "corp", []dns.Name{mustName("z.corp.example.")}, 2), ErrForbidden)
	wantError(t, taTok.CheckTenantZoneCreate(ctx, "corp", []dns.Name{mustName("other.corp.example.")}, 2), ErrForbidden)
	if err := taAllTok.CheckTenantZoneCreate(ctx, "corp", []dns.Name{mustName("ok.corp.example.")}, 2); err != nil {
		t.Fatalf("taAllTok CheckTenantZoneCreate: %v", err)
	}
	wantError(t, acmeTok.CheckTenantGroupCreate(ctx, "corp", "g2"), ErrForbidden)
	wantError(t, taTok.CheckTenantGroupCreate(ctx, "corp", "other-g"), ErrForbidden)
	if err := taAllTok.CheckTenantGroupCreate(ctx, "corp", "ok-g"); err != nil {
		t.Fatalf("taAllTok CheckTenantGroupCreate: %v", err)
	}
	if err := ta.CheckTenantViewCreate(ctx, corpZone, 1); err != nil {
		t.Fatalf("ta CheckTenantViewCreate within quota: %v", err)
	}
	if err := admin.CheckTenantViewCreate(ctx, corpZone, 99); err != nil {
		t.Fatalf("admin CheckTenantViewCreate bypass: %v", err)
	}
	if err := ta.CheckTenantViewCreate(ctx, zoneA, 99); err != nil {
		t.Fatalf("non-tenant zone CheckTenantViewCreate: %v", err)
	}
	if err := ta.CheckTenantRRsetQuota(ctx, "", 10); err != nil {
		t.Fatalf("empty tenant CheckTenantRRsetQuota: %v", err)
	}
	if err := admin.CheckTenantRRsetQuota(ctx, "corp", 999); err != nil {
		t.Fatalf("admin CheckTenantRRsetQuota bypass: %v", err)
	}

	// Unknown future capability in stored token JSON is preserved & evaluated fail-closed.
	_, tokRec, _ := x.token("admin", NewToken{Name: "f20-cap", Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{zoneA}, Capabilities: []string{"manage_dnssec"}}})
	tokItem := must[store.Item](t)(x.store.Item(ctx, tokenKey("admin", tokRec.ID)))
	var td tokenData
	if err := json.Unmarshal(tokItem.Value.Data, &td); err != nil {
		t.Fatal(err)
	}
	td.Capabilities = append(td.Capabilities, "future_f20_export_key")
	must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(store.EditItem{
		Key:   tokItem.Key,
		Base:  tokItem.Version,
		Value: store.Value{Data: must[[]byte](t)(json.Marshal(td))},
	})))
	toks := must[[]Token](t)(x.Tokens(ctx, admin))
	foundF20 := false
	for _, tk := range toks {
		if tk.ID == tokRec.ID && slices.Contains(tk.Scope.Capabilities, "future_f20_export_key") {
			foundF20 = true
		}
	}
	if !foundF20 {
		t.Fatalf("unknown future capability was not preserved on read: %+v", toks)
	}

	// Corrupt directory records (valid JSON objects with invalid semantic payloads) fail closed without breaking directory load.
	must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(
		store.EditItem{Key: store.GroupPermissionKey("plain", "grp-a"), Value: store.Value{Data: []byte(`{"role":"bogus"}`)}},
		store.EditItem{Key: store.TenantKey("bad-tenant"), Value: store.Value{Data: []byte(`{"name":123}`)}},
		store.EditItem{Key: store.TenantMemberKey("plain", "corp"), Value: store.Value{Data: []byte(`{"role":"bogus"}`)}},
	)))
	if plain.CanSeeGroup(ctx, "grp-a") {
		t.Fatal("corrupt KindGroupPermission must fail closed")
	}
	if ok := must[bool](t)(x.TenantExists(ctx, "bad-tenant")); ok {
		t.Fatal("corrupt KindTenant must fail closed")
	}

	// MustChangePassword session refused across F19 methods.
	must[Account](t)(x.CreateAccount(ctx, x.Operator(), NewAccount{Name: "tempadm", Administrator: true, Password: secret(testPassword + "!")}))
	tmpSess := must[Session](t)(x.Login(ctx, "tempadm", secret(testPassword+"!"), someone)).Value
	tmpCaller := x.caller(tmpSess)
	wantError(t, func() error { _, e := x.Tenants(ctx, tmpCaller); return e }(), ErrPasswordChange)
	wantError(t, func() error { _, _, e := x.Tenant(ctx, tmpCaller, "corp"); return e }(), ErrPasswordChange)
	wantError(t, func() error { _, e := x.Permissions(ctx, tmpCaller, "bob"); return e }(), ErrPasswordChange)
	wantError(t, tmpCaller.CheckTenantZoneCreate(ctx, "corp", []dns.Name{corpZone}, 2), ErrPasswordChange)
	wantError(t, tmpCaller.CheckTenantGroupCreate(ctx, "corp", "g"), ErrPasswordChange)

	// Store error propagation on read helpers.
	// Invalidate directory cache first via a no-op write, then inject read failure.
	x.waiting.broken = errors.New("simulated io error")
	x.addAccountErrCheck(t, ta, corpZone)
}

func (x *tester) addAccountErrCheck(t *testing.T, c *Caller, z dns.Name) {
	t.Helper()
	ctx := t.Context()
	// Force directory reload via a fresh Manager over x.waiting with broken reads.
	m2 := newManager(x.waiting, Options{}, x.clock.now, func(password, salt []byte, p params) []byte { return make([]byte, 32) })
	defer m2.Close()
	c2 := m2.Key("ta", Scope{Role: ZoneAdmin, AllZones: true})
	_ = c
	wantError(t, c2.CheckView(ctx, z, "", Viewer), x.waiting.broken)
	if _, err := c2.ViewRole(ctx, z, ""); !errors.Is(err, x.waiting.broken) {
		t.Fatalf("ViewRole err = %v", err)
	}
	if _, _, _, _, err := c2.ZoneSummary(ctx, z, nil); !errors.Is(err, x.waiting.broken) {
		t.Fatalf("ZoneSummary err = %v", err)
	}
	if _, err := c2.GroupRole(ctx, "corp-g"); !errors.Is(err, x.waiting.broken) {
		t.Fatalf("GroupRole err = %v", err)
	}
	if _, err := c2.HasAnyGroupRole(ctx, GroupViewer); !errors.Is(err, x.waiting.broken) {
		t.Fatalf("HasAnyGroupRole err = %v", err)
	}
	if _, err := c2.AllowedViewFunc(ctx, z); !errors.Is(err, x.waiting.broken) {
		t.Fatalf("AllowedViewFunc err = %v", err)
	}
	if _, err := c2.HasRecordRules(ctx, z); !errors.Is(err, x.waiting.broken) {
		t.Fatalf("HasRecordRules err = %v", err)
	}
	if _, err := c2.Tenants(ctx); !errors.Is(err, x.waiting.broken) {
		t.Fatalf("Tenants err = %v", err)
	}
	if _, err := c2.AccessibleGroupCount(ctx); !errors.Is(err, x.waiting.broken) {
		t.Fatalf("AccessibleGroupCount err = %v", err)
	}
	if _, err := c2.IsAnyTenantAdmin(ctx); !errors.Is(err, x.waiting.broken) {
		t.Fatalf("IsAnyTenantAdmin err = %v", err)
	}
	if _, err := c2.IsTenantAdmin(ctx, "corp"); !errors.Is(err, x.waiting.broken) {
		t.Fatalf("IsTenantAdmin err = %v", err)
	}
	if _, err := m2.TenantMemberCount(ctx, "corp"); !errors.Is(err, x.waiting.broken) {
		t.Fatalf("TenantMemberCount err = %v", err)
	}
	if _, err := m2.TenantExists(ctx, "corp"); !errors.Is(err, x.waiting.broken) {
		t.Fatalf("TenantExists err = %v", err)
	}
	x.waiting.broken = nil
}

func TestF19CoverageAdditionalBranches(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addZone(zoneA, zoneB)
	x.addView(zoneA, "internal", 10)
	x.addGroup("g1", "")
	x.addAccount("admin", true)
	x.addAccount("ta1", false)
	x.addAccount("shared", false)
	x.addAccount("zadm", false)
	admin := x.caller(x.login("admin"))

	// Create t1 and t2; shared belongs to both, ta1 only administers t1.
	t1 := must[Tenant](t)(x.CreateTenant(ctx, admin, TenantInput{Slug: "t1", Name: "T1"}))
	must[Tenant](t)(x.CreateTenant(ctx, admin, TenantInput{Slug: "t2", Name: "T2"}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t1", "ta1", TenantAdmin, store.Version{}))
	tmShared := must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t1", "shared", TenantViewer, store.Version{}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t2", "shared", TenantViewer, store.Version{}))

	z1, z2 := mustName("z1.t1.example."), mustName("z2.t2.example.")
	x.addTenantZone(z1, "t1")
	x.addTenantZone(z2, "t2")
	x.addGroup("g-t1", "t1")
	x.addGroup("g-t2", "t2")

	p1 := must[Permission](t)(x.SetZonePermission(ctx, admin, "shared", z1, PermissionInput{Role: Editor}, store.Version{}))
	must[Permission](t)(x.SetZonePermission(ctx, admin, "shared", z2, PermissionInput{Role: Editor}, store.Version{}))
	must[Permission](t)(x.SetZonePermission(ctx, admin, "shared", zoneA, PermissionInput{Role: Editor}, store.Version{}))
	gp1 := must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "shared", "g-t1", GroupEditor, store.Version{}))
	must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "shared", "g-t2", GroupEditor, store.Version{}))
	must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "shared", "g1", GroupEditor, store.Version{}))

	ta1 := x.caller(x.login("ta1"))
	// ta1 listing shared's permissions sees ONLY z1 and g-t1 (never z2, zoneA, g-t2, or g1).
	if ps := must[[]Permission](t)(x.Permissions(ctx, ta1, "shared")); len(ps) != 1 || !ps[0].Zone.Equal(z1) {
		t.Fatalf("ta1 Permissions(shared) = %+v, want only z1", ps)
	}
	if gps := must[[]GroupPermission](t)(x.GroupPermissions(ctx, ta1, "shared")); len(gps) != 1 || gps[0].Group != "g-t1" {
		t.Fatalf("ta1 GroupPermissions(shared) = %+v, want only g-t1", gps)
	}
	// Stale version conflicts across UpdateTenant, DeleteTenant, DeletePermission, SetGroupPermission, DeleteGroupPermission, SetTenantMember, DeleteTenantMember.
	stale := store.Version{Time: 1, Server: 1}
	var ce *store.ConflictError
	if _, err := x.UpdateTenant(ctx, admin, "t1", stale, TenantInput{Name: "X"}); !errors.As(err, &ce) {
		t.Fatalf("UpdateTenant stale = %v, want ConflictError", err)
	}
	if err := x.DeleteTenant(ctx, admin, "t1", stale, false); !errors.As(err, &ce) {
		t.Fatalf("DeleteTenant stale = %v, want ConflictError", err)
	}
	if err := x.DeletePermission(ctx, admin, "shared", z1, stale); !errors.As(err, &ce) {
		t.Fatalf("DeletePermission stale = %v, want ConflictError", err)
	}
	if _, err := x.SetGroupPermission(ctx, admin, "shared", "g-t1", GroupViewer, stale); !errors.As(err, &ce) {
		t.Fatalf("SetGroupPermission stale = %v, want ConflictError", err)
	}
	if err := x.DeleteGroupPermission(ctx, admin, "shared", "g-t1", stale); !errors.As(err, &ce) {
		t.Fatalf("DeleteGroupPermission stale = %v, want ConflictError", err)
	}
	if _, err := x.SetTenantMember(ctx, admin, "t1", "shared", TenantEditor, stale); !errors.As(err, &ce) {
		t.Fatalf("SetTenantMember stale = %v, want ConflictError", err)
	}
	if err := x.DeleteTenantMember(ctx, admin, "t1", "shared", stale); !errors.As(err, &ce) {
		t.Fatalf("DeleteTenantMember stale = %v, want ConflictError", err)
	}
	_ = t1
	_ = p1
	_ = gp1
	_ = tmShared

	// checkScopeCapabilities with AllZones: true (direct ZoneAdmin and tenant zone).
	must[Permission](t)(x.SetZonePermission(ctx, admin, "zadm", zoneA, PermissionInput{Role: ZoneAdmin}, store.Version{}))
	zadmSess := x.caller(x.login("zadm"))
	if _, _, err := x.CreateToken(ctx, zadmSess, NewToken{
		Name:  "allzones-cap",
		Scope: Scope{Role: ZoneAdmin, AllZones: true, Capabilities: []string{"manage_dnssec"}},
	}); err != nil {
		t.Fatalf("CreateToken AllZones+Capabilities: %v", err)
	}
	// AllZones: true with Views scope.
	if _, _, err := x.CreateToken(ctx, zadmSess, NewToken{
		Name:  "allzones-views",
		Scope: Scope{Role: Editor, AllZones: true, Views: map[dns.Name][]string{zoneA: {"internal"}}},
	}); err != nil {
		t.Fatalf("CreateToken AllZones+Views: %v", err)
	}
	// Capabilities with empty Zones (group-only token) -> ErrCapabilityAbove.
	must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "zadm", "g1", GroupEditor, store.Version{}))
	if _, _, err := x.CreateToken(ctx, zadmSess, NewToken{
		Name:  "group-only-cap",
		Scope: Scope{Role: Editor, RecordGroups: []string{"g1"}, Capabilities: []string{"manage_tsig"}},
	}); !errors.Is(err, ErrCapabilityAbove) {
		t.Fatalf("group-only token with zone capability = %v, want ErrCapabilityAbove", err)
	}
	// AllZones + capability from tenant zone (ta1 has no direct zone permissions, only tenant t1).
	if _, _, err := x.CreateToken(ctx, ta1, NewToken{
		Name:  "ta1-allzones-cap",
		Scope: Scope{Role: ZoneAdmin, AllZones: true, Capabilities: []string{"manage_views"}},
	}); err != nil {
		t.Fatalf("ta1 AllZones+Capabilities via tenant: %v", err)
	}

	// hasAnyZoneRole & hasAnyGroupRole & zoneCapabilities & checkZoneCap branches.
	admViewsTok, _, _ := x.token("admin", NewToken{
		Name:  "adm-views-tok",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, Views: map[dns.Name][]string{zoneA: {"internal"}}},
	})
	if ok := must[bool](t)(admViewsTok.HasAnyZoneRole(ctx, Editor)); !ok {
		t.Fatal("expected admViewsTok HasAnyZoneRole(Editor) == true")
	}
	// zoneCapabilities on view-scoped token grants ManageGroupsBinding on internal, NOT ManageViews!
	if err := admViewsTok.Check(ctx, Request{Action: ManageGroupsBinding, Zone: zoneA, View: "internal"}); err != nil {
		t.Fatalf("admViewsTok ManageGroupsBinding(internal): %v", err)
	}
	wantError(t, admViewsTok.Check(ctx, Request{Action: ManageViews, Zone: zoneA}), ErrForbidden)
	wantError(t, admViewsTok.Check(ctx, Request{Action: ManageViews, Zone: zoneB}), ErrNotFound)

	acmeTok, _, _ := x.token("admin", NewToken{Name: "ac", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true}})
	if ok := must[bool](t)(acmeTok.HasAnyGroupRole(ctx, GroupViewer)); ok {
		t.Fatal("ACME token must have HasAnyGroupRole == false")
	}
	wantError(t, acmeTok.Check(ctx, Request{Action: ManageViews, Zone: zoneA}), ErrForbidden)
	if ok := must[bool](t)(x.Operator().HasAnyGroupRole(ctx, GroupAdmin)); !ok {
		t.Fatal("Operator must have HasAnyGroupRole == true")
	}
	viewOnlyTok, _, _ := x.token("admin", NewToken{Name: "vw-grp", Scope: Scope{Role: Viewer, AllRecordGroups: true}})
	if ok := must[bool](t)(viewOnlyTok.HasAnyGroupRole(ctx, GroupEditor)); ok {
		t.Fatal("Viewer token must have HasAnyGroupRole(GroupEditor) == false")
	}
	if ok := must[bool](t)(viewOnlyTok.HasAnyGroupRole(ctx, GroupViewer)); !ok {
		t.Fatal("Viewer token must have HasAnyGroupRole(GroupViewer) == true")
	}

	// checkAccountRecordRules with Type == 0 (whole zone read/edit refused when account has record_rules).
	must[Permission](t)(x.SetZonePermission(ctx, admin, "zadm", zoneB, PermissionInput{
		Role:        Editor,
		RecordRules: []Rule{{Pattern: "ok.b.example", Types: []dns.Type{dns.TypeA}}},
	}, store.Version{}))
	wantError(t, zadmSess.Check(ctx, Request{Action: EditRecords, Zone: zoneB}), ErrForbidden)

	// Various corrupt KindScopedPermission variants fail closed in readScopedPermission.
	for i, badJSON := range []string{
		`{"role":"editor","views_mode":"bogus"}`,
		`{"role":"editor","views_mode":"explicit","views":{}}`,
		`{"role":"editor","views_mode":"explicit","views":{"BAD!":"viewer"}}`,
		`{"role":"editor","views_mode":"explicit","views":{"internal":"zone_admin"}}`,
		`{"role":"editor","views_mode":"all","record_rules":[{"pattern":"bad..pat","types":["A"]}]}`,
		`{"role":"editor","views_mode":"all","record_rules":[{"pattern":"x.b.example","types":["A"]}]}`,
	} {
		uname := "corrupt" + string(rune('a'+i))
		x.addAccount(uname, false)
		must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(store.EditItem{
			Key:   store.ScopedPermissionKey(zoneA, uname),
			Value: store.Value{Data: []byte(badJSON)},
		})))
		c := x.caller(x.login(uname))
		if r := must[Role](t)(c.Role(ctx, zoneA)); r != "" {
			t.Fatalf("corrupt scoped variant %d (%s) did not fail closed: role=%q", i, badJSON, r)
		}
	}

	// Unauthenticated (revoked session) returns ErrUnauthenticated on all F19 Caller helpers.
	revSess := x.login("ta1")
	revCaller := x.caller(revSess)
	x.EndSession(revSess)
	wantError(t, revCaller.CheckView(ctx, z1, "", Viewer), ErrUnauthenticated)
	wantError(t, func() error { _, e := revCaller.ViewRole(ctx, z1, ""); return e }(), ErrUnauthenticated)
	wantError(t, func() error { _, _, _, _, e := revCaller.ZoneSummary(ctx, z1, nil); return e }(), ErrUnauthenticated)
	wantError(t, func() error { _, e := revCaller.GroupRole(ctx, "g-t1"); return e }(), ErrUnauthenticated)
	wantError(t, func() error { _, e := revCaller.HasAnyGroupRole(ctx, GroupViewer); return e }(), ErrUnauthenticated)
	wantError(t, func() error { _, e := revCaller.AllowedViewFunc(ctx, z1); return e }(), ErrUnauthenticated)
	wantError(t, func() error { _, e := revCaller.HasRecordRules(ctx, z1); return e }(), ErrUnauthenticated)
	wantError(t, func() error { _, e := revCaller.Tenants(ctx); return e }(), ErrUnauthenticated)
	wantError(t, func() error { _, e := revCaller.AccessibleGroupCount(ctx); return e }(), ErrUnauthenticated)
	wantError(t, func() error { _, e := revCaller.IsAnyTenantAdmin(ctx); return e }(), ErrUnauthenticated)
	wantError(t, func() error { _, e := revCaller.IsTenantAdmin(ctx, "t1"); return e }(), ErrUnauthenticated)
}

func TestF19SecurityReviewRegressions(t *testing.T) {
	x := newTester(t)
	x.addAccount("admin", true)
	admin := x.caller(x.login("admin"))
	zoneA := mustName("alpha.example.")
	zoneB := mustName("beta.example.")

	// Create two tenants and attach zoneA to t-alpha, zoneB to t-beta.
	must[Tenant](t)(x.CreateTenant(t.Context(), admin, TenantInput{
		Slug:                "t-alpha",
		Name:                "Alpha",
		AllowedZoneSuffixes: []string{"alpha.example"},
	}))
	must[Tenant](t)(x.CreateTenant(t.Context(), admin, TenantInput{
		Slug: "t-beta",
		Name: "Beta",
	}))
	x.addTenantZone(zoneA, "t-alpha")
	x.addTenantZone(zoneB, "t-beta")
	x.addView(zoneA, "internal", 10)
	x.addGroup("grp-alpha", "t-alpha")

	// ---- ALTO-1: Fail-closed for tenant members when KindScopedPermission or KindPermission is corrupt/future ----
	for _, tc := range []struct {
		name       string
		tenantRole TenantRole
		kind       store.Kind
		payload    string
	}{
		{"editor-corrupt-scoped", TenantEditor, store.KindScopedPermission, `{"role":"editor","views_mode":"bogus"}`},
		{"admin-future-scoped", TenantAdmin, store.KindScopedPermission, `{"role":"editor","views_mode":"all","future_restrict":true}`},
		{"editor-corrupt-legacy", TenantEditor, store.KindPermission, `{"role":"editor","future_field":1}`},
		{"admin-corrupt-legacy", TenantAdmin, store.KindPermission, `{"role":"invalid"}`},
	} {
		t.Run("ALTO1/"+tc.name, func(t *testing.T) {
			uname := "a1-" + tc.name
			x.addAccount(uname, false)
			must[TenantMember](t)(x.SetTenantMember(t.Context(), admin, "t-alpha", uname, tc.tenantRole, store.Version{}))
			// Baseline: before corrupt item, tenant member sees zoneA.
			c := x.caller(x.login(uname))
			if r := must[Role](t)(c.Role(t.Context(), zoneA)); r == "" {
				t.Fatalf("baseline %s expected non-empty tenant role", uname)
			}
			// Inject corrupt/future permission item directly into the store.
			key := store.ScopedPermissionKey(zoneA, uname)
			if tc.kind == store.KindPermission {
				key = permissionKey(uname, zoneA)
			}
			must[store.Result](t)(x.store.Commit(t.Context(), x.Operator().Edit(store.EditItem{
				Key:   key,
				Value: store.Value{Data: []byte(tc.payload)},
			})))
			// Fail-closed: MUST NOT fall back to tenantRole!
			if r := must[Role](t)(c.Role(t.Context(), zoneA)); r != "" {
				t.Fatalf("%s fell open to role %q instead of fail-closed", tc.name, r)
			}
			if vr := must[Role](t)(c.ViewRole(t.Context(), zoneA, "")); vr != "" {
				t.Fatalf("%s fell open on @default: %q", tc.name, vr)
			}
			if vr := must[Role](t)(c.ViewRole(t.Context(), zoneA, "internal")); vr != "" {
				t.Fatalf("%s fell open on internal view: %q", tc.name, vr)
			}
			wantError(t, c.Check(t.Context(), Request{Action: SeeZone, Zone: zoneA}), ErrNotFound)
			wantError(t, c.Check(t.Context(), Request{Action: ManageDNSSEC, Zone: zoneA}), ErrNotFound)
		})
	}

	// ---- MÉDIO-1: View-restricted tokens and viewer-role tokens cannot obtain whole-zone capabilities ----
	t.Run("MEDIO1/view-and-viewer-token-capabilities", func(t *testing.T) {
		x.addAccount("m1-zadm", false)
		must[Permission](t)(x.SetZonePermission(t.Context(), admin, "m1-zadm", zoneA, PermissionInput{Role: ZoneAdmin}, store.Version{}))
		zadmSess := x.caller(x.login("m1-zadm"))

		// CreateToken refuses whole-zone capabilities when scope has Views.
		for _, capName := range []string{"manage_views", "manage_dnssec", "manage_options", "manage_transfers", "manage_tsig", "manage_generate"} {
			_, _, err := x.CreateToken(t.Context(), zadmSess, NewToken{
				Name: "bad-view-cap-" + capName,
				Scope: Scope{
					Role:         Editor,
					Zones:        []dns.Name{zoneA},
					Views:        map[dns.Name][]string{zoneA: {"internal"}},
					Capabilities: []string{capName},
				},
			})
			wantField(t, err, "capabilities", ErrCapabilityViews)
		}
		// manage_groups_binding IS allowed on view-restricted editor token, and grants ONLY ManageGroupsBinding.
		_, rawOK, err := x.CreateToken(t.Context(), zadmSess, NewToken{
			Name: "ok-view-cap",
			Scope: Scope{
				Role:         Editor,
				Zones:        []dns.Name{zoneA},
				Views:        map[dns.Name][]string{zoneA: {"internal"}},
				Capabilities: []string{"manage_groups_binding"},
			},
		})
		if err != nil {
			t.Fatalf("CreateToken view + manage_groups_binding: %v", err)
		}
		okTok := must[*Caller](t)(x.Token(t.Context(), rawOK, store.SourceAPI))
		_, _, _, caps, err := okTok.ZoneSummary(t.Context(), zoneA, []string{"internal"})
		if err != nil {
			t.Fatalf("ZoneSummary: %v", err)
		}
		if !caps.ManageGroupsBinding || caps.ManageDNSSEC || caps.ManageViews || caps.ManageOptions || caps.ManageTransfers || caps.ManageTSIG || caps.ManageGenerate {
			t.Fatalf("view token caps = %+v, want ONLY ManageGroupsBinding", caps)
		}

		// Defense-in-depth on loaded token: stored token with viewer role + manage_dnssec OR views + manage_dnssec/manage_views.
		injectToken := func(acct, data string) *Caller {
			id, secretVal := newTokenValue()
			digest := digestOf(secretVal)
			must[store.Result](t)(x.store.Commit(t.Context(), x.Operator().Edit(store.EditItem{
				Key:     tokenKey(acct, id),
				Value:   store.Value{Data: []byte(data)},
				Private: digest[:],
			})))
			return must[*Caller](t)(x.Token(t.Context(), secretVal, store.SourceAPI))
		}
		viewerCapTok := injectToken("m1-zadm",
			`{"name":"vw-cap","role":"viewer","zones":["alpha.example."],"capabilities":["manage_dnssec","manage_groups_binding"],"created_at":"2026-01-01T00:00:00Z"}`)
		_, _, _, vCaps, err := viewerCapTok.ZoneSummary(t.Context(), zoneA, []string{"internal"})
		if err != nil {
			t.Fatalf("viewerCapTok ZoneSummary: %v", err)
		}
		if vCaps != (ZoneCapabilities{}) {
			t.Fatalf("viewer token must have zero capabilities even if stored with capabilities, got %+v", vCaps)
		}
		wantError(t, viewerCapTok.Check(t.Context(), Request{Action: ManageDNSSEC, Zone: zoneA}), ErrForbidden)

		viewCapTok := injectToken("m1-zadm",
			`{"name":"views-cap","role":"editor","zones":["alpha.example."],"views":{"alpha.example.":["internal"]},"capabilities":["manage_dnssec","manage_views","manage_options","manage_groups_binding"],"created_at":"2026-01-01T00:00:00Z"}`)
		_, _, _, vsCaps, err := viewCapTok.ZoneSummary(t.Context(), zoneA, []string{"internal"})
		if err != nil {
			t.Fatalf("viewCapTok ZoneSummary: %v", err)
		}
		if !vsCaps.ManageGroupsBinding || vsCaps.ManageDNSSEC || vsCaps.ManageViews || vsCaps.ManageOptions {
			t.Fatalf("view-restricted stored token caps = %+v, want only ManageGroupsBinding", vsCaps)
		}
		wantError(t, viewCapTok.Check(t.Context(), Request{Action: ManageDNSSEC, Zone: zoneA}), ErrForbidden)
		wantError(t, viewCapTok.Check(t.Context(), Request{Action: ManageViews, Zone: zoneA}), ErrForbidden)
		wantError(t, viewCapTok.Check(t.Context(), Request{Action: ManageOptions, Zone: zoneA}), ErrForbidden)
	})

	// ---- MÉDIO-2: tenant_admin cannot attach non-members and gets uniform ErrNotFound (no 403/404 oracle) ----
	t.Run("MEDIO2/tenant-admin-member-oracle-and-scope", func(t *testing.T) {
		x.addAccount("m2-ta", false)
		x.addAccount("m2-existing", false)
		x.addAccount("m2-outsider", false)
		must[TenantMember](t)(x.SetTenantMember(t.Context(), admin, "t-alpha", "m2-ta", TenantAdmin, store.Version{}))
		memExisting := must[TenantMember](t)(x.SetTenantMember(t.Context(), admin, "t-alpha", "m2-existing", TenantViewer, store.Version{}))
		must[TenantMember](t)(x.SetTenantMember(t.Context(), admin, "t-beta", "m2-outsider", TenantViewer, store.Version{}))
		// Also attach Global Admin to t-alpha via Global Admin to verify ta cannot inspect/modify/remove admin!
		must[TenantMember](t)(x.SetTenantMember(t.Context(), admin, "t-alpha", "admin", TenantAdmin, store.Version{}))

		ta := x.caller(x.login("m2-ta"))

		// TenantMembers hides Global Admin from tenant_admin, while Global Admin sees everyone.
		taMems := must[[]TenantMember](t)(x.TenantMembers(t.Context(), ta, "t-alpha"))
		for _, m := range taMems {
			if m.Account == "admin" {
				t.Fatalf("tenant_admin TenantMembers leaked Global Admin: %+v", taMems)
			}
		}
		admMems := must[[]TenantMember](t)(x.TenantMembers(t.Context(), admin, "t-alpha"))
		hasAdm := false
		for _, m := range admMems {
			if m.Account == "admin" {
				hasAdm = true
			}
		}
		if !hasAdm {
			t.Fatalf("Global Admin TenantMembers missing admin: %+v", admMems)
		}

		// Indistinguishable ErrNotFound for nonexistent user, outsider from another tenant, and Global Admin!
		for _, target := range []string{"ghost-user", "m2-outsider", "admin"} {
			wantError(t, func() error { _, e := x.TenantMember(t.Context(), ta, "t-alpha", target); return e }(), ErrNotFound)
			wantError(t, func() error {
				_, e := x.SetTenantMember(t.Context(), ta, "t-alpha", target, TenantEditor, store.Version{})
				return e
			}(), ErrNotFound)
			wantError(t, x.DeleteTenantMember(t.Context(), ta, "t-alpha", target, store.Version{}), ErrNotFound)
		}
		// BAIXO-4: anti-oracle symmetry — tenant_admin writing zone/group permissions for a Global Admin
		// who is a member of the tenant also returns ErrNotFound (never ErrForbidden).
		wantError(t, func() error {
			_, e := x.SetZonePermission(t.Context(), ta, "admin", zoneA, PermissionInput{Role: Viewer}, store.Version{})
			return e
		}(), ErrNotFound)
		wantError(t, x.DeletePermission(t.Context(), ta, "admin", zoneA, store.Version{}), ErrNotFound)
		wantError(t, func() error {
			_, e := x.SetGroupPermission(t.Context(), ta, "admin", "grp-alpha", GroupViewer, store.Version{})
			return e
		}(), ErrNotFound)
		wantError(t, x.DeleteGroupPermission(t.Context(), ta, "admin", "grp-alpha", store.Version{}), ErrNotFound)

		// tenant_admin CAN update role and remove existing non-admin tenant member.
		updated := must[TenantMember](t)(x.SetTenantMember(t.Context(), ta, "t-alpha", "m2-existing", TenantEditor, memExisting.Version))
		if updated.Role != TenantEditor {
			t.Fatalf("updated member role = %q, want tenant_editor", updated.Role)
		}
		if err := x.DeleteTenantMember(t.Context(), ta, "t-alpha", "m2-existing", updated.Version); err != nil {
			t.Fatalf("ta DeleteTenantMember(m2-existing): %v", err)
		}
		// Global Admin CAN add m2-outsider to t-alpha.
		if _, err := x.SetTenantMember(t.Context(), admin, "t-alpha", "m2-outsider", TenantViewer, store.Version{}); err != nil {
			t.Fatalf("Global Admin SetTenantMember(m2-outsider): %v", err)
		}
	})

	// ---- BAIXO-1: Invalid AllowedZoneSuffixes in store fails closed ----
	t.Run("BAIXO1/invalid-tenant-suffix-fail-closed", func(t *testing.T) {
		must[store.Result](t)(x.store.Commit(t.Context(), x.Operator().Edit(store.EditItem{
			Key: store.TenantKey("t-bad-suf"),
			Value: store.Value{Data: []byte(
				`{"name":"BadSuf","allowed_zone_suffixes":["bad..suffix"],"created":"2026-01-01T00:00:00Z"}`,
			)},
		})))
		x.addAccount("b1-ta", false)
		must[TenantMember](t)(x.SetTenantMember(t.Context(), admin, "t-bad-suf", "b1-ta", TenantAdmin, store.Version{}))
		b1ta := x.caller(x.login("b1-ta"))
		wantError(t, b1ta.CheckTenantZoneCreate(t.Context(), "t-bad-suf", []dns.Name{mustName("anything.example.")}, 1), ErrZoneSuffixForbidden)
	})

	// ---- BAIXO-3a/b/c/g: record_rules TSIG denial, ACME+AllRecordGroups reject, ManageTenantMembers person-only, record_groups:[] ----
	t.Run("BAIXO3/polish-invariants", func(t *testing.T) {
		// 3a: Account with record_rules gets ManageTSIG=false by default AND refuses ReadTSIGKeys/ManageTSIGKeys even if explicitly true.
		x.addAccount("b3-rules", false)
		pDefault := must[Permission](t)(x.SetZonePermission(t.Context(), admin, "b3-rules", zoneA, PermissionInput{
			Role:        Editor,
			RecordRules: []Rule{{Pattern: "app.alpha.example", Types: []dns.Type{dns.TypeA}}},
		}, store.Version{}))
		if pDefault.Capabilities.ManageTSIG || pDefault.Capabilities.ManageGroupsBinding {
			t.Fatalf("record_rules default caps should clear ManageTSIG/ManageGroupsBinding, got %+v", pDefault.Capabilities)
		}
		explicitCaps := ZoneCapabilities{ManageTSIG: true, ManageGroupsBinding: true}
		must[Permission](t)(x.SetZonePermission(t.Context(), admin, "b3-rules", zoneA, PermissionInput{
			Role:         Editor,
			Capabilities: &explicitCaps,
			RecordRules:  []Rule{{Pattern: "app.alpha.example", Types: []dns.Type{dns.TypeA}}},
		}, pDefault.Version))
		b3Sess := x.caller(x.login("b3-rules"))
		wantError(t, b3Sess.Check(t.Context(), Request{Action: ReadTSIGKeys, Zone: zoneA}), ErrForbidden)
		wantError(t, b3Sess.Check(t.Context(), Request{Action: ManageTSIGKeys, Zone: zoneA}), ErrForbidden)

		// 3b: tokenData.scope() rejects ACMEOnly + AllRecordGroups: true.
		badID, badACMESecret := newTokenValue()
		badDigest := digestOf(badACMESecret)
		must[store.Result](t)(x.store.Commit(t.Context(), x.Operator().Edit(store.EditItem{
			Key:     tokenKey("admin", badID),
			Value:   store.Value{Data: []byte(`{"name":"bad-acme","role":"editor","all_zones":true,"acme_only":true,"all_record_groups":true,"created_at":"2026-01-01T00:00:00Z"}`)},
			Private: badDigest[:],
		})))
		_, err := x.Token(t.Context(), badACMESecret, store.SourceAPI)
		wantError(t, err, ErrUnauthenticated)

		// 3c: ManageTenantMembers requires a person (session/operator), refusing tokens.
		admTok, _, _ := x.token("admin", NewToken{Name: "b3-admtok", Scope: Scope{Role: Administrator, AllZones: true}})
		wantError(t, admTok.Check(t.Context(), Request{Action: ManageTenantMembers, TenantID: "t-alpha"}), ErrForbidden)
		if err := admin.Check(t.Context(), Request{Action: ManageTenantMembers, TenantID: "t-alpha"}); err != nil {
			t.Fatalf("admin session ManageTenantMembers: %v", err)
		}

		// 3g: Token with explicit record_groups: [] sets NoRecordGroups and is refused on group operations.
		noGrpAdmTok, _, _ := x.token("admin", NewToken{
			Name:  "b3-nogrp-adm",
			Scope: Scope{Role: Administrator, AllZones: true, RecordGroups: []string{}},
		})
		id := must[Identity](t)(noGrpAdmTok.Identity(t.Context()))
		if !id.NoRecordGroups {
			t.Fatalf("expected NoRecordGroups == true for explicit record_groups:[], got %+v", id)
		}
		wantError(t, noGrpAdmTok.CheckTenantGroupCreate(t.Context(), "t-alpha", "new-grp"), ErrForbidden)
		wantError(t, noGrpAdmTok.Check(t.Context(), Request{Action: ManageRecordGroup, Group: "grp-alpha"}), ErrNotFound)
		wantError(t, noGrpAdmTok.Check(t.Context(), Request{Action: ManageRecordGroup}), ErrForbidden)
		wantError(t, noGrpAdmTok.Check(t.Context(), Request{Action: EditRecordGroup}), ErrForbidden)
		// Zone creation STILL works for that token (only record groups were excluded)!
		if err := noGrpAdmTok.CheckTenantZoneCreate(t.Context(), "t-alpha", []dns.Name{mustName("new.alpha.example.")}, 1); err != nil {
			t.Fatalf("noGrpAdmTok should still be allowed to create zones: %v", err)
		}
	})
}

func TestAccountTenantsIsolation(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addZone(zoneA)
	x.addView(zoneA, "internal", 10)

	x.addAccount("admin", true)
	x.addAccount("admin2", true)
	x.addAccount("multi", false)
	x.addAccount("ta-alpha", false)
	x.addAccount("ta-both", false)
	x.addAccount("beta-only", false)
	x.addAccount("tviewer", false)
	x.addAccount("solo", false)
	must[Account](t)(x.CreateAccount(ctx, x.Operator(), NewAccount{Name: "tempadmin", Administrator: true, Password: secret(testPassword)}))

	admin := x.caller(x.login("admin"))
	op := x.Operator()

	// Create tenants out of alphabetical order to verify slug sorting.
	must[Tenant](t)(x.CreateTenant(ctx, admin, TenantInput{Slug: "t-zebra", Name: "Zebra Corp"}))
	must[Tenant](t)(x.CreateTenant(ctx, admin, TenantInput{Slug: "t-alpha", Name: "Alpha Inc"}))
	must[Tenant](t)(x.CreateTenant(ctx, admin, TenantInput{Slug: "t-beta", Name: "Beta LLC"}))
	x.addGroup("grp-a", "t-alpha")

	// Populate memberships.
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-zebra", "multi", TenantEditor, store.Version{}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-alpha", "multi", TenantViewer, store.Version{}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-beta", "multi", TenantAdmin, store.Version{}))

	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-alpha", "ta-alpha", TenantAdmin, store.Version{}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-beta", "ta-alpha", TenantViewer, store.Version{}))

	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-alpha", "ta-both", TenantAdmin, store.Version{}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-zebra", "ta-both", TenantAdmin, store.Version{}))

	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-beta", "beta-only", TenantViewer, store.Version{}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-alpha", "tviewer", TenantViewer, store.Version{}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-alpha", "admin2", TenantAdmin, store.Version{}))

	// 1. Global Admin (session, operator, unrestricted full admin token) receives all tenants sorted by slug.
	fullAdmTok, _, _ := x.token("admin", NewToken{Name: "full-adm", Scope: Scope{Role: Administrator, AllZones: true}})
	fullAdmAllGroupsTok, _, _ := x.token("admin", NewToken{Name: "full-adm-allgrp", Scope: Scope{Role: Administrator, AllZones: true, AllRecordGroups: true}})
	wantAll := []MeTenant{
		{Slug: "t-alpha", Name: "Alpha Inc", Role: TenantViewer},
		{Slug: "t-beta", Name: "Beta LLC", Role: TenantAdmin},
		{Slug: "t-zebra", Name: "Zebra Corp", Role: TenantEditor},
	}
	for label, caller := range map[string]*Caller{
		"session":            admin,
		"operator":           op,
		"full-token":         fullAdmTok,
		"full-token-allgrps": fullAdmAllGroupsTok,
	} {
		t.Run("global-admin/"+label, func(t *testing.T) {
			got := must[[]MeTenant](t)(x.AccountTenants(ctx, caller, "MULTI"))
			if !slices.Equal(got, wantAll) {
				t.Fatalf("%s AccountTenants(multi) = %+v, want %+v", label, got, wantAll)
			}
		})
	}
	if empty := must[[]MeTenant](t)(x.AccountTenants(ctx, admin, "solo")); len(empty) != 0 {
		t.Fatalf("admin AccountTenants(solo) = %+v, want empty", empty)
	}
	wantError(t, second(x.AccountTenants(ctx, admin, "ghost")), ErrNotFound)

	// 2. tenant_admin (ta-alpha: admin of t-alpha, viewer of t-beta) sees ONLY t-alpha, never t-beta or t-zebra.
	taAlpha := x.caller(x.login("ta-alpha"))
	gotAlpha := must[[]MeTenant](t)(x.AccountTenants(ctx, taAlpha, "multi"))
	wantAlpha := []MeTenant{{Slug: "t-alpha", Name: "Alpha Inc", Role: TenantViewer}}
	if !slices.Equal(gotAlpha, wantAlpha) {
		t.Fatalf("ta-alpha AccountTenants(multi) = %+v, want %+v", gotAlpha, wantAlpha)
	}
	// Anti-oracle: nonexistent, outside-tenant, no-tenant, and Global Admin (even in t-alpha) all return ErrNotFound.
	for _, target := range []string{"ghost", "beta-only", "solo", "admin2", "admin"} {
		t.Run("ta-alpha-anti-oracle/"+target, func(t *testing.T) {
			wantError(t, second(x.AccountTenants(ctx, taAlpha, target)), ErrNotFound)
		})
	}

	// ta-both (admin of t-alpha and t-zebra) sees both sorted by slug, never t-beta.
	taBoth := x.caller(x.login("ta-both"))
	gotBoth := must[[]MeTenant](t)(x.AccountTenants(ctx, taBoth, "multi"))
	wantBoth := []MeTenant{
		{Slug: "t-alpha", Name: "Alpha Inc", Role: TenantViewer},
		{Slug: "t-zebra", Name: "Zebra Corp", Role: TenantEditor},
	}
	if !slices.Equal(gotBoth, wantBoth) {
		t.Fatalf("ta-both AccountTenants(multi) = %+v, want %+v", gotBoth, wantBoth)
	}

	// 3. Unrestricted tenant_admin token (Role: ZoneAdmin, AllZones: true) works (scoped to administered tenants),
	//    while any restricted token (Role < ZoneAdmin, non-AllZones, Views, RecordGroups, Capabilities) is refused.
	must[Permission](t)(x.SetZonePermission(ctx, admin, "ta-alpha", zoneA, PermissionInput{Role: ZoneAdmin}, store.Version{}))
	taZATok, _, _ := x.token("ta-alpha", NewToken{Name: "ta-za", Scope: Scope{Role: ZoneAdmin, AllZones: true}})
	if got := must[[]MeTenant](t)(x.AccountTenants(ctx, taZATok, "multi")); !slices.Equal(got, wantAlpha) {
		t.Fatalf("ta-za token AccountTenants(multi) = %+v, want %+v", got, wantAlpha)
	}

	// Unrestricted dual-role admin2 token downgraded to ZoneAdmin stays strictly capped to t-alpha only.
	adm2UnrestrZATok, _, _ := x.token("admin2", NewToken{Name: "adm2-unrestr-za", Scope: Scope{Role: ZoneAdmin, AllZones: true}})
	if got := must[[]MeTenant](t)(x.AccountTenants(ctx, adm2UnrestrZATok, "multi")); !slices.Equal(got, wantAlpha) {
		t.Fatalf("adm2 unrestricted ZoneAdmin token AccountTenants(multi) = %+v, want %+v", got, wantAlpha)
	}
	wantError(t, second(x.AccountTenants(ctx, adm2UnrestrZATok, "beta-only")), ErrNotFound)

	// 4. Non-privileged accounts and ALL restricted tokens (for admin, admin2 dual-role, and tenant_admin) are refused ErrForbidden.
	tviewer := x.caller(x.login("tviewer"))
	solo := x.caller(x.login("solo"))
	wantError(t, second(x.AccountTenants(ctx, tviewer, "multi")), ErrForbidden)
	wantError(t, second(x.AccountTenants(ctx, solo, "multi")), ErrForbidden)

	taEdTok, _, _ := x.token("ta-alpha", NewToken{Name: "ta-ed", Scope: Scope{Role: Editor, AllZones: true}})
	taZoneTok, _, _ := x.token("ta-alpha", NewToken{Name: "ta-zone", Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{zoneA}}})
	taViewTok, _, _ := x.token("ta-alpha", NewToken{
		Name:  "ta-view",
		Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{zoneA}, Views: map[dns.Name][]string{zoneA: {"internal"}}},
	})
	taGrpOnlyTok, _, _ := x.token("ta-alpha", NewToken{Name: "ta-grp-only", Scope: Scope{Role: ZoneAdmin, RecordGroups: []string{"grp-a"}}})
	taAllZonesGrpTok, _, _ := x.token("ta-alpha", NewToken{Name: "ta-allzones-grp", Scope: Scope{Role: ZoneAdmin, AllZones: true, RecordGroups: []string{"grp-a"}}})
	taEmptyGrpTok, _, _ := x.token("ta-alpha", NewToken{Name: "ta-empty-grp", Scope: Scope{Role: ZoneAdmin, AllZones: true, RecordGroups: []string{}}})
	taCapTok, _, _ := x.token("ta-alpha", NewToken{Name: "ta-cap", Scope: Scope{Role: ZoneAdmin, AllZones: true, Capabilities: []string{"manage_options"}}})

	admEditorTok, _, _ := x.token("admin", NewToken{Name: "adm-ed", Scope: Scope{Role: Editor, AllZones: true}})
	admZoneTok, _, _ := x.token("admin", NewToken{Name: "adm-zone", Scope: Scope{Role: Administrator, Zones: []dns.Name{zoneA}}})
	admViewTok, _, _ := x.token("admin", NewToken{
		Name:  "adm-view",
		Scope: Scope{Role: Administrator, AllZones: true, Views: map[dns.Name][]string{zoneA: {"internal"}}},
	})
	admGrpTok, _, _ := x.token("admin", NewToken{Name: "adm-grp", Scope: Scope{Role: Administrator, AllZones: true, RecordGroups: []string{"grp-a"}}})
	admEmptyGrpTok, _, _ := x.token("admin", NewToken{Name: "adm-empty-grp", Scope: Scope{Role: Administrator, AllZones: true, RecordGroups: []string{}}})
	admCapTok, _, _ := x.token("admin", NewToken{Name: "adm-cap", Scope: Scope{Role: Administrator, AllZones: true, Capabilities: []string{"manage_options"}}})
	admACMETok, _, _ := x.token("admin", NewToken{Name: "adm-acme", Scope: Scope{Role: Editor, AllZones: true, ACMEOnly: true}})
	admRulesTok, _, _ := x.token("admin", NewToken{
		Name:  "adm-rules",
		Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, Rules: []Rule{{Pattern: "app.a.example", Types: []dns.Type{dns.TypeA}}}},
	})

	// Dual-role admin2 restricted tokens (single global zone, group-only, reduced capabilities) must all return ErrForbidden!
	adm2ZATok, _, _ := x.token("admin2", NewToken{Name: "adm2-za-zone", Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{zoneA}}})
	adm2GrpTok, _, _ := x.token("admin2", NewToken{Name: "adm2-grp-only", Scope: Scope{Role: ZoneAdmin, RecordGroups: []string{"grp-a"}}})
	adm2CapTok, _, _ := x.token("admin2", NewToken{Name: "adm2-cap", Scope: Scope{Role: ZoneAdmin, AllZones: true, Capabilities: []string{"manage_options"}}})

	for label, tok := range map[string]*Caller{
		"ta-editor":       taEdTok,
		"ta-zone":         taZoneTok,
		"ta-view":         taViewTok,
		"ta-grp-only":     taGrpOnlyTok,
		"ta-allzones-grp": taAllZonesGrpTok,
		"ta-empty-grp":    taEmptyGrpTok,
		"ta-cap":          taCapTok,
		"adm-editor":      admEditorTok,
		"adm-zone":        admZoneTok,
		"adm-view":        admViewTok,
		"adm-grp":         admGrpTok,
		"adm-empty-grp":   admEmptyGrpTok,
		"adm-cap":         admCapTok,
		"adm-acme":        admACMETok,
		"adm-rules":       admRulesTok,
		"adm2-za-zone":    adm2ZATok,
		"adm2-grp-only":   adm2GrpTok,
		"adm2-cap":        adm2CapTok,
	} {
		t.Run("restricted-token/"+label, func(t *testing.T) {
			wantError(t, second(x.AccountTenants(ctx, tok, "multi")), ErrForbidden)
		})
	}

	// 5. Temporary password session -> ErrPasswordChange; revoked session -> ErrUnauthenticated.
	tempSess := must[Session](t)(x.Login(ctx, "tempadmin", secret(testPassword), someone))
	tempCaller := must[*Caller](t)(x.Session(ctx, tempSess.Value))
	wantError(t, second(x.AccountTenants(ctx, tempCaller, "multi")), ErrPasswordChange)
	x.EndSession(tempSess.Value)
	wantError(t, second(x.AccountTenants(ctx, tempCaller, "multi")), ErrUnauthenticated)
}

func TestRestrictedTenantAdminTokensDenied(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()

	x.addAccount("admin", true)
	x.addAccount("ta", false)
	x.addAccount("member", false)
	x.addAccount("outsider", false)
	admin := x.caller(x.login("admin"))

	must[Tenant](t)(x.CreateTenant(ctx, admin, TenantInput{Slug: "t-alpha", Name: "Alpha"}))
	must[Tenant](t)(x.CreateTenant(ctx, admin, TenantInput{Slug: "t-beta", Name: "Beta"}))

	z1 := mustName("a.alpha.example.")
	z2 := mustName("b.alpha.example.")
	zb := mustName("beta.example.")
	x.addTenantZone(z1, "t-alpha")
	x.addTenantZone(z2, "t-alpha")
	x.addTenantZone(zb, "t-beta")
	x.addView(z1, "internal", 10)
	x.addGroup("grp-alpha-1", "t-alpha")
	x.addGroup("grp-alpha-2", "t-alpha")
	x.addGroup("grp-beta", "t-beta")

	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-alpha", "ta", TenantAdmin, store.Version{}))
	memAlpha := must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-alpha", "member", TenantViewer, store.Version{}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-beta", "member", TenantViewer, store.Version{}))
	must[TenantMember](t)(x.SetTenantMember(ctx, admin, "t-beta", "outsider", TenantViewer, store.Version{}))

	pZ1 := must[Permission](t)(x.SetZonePermission(ctx, admin, "member", z1, PermissionInput{Role: Editor}, store.Version{}))
	must[Permission](t)(x.SetZonePermission(ctx, admin, "member", z2, PermissionInput{Role: Viewer}, store.Version{}))
	must[Permission](t)(x.SetZonePermission(ctx, admin, "member", zb, PermissionInput{Role: Editor}, store.Version{}))
	gp1 := must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "member", "grp-alpha-1", GroupEditor, store.Version{}))
	must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "member", "grp-alpha-2", GroupViewer, store.Version{}))
	must[GroupPermission](t)(x.SetGroupPermission(ctx, admin, "member", "grp-beta", GroupEditor, store.Version{}))

	taSess := x.caller(x.login("ta"))

	// Restricted tokens owned by tenant_admin (ta).
	taZoneOnly, _, _ := x.token("ta", NewToken{
		Name:  "ta-zone-only",
		Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{z1}},
	})
	taZoneEmptyGrps, _, _ := x.token("ta", NewToken{
		Name:  "ta-zone-empty-grps",
		Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{z1}, RecordGroups: []string{}},
	})
	taZoneAndGrp, _, _ := x.token("ta", NewToken{
		Name:  "ta-zone-and-grp",
		Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{z1}, RecordGroups: []string{"grp-alpha-1"}},
	})
	taGrpsOnly, _, _ := x.token("ta", NewToken{
		Name:  "ta-grps-only",
		Scope: Scope{Role: ZoneAdmin, RecordGroups: []string{"grp-alpha-1"}},
	})
	taAllZonesRestrictedGrps, _, _ := x.token("ta", NewToken{
		Name:  "ta-allzones-restricted-grps",
		Scope: Scope{Role: ZoneAdmin, AllZones: true, RecordGroups: []string{"grp-alpha-1"}},
	})
	taAllZonesEmptyGrps, _, _ := x.token("ta", NewToken{
		Name:  "ta-allzones-empty-grps",
		Scope: Scope{Role: ZoneAdmin, AllZones: true, RecordGroups: []string{}},
	})
	taViewsRestricted, _, _ := x.token("ta", NewToken{
		Name:  "ta-views",
		Scope: Scope{Role: ZoneAdmin, AllZones: true, Views: map[dns.Name][]string{z1: {"internal"}}},
	})
	taCapsRestricted, _, _ := x.token("ta", NewToken{
		Name:  "ta-caps",
		Scope: Scope{Role: ZoneAdmin, AllZones: true, Capabilities: []string{"manage_options"}},
	})
	taACME, _, _ := x.token("ta", NewToken{
		Name:  "ta-acme",
		Scope: Scope{Role: Editor, AllZones: true, ACMEOnly: true},
	})
	taRules, _, _ := x.token("ta", NewToken{
		Name:  "ta-rules",
		Scope: Scope{Role: Editor, Zones: []dns.Name{z1}, Rules: []Rule{{Pattern: "app.a.alpha.example", Types: []dns.Type{dns.TypeA}}}},
	})
	taEditorRole, _, _ := x.token("ta", NewToken{
		Name:  "ta-editor-role",
		Scope: Scope{Role: Editor, AllZones: true, AllRecordGroups: true},
	})
	taTSIGKey := x.Key("ta", Scope{Role: ZoneAdmin, AllZones: true})

	// Restricted tokens owned by Global Admin (symmetry check).
	admZoneOnly, _, _ := x.token("admin", NewToken{
		Name:  "adm-zone-only",
		Scope: Scope{Role: Administrator, Zones: []dns.Name{z1}},
	})
	admAllZonesRestrictedGrps, _, _ := x.token("admin", NewToken{
		Name:  "adm-allzones-restricted-grps",
		Scope: Scope{Role: Administrator, AllZones: true, RecordGroups: []string{"grp-alpha-1"}},
	})
	admAllZonesEmptyGrps, _, _ := x.token("admin", NewToken{
		Name:  "adm-allzones-empty-grps",
		Scope: Scope{Role: Administrator, AllZones: true, RecordGroups: []string{}},
	})
	admCapsRestricted, _, _ := x.token("admin", NewToken{
		Name:  "adm-caps",
		Scope: Scope{Role: Administrator, AllZones: true, Capabilities: []string{"manage_options"}},
	})

	restricted := map[string]*Caller{
		"ta-zone-only":                 taZoneOnly,
		"ta-zone-empty-grps":           taZoneEmptyGrps,
		"ta-zone-and-grp":              taZoneAndGrp,
		"ta-grps-only":                 taGrpsOnly,
		"ta-allzones-restricted-grps":  taAllZonesRestrictedGrps,
		"ta-allzones-empty-grps":       taAllZonesEmptyGrps,
		"ta-views":                     taViewsRestricted,
		"ta-caps":                      taCapsRestricted,
		"ta-acme":                      taACME,
		"ta-rules":                     taRules,
		"ta-editor-role":               taEditorRole,
		"ta-tsig-key":                  taTSIGKey,
		"adm-zone-only":                admZoneOnly,
		"adm-allzones-restricted-grps": admAllZonesRestrictedGrps,
		"adm-allzones-empty-grps":      admAllZonesEmptyGrps,
		"adm-caps":                     admCapsRestricted,
	}

	// 1. ALL restricted tokens MUST receive ErrForbidden on every permission, group-permission,
	//    tenant-member, and account-tenants read/write API (never leaking out-of-scope resources).
	for label, tok := range restricted {
		t.Run("denied/"+label, func(t *testing.T) {
			wantError(t, second(x.Permissions(ctx, tok, "member")), ErrForbidden)
			wantError(t, second(x.Permission(ctx, tok, "member", z1)), ErrForbidden)
			wantError(t, second(x.Permission(ctx, tok, "member", z2)), ErrForbidden)
			wantError(t, second(x.Permission(ctx, tok, "member", mustName("missing.example."))), ErrForbidden)
			wantError(t, second(x.GroupPermissions(ctx, tok, "member")), ErrForbidden)
			wantError(t, second(x.GroupPermission(ctx, tok, "member", "grp-alpha-1")), ErrForbidden)
			wantError(t, second(x.GroupPermission(ctx, tok, "member", "grp-alpha-2")), ErrForbidden)
			wantError(t, second(x.GroupPermission(ctx, tok, "member", "missing-grp")), ErrForbidden)
			wantError(t, second(x.TenantMembers(ctx, tok, "t-alpha")), ErrForbidden)
			wantError(t, second(x.TenantMembers(ctx, tok, "t-beta")), ErrForbidden)
			wantError(t, second(x.TenantMember(ctx, tok, "t-alpha", "member")), ErrForbidden)
			wantError(t, second(x.TenantMember(ctx, tok, "t-alpha", "outsider")), ErrForbidden)
			wantError(t, second(x.AccountTenants(ctx, tok, "member")), ErrForbidden)

			// Write APIs also remain ErrForbidden for every restricted token.
			wantError(t, second(x.SetZonePermission(ctx, tok, "member", z1, PermissionInput{Role: Viewer}, pZ1.Version)), ErrForbidden)
			wantError(t, x.DeletePermission(ctx, tok, "member", z1, pZ1.Version), ErrForbidden)
			wantError(t, second(x.SetGroupPermission(ctx, tok, "member", "grp-alpha-1", GroupViewer, gp1.Version)), ErrForbidden)
			wantError(t, x.DeleteGroupPermission(ctx, tok, "member", "grp-alpha-1", gp1.Version), ErrForbidden)
			wantError(t, second(x.SetTenantMember(ctx, tok, "t-alpha", "member", TenantEditor, memAlpha.Version)), ErrForbidden)
			wantError(t, x.DeleteTenantMember(ctx, tok, "t-alpha", "member", memAlpha.Version), ErrForbidden)
		})
	}

	// 2. Non-AllZones / Views / Capabilities / Rules / ACME / Editor / TSIG tokens of tenant_admin
	//    also lose IsTenantAdmin, IsAnyTenantAdmin, CheckTenantZoneCreate, CreateZone, and ManageZone.
	nonZoneAdminTokens := map[string]*Caller{
		"ta-zone-only":       taZoneOnly,
		"ta-zone-empty-grps": taZoneEmptyGrps,
		"ta-zone-and-grp":    taZoneAndGrp,
		"ta-grps-only":       taGrpsOnly,
		"ta-views":           taViewsRestricted,
		"ta-caps":            taCapsRestricted,
		"ta-acme":            taACME,
		"ta-rules":           taRules,
		"ta-editor-role":     taEditorRole,
		"ta-tsig-key":        taTSIGKey,
	}
	for label, tok := range nonZoneAdminTokens {
		t.Run("not-tenant-admin/"+label, func(t *testing.T) {
			if ok := must[bool](t)(tok.IsTenantAdmin(ctx, "t-alpha")); ok {
				t.Fatalf("%s unexpectedly got IsTenantAdmin(t-alpha) == true", label)
			}
			if ok := must[bool](t)(tok.IsAnyTenantAdmin(ctx)); ok {
				t.Fatalf("%s unexpectedly got IsAnyTenantAdmin() == true", label)
			}
			wantError(t, tok.CheckTenantZoneCreate(ctx, "t-alpha", []dns.Name{mustName("new.alpha.example.")}, 1), ErrForbidden)
			wantError(t, tok.Check(ctx, Request{Action: CreateZone, Zone: mustName("new.alpha.example."), TenantID: "t-alpha"}), ErrForbidden)
			wantManageZone := ErrForbidden
			if label == "ta-grps-only" {
				wantManageZone = ErrNotFound
			}
			wantError(t, tok.Check(ctx, Request{Action: ManageZone, Zone: z1}), wantManageZone)
		})
	}

	// 3. All restricted tenant_admin tokens (including group-restricted AllZones tokens) are refused
	//    tenant record-group creation and collection ManageRecordGroup checks.
	for label, tok := range map[string]*Caller{
		"ta-zone-only":                taZoneOnly,
		"ta-zone-empty-grps":          taZoneEmptyGrps,
		"ta-grps-only":                taGrpsOnly,
		"ta-allzones-restricted-grps": taAllZonesRestrictedGrps,
		"ta-allzones-empty-grps":      taAllZonesEmptyGrps,
		"ta-views":                    taViewsRestricted,
		"ta-caps":                     taCapsRestricted,
	} {
		t.Run("no-group-create/"+label, func(t *testing.T) {
			wantError(t, tok.CheckTenantGroupCreate(ctx, "t-alpha", "new-grp"), ErrForbidden)
			wantError(t, tok.CheckTenantGroupCreate(ctx, "t-alpha", ""), ErrForbidden)
			wantError(t, tok.Check(ctx, Request{Action: ManageRecordGroup, TenantID: "t-alpha", Group: "new-grp"}), ErrForbidden)
			wantError(t, tok.Check(ctx, Request{Action: ManageRecordGroup, TenantID: "t-alpha"}), ErrForbidden)
			wantError(t, tok.Check(ctx, Request{Action: ManageRecordGroup}), ErrForbidden)
		})
	}

	// 4. Restricted tokens still work cleanly within their explicitly granted resource scope.
	if err := taZoneEmptyGrps.Check(ctx, Request{Action: SeeZone, Zone: z1}, Request{Action: ManageDNSSEC, Zone: z1}); err != nil {
		t.Fatalf("taZoneEmptyGrps in-scope z1 failed: %v", err)
	}
	wantError(t, taZoneEmptyGrps.Check(ctx, Request{Action: SeeZone, Zone: z2}), ErrNotFound)
	wantError(t, taZoneEmptyGrps.Check(ctx, Request{Action: ReadRecordGroup, Group: "grp-alpha-1"}), ErrNotFound)

	if err := taAllZonesRestrictedGrps.Check(ctx, Request{Action: ManageRecordGroup, Group: "grp-alpha-1"}); err != nil {
		t.Fatalf("taAllZonesRestrictedGrps in-scope grp-alpha-1 failed: %v", err)
	}
	wantError(t, taAllZonesRestrictedGrps.Check(ctx, Request{Action: ReadRecordGroup, Group: "grp-alpha-2"}), ErrNotFound)

	if err := taCapsRestricted.Check(ctx, Request{Action: ManageOptions, Zone: z1}); err != nil {
		t.Fatalf("taCapsRestricted in-scope ManageOptions failed: %v", err)
	}
	wantError(t, taCapsRestricted.Check(ctx, Request{Action: ManageViews, Zone: z1}), ErrForbidden)

	// 5. Web session and unrestricted tenant_admin tokens preserve full tenant-scoped behavior.
	taUnrestrLegacy, _, _ := x.token("ta", NewToken{
		Name:  "ta-unrestr-legacy",
		Scope: Scope{Role: ZoneAdmin, AllZones: true},
	})
	taUnrestrExplicit, _, _ := x.token("ta", NewToken{
		Name:  "ta-unrestr-explicit",
		Scope: Scope{Role: ZoneAdmin, AllZones: true, AllRecordGroups: true},
	})
	for label, caller := range map[string]*Caller{
		"session":              taSess,
		"unrestricted-legacy":  taUnrestrLegacy,
		"unrestricted-allgrps": taUnrestrExplicit,
	} {
		t.Run("allowed/"+label, func(t *testing.T) {
			if ok := must[bool](t)(caller.IsTenantAdmin(ctx, "t-alpha")); !ok {
				t.Fatalf("%s IsTenantAdmin(t-alpha) = false, want true", label)
			}
			if ok := must[bool](t)(caller.IsTenantAdmin(ctx, "t-beta")); ok {
				t.Fatalf("%s IsTenantAdmin(t-beta) = true, want false", label)
			}
			if ok := must[bool](t)(caller.IsAnyTenantAdmin(ctx)); !ok {
				t.Fatalf("%s IsAnyTenantAdmin() = false, want true", label)
			}
			perms := must[[]Permission](t)(x.Permissions(ctx, caller, "member"))
			if len(perms) != 2 || !perms[0].Zone.Equal(z1) || !perms[1].Zone.Equal(z2) {
				t.Fatalf("%s Permissions(member) = %+v, want [z1, z2]", label, perms)
			}
			if p := must[Permission](t)(x.Permission(ctx, caller, "member", z2)); p.Role != Viewer {
				t.Fatalf("%s Permission(member, z2) = %+v, want viewer", label, p)
			}
			wantError(t, second(x.Permission(ctx, caller, "member", zb)), ErrNotFound)

			gperms := must[[]GroupPermission](t)(x.GroupPermissions(ctx, caller, "member"))
			if len(gperms) != 2 || gperms[0].Group != "grp-alpha-1" || gperms[1].Group != "grp-alpha-2" {
				t.Fatalf("%s GroupPermissions(member) = %+v, want [grp-alpha-1, grp-alpha-2]", label, gperms)
			}
			if gp := must[GroupPermission](t)(x.GroupPermission(ctx, caller, "member", "grp-alpha-2")); gp.Role != GroupViewer {
				t.Fatalf("%s GroupPermission(member, grp-alpha-2) = %+v, want viewer", label, gp)
			}
			wantError(t, second(x.GroupPermission(ctx, caller, "member", "grp-beta")), ErrNotFound)

			mems := must[[]TenantMember](t)(x.TenantMembers(ctx, caller, "t-alpha"))
			if len(mems) != 2 || mems[0].Account != "member" || mems[1].Account != "ta" {
				t.Fatalf("%s TenantMembers(t-alpha) = %+v, want [member, ta]", label, mems)
			}
			wantError(t, second(x.TenantMembers(ctx, caller, "t-beta")), ErrNotFound)
			if m := must[TenantMember](t)(x.TenantMember(ctx, caller, "t-alpha", "member")); m.Role != TenantViewer {
				t.Fatalf("%s TenantMember(t-alpha, member) = %+v, want tenant_viewer", label, m)
			}
			wantError(t, second(x.TenantMember(ctx, caller, "t-alpha", "outsider")), ErrNotFound)

			tenants := must[[]MeTenant](t)(x.AccountTenants(ctx, caller, "member"))
			if len(tenants) != 1 || tenants[0].Slug != "t-alpha" {
				t.Fatalf("%s AccountTenants(member) = %+v, want [t-alpha]", label, tenants)
			}

			if err := caller.CheckTenantZoneCreate(ctx, "t-alpha", []dns.Name{mustName("new.alpha.example.")}, 1); err != nil {
				t.Fatalf("%s CheckTenantZoneCreate: %v", label, err)
			}
			if err := caller.CheckTenantGroupCreate(ctx, "t-alpha", "new-grp"); err != nil {
				t.Fatalf("%s CheckTenantGroupCreate: %v", label, err)
			}
			if err := caller.Check(ctx, Request{Action: ManageRecordGroup, TenantID: "t-alpha"}); err != nil {
				t.Fatalf("%s ManageRecordGroup(t-alpha): %v", label, err)
			}
			if err := caller.Check(ctx, Request{Action: ManageRecordGroup}); err != nil {
				t.Fatalf("%s ManageRecordGroup(): %v", label, err)
			}
			if err := caller.Check(ctx, Request{Action: ManageZone, Zone: z1}); err != nil {
				t.Fatalf("%s ManageZone(z1): %v", label, err)
			}

			// Unrestricted tokens still cannot mutate permissions or tenant members (D-0053 session-only).
			if label != "session" {
				wantError(t, second(x.SetZonePermission(ctx, caller, "member", z1, PermissionInput{Role: Viewer}, pZ1.Version)), ErrForbidden)
				wantError(t, x.DeletePermission(ctx, caller, "member", z1, pZ1.Version), ErrForbidden)
				wantError(t, second(x.SetGroupPermission(ctx, caller, "member", "grp-alpha-1", GroupViewer, gp1.Version)), ErrForbidden)
				wantError(t, x.DeleteGroupPermission(ctx, caller, "member", "grp-alpha-1", gp1.Version), ErrForbidden)
				wantError(t, second(x.SetTenantMember(ctx, caller, "t-alpha", "member", TenantEditor, memAlpha.Version)), ErrForbidden)
				wantError(t, x.DeleteTenantMember(ctx, caller, "t-alpha", "member", memAlpha.Version), ErrForbidden)
			}
		})
	}
}

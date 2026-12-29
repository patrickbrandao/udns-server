package auth

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

var (
	everyAction = []Action{SeeZone, ReadRecords, EditRecords, ManageTSIGKeys, ManageZone, CreateZone, ManageServer, ManageAccounts, OwnAccount}
	zoneActions = []Action{SeeZone, ReadRecords, EditRecords, ManageTSIGKeys, ManageZone}
	// sessionActions are the ones that no token and no key takes (D-0053).
	sessionActions = []Action{ManageTSIGKeys, ManageAccounts, OwnAccount}
)

// The table of specs/010, for each way to get in. An account has the role in the zone a, and nothing in
// the zone b.
func TestRoles(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA, zoneB)
	ctx := t.Context()
	allowed := map[string][]Action{
		"admin":  everyAction,
		"editor": {SeeZone, ReadRecords, EditRecords, ManageTSIGKeys, OwnAccount},
		"viewer": {SeeZone, ReadRecords, OwnAccount},
		"nobody": {OwnAccount},
	}
	for name := range allowed {
		x.addAccount(name, name == "admin")
	}
	x.permit("editor", zoneA, Editor)
	x.permit("viewer", zoneA, Viewer)

	best := map[string]Role{"admin": Administrator, "editor": Editor, "viewer": Viewer}
	for name, actions := range allowed {
		callers := map[string]*Caller{"session": x.caller(x.login(name))}
		if role, ok := best[name]; ok {
			callers["token"], _, _ = x.token(name, NewToken{Name: "all", Scope: Scope{Role: role, AllZones: true}})
		}
		callers["key"] = x.Key(name, Scope{Role: Administrator, AllZones: true})
		for way, c := range callers {
			for _, zone := range []dns.Name{zoneA, zoneB} {
				for _, action := range everyAction {
					want := error(nil)
					ofZone := slices.Contains(zoneActions, action)
					switch {
					case ofZone && name != "admin" && (zone != zoneA || name == "nobody"):
						want = ErrNotFound
					case way != "session" && slices.Contains(sessionActions, action), !ofZone && !slices.Contains(actions, action):
						want = ErrForbidden
					case ofZone && !slices.Contains(actions, action):
						want = ErrForbidden
					}
					if err := c.Check(ctx, Request{Action: action, Zone: zone}); !errors.Is(err, want) {
						t.Errorf("%s by %s, action %d in %s: got %v, want %v", name, way, action, zone, err, want)
					}
				}
			}
			role := must[Role](t)(c.Role(ctx, zoneA))
			if role != best[name] {
				t.Errorf("%s by %s: role %q in the zone a, want %q", name, way, role, best[name])
			}
			if edit := c.Edit(); edit.Author != name || must[Account](t)(c.Account(ctx)).Name != name {
				t.Errorf("%s by %s: author %q", name, way, edit.Author)
			}
		}
	}
	if err := x.caller(x.login("admin")).Check(ctx, Request{Action: 99, Zone: zoneA}); !errors.Is(err, ErrForbidden) {
		t.Errorf("unknown action: %v", err)
	}
}

// What an account loses, its session, its token and its TSIG key lose at once.
func TestLostPermission(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA)
	x.addAccount("admin", true)
	x.addAccount("ana", false)
	x.permit("ana", zoneA, Editor)
	ctx := t.Context()
	tokenCaller, _, _ := x.token("ana", NewToken{Name: "t", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}}})
	callers := []*Caller{x.caller(x.login("ana")), tokenCaller, x.Key("ana", Scope{Role: Editor, Zones: []dns.Name{zoneA}})}
	all := func(when string, r Request, want error) {
		t.Helper()
		for i, c := range callers {
			if err := c.Check(ctx, r); !errors.Is(err, want) {
				t.Errorf("%s, caller %d: got %v, want %v", when, i, err, want)
			}
		}
	}
	edit := Request{Action: EditRecords, Zone: zoneA}
	all("with the role of editor", edit, nil)
	x.permit("ana", zoneA, Viewer)
	all("as a viewer", edit, ErrForbidden)
	all("as a viewer", Request{Action: ReadRecords, Zone: zoneA}, nil)
	x.permit("ana", zoneA, "")
	all("without the permission", Request{Action: SeeZone, Zone: zoneA}, ErrNotFound)
	x.permit("ana", zoneA, Editor)
	all("with the role again", edit, nil)
	x.deleteZone(zoneA)
	x.addZone(zoneA)
	all("in a new zone of the same name", edit, ErrNotFound)

	yes := true
	must[Account](t)(x.update("ana", AccountChange{Administrator: &yes}))
	all("as an administrator", edit, nil)
	if err := tokenCaller.Check(ctx, Request{Action: ManageZone, Zone: zoneA}); !errors.Is(err, ErrForbidden) {
		t.Errorf("the token of an editor grew with its account: %v", err)
	}
	a := must[Account](t)(x.Account(ctx, x.Operator(), "ana"))
	if err := x.DeleteAccount(ctx, x.Operator(), "ana", a.Version); err != nil {
		t.Fatal(err)
	}
	all("without the account", edit, ErrUnauthenticated)
	x.addAccount("ana", true)
	for i, c := range callers[:2] {
		if err := c.Check(ctx, edit); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("caller %d of a deleted account in a new one of the same name: %v", i, err)
		}
	}
}

func TestACMEScope(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA, zoneB)
	x.addAccount("admin", true)
	ctx := t.Context()
	www := mustName("www.a.example.")
	anywhere, _, _ := x.token("admin", NewToken{Name: "1", Scope: Scope{Role: Administrator, AllZones: true, ACMEOnly: true}})
	below, _, _ := x.token("admin", NewToken{Name: "2", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true, ACMEName: www}})
	for _, c := range []struct {
		name            string
		typ             dns.Type
		anywhere, below bool
	}{
		{"_acme-challenge.a.example.", dns.TypeTXT, true, false},
		{"_acme-challenge.www.a.example.", dns.TypeTXT, true, true},
		{"_ACME-Challenge.x.WWW.a.example.", dns.TypeTXT, true, true},
		{"_acme-challenge.y.x.www.a.example.", dns.TypeTXT, true, true},
		{"_acme-challenge.xwww.a.example.", dns.TypeTXT, true, false},
		{"_acme-challenge.www.a.example.", dns.TypeCNAME, false, false},
		{"_acme-challenge.www.a.example.", 0, false, false},
		{"x._acme-challenge.www.a.example.", dns.TypeTXT, false, false},
		{"_acme-challengex.www.a.example.", dns.TypeTXT, false, false},
		{"www.a.example.", dns.TypeTXT, false, false},
		{".", dns.TypeTXT, false, false},
	} {
		for _, action := range []Action{ReadRecords, EditRecords} {
			r := Request{Action: action, Zone: zoneA, Name: mustName(c.name), Type: c.typ}
			if err := anywhere.Check(ctx, r); (err == nil) != c.anywhere || err != nil && !errors.Is(err, ErrForbidden) {
				t.Errorf("%s %s: without a name, %v", c.name, c.typ, err)
			}
			if err := below.Check(ctx, r); (err == nil) != c.below || err != nil && !errors.Is(err, ErrForbidden) {
				t.Errorf("%s %s: below www, %v", c.name, c.typ, err)
			}
		}
	}
	// The name of the limit may already have the label: it is then the only name, with what is below it.
	whole, _, _ := x.token("admin", NewToken{Name: "3", Scope: Scope{Role: Editor, AllZones: true, ACMEOnly: true, ACMEName: mustName("_acme-challenge.www.a.example.")}})
	for name, want := range map[string]error{"_acme-challenge.www.a.example.": nil, "_acme-challenge.a.example.": ErrForbidden, "_acme-challenge.x.www.a.example.": ErrForbidden} {
		wantError(t, whole.Check(ctx, Request{Action: EditRecords, Zone: zoneA, Name: mustName(name), Type: dns.TypeTXT}), want)
	}
	for _, action := range []Action{ManageTSIGKeys, ManageZone, CreateZone, ManageServer, ManageAccounts, OwnAccount} {
		wantError(t, anywhere.Check(ctx, Request{Action: action, Zone: zoneA}), ErrForbidden)
	}
	if err := anywhere.Check(ctx, Request{Action: SeeZone, Zone: zoneA}); err != nil {
		t.Errorf("see the zone: %v", err)
	}
	wantError(t, below.Check(ctx, Request{Action: SeeZone, Zone: zoneB}), ErrNotFound)
}

// No combination of token and permissions reaches more than the account does, nor more than the token
// says. The tokens come as from another server, which may have made them when the account had more.
func TestGeneratedTokens(t *testing.T) {
	x := newTester(t)
	seed := binary.BigEndian.Uint64(random(8))
	t.Logf("seed %d", seed)
	random := rand.New(rand.NewPCG(seed, 0)) //nolint:gosec // G404: draws the cases of a test
	ctx := t.Context()

	zones := []dns.Name{zoneA, zoneB, mustName("c.b.example."), mustName("d.example.")}
	x.addZone(zones[:3]...) // the last one does not exist
	accounts := []string{"admin", "one", "two", "three", "four"}
	for _, name := range accounts {
		x.addAccount(name, name == "admin")
		for _, zone := range zones[:3] {
			if role := []Role{"", Viewer, Editor}[random.IntN(3)]; role != "" {
				x.permit(name, zone, role)
			}
		}
	}
	roles := []Role{Administrator, Editor, Viewer, "owner", ""}
	limits := []dns.Name{{}, zoneA, mustName("www.b.example.")}

	type made struct {
		owner string
		scope Scope
		value string
	}
	var tokens []made
	var items []store.EditItem
	for range 300 {
		m := made{owner: accounts[random.IntN(len(accounts))]}
		data := tokenData{Role: roles[random.IntN(len(roles))], AllZones: random.IntN(3) == 0, ACMEOnly: random.IntN(3) == 0}
		for _, zone := range zones {
			if random.IntN(2) == 0 {
				data.Zones = append(data.Zones, zone.String())
			}
		}
		if random.IntN(2) == 0 {
			data.ACMEName = limits[random.IntN(len(limits))].String()
		}
		m.scope, _ = data.scope()
		id, value := newTokenValue()
		m.value = value.Reveal()
		digest := digestOf(value)
		items = append(items, store.EditItem{Key: tokenKey(m.owner, id),
			Value: store.Value{Data: must[[]byte](t)(json.Marshal(data))}, Private: digest[:]})
		tokens = append(tokens, m)
	}
	must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(items...)))

	sets := []struct {
		name      string
		typ       dns.Type
		challenge bool // an ACME challenge, of the name in of
		of        string
	}{
		{name: "www.b.example.", typ: dns.TypeTXT}, {name: "a.example."},
		{"_acme-challenge.a.example.", dns.TypeTXT, true, "a.example."}, {name: "_acme-challenge.a.example.", typ: dns.TypeA},
		{"_acme-challenge.www.b.example.", dns.TypeTXT, true, "www.b.example."},
	}
	check := func() (allowed int) {
		sessions := map[string]*Caller{}
		for _, name := range accounts {
			session := must[Session](t)(x.Login(ctx, name, secret(testPassword), someone))
			sessions[name] = must[*Caller](t)(x.Session(ctx, session.Value))
		}
		for _, m := range tokens {
			c := must[*Caller](t)(x.Token(ctx, secret(m.value), store.SourceAPI))
			for _, action := range everyAction {
				for _, zone := range zones {
					for _, set := range sets {
						r := Request{Action: action, Zone: zone, Name: mustName(set.name), Type: set.typ}
						if c.Check(ctx, r) != nil {
							continue
						}
						allowed++
						bad := ""
						if err := sessions[m.owner].Check(ctx, r); err != nil {
							bad = fmt.Sprintf("the account may not: %v", err)
						}
						inList := slices.Contains(m.scope.Zones, zone)
						switch action {
						case OwnAccount, ManageAccounts, ManageTSIGKeys:
							bad = "only a session may"
						case ManageServer:
							if m.scope.Role != Administrator || !m.scope.AllZones || m.scope.ACMEOnly {
								bad = "the token is limited"
							}
						default:
							if !m.scope.AllZones && !inList {
								bad = "the zone is not in the token"
							}
						}
						switch m.scope.Role {
						case Administrator:
						case Editor:
							if action == ManageZone || action == CreateZone {
								bad = "the token is of an editor"
							}
						case Viewer:
							if action != SeeZone && action != ReadRecords {
								bad = "the token is of a viewer"
							}
						default:
							bad = "the token has no role"
						}
						if m.scope.ACMEOnly && action != SeeZone &&
							(!set.challenge || !mustName(set.of).IsSubdomainOf(m.scope.ACMEName)) {
							bad = "the token is only for ACME"
						}
						if bad != "" {
							t.Fatalf("token %+v of %s may do %+v: %s", m.scope, m.owner, r, bad)
						}
					}
				}
			}
		}
		return allowed
	}
	before := check()
	for _, name := range accounts[1:] {
		for _, p := range must[[]Permission](t)(x.Permissions(ctx, x.Operator(), name)) {
			x.permit(name, p.Zone, []Role{"", Viewer}[random.IntN(2)])
		}
	}
	if after := check(); before == 0 || after == 0 || after >= before {
		t.Errorf("%d combinations allowed, and %d with fewer permissions", before, after)
	}
}

// What other servers make and this version does not know how to read gives access to nobody, and
// does not stop the others.
func TestUnknownData(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA)
	x.addAccount("admin", true)
	x.addAccount("ana", false)
	x.addAccount("bia", false)
	ctx := t.Context()
	put := func(k store.Key, data string, private store.Private) {
		t.Helper()
		must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(store.EditItem{Key: k, Value: store.Value{Data: json.RawMessage(data)}, Private: private})))
	}
	for i, data := range []string{
		`{"role":"editor","all_zones":true,"only_from":"192.0.2.0/24"}`, `{"role":["editor"]}`,
		`{"role":"editor","zones":["a..example"]}`, `{"role":"editor","all_zones":true,"acme_only":true,"acme_name":"a..b"}`,
	} {
		id, value := newTokenValue()
		digest := digestOf(value)
		put(tokenKey("admin", id), data, digest[:])
		if _, err := x.Token(ctx, value, store.SourceAPI); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("token %d: %v", i, err)
		}
	}
	id, value := newTokenValue()
	put(tokenKey("admin", id), `{"role":"editor","all_zones":true}`, nil)
	if _, err := x.Token(ctx, value, store.SourceAPI); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("token without a hash: %v", err)
	}
	put(permissionKey("ana", zoneA), `{"role":"editor","names":["www"]}`, nil)
	put(permissionKey("bia", zoneA), `{"role":"administrator"}`, nil)
	for _, name := range []string{"ana", "bia"} {
		wantError(t, x.caller(x.login(name)).Check(ctx, Request{Action: SeeZone, Zone: zoneA}), ErrNotFound)
	}
	put(accountKey("odd"), `{"active":"yes"}`, store.Private(`{"password":7}`))
	if a := must[Account](t)(x.Account(ctx, x.Operator(), "odd")); a.Active {
		t.Error("an account that cannot be read is active")
	}
	var wrong *LoginError
	if _, err := x.Login(ctx, "odd", secret(testPassword), someone); !errors.As(err, &wrong) {
		t.Errorf("login in an account that cannot be read: %v", err)
	}
}

// Malformed bearer tokens must fail immediately on tokenID check before hashing or touching the store.
func TestMalformedTokenSkipsStoreAndHash(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	// Close the store and drop the cached directory so any store lookup returns store.ErrClosed.
	if err := x.store.Close(); err != nil {
		t.Fatal(err)
	}
	x.reader.last = nil

	for _, bad := range []string{
		"",
		"not-a-token",
		"udns_",
		"udns_short",
		"wrong_" + strings.Repeat("a", 81),
		strings.Repeat("x", 64<<10),
	} {
		if _, err := x.Token(ctx, secret(bad), store.SourceAPI); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("Token(%q len=%d) = %v, want ErrUnauthenticated without hitting store", bad[:min(len(bad), 20)], len(bad), err)
		}
	}

	// Contrast: a syntactically well-formed token passes tokenID and reaches the closed store.
	_, wellFormed := newTokenValue()
	if _, err := x.Token(ctx, wellFormed, store.SourceAPI); !errors.Is(err, store.ErrClosed) {
		t.Errorf("well-formed Token against closed store = %v, want store.ErrClosed", err)
	}
}

func TestRecordGroupAccess(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA)
	x.addZone(zoneB)
	x.addAccount("admin", true)
	x.addAccount("editor", false)
	x.addAccount("viewer", false)
	x.addAccount("none", false)
	x.permit("editor", zoneA, Editor)
	x.permit("viewer", zoneA, Viewer)
	ctx := t.Context()

	adminSess := x.login("admin")
	editorSess := x.login("editor")
	viewerSess := x.login("viewer")
	noneSess := x.login("none")

	makeTok := func(sess config.Secret, nt NewToken) config.Secret {
		t.Helper()
		c, err := x.Session(ctx, sess)
		if err != nil {
			t.Fatalf("Session(%s): %v", nt.Name, err)
		}
		_, val, err := x.CreateToken(ctx, c, nt)
		if err != nil {
			t.Fatalf("CreateToken(%s): %v", nt.Name, err)
		}
		return val
	}

	// Create std-site record group and assign explicit F19 group permissions (specs/022 §1.C).
	if _, err := x.store.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "admin", Source: store.SourceAPI, Name: "std-site",
	}); err != nil {
		t.Fatal(err)
	}
	must[GroupPermission](t)(x.SetGroupPermission(ctx, x.Operator(), "editor", "std-site", GroupEditor, store.Version{}))
	must[GroupPermission](t)(x.SetGroupPermission(ctx, x.Operator(), "viewer", "std-site", GroupViewer, store.Version{}))

	adminGlobalTok := makeTok(adminSess, NewToken{
		Name: "admin-global", Scope: Scope{Role: Administrator, AllZones: true},
	})
	adminScopedTok := makeTok(adminSess, NewToken{
		Name: "admin-scoped", Scope: Scope{Role: Administrator, Zones: []dns.Name{zoneA}, RecordGroups: []string{"std-site"}},
	})
	adminNoGroupTok := makeTok(adminSess, NewToken{
		Name: "admin-nogrp", Scope: Scope{Role: Administrator, Zones: []dns.Name{zoneA}},
	})
	editorAllTok := makeTok(editorSess, NewToken{
		Name: "ed-all", Scope: Scope{Role: Editor, AllZones: true},
	})
	editorZoneATok := makeTok(editorSess, NewToken{
		Name: "ed-zonea", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, RecordGroups: []string{"std-site"}},
	})
	viewerZoneATok := makeTok(viewerSess, NewToken{
		Name: "vw-zonea", Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, RecordGroups: []string{"std-site"}},
	})
	acmeTok := makeTok(editorSess, NewToken{
		Name: "ed-acme", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true},
	})
	rulesTok := makeTok(editorSess, NewToken{
		Name: "ed-rules", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, Rules: []Rule{{Pattern: "www.a.example", Types: []dns.Type{dns.TypeA}}}},
	})

	// Token whose explicit zone permission was later revoked must lose HasAnyZoneRole and receive ErrNotFound on std-site (no group perm).
	x.addAccount("revoked", false)
	x.permit("revoked", zoneA, Editor)
	revSess := x.login("revoked")
	revokedScopedTok := makeTok(revSess, NewToken{
		Name: "rev-scoped", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}},
	})
	x.permit("revoked", zoneA, "")

	tokCaller := func(v config.Secret) *Caller {
		t.Helper()
		return must[*Caller](t)(x.Token(ctx, v, store.SourceAPI))
	}

	cases := []struct {
		name    string
		caller  *Caller
		read    error
		edit    error
		manage  error
		anyView bool
		anyEdit bool
		seeA    bool
		seeB    bool
	}{
		{"operator", x.Operator(), nil, nil, nil, true, true, true, true},
		{"admin-session", x.caller(adminSess), nil, nil, nil, true, true, true, true},
		{"admin-global-token", tokCaller(adminGlobalTok), nil, nil, nil, true, true, true, true},
		{"admin-scoped-token", tokCaller(adminScopedTok), nil, nil, nil, true, true, true, false},
		{"admin-nogrp-token", tokCaller(adminNoGroupTok), ErrNotFound, ErrNotFound, ErrNotFound, true, true, true, false},
		{"editor-session", x.caller(editorSess), nil, nil, ErrForbidden, true, true, true, false},
		{"editor-all-token", tokCaller(editorAllTok), nil, nil, ErrForbidden, true, true, true, false},
		{"editor-zoneA-token", tokCaller(editorZoneATok), nil, nil, ErrForbidden, true, true, true, false},
		{"viewer-session", x.caller(viewerSess), nil, ErrForbidden, ErrForbidden, true, false, true, false},
		{"viewer-zoneA-token", tokCaller(viewerZoneATok), nil, ErrForbidden, ErrForbidden, true, false, true, false},
		{"none-session", x.caller(noneSess), ErrNotFound, ErrNotFound, ErrNotFound, false, false, false, false},
		{"revoked-scoped-token", tokCaller(revokedScopedTok), ErrNotFound, ErrNotFound, ErrNotFound, false, false, false, false},
		{"acme-token", tokCaller(acmeTok), ErrForbidden, ErrForbidden, ErrForbidden, false, false, true, false},
		{"rules-token", tokCaller(rulesTok), ErrForbidden, ErrForbidden, ErrForbidden, false, false, true, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantError(t, tc.caller.Check(ctx, Request{Action: ReadRecordGroup, Group: "std-site"}), tc.read)
			wantError(t, tc.caller.Check(ctx, Request{Action: EditRecordGroup, Group: "std-site"}), tc.edit)
			wantError(t, tc.caller.Check(ctx, Request{Action: ManageRecordGroup, Group: "std-site"}), tc.manage)

			gotView, err := tc.caller.HasAnyZoneRole(ctx, Viewer)
			if err != nil || gotView != tc.anyView {
				t.Errorf("HasAnyZoneRole(Viewer) = (%v, %v), want (%v, nil)", gotView, err, tc.anyView)
			}
			gotEdit, err := tc.caller.HasAnyZoneRole(ctx, Editor)
			if err != nil || gotEdit != tc.anyEdit {
				t.Errorf("HasAnyZoneRole(Editor) = (%v, %v), want (%v, nil)", gotEdit, err, tc.anyEdit)
			}
			if got := tc.caller.CanSeeZone(ctx, zoneA); got != tc.seeA {
				t.Errorf("CanSeeZone(zoneA) = %v, want %v", got, tc.seeA)
			}
			if got := tc.caller.CanSeeZone(ctx, zoneB); got != tc.seeB {
				t.Errorf("CanSeeZone(zoneB) = %v, want %v", got, tc.seeB)
			}
		})
	}

	// Temporary-password session must get ErrPasswordChange from HasAnyZoneRole and Check.
	must[Account](t)(x.CreateAccount(ctx, x.Operator(), NewAccount{
		Name:          "tempuser",
		Administrator: true,
		Password:      secret(testPassword + "!"),
	}))
	tempRes := must[Session](t)(x.Login(ctx, "tempuser", secret(testPassword+"!"), someone))
	tempCaller := x.caller(tempRes.Value)
	wantError(t, tempCaller.Check(ctx, Request{Action: ReadRecordGroup}), ErrPasswordChange)
	if _, err := tempCaller.HasAnyZoneRole(ctx, Viewer); !errors.Is(err, ErrPasswordChange) {
		t.Errorf("temp HasAnyZoneRole = %v, want ErrPasswordChange", err)
	}
	// Ended session returns ErrUnauthenticated from HasAnyZoneRole and false from CanSeeZone.
	x.EndSession(tempRes.Value)
	if _, err := tempCaller.HasAnyZoneRole(ctx, Viewer); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("ended session HasAnyZoneRole = %v, want ErrUnauthenticated", err)
	}
	if tempCaller.CanSeeZone(ctx, zoneA) {
		t.Error("ended session must not see zoneA")
	}

	// Verify requestOf mapping for KindRecordGroup (create, update, delete) and KindGroupRRset.
	ver := store.Version{Time: 1, Server: 1}
	if got := requestOf(store.EditItem{Key: store.RecordGroupKey("g1"), Value: store.Value{Data: json.RawMessage(`{}`)}}); got.Action != ManageRecordGroup || got.Group != "g1" {
		t.Errorf("requestOf(create group) = %+v", got)
	}
	if got := requestOf(store.EditItem{Key: store.RecordGroupKey("g1"), Base: ver, Value: store.Value{Data: json.RawMessage(`{}`)}}); got.Action != ManageRecordGroup || got.Group != "g1" {
		t.Errorf("requestOf(update group) = %+v", got)
	}
	if got := requestOf(store.EditItem{Key: store.RecordGroupKey("g1"), Base: ver}); got.Action != ManageRecordGroup || got.Group != "g1" {
		t.Errorf("requestOf(delete group) = %+v", got)
	}
	if got := requestOf(store.EditItem{Key: store.GroupRRsetKey("g1", mustName("www."), dns.TypeA)}); got.Action != EditRecordGroup || got.Group != "g1" {
		t.Errorf("requestOf(group rrset) = %+v", got)
	}
}

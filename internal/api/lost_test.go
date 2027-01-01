package api

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api/contract"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// alter changes fields of the value of an item, behind the API, as a batch of another server would.
func (x *tester) alter(k store.Key, fields object) {
	x.t.Helper()
	item := must[store.Item](x.t)(x.store.Store.Item(x.t.Context(), k))
	data := object{}
	if err := json.Unmarshal(item.Value.Data, &data); err != nil {
		x.t.Fatal(err)
	}
	maps.Copy(data, fields)
	must[store.Result](x.t)(x.store.Store.Commit(x.t.Context(), store.Edit{Author: "test", Source: store.SourceCLI, Items: []store.EditItem{
		{Key: k, Base: item.Version, Value: store.Value{Data: must[[]byte](x.t)(json.Marshal(data))}}}}))
}

// loss is a way to lose the permission.
type loss struct {
	name string
	// role is the one before, and token says that the request comes with one.
	role  auth.Role
	token bool
	lose  func(x *tester, who *actor)
	// want is the refusal of an operation, or "" for one that the loss does not stop.
	want func(o *contract.Operation) string
}

func always(code string) func(*contract.Operation) string {
	return func(*contract.Operation) string { return code }
}

// withRole returns the refusal of an actor who has another role from now on.
func withRole(role contract.Role) func(*contract.Operation) string {
	return func(o *contract.Operation) string {
		_, code := o.Refusal(contract.Actor{Credential: contract.SessionCredential, Role: role})
		return code
	}
}

const lostAccount = "who-asks"

var losses = []loss{
	{"the account is deactivated", auth.Administrator, false, func(x *tester, _ *actor) {
		x.alter(store.Key{Kind: store.KindAccount, Account: lostAccount}, object{"active": false})
	}, always("authentication_required")},
	{"the account is deleted", auth.Administrator, false, func(x *tester, _ *actor) {
		item := must[store.Item](x.t)(x.store.Store.Item(x.t.Context(), store.Key{Kind: store.KindAccount, Account: lostAccount}))
		must[store.Result](x.t)(x.store.Store.Commit(x.t.Context(), store.Edit{Author: "test", Source: store.SourceCLI,
			Items: []store.EditItem{{Key: item.Key, Base: item.Version}}}))
	}, always("authentication_required")},
	{"the session ends", auth.Administrator, false, func(x *tester, who *actor) {
		x.Auth.EndSession(secretOf(who.session))
	}, always("authentication_required")},
	{"an administrator becomes an ordinary account", auth.Administrator, false, func(x *tester, _ *actor) {
		x.alter(store.Key{Kind: store.KindAccount, Account: lostAccount}, object{"administrator": false})
	}, withRole(contract.None)},
	{"an editor becomes a viewer", auth.Editor, false, func(x *tester, _ *actor) {
		for _, zn := range []string{"example.com", "cat.example"} {
			k := store.Key{Kind: store.KindPermission, Zone: mustName(zn), Account: lostAccount}
			if _, err := x.store.Store.Item(x.t.Context(), k); err == nil {
				x.alter(k, object{"role": "viewer"})
			}
		}
	}, withRole(contract.Viewer)},
	{"an editor loses the zone", auth.Editor, false, func(x *tester, _ *actor) {
		for _, zn := range []string{"example.com", "cat.example"} {
			k := store.Key{Kind: store.KindPermission, Zone: mustName(zn), Account: lostAccount}
			if item, err := x.store.Store.Item(x.t.Context(), k); err == nil {
				must[store.Result](x.t)(x.store.Store.Commit(x.t.Context(), store.Edit{Author: "test", Source: store.SourceCLI,
					Items: []store.EditItem{{Key: item.Key, Base: item.Version}}}))
			}
		}
	}, withRole(contract.None)},
	{"the account of a token is deactivated", auth.Administrator, true, func(x *tester, _ *actor) {
		x.alter(store.Key{Kind: store.KindAccount, Account: lostAccount}, object{"active": false})
	}, always("invalid_token")},
	{"a token is deleted", auth.Administrator, true, func(x *tester, who *actor) {
		k := tokenKeyOf(who)
		item := must[store.Item](x.t)(x.store.Store.Item(x.t.Context(), k))
		must[store.Result](x.t)(x.store.Store.Commit(x.t.Context(), store.Edit{Author: "test", Source: store.SourceCLI,
			Items: []store.EditItem{{Key: k, Base: item.Version}}}))
	}, always("invalid_token")},
	{"a token expires", auth.Administrator, true, func(x *tester, who *actor) {
		x.alter(tokenKeyOf(who), object{"expires_at": time.Now().Add(-time.Hour).UTC()})
	}, always("invalid_token")},
	{"a token loses its role", auth.Administrator, true, func(x *tester, who *actor) {
		x.alter(tokenKeyOf(who), object{"role": "viewer"})
	}, always("forbidden")},
}

// tokenKeyOf returns the key of the token of an actor, whose identifier is in its value.
func tokenKeyOf(who *actor) store.Key {
	return store.Key{Kind: store.KindToken, Account: lostAccount, ID: strings.Split(who.token, "_")[1]}
}

// Every operation of the contract that writes asks for the permission again in its turn: who lost it while the request waited
// gets the usual refusal, and nothing is written. A new operation comes in by itself, with the sample that TestRoles asks for.
// The turn is held by the store of the tests, without any time in it.
func TestPermissionInTheTurn(t *testing.T) {
	all := must[*contract.Contract](t)(theContract())
	written := 0
	for _, o := range all.Operations {
		// Without a credential there is nothing to lose: signing in and out write only in the memory.
		// Operations that do not commit via failingStore.Commit/ChangeDNSSEC/Restore (read-like exports, secret generation,
		// reauthentication, node-local TLS/ACME, master-key rotation, and F23 ZoneCertService/ZoneCertCoordinator writes)
		// are tested separately in keys_test.go and zone_certs_test.go.
		if o.Method == http.MethodGet || pending[o.ID] != "" || o.MinimumRole == contract.None ||
			o.ID == "tlsaFromPEM" || o.ID == "previewGenerateRule" || o.ID == "resyncZone" || o.ID == "notifyZone" ||
			o.ID == "reauthenticateSession" || o.ID == "exportDnssecKey" || o.ID == "exportTsigKey" ||
			o.ID == "installTlsCertificate" || o.ID == "generateTlsCsr" || o.ID == "cancelTlsCsr" ||
			o.ID == "exportTlsKey" || o.ID == "renewAcmeCertificate" || o.ID == "rollAcmeAccountKey" ||
			o.ID == "generateSystemSecret" || o.ID == "rotateMasterKey" ||
			o.Phase == "F23" {
			continue
		}
		written++
		queries := []string{""}
		if slices.ContainsFunc(newTester(t).routes, func(r route) bool {
			return r.method == o.Method && r.path == o.Path && slices.Contains(r.query, "dry_run")
		}) {
			queries = append(queries, "?dry_run=true") // it says what the zone has
		}
		asked := 0
		for _, l := range losses {
			want := l.want(o)
			credential := contract.Actor{
				Credential:        contract.SessionCredential,
				Role:              contract.Role(l.role),
				Reauthenticated:   true,
				ManageKeys:        o.ManageKeys,
				ExportPrivateKeys: o.ExportPrivateKeys,
			}
			if l.token {
				credential.Credential = contract.TokenCredential
				credential.Reauthenticated = false
			}
			if _, code := o.Refusal(credential); want == "" || code != "" {
				continue // it does not stop this operation, or could not even begin it
			}
			asked++
			for _, query := range queries {
				t.Run(o.ID+query+"/"+l.name, func(t *testing.T) {
					x := newTester(t)
					x.addZone("example.com")
					x.addGroup("shared-group")
					x.addAccount("target", false)
					x.addAccount("another", true)
					who := actor{credential, lostAccount, x.signedIn(lostAccount, l.role == auth.Administrator, false), ""}
					if l.role != auth.Administrator {
						x.permit(lostAccount, "example.com", l.role)
						x.permitGroup(lostAccount, "shared-group", auth.GroupViewer)
					}
					if l.token {
						_, who.token = x.addToken(who.session, auth.NewToken{Name: "t", Scope: auth.Scope{
							Role:              l.role,
							AllZones:          true,
							ManageKeys:        o.ManageKeys,
							ExportPrivateKeys: o.ExportPrivateKeys,
						}})
						who.session = ""
					} else if o.ReauthRequired {
						x.reauth(who.session, newPassword)
					}
					c := samples[o.ID](x, who, 1)
					c.method, c.session, c.token, c.path = o.Method, who.session, who.token, c.path+query
					var switchName store.SwitchName
					switch o.ID {
					case "setQueryLog":
						switchName = store.SwitchQueryLog
					case "setDebug":
						switchName = store.SwitchDebug
					}
					var before map[store.ServerID]uint64
					var beforeSwitch store.SwitchState
					x.store.onCommit = func() {
						l.lose(x, &who)
						before = must[map[store.ServerID]uint64](t)(x.store.Store.Received(t.Context()))
						if switchName != "" {
							beforeSwitch = must[store.SwitchState](t)(x.store.Store.GetSwitch(t.Context(), switchName))
						}
					}
					got := x.do(c)
					if got.code() != want {
						t.Errorf("got %d %s, want %s", got.status, got.raw, want)
					}
					if before == nil {
						t.Fatal("the request did not wait for its turn")
					}
					if after := must[map[store.ServerID]uint64](t)(x.store.Store.Received(t.Context())); !maps.Equal(before, after) {
						t.Errorf("something was written: %v, then %v", before, after)
					}
					if switchName != "" {
						afterSwitch := must[store.SwitchState](t)(x.store.Store.GetSwitch(t.Context(), switchName))
						if !sameSwitchState(beforeSwitch, afterSwitch) {
							t.Errorf("switch %s changed: %+v, then %+v", switchName, beforeSwitch, afterSwitch)
						}
					}
				})
			}
		}
		if asked == 0 {
			t.Errorf("%s: no way to lose the permission", o.ID)
		}
	}
	if written < 15 {
		t.Errorf("only %d operations that write", written)
	}
}

// sameSwitchState reports whether two local switch states are identical.
func sameSwitchState(a, b store.SwitchState) bool {
	if a.Name != b.Name || a.Enabled != b.Enabled || a.Version != b.Version {
		return false
	}
	if (a.Until == nil) != (b.Until == nil) {
		return false
	}
	return a.Until == nil || a.Until.Equal(*b.Until)
}

// An administrator who becomes an editor while a restoration waits does not get what only an administrator sees: the records of
// a zone of the same name that was deleted before.
func TestRoleOfTheRestoration(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	x.addAccount("another", true)
	old := x.put("example.com", "secret", "A", "192.0.2.1").String()
	zone := x.zone("example.com")
	must[store.Result](t)(x.store.Store.Commit(t.Context(), x.Auth.Operator().Edit(store.EditItem{Key: store.ZoneKey(zone.Zone), Base: zone.Version})))
	x.addZone("example.com")
	session := x.signedIn(lostAccount, true, false)
	x.permit(lostAccount, "example.com", auth.Editor)
	for _, query := range []string{"?dry_run=true", ""} {
		c := call{method: post, path: "/zones/example.com/restore" + query, session: session, ifMatch: x.zone("example.com").Newest.String(),
			body: object{"scope": "instant", "batch": old}}
		x.store.onCommit = func() {
			x.alter(store.Key{Kind: store.KindAccount, Account: lostAccount}, object{"administrator": false})
		}
		x.do(c).want(403, "forbidden")
		x.alter(store.Key{Kind: store.KindAccount, Account: lostAccount}, object{"administrator": true})
	}
}

// A token of an administrator that leaks is not good for what outlives it: the password of its account, another account or a
// permission.
func TestLeakedTokenLeavesNothing(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	session := x.signedIn("admin", true, false)
	x.addAccount("bob", false)
	permission := x.permit("bob", "example.com", auth.Viewer).Version.String()
	_, token := x.addToken(session, auth.NewToken{Name: "leaked", Scope: auth.Scope{Role: auth.Administrator, AllZones: true}})
	before := must[map[store.ServerID]uint64](t)(x.store.Store.Received(t.Context()))
	for _, c := range []call{
		{method: patch, path: "/users/admin", ifMatch: x.version("admin"), body: object{"password": testPassword}},
		{method: patch, path: "/users/bob", ifMatch: x.version("bob"), body: object{"administrator": true}},
		{method: del, path: "/users/bob", ifMatch: x.version("bob")},
		{method: post, path: "/users", body: object{"username": "eve", "email": nil, "administrator": true, "password": testPassword}},
		{method: put, path: "/users/bob/permissions/example.com", ifMatch: permission, body: object{"role": "editor"}},
		{method: del, path: "/users/bob/permissions/example.com", ifMatch: permission},
	} {
		c.token = token
		if got := x.do(c); got.status != 403 || got.code() != "credential_not_accepted" {
			t.Errorf("%s %s: %d %s", c.method, c.path, got.status, got.raw)
		}
	}
	if after := must[map[store.ServerID]uint64](t)(x.store.Store.Received(t.Context())); !maps.Equal(before, after) {
		t.Errorf("something was written: %v, then %v", before, after)
	}
	for _, path := range []string{"/users", "/users/bob", "/users/bob/permissions"} {
		x.do(call{method: get, path: path, token: token}).want(200, "")
	}
	// Nor does a session that somebody left open take the account.
	got := x.do(call{method: patch, path: "/users/admin", session: session, ifMatch: x.version("admin"), body: object{"password": testPassword}})
	if got.want(422, "invalid_request").field() != "password: Change your own password in your account, with the current one." {
		t.Errorf("got %s", got.raw)
	}
}

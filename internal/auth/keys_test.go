package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

var (
	allKeyActions = []Action{
		ManageDNSSECKeys,
		ExportDNSSECKey,
		ManageTSIGKeys,
		ExportTSIGKey,
		ReadServerTLS,
		ManageServerTLS,
		ExportTLSKey,
		ReadSystemKeys,
		ManageSystemKeys,
		RotateMasterKey,
	}
	globalKeyActions = []Action{
		ReadServerTLS,
		ManageServerTLS,
		ExportTLSKey,
		ReadSystemKeys,
		ManageSystemKeys,
		RotateMasterKey,
	}
	zoneKeyActions = []Action{
		ManageDNSSECKeys,
		ExportDNSSECKey,
		ManageTSIGKeys,
		ExportTSIGKey,
	}
)

func TestTokenKeyCapabilitiesDefaultsAndValidation(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA)
	x.addAccount("admin", true)
	ctx := t.Context()

	adminSess := x.login("admin")
	adminCaller := x.caller(adminSess)

	// 1. Default token has ManageKeys=false and ExportPrivateKeys=false, and omits both in JSON (D-0034/D-0053).
	defCaller, defTok, _ := x.token("admin", NewToken{
		Name:  "default-tok",
		Scope: Scope{Role: Administrator, AllZones: true},
	})
	if defTok.Scope.ManageKeys || defTok.Scope.ExportPrivateKeys {
		t.Fatalf("default token scope = %+v, want ManageKeys=false ExportPrivateKeys=false", defTok.Scope)
	}
	rawDef := must[store.Item](t)(x.store.Item(ctx, tokenKey("admin", defTok.ID)))
	if strings.Contains(string(rawDef.Value.Data), "manage_keys") || strings.Contains(string(rawDef.Value.Data), "export_private_keys") {
		t.Fatalf("default token JSON must omit opt-in key flags for D-0034 compatibility: %s", rawDef.Value.Data)
	}
	defIdent := must[Identity](t)(defCaller.Identity(ctx))
	if defIdent.ManageKeys || defIdent.ExportPrivateKeys {
		t.Fatalf("default token Identity = %+v, want ManageKeys=false ExportPrivateKeys=false", defIdent)
	}
	if must[bool](t)(defCaller.HasManageKeys(ctx)) || must[bool](t)(defCaller.HasExportPrivateKeys(ctx)) {
		t.Fatal("default token HasManageKeys/HasExportPrivateKeys must be false")
	}

	// 2. Legacy token JSON written without manage_keys/export_private_keys decodes with both false (D-0034).
	legID, legVal := newTokenValue()
	legDigest := digestOf(legVal)
	legJSON := `{"name":"legacy","role":"administrator","all_zones":true,"zones":[],"acme_only":false,"acme_name":"","created_at":"2026-01-01T00:00:00Z","expires_at":null}`
	must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(store.EditItem{
		Key:     tokenKey("admin", legID),
		Value:   store.Value{Data: json.RawMessage(legJSON)},
		Private: legDigest[:],
	})))
	legCaller := must[*Caller](t)(x.Token(ctx, legVal, store.SourceAPI))
	legIdent := must[Identity](t)(legCaller.Identity(ctx))
	if legIdent.ManageKeys || legIdent.ExportPrivateKeys {
		t.Fatalf("legacy token Identity = %+v, want ManageKeys=false ExportPrivateKeys=false", legIdent)
	}
	if must[bool](t)(legCaller.HasManageKeys(ctx)) || must[bool](t)(legCaller.HasExportPrivateKeys(ctx)) {
		t.Fatal("legacy token must default ManageKeys/ExportPrivateKeys to false")
	}

	// 3. Explicit opt-in tokens persist and reload ManageKeys / ExportPrivateKeys accurately.
	mkCaller, mkTok, _ := x.token("admin", NewToken{
		Name:  "mk-only",
		Scope: Scope{Role: Administrator, AllZones: true, ManageKeys: true},
	})
	ekCaller, ekTok, _ := x.token("admin", NewToken{
		Name:  "ek-only",
		Scope: Scope{Role: Administrator, AllZones: true, ExportPrivateKeys: true},
	})
	bothCaller, bothTok, _ := x.token("admin", NewToken{
		Name:  "both-keys",
		Scope: Scope{Role: Administrator, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
	})

	if !mkTok.Scope.ManageKeys || mkTok.Scope.ExportPrivateKeys {
		t.Fatalf("mkTok.Scope = %+v", mkTok.Scope)
	}
	if ekTok.Scope.ManageKeys || !ekTok.Scope.ExportPrivateKeys {
		t.Fatalf("ekTok.Scope = %+v", ekTok.Scope)
	}
	if !bothTok.Scope.ManageKeys || !bothTok.Scope.ExportPrivateKeys {
		t.Fatalf("bothTok.Scope = %+v", bothTok.Scope)
	}

	// Verify listed tokens round-trip through reader.
	listed := must[[]Token](t)(x.Tokens(ctx, adminCaller))
	byName := map[string]Token{}
	for _, tok := range listed {
		byName[tok.Name] = tok
	}
	if !byName["mk-only"].Scope.ManageKeys || byName["mk-only"].Scope.ExportPrivateKeys {
		t.Fatalf("listed mk-only = %+v", byName["mk-only"].Scope)
	}
	if byName["ek-only"].Scope.ManageKeys || !byName["ek-only"].Scope.ExportPrivateKeys {
		t.Fatalf("listed ek-only = %+v", byName["ek-only"].Scope)
	}
	if !byName["both-keys"].Scope.ManageKeys || !byName["both-keys"].Scope.ExportPrivateKeys {
		t.Fatalf("listed both-keys = %+v", byName["both-keys"].Scope)
	}

	for _, tc := range []struct {
		name           string
		caller         *Caller
		wantManage     bool
		wantExport     bool
		wantSessionBit bool
	}{
		{"session", adminCaller, true, true, true},
		{"operator", x.Operator(), true, true, false},
		{"mk-only", mkCaller, true, false, false},
		{"ek-only", ekCaller, false, true, false},
		{"both-keys", bothCaller, true, true, false},
		{"tsig-key-stripped", x.Key("admin", Scope{Role: Administrator, AllZones: true, ManageKeys: true, ExportPrivateKeys: true}), false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := must[Identity](t)(tc.caller.Identity(ctx))
			if id.Session != tc.wantSessionBit || id.ManageKeys != tc.wantManage || id.ExportPrivateKeys != tc.wantExport {
				t.Errorf("Identity = %+v, want Session=%v ManageKeys=%v ExportPrivateKeys=%v",
					id, tc.wantSessionBit, tc.wantManage, tc.wantExport)
			}
			if got := must[bool](t)(tc.caller.HasManageKeys(ctx)); got != tc.wantManage {
				t.Errorf("HasManageKeys = %v, want %v", got, tc.wantManage)
			}
			if got := must[bool](t)(tc.caller.HasExportPrivateKeys(ctx)); got != tc.wantExport {
				t.Errorf("HasExportPrivateKeys = %v, want %v", got, tc.wantExport)
			}
		})
	}

	// 4. CreateToken rejects ManageKeys / ExportPrivateKeys combined with ACMEOnly, Rules, or Views.
	rule := Rule{Pattern: "www.a.example", Types: []dns.Type{dns.TypeA}}
	views := map[dns.Name][]string{zoneA: {DefaultViewKey}}
	for _, tc := range []struct {
		name      string
		scope     Scope
		wantField string
		wantErr   error
	}{
		{"acme+manage", Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true, ManageKeys: true}, "manage_keys", ErrRulesWithACME},
		{"acme+export", Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true, ExportPrivateKeys: true}, "export_private_keys", ErrRulesWithACME},
		{"acme+both", Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true, ManageKeys: true, ExportPrivateKeys: true}, "manage_keys", ErrRulesWithACME},
		{"rules+manage", Scope{Role: Editor, Zones: []dns.Name{zoneA}, Rules: []Rule{rule}, ManageKeys: true}, "manage_keys", ErrKeyScopeRules},
		{"rules+export", Scope{Role: Editor, Zones: []dns.Name{zoneA}, Rules: []Rule{rule}, ExportPrivateKeys: true}, "export_private_keys", ErrKeyScopeRules},
		{"views+manage", Scope{Role: Editor, Zones: []dns.Name{zoneA}, Views: views, ManageKeys: true}, "manage_keys", ErrKeyScopeViews},
		{"views+export", Scope{Role: Editor, Zones: []dns.Name{zoneA}, Views: views, ExportPrivateKeys: true}, "export_private_keys", ErrKeyScopeViews},
	} {
		t.Run("reject-"+tc.name, func(t *testing.T) {
			_, _, err := x.CreateToken(ctx, adminCaller, NewToken{Name: "bad-" + tc.name, Scope: tc.scope})
			wantField(t, err, tc.wantField, tc.wantErr)
		})
	}

	// 5. Persisted corrupt tokens with ACMEOnly/Rules/Views + ManageKeys/ExportPrivateKeys fail closed on decode (D-0034).
	for i, badJSON := range []string{
		`{"name":"bad1","role":"administrator","all_zones":true,"zones":[],"acme_only":true,"manage_keys":true}`,
		`{"name":"bad2","role":"administrator","all_zones":true,"zones":[],"acme_only":true,"export_private_keys":true}`,
		`{"name":"bad3","role":"editor","all_zones":false,"zones":["a.example."],"rules":[{"pattern":"www.a.example","types":["A"]}],"manage_keys":true}`,
		`{"name":"bad4","role":"editor","all_zones":false,"zones":["a.example."],"views":{"a.example.":["@default"]},"export_private_keys":true}`,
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

	// 6. Temporary-password session: Identity works (GET /me), while HasManageKeys/HasExportPrivateKeys/RecentReauth return ErrPasswordChange.
	must[Account](t)(x.CreateAccount(ctx, x.Operator(), NewAccount{
		Name: "tempadm", Administrator: true, Password: secret(testPassword + "!"),
	}))
	tempSess := must[Session](t)(x.Login(ctx, "tempadm", secret(testPassword+"!"), someone))
	tempCaller := x.caller(tempSess.Value)
	tempIdent := must[Identity](t)(tempCaller.Identity(ctx))
	if !tempIdent.Session || !tempIdent.Account.MustChangePassword {
		t.Fatalf("tempIdent = %+v", tempIdent)
	}
	if _, err := tempCaller.HasManageKeys(ctx); !errors.Is(err, ErrPasswordChange) {
		t.Errorf("temp HasManageKeys = %v, want ErrPasswordChange", err)
	}
	if _, err := tempCaller.HasExportPrivateKeys(ctx); !errors.Is(err, ErrPasswordChange) {
		t.Errorf("temp HasExportPrivateKeys = %v, want ErrPasswordChange", err)
	}
	if _, _, err := tempCaller.RecentReauth(ctx); !errors.Is(err, ErrPasswordChange) {
		t.Errorf("temp RecentReauth = %v, want ErrPasswordChange", err)
	}

	// 7. Ended session returns ErrUnauthenticated from HasManageKeys/HasExportPrivateKeys/RecentReauth.
	x.EndSession(tempSess.Value)
	if _, err := tempCaller.HasManageKeys(ctx); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("ended HasManageKeys = %v, want ErrUnauthenticated", err)
	}
	if _, err := tempCaller.HasExportPrivateKeys(ctx); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("ended HasExportPrivateKeys = %v, want ErrUnauthenticated", err)
	}
	if _, _, err := tempCaller.RecentReauth(ctx); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("ended RecentReauth = %v, want ErrUnauthenticated", err)
	}
}

func TestReauthenticateAndRecentReauth(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA)
	x.addAccount("admin", true)
	ctx := t.Context()

	// Fresh login has zero reauthAt -> RecentReauth is false.
	sessVal := x.login("admin")
	sessCaller := x.caller(sessVal)
	ok, exp, err := sessCaller.RecentReauth(ctx)
	if err != nil || ok || !exp.IsZero() {
		t.Fatalf("fresh login RecentReauth = (%v, %v, %v), want (false, zero, nil)", ok, exp, err)
	}

	// Nil caller or caller from another Manager -> ErrUnauthenticated.
	if _, err := x.Reauthenticate(ctx, nil, secret(testPassword), someone); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("nil caller Reauthenticate = %v, want ErrUnauthenticated", err)
	}
	other := newTester(t)
	other.addAccount("admin", true)
	otherCaller := other.caller(other.login("admin"))
	if _, err := x.Reauthenticate(ctx, otherCaller, secret(testPassword), someone); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("foreign manager caller Reauthenticate = %v, want ErrUnauthenticated", err)
	}

	// Non-session callers (API token, MCP token, local operator, TSIG key) -> ErrForbidden; RecentReauth -> (false, zero, nil).
	apiTok, tokMeta, tokVal := x.token("admin", NewToken{
		Name: "api-tok", Scope: Scope{Role: Administrator, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
	})
	mcpTok := must[*Caller](t)(x.Token(ctx, tokVal, store.SourceMCP))
	tsigKey := x.Key("admin", Scope{Role: Administrator, AllZones: true})
	for name, c := range map[string]*Caller{
		"api-token": apiTok,
		"mcp-token": mcpTok,
		"operator":  x.Operator(),
		"tsig-key":  tsigKey,
	} {
		if _, err := x.Reauthenticate(ctx, c, secret(testPassword), someone); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s Reauthenticate = %v, want ErrForbidden", name, err)
		}
		if ok, exp, err := c.RecentReauth(ctx); err != nil || ok || !exp.IsZero() {
			t.Errorf("%s RecentReauth = (%v, %v, %v), want (false, zero, nil)", name, ok, exp, err)
		}
	}

	// Deleted token passed to Reauthenticate -> ErrUnauthenticated.
	if err := x.DeleteToken(ctx, sessCaller, tokMeta.ID, tokMeta.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Reauthenticate(ctx, apiTok, secret(testPassword), someone); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("deleted token Reauthenticate = %v, want ErrUnauthenticated", err)
	}

	// Temporary password session -> ErrPasswordChange (without counting against limiter).
	must[Account](t)(x.CreateAccount(ctx, x.Operator(), NewAccount{
		Name: "temp", Administrator: true, Password: secret(testPassword + "!"),
	}))
	tempSess := must[Session](t)(x.Login(ctx, "temp", secret(testPassword+"!"), someone))
	tempCaller := x.caller(tempSess.Value)
	if _, err := x.Reauthenticate(ctx, tempCaller, secret(testPassword+"!"), someone); !errors.Is(err, ErrPasswordChange) {
		t.Errorf("temp Reauthenticate = %v, want ErrPasswordChange", err)
	}

	// Wrong password fails with *LoginError (unwrapping ErrCredentials) and feeds rate limiter.
	wrongSecret := secret("definitely wrong secret phrase")
	for i := range accountFailures {
		_, err := x.Reauthenticate(ctx, sessCaller, wrongSecret, someone)
		var loginErr *LoginError
		if !errors.As(err, &loginErr) || !errors.Is(err, ErrCredentials) || loginErr.Account != "admin" {
			t.Fatalf("attempt %d: got %v, want *LoginError for admin", i+1, err)
		}
		// Never leak password in error string.
		if strings.Contains(err.Error(), wrongSecret.Reveal()) || strings.Contains(fmt.Sprintf("%+v", err), wrongSecret.Reveal()) {
			t.Fatal("password leaked in LoginError")
		}
		if ok, _, err := sessCaller.RecentReauth(ctx); err != nil || ok {
			t.Fatalf("RecentReauth after failed attempt = (%v, %v)", ok, err)
		}
	}
	// 6th attempt even with right password is rate-limited (*WaitError).
	var waitErr *WaitError
	if _, err := x.Reauthenticate(ctx, sessCaller, secret(testPassword), someone); !errors.As(err, &waitErr) || waitErr.RetryAfter <= 0 {
		t.Fatalf("after %d failures: got %v, want *WaitError", accountFailures, err)
	}

	// Advance past the 15-minute lockout window, keeping session alive before 30m idle.
	x.clock.advance(accountWindow + time.Second)

	// Successful reauthentication sets ReauthWindow (5m) and returns exact expiresAt.
	beforeReauth := x.clock.now()
	gotExp, err := x.Reauthenticate(ctx, sessCaller, secret(testPassword), someone)
	if err != nil {
		t.Fatalf("Reauthenticate success: %v", err)
	}
	wantExp := beforeReauth.Add(ReauthWindow)
	if !gotExp.Equal(wantExp) {
		t.Fatalf("Reauthenticate expiresAt = %v, want %v", gotExp, wantExp)
	}
	ok, exp, err = sessCaller.RecentReauth(ctx)
	if err != nil || !ok || !exp.Equal(wantExp) {
		t.Fatalf("RecentReauth immediately after = (%v, %v, %v), want (true, %v, nil)", ok, exp, err, wantExp)
	}
	// PeekSession sees the same reauth without refreshing session idle timer.
	peekCaller := must[*Caller](t)(x.PeekSession(ctx, sessVal))
	ok, exp, err = peekCaller.RecentReauth(ctx)
	if err != nil || !ok || !exp.Equal(wantExp) {
		t.Fatalf("PeekSession RecentReauth = (%v, %v, %v), want (true, %v, nil)", ok, exp, err, wantExp)
	}

	// At exact ReauthWindow boundary (5m00s), still valid.
	x.clock.advance(ReauthWindow)
	ok, exp, err = sessCaller.RecentReauth(ctx)
	if err != nil || !ok || !exp.Equal(wantExp) {
		t.Fatalf("RecentReauth at exact 5m boundary = (%v, %v, %v), want (true, %v, nil)", ok, exp, err, wantExp)
	}
	if err := sessCaller.Check(ctx, Request{Action: ExportTLSKey}); err != nil {
		t.Fatalf("ExportTLSKey at exact 5m boundary = %v, want nil", err)
	}

	// 1ns past ReauthWindow -> expired! RotateMasterKey always requires reauth on web session;
	// ExportTLSKey succeeds under default policy (RequireReauthForDownload=false) and requires
	// reauth under hardened policy (RequireReauthForDownload=true).
	x.clock.advance(time.Nanosecond)
	ok, exp, err = sessCaller.RecentReauth(ctx)
	if err != nil || ok || !exp.IsZero() {
		t.Fatalf("RecentReauth after 5m+1ns = (%v, %v, %v), want (false, zero, nil)", ok, exp, err)
	}
	wantError(t, sessCaller.Check(ctx, Request{Action: RotateMasterKey}), ErrReauthRequired)
	wantError(t, sessCaller.Check(ctx, Request{Action: ExportTLSKey}), nil)
	hardened := DefaultKeyPolicy()
	hardened.RequireReauthForDownload = true
	x.SetKeyPolicy(hardened)
	wantError(t, sessCaller.Check(ctx, Request{Action: ExportTLSKey}), ErrReauthRequired)

	// Re-confirming again refreshes the window.
	gotExp2, err := x.Reauthenticate(ctx, sessCaller, secret(testPassword), someone)
	if err != nil {
		t.Fatalf("second Reauthenticate: %v", err)
	}
	if !gotExp2.After(wantExp) {
		t.Fatalf("refreshed expiresAt %v not after %v", gotExp2, wantExp)
	}

	// Backward clock jump fails closed.
	x.clock.advance(-time.Second)
	if ok, _, err := sessCaller.RecentReauth(ctx); err != nil || ok {
		t.Fatalf("RecentReauth with backward clock = (%v, %v), want (false, nil)", ok, err)
	}
	wantError(t, sessCaller.Check(ctx, Request{Action: ExportTLSKey}), ErrReauthRequired)
	wantError(t, sessCaller.Check(ctx, Request{Action: RotateMasterKey}), ErrReauthRequired)
	x.SetKeyPolicy(DefaultKeyPolicy())
	x.clock.advance(time.Second)

	// ChangePassword clears reauthAt on the surviving session and terminates other sessions.
	otherSessVal := x.login("admin")
	otherSessCaller := x.caller(otherSessVal)
	if _, err := x.Reauthenticate(ctx, otherSessCaller, secret(testPassword), someone); err != nil {
		t.Fatalf("other session Reauthenticate: %v", err)
	}
	newPwd := secret("brand new strong passphrase")
	must[Account](t)(x.ChangePassword(ctx, sessVal, someone, secret(testPassword), newPwd))
	if ok, _, err := sessCaller.RecentReauth(ctx); err != nil || ok {
		t.Fatalf("surviving session RecentReauth after ChangePassword = (%v, %v), want (false, nil)", ok, err)
	}
	wantError(t, sessCaller.Check(ctx, Request{Action: RotateMasterKey}), ErrReauthRequired)
	if _, err := x.Reauthenticate(ctx, otherSessCaller, newPwd, someone); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("other session after ChangePassword: got %v, want ErrUnauthenticated", err)
	}
	// Reauthenticating surviving session with new password works; old password fails.
	if _, err := x.Reauthenticate(ctx, sessCaller, secret(testPassword), someone); !errors.Is(err, ErrCredentials) {
		t.Errorf("old password after ChangePassword = %v, want ErrCredentials", err)
	}
	if _, err := x.Reauthenticate(ctx, sessCaller, newPwd, someone); err != nil {
		t.Fatalf("new password Reauthenticate = %v", err)
	}
	if err := sessCaller.Check(ctx, Request{Action: RotateMasterKey}); err != nil {
		t.Fatalf("RotateMasterKey after new-password Reauthenticate = %v", err)
	}

	// ResetPassword invalidates session and reauth.
	resetSessVal := must[Session](t)(x.Login(ctx, "admin", newPwd, someone)).Value
	resetCaller := x.caller(resetSessVal)
	if _, err := x.Reauthenticate(ctx, resetCaller, newPwd, someone); err != nil {
		t.Fatalf("Reauthenticate before reset: %v", err)
	}
	_, _, err = x.ResetPassword(ctx, x.Operator(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.Reauthenticate(ctx, resetCaller, newPwd, someone); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Reauthenticate after ResetPassword = %v, want ErrUnauthenticated", err)
	}
	if _, _, err := resetCaller.RecentReauth(ctx); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("RecentReauth after ResetPassword = %v, want ErrUnauthenticated", err)
	}

	// Formatting *Caller never exposes session secret or password.
	var dump bytes.Buffer
	fmt.Fprintf(&dump, "%v %+v %#v", sessCaller, sessCaller, sessCaller)
	if bytes.Contains(dump.Bytes(), []byte(sessVal.Reveal())) || bytes.Contains(dump.Bytes(), []byte(newPwd.Reveal())) {
		t.Fatal("Caller formatting leaked session or password")
	}
}

func TestReauthenticateRaceConditionsDuringHash(t *testing.T) {
	t.Run("logout-during-hash", func(t *testing.T) {
		x := newTester(t)
		x.addAccount("admin", true)
		val := x.login("admin")
		c := x.caller(val)
		fast := x.derive
		x.derive = func(password, salt []byte, p params) []byte {
			x.derive = fast
			x.EndSession(val)
			return fast(password, salt, p)
		}
		if _, err := x.Reauthenticate(t.Context(), c, secret(testPassword), someone); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("got %v, want ErrUnauthenticated", err)
		}
	})

	t.Run("session-idle-expired-during-hash", func(t *testing.T) {
		x := newTester(t)
		x.addAccount("admin", true)
		val := x.login("admin")
		c := x.caller(val)
		fast := x.derive
		x.derive = func(password, salt []byte, p params) []byte {
			x.derive = fast
			x.clock.advance(x.options.SessionIdle + time.Second)
			return fast(password, salt, p)
		}
		if _, err := x.Reauthenticate(t.Context(), c, secret(testPassword), someone); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("got %v, want ErrUnauthenticated", err)
		}
	})

	t.Run("deactivated-during-hash", func(t *testing.T) {
		x := newTester(t)
		x.addAccount("admin", true)
		x.addAccount("other", true)
		val := x.login("admin")
		c := x.caller(val)
		fast := x.derive
		no := false
		x.derive = func(password, salt []byte, p params) []byte {
			x.derive = fast
			_, _ = x.update("admin", AccountChange{Active: &no})
			return fast(password, salt, p)
		}
		var loginErr *LoginError
		if _, err := x.Reauthenticate(t.Context(), c, secret(testPassword), someone); !errors.As(err, &loginErr) {
			t.Fatalf("got %v, want *LoginError", err)
		}
	})

	t.Run("store-error-in-markReauth", func(t *testing.T) {
		x := newTester(t)
		x.addAccount("admin", true)
		val := x.login("admin")
		c := x.caller(val)
		brokenErr := errors.New("disk read failed")
		// Call markReauth directly after injecting a store read failure and cache miss.
		x.reader.last = nil
		x.waiting.broken = brokenErr
		if _, err := c.markReauth(t.Context(), "any"); !errors.Is(err, brokenErr) {
			t.Fatalf("markReauth with broken store = %v, want %v", err, brokenErr)
		}
	})

	t.Run("epoch-mismatch-and-must-change-in-markReauth", func(t *testing.T) {
		x := newTester(t)
		x.addAccount("admin", true)
		val := x.login("admin")
		c := x.caller(val)
		if _, err := c.markReauth(t.Context(), "stale-epoch"); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("markReauth stale epoch = %v, want ErrUnauthenticated", err)
		}
		x.alter("admin", func(d *accountData) { d.MustChangePassword = true })
		a := must[store.Item](t)(x.store.Item(t.Context(), accountKey("admin")))
		var ad accountData
		_ = json.Unmarshal(a.Value.Data, &ad)
		if _, err := c.markReauth(t.Context(), ad.Epoch); !errors.Is(err, ErrPasswordChange) {
			t.Fatalf("markReauth with MustChangePassword = %v, want ErrPasswordChange", err)
		}
	})
}

func TestKeyActionsPermissionMatrix(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA, zoneB)
	x.addAccount("admin", true)
	ctx := t.Context()

	if _, err := x.store.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "admin", Source: store.SourceCLI, Name: "grp1",
	}); err != nil {
		t.Fatal(err)
	}

	// Temporary-password session is blocked on all 10 key actions with ErrPasswordChange.
	must[Account](t)(x.CreateAccount(ctx, x.Operator(), NewAccount{
		Name: "temp", Administrator: true, Password: secret(testPassword + "!"),
	}))
	tempCaller := x.caller(must[Session](t)(x.Login(ctx, "temp", secret(testPassword+"!"), someone)).Value)
	for _, act := range allKeyActions {
		wantError(t, tempCaller.Check(ctx, Request{Action: act, Zone: zoneA}), ErrPasswordChange)
	}

	// Sessions: no reauth vs valid reauth vs expired reauth.
	noReauthSess := x.caller(x.login("admin"))
	reauthSess := x.caller(x.login("admin"))
	if _, err := x.Reauthenticate(ctx, reauthSess, secret(testPassword), someone); err != nil {
		t.Fatal(err)
	}

	// Tokens of Global Admin with various combinations of opt-in flags and restrictions.
	tokDefault, _, _ := x.token("admin", NewToken{
		Name: "default", Scope: Scope{Role: Administrator, AllZones: true},
	})
	tokManageOnly, _, _ := x.token("admin", NewToken{
		Name: "manage-only", Scope: Scope{Role: Administrator, AllZones: true, ManageKeys: true},
	})
	tokExportOnly, _, _ := x.token("admin", NewToken{
		Name: "export-only", Scope: Scope{Role: Administrator, AllZones: true, ExportPrivateKeys: true},
	})
	tokBoth, _, _ := x.token("admin", NewToken{
		Name: "both", Scope: Scope{Role: Administrator, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
	})
	tokBothAllGroups, _, _ := x.token("admin", NewToken{
		Name: "both-all-groups", Scope: Scope{Role: Administrator, AllZones: true, AllRecordGroups: true, ManageKeys: true, ExportPrivateKeys: true},
	})
	tokACME, _, _ := x.token("admin", NewToken{
		Name: "acme", Scope: Scope{Role: Administrator, AllZones: true, ACMEOnly: true},
	})
	tokRules, _, _ := x.token("admin", NewToken{
		Name: "rules", Scope: Scope{Role: Administrator, AllZones: true, Rules: []Rule{{Pattern: "www.a.example", Types: []dns.Type{dns.TypeA}}}},
	})
	tokViews, _, _ := x.token("admin", NewToken{
		Name: "views", Scope: Scope{Role: Administrator, AllZones: true, Views: map[dns.Name][]string{zoneA: {DefaultViewKey}}},
	})
	tokEmptyGroups, _, _ := x.token("admin", NewToken{
		Name: "empty-groups", Scope: Scope{Role: Administrator, AllZones: true, RecordGroups: []string{}, ManageKeys: true, ExportPrivateKeys: true},
	})
	tokNamedGroups, _, _ := x.token("admin", NewToken{
		Name: "named-groups", Scope: Scope{Role: Administrator, AllZones: true, RecordGroups: []string{"grp1"}, ManageKeys: true, ExportPrivateKeys: true},
	})
	tokCapDNSSEC, _, _ := x.token("admin", NewToken{
		Name: "cap-dnssec", Scope: Scope{Role: Administrator, AllZones: true, Capabilities: []string{"manage_dnssec"}, ManageKeys: true, ExportPrivateKeys: true},
	})
	tokCapTSIG, _, _ := x.token("admin", NewToken{
		Name: "cap-tsig", Scope: Scope{Role: Administrator, AllZones: true, Capabilities: []string{"manage_tsig"}, ManageKeys: true, ExportPrivateKeys: true},
	})
	tokZoneScoped, _, _ := x.token("admin", NewToken{
		Name: "zone-scoped", Scope: Scope{Role: Administrator, Zones: []dns.Name{zoneA}, ManageKeys: true, ExportPrivateKeys: true},
	})
	tokZoneAdminRole, _, _ := x.token("admin", NewToken{
		Name: "zoneadmin-role", Scope: Scope{Role: ZoneAdmin, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
	})
	tokViewerRole, _, _ := x.token("admin", NewToken{
		Name: "viewer-role", Scope: Scope{Role: Viewer, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
	})
	tsigKeyCaller := x.Key("admin", Scope{Role: Administrator, AllZones: true, ManageKeys: true, ExportPrivateKeys: true})

	type wantMap map[Action]error
	allowAll := wantMap{}
	forbidAll := wantMap{}
	for _, act := range allKeyActions {
		forbidAll[act] = ErrForbidden
	}

	cases := []struct {
		name   string
		caller *Caller
		zone   dns.Name
		want   wantMap // missing action means nil
	}{
		{
			name:   "operator",
			caller: x.Operator(),
			zone:   zoneA,
			want:   allowAll,
		},
		{
			name:   "admin-session-no-reauth-default-policy",
			caller: noReauthSess,
			zone:   zoneA,
			want: wantMap{
				RotateMasterKey: ErrReauthRequired,
			},
		},
		{
			name:   "admin-session-with-reauth",
			caller: reauthSess,
			zone:   zoneA,
			want:   allowAll,
		},
		{
			name:   "token-default-D0053",
			caller: tokDefault,
			zone:   zoneA,
			want: wantMap{
				ManageDNSSECKeys: ErrForbidden,
				ExportDNSSECKey:  ErrForbidden,
				ManageTSIGKeys:   ErrForbidden,
				ExportTSIGKey:    ErrForbidden,
				ManageServerTLS:  ErrForbidden,
				ExportTLSKey:     ErrForbidden,
				ManageSystemKeys: ErrForbidden,
				RotateMasterKey:  ErrForbidden,
			},
		},
		{
			name:   "token-manage-keys-only",
			caller: tokManageOnly,
			zone:   zoneA,
			want: wantMap{
				ExportDNSSECKey: ErrForbidden,
				ExportTSIGKey:   ErrForbidden,
				ExportTLSKey:    ErrForbidden,
			},
		},
		{
			name:   "token-export-private-keys-only",
			caller: tokExportOnly,
			zone:   zoneA,
			want: wantMap{
				ManageDNSSECKeys: ErrForbidden,
				ManageTSIGKeys:   ErrForbidden,
				ManageServerTLS:  ErrForbidden,
				ManageSystemKeys: ErrForbidden,
				RotateMasterKey:  ErrForbidden,
			},
		},
		{
			name:   "token-both-flags",
			caller: tokBoth,
			zone:   zoneA,
			want:   allowAll,
		},
		{
			name:   "token-both-all-record-groups",
			caller: tokBothAllGroups,
			zone:   zoneA,
			want:   allowAll,
		},
		{
			name:   "token-acme-only",
			caller: tokACME,
			zone:   zoneA,
			want:   forbidAll,
		},
		{
			name:   "token-rules",
			caller: tokRules,
			zone:   zoneA,
			want:   forbidAll,
		},
		{
			name:   "token-views",
			caller: tokViews,
			zone:   zoneA,
			want:   forbidAll,
		},
		{
			name:   "token-empty-record-groups-restricts-global",
			caller: tokEmptyGroups,
			zone:   zoneA,
			want: wantMap{
				ReadServerTLS:    ErrForbidden,
				ManageServerTLS:  ErrForbidden,
				ExportTLSKey:     ErrForbidden,
				ReadSystemKeys:   ErrForbidden,
				ManageSystemKeys: ErrForbidden,
				RotateMasterKey:  ErrForbidden,
			},
		},
		{
			name:   "token-named-record-groups-restricts-global",
			caller: tokNamedGroups,
			zone:   zoneA,
			want: wantMap{
				ReadServerTLS:    ErrForbidden,
				ManageServerTLS:  ErrForbidden,
				ExportTLSKey:     ErrForbidden,
				ReadSystemKeys:   ErrForbidden,
				ManageSystemKeys: ErrForbidden,
				RotateMasterKey:  ErrForbidden,
			},
		},
		{
			name:   "token-cap-dnssec-only",
			caller: tokCapDNSSEC,
			zone:   zoneA,
			want: wantMap{
				ManageTSIGKeys:   ErrForbidden,
				ExportTSIGKey:    ErrForbidden,
				ReadServerTLS:    ErrForbidden,
				ManageServerTLS:  ErrForbidden,
				ExportTLSKey:     ErrForbidden,
				ReadSystemKeys:   ErrForbidden,
				ManageSystemKeys: ErrForbidden,
				RotateMasterKey:  ErrForbidden,
			},
		},
		{
			name:   "token-cap-tsig-only",
			caller: tokCapTSIG,
			zone:   zoneA,
			want: wantMap{
				ManageDNSSECKeys: ErrForbidden,
				ExportDNSSECKey:  ErrForbidden,
				ReadServerTLS:    ErrForbidden,
				ManageServerTLS:  ErrForbidden,
				ExportTLSKey:     ErrForbidden,
				ReadSystemKeys:   ErrForbidden,
				ManageSystemKeys: ErrForbidden,
				RotateMasterKey:  ErrForbidden,
			},
		},
		{
			name:   "token-zone-scoped-on-zoneA",
			caller: tokZoneScoped,
			zone:   zoneA,
			want: wantMap{
				ReadServerTLS:    ErrForbidden,
				ManageServerTLS:  ErrForbidden,
				ExportTLSKey:     ErrForbidden,
				ReadSystemKeys:   ErrForbidden,
				ManageSystemKeys: ErrForbidden,
				RotateMasterKey:  ErrForbidden,
			},
		},
		{
			name:   "token-zone-scoped-on-zoneB-anti-oracle",
			caller: tokZoneScoped,
			zone:   zoneB,
			want: wantMap{
				ManageDNSSECKeys: ErrNotFound,
				ExportDNSSECKey:  ErrNotFound,
				ManageTSIGKeys:   ErrNotFound,
				ExportTSIGKey:    ErrNotFound,
				ReadServerTLS:    ErrForbidden,
				ManageServerTLS:  ErrForbidden,
				ExportTLSKey:     ErrForbidden,
				ReadSystemKeys:   ErrForbidden,
				ManageSystemKeys: ErrForbidden,
				RotateMasterKey:  ErrForbidden,
			},
		},
		{
			name:   "token-zoneadmin-role-cannot-global",
			caller: tokZoneAdminRole,
			zone:   zoneA,
			want: wantMap{
				ReadServerTLS:    ErrForbidden,
				ManageServerTLS:  ErrForbidden,
				ExportTLSKey:     ErrForbidden,
				ReadSystemKeys:   ErrForbidden,
				ManageSystemKeys: ErrForbidden,
				RotateMasterKey:  ErrForbidden,
			},
		},
		{
			name:   "token-viewer-role-cannot-keys",
			caller: tokViewerRole,
			zone:   zoneA,
			want:   forbidAll,
		},
		{
			name:   "tsig-key-cannot-keys",
			caller: tsigKeyCaller,
			zone:   zoneA,
			want:   forbidAll,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, act := range allKeyActions {
				want := tc.want[act]
				got := tc.caller.Check(ctx, Request{Action: act, Zone: tc.zone})
				if !errors.Is(got, want) {
					t.Errorf("action %d on %s: got %v, want %v", act, tc.zone, got, want)
				}
			}
		})
	}

	// Hardened mode (RequireReauthForDownload=true): noReauthSess gets ErrReauthRequired on all
	// exports + RotateMasterKey, while reauthSess succeeds within 5m and expires back after > 5m.
	hardened := DefaultKeyPolicy()
	hardened.RequireReauthForDownload = true
	x.SetKeyPolicy(hardened)
	for _, act := range []Action{ExportDNSSECKey, ExportTSIGKey, ExportTLSKey, RotateMasterKey} {
		wantError(t, noReauthSess.Check(ctx, Request{Action: act, Zone: zoneA}), ErrReauthRequired)
		wantError(t, reauthSess.Check(ctx, Request{Action: act, Zone: zoneA}), nil)
	}

	// After > 5m, reauthSess expires back to ErrReauthRequired on exports + RotateMasterKey under hardened mode,
	// and on RotateMasterKey (only) under default mode.
	x.clock.advance(ReauthWindow + time.Second)
	for _, act := range []Action{ExportDNSSECKey, ExportTSIGKey, ExportTLSKey, RotateMasterKey} {
		wantError(t, reauthSess.Check(ctx, Request{Action: act, Zone: zoneA}), ErrReauthRequired)
	}
	x.SetKeyPolicy(DefaultKeyPolicy())
	for _, act := range []Action{ExportDNSSECKey, ExportTSIGKey, ExportTLSKey} {
		wantError(t, reauthSess.Check(ctx, Request{Action: act, Zone: zoneA}), nil)
	}
	wantError(t, reauthSess.Check(ctx, Request{Action: RotateMasterKey, Zone: zoneA}), ErrReauthRequired)
	for _, act := range []Action{ManageDNSSECKeys, ManageTSIGKeys, ReadServerTLS, ManageServerTLS, ReadSystemKeys, ManageSystemKeys} {
		if err := reauthSess.Check(ctx, Request{Action: act, Zone: zoneA}); err != nil {
			t.Errorf("non-reauth action %d after 5m: got %v, want nil", act, err)
		}
	}

	// White-box defense-in-depth: synthetic grants with ACMEOnly / Rules / Views + ManageKeys/ExportPrivateKeys.
	adminAcct := &account{Account: Account{Name: "admin", Administrator: true, Active: true}}
	for name, sc := range map[string]Scope{
		"synthetic-acme":  {Role: Administrator, AllZones: true, ACMEOnly: true, ManageKeys: true, ExportPrivateKeys: true},
		"synthetic-rules": {Role: Administrator, AllZones: true, Rules: []Rule{{Pattern: "www.a.example", Types: []dns.Type{dns.TypeA}}}, ManageKeys: true, ExportPrivateKeys: true},
		"synthetic-views": {Role: Administrator, AllZones: true, Views: map[dns.Name][]string{zoneA: {DefaultViewKey}}, ManageKeys: true, ExportPrivateKeys: true},
	} {
		t.Run(name, func(t *testing.T) {
			g := &grant{account: adminAcct, scope: sc, store: x.waiting}
			if g.hasManageKeys() || g.hasExportPrivateKeys() {
				t.Fatalf("restricted synthetic grant must have false key capabilities")
			}
			for _, act := range allKeyActions {
				wantError(t, g.check(Request{Action: act, Zone: zoneA}), ErrForbidden)
			}
		})
	}
}

func TestKeyActionsMultiTenancy(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	acmeZone := mustName("acme.example.")
	otherZone := mustName("other.example.")
	x.addZone(zoneA, zoneB, otherZone)
	x.addAccount("admin", true)

	// Create tenant "acme" and a zone inside it.
	op := x.Operator()
	must[Tenant](t)(x.CreateTenant(ctx, op, TenantInput{Slug: "acme", Name: "Acme Corp"}))
	item := func(k store.Key, v store.Value) store.EditItem { return store.EditItem{Key: k, Value: v} }
	record := func(z dns.Name, typ dns.Type, text string) store.EditItem {
		data := must[[]byte](t)(dns.ParseData(typ, text, z))
		set := must[dns.RRset](t)(dns.NewRRset(z, typ, 300, [][]byte{data}))
		return item(store.RRsetKey(z, z, typ), store.Value{RRset: &set})
	}
	must[store.Result](t)(x.store.Commit(ctx, op.Edit(
		item(store.ZoneKey(acmeZone), store.Value{Data: json.RawMessage(`{"tenant_id":"acme"}`)}),
		record(acmeZone, dns.TypeSOA, "ns.example.net. admin.example.net. 1 3600 600 86400 300"),
		record(acmeZone, dns.TypeNS, "ns.example.net."),
	)))

	// Accounts covering all multi-tenancy roles & capabilities.
	for _, name := range []string{
		"za-full", "za-nodnssec", "za-notsig", "ed-default", "ed-rules", "viewer", "tadmin", "nobody",
	} {
		x.addAccount(name, false)
	}
	must[Permission](t)(x.SetZonePermission(ctx, op, "za-full", zoneA, PermissionInput{Role: ZoneAdmin}, store.Version{}))
	noDNSSEC := DefaultZoneCapabilities(ZoneAdmin)
	noDNSSEC.ManageDNSSEC = false
	must[Permission](t)(x.SetZonePermission(ctx, op, "za-nodnssec", zoneA, PermissionInput{Role: ZoneAdmin, Capabilities: &noDNSSEC}, store.Version{}))
	noTSIG := DefaultZoneCapabilities(ZoneAdmin)
	noTSIG.ManageTSIG = false
	must[Permission](t)(x.SetZonePermission(ctx, op, "za-notsig", zoneA, PermissionInput{Role: ZoneAdmin, Capabilities: &noTSIG}, store.Version{}))
	x.permit("ed-default", zoneA, Editor)
	withTSIG := DefaultZoneCapabilities(Editor)
	withTSIG.ManageTSIG = true
	must[Permission](t)(x.SetZonePermission(ctx, op, "ed-rules", zoneA, PermissionInput{
		Role:         Editor,
		Capabilities: &withTSIG,
		RecordRules:  []Rule{{Pattern: "app.a.example", Types: []dns.Type{dns.TypeA}}},
	}, store.Version{}))
	x.permit("viewer", zoneA, Viewer)
	must[TenantMember](t)(x.SetTenantMember(ctx, op, "acme", "tadmin", TenantAdmin, store.Version{}))

	reauthed := func(name string) *Caller {
		t.Helper()
		c := x.caller(x.login(name))
		if _, err := x.Reauthenticate(x.t.Context(), c, secret(testPassword), someone); err != nil {
			t.Fatalf("Reauthenticate(%s): %v", name, err)
		}
		return c
	}

	// 1. No non-Global-Admin account ever passes any Global TLS/System key action (and gets ErrForbidden, NEVER ErrReauthRequired).
	for _, name := range []string{"za-full", "za-nodnssec", "za-notsig", "ed-default", "ed-rules", "viewer", "tadmin", "nobody"} {
		for _, c := range []*Caller{x.caller(x.login(name)), reauthed(name)} {
			for _, act := range globalKeyActions {
				wantError(t, c.Check(ctx, Request{Action: act}), ErrForbidden)
			}
		}
	}

	// 2. zone_admin full on zoneA vs hidden zoneB (anti-oracle: ErrNotFound, never ErrReauthRequired).
	zaSessNoReauth := x.caller(x.login("za-full"))
	zaSessReauth := reauthed("za-full")
	zaTokBoth, _, _ := x.token("za-full", NewToken{
		Name: "za-both", Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{zoneA}, ManageKeys: true, ExportPrivateKeys: true},
	})
	zaTokDef, _, _ := x.token("za-full", NewToken{
		Name: "za-def", Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{zoneA}},
	})
	// Default policy (RequireReauthForDownload=false): zone_admin session exports without reauth.
	wantError(t, zaSessNoReauth.Check(ctx, Request{Action: ManageDNSSECKeys, Zone: zoneA}), nil)
	wantError(t, zaSessNoReauth.Check(ctx, Request{Action: ManageTSIGKeys, Zone: zoneA}), nil)
	wantError(t, zaSessNoReauth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), nil)
	wantError(t, zaSessNoReauth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), nil)
	// Hardened policy (RequireReauthForDownload=true): un-reauthenticated session gets ErrReauthRequired
	// on permitted zoneA, while hidden zoneB still returns ErrNotFound (anti-oracle).
	hardened := DefaultKeyPolicy()
	hardened.RequireReauthForDownload = true
	x.SetKeyPolicy(hardened)
	wantError(t, zaSessNoReauth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), ErrReauthRequired)
	wantError(t, zaSessNoReauth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), ErrReauthRequired)
	for _, act := range zoneKeyActions {
		wantError(t, zaSessNoReauth.Check(ctx, Request{Action: act, Zone: zoneB}), ErrNotFound)
		wantError(t, zaSessReauth.Check(ctx, Request{Action: act, Zone: zoneA}), nil)
		wantError(t, zaSessReauth.Check(ctx, Request{Action: act, Zone: zoneB}), ErrNotFound)
		wantError(t, zaTokBoth.Check(ctx, Request{Action: act, Zone: zoneA}), nil)
		wantError(t, zaTokBoth.Check(ctx, Request{Action: act, Zone: zoneB}), ErrNotFound)
		wantError(t, zaTokDef.Check(ctx, Request{Action: act, Zone: zoneA}), ErrForbidden)
		wantError(t, zaTokDef.Check(ctx, Request{Action: act, Zone: zoneB}), ErrNotFound)
	}

	// 3. zone_admin with manage_dnssec=false is refused DNSSEC keys even with reauth or full opt-in token (and never prompted for reauth).
	noDSessNoReauth := x.caller(x.login("za-nodnssec"))
	noDSessReauth := reauthed("za-nodnssec")
	noDTokBoth, _, _ := x.token("za-nodnssec", NewToken{
		Name: "nod-both", Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{zoneA}, ManageKeys: true, ExportPrivateKeys: true},
	})
	wantError(t, noDSessNoReauth.Check(ctx, Request{Action: ManageDNSSECKeys, Zone: zoneA}), ErrForbidden)
	wantError(t, noDSessNoReauth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), ErrForbidden)
	wantError(t, noDSessNoReauth.Check(ctx, Request{Action: ManageTSIGKeys, Zone: zoneA}), nil)
	wantError(t, noDSessNoReauth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), ErrReauthRequired)
	x.SetKeyPolicy(DefaultKeyPolicy())
	wantError(t, noDSessNoReauth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), ErrForbidden)
	wantError(t, noDSessNoReauth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), nil)
	x.SetKeyPolicy(hardened)
	wantError(t, noDSessReauth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), ErrForbidden)
	wantError(t, noDSessReauth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), nil)
	wantError(t, noDTokBoth.Check(ctx, Request{Action: ManageDNSSECKeys, Zone: zoneA}), ErrForbidden)
	wantError(t, noDTokBoth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), ErrForbidden)
	wantError(t, noDTokBoth.Check(ctx, Request{Action: ManageTSIGKeys, Zone: zoneA}), nil)
	wantError(t, noDTokBoth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), nil)

	// 4. zone_admin with manage_tsig=false is refused TSIG keys even with reauth or full opt-in token (and never prompted for reauth).
	noTSessNoReauth := x.caller(x.login("za-notsig"))
	noTSessReauth := reauthed("za-notsig")
	noTTokBoth, _, _ := x.token("za-notsig", NewToken{
		Name: "not-both", Scope: Scope{Role: ZoneAdmin, Zones: []dns.Name{zoneA}, ManageKeys: true, ExportPrivateKeys: true},
	})
	wantError(t, noTSessNoReauth.Check(ctx, Request{Action: ManageTSIGKeys, Zone: zoneA}), ErrForbidden)
	wantError(t, noTSessNoReauth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), ErrForbidden)
	wantError(t, noTSessNoReauth.Check(ctx, Request{Action: ManageDNSSECKeys, Zone: zoneA}), nil)
	wantError(t, noTSessNoReauth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), ErrReauthRequired)
	wantError(t, noTSessReauth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), ErrForbidden)
	wantError(t, noTSessReauth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), nil)
	wantError(t, noTTokBoth.Check(ctx, Request{Action: ManageTSIGKeys, Zone: zoneA}), ErrForbidden)
	wantError(t, noTTokBoth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), ErrForbidden)
	wantError(t, noTTokBoth.Check(ctx, Request{Action: ManageDNSSECKeys, Zone: zoneA}), nil)
	wantError(t, noTTokBoth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), nil)

	// 5. Editor (default ManageTSIG=true, ManageDNSSEC=false): TSIG allowed, DNSSEC denied.
	edSessNoReauth := x.caller(x.login("ed-default"))
	edSessReauth := reauthed("ed-default")
	edTokBoth, _, _ := x.token("ed-default", NewToken{
		Name: "ed-both", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ManageKeys: true, ExportPrivateKeys: true},
	})
	wantError(t, edSessNoReauth.Check(ctx, Request{Action: ManageTSIGKeys, Zone: zoneA}), nil)
	wantError(t, edSessNoReauth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), ErrReauthRequired)
	wantError(t, edSessNoReauth.Check(ctx, Request{Action: ManageDNSSECKeys, Zone: zoneA}), ErrForbidden)
	wantError(t, edSessNoReauth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), ErrForbidden)
	x.SetKeyPolicy(DefaultKeyPolicy())
	wantError(t, edSessNoReauth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), nil)
	wantError(t, edSessNoReauth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), ErrForbidden)
	x.SetKeyPolicy(hardened)
	wantError(t, edSessReauth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), nil)
	wantError(t, edSessReauth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), ErrForbidden)
	wantError(t, edTokBoth.Check(ctx, Request{Action: ManageTSIGKeys, Zone: zoneA}), nil)
	wantError(t, edTokBoth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), nil)
	wantError(t, edTokBoth.Check(ctx, Request{Action: ManageDNSSECKeys, Zone: zoneA}), ErrForbidden)
	wantError(t, edTokBoth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), ErrForbidden)

	// 6. Editor with account-level record_rules cannot manage or export TSIG keys even with ManageTSIG=true.
	edRuleReauth := reauthed("ed-rules")
	edRuleTok, _, _ := x.token("ed-rules", NewToken{
		Name: "ed-rule-both", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ManageKeys: true, ExportPrivateKeys: true},
	})
	for _, c := range []*Caller{edRuleReauth, edRuleTok} {
		for _, act := range zoneKeyActions {
			wantError(t, c.Check(ctx, Request{Action: act, Zone: zoneA}), ErrForbidden)
		}
	}

	// 7. Viewer cannot manage or export any key, and gets ErrForbidden (never ErrReauthRequired) on visible zone.
	vwSessNoReauth := x.caller(x.login("viewer"))
	vwTokBoth, _, _ := x.token("viewer", NewToken{
		Name: "vw-both", Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}, ManageKeys: true, ExportPrivateKeys: true},
	})
	for _, c := range []*Caller{vwSessNoReauth, vwTokBoth} {
		for _, act := range zoneKeyActions {
			wantError(t, c.Check(ctx, Request{Action: act, Zone: zoneA}), ErrForbidden)
			wantError(t, c.Check(ctx, Request{Action: act, Zone: zoneB}), ErrNotFound)
		}
	}

	// 8. Tenant Admin operates DNSSEC & TSIG keys exclusively inside own tenant's zones, never outside or global.
	taSessNoReauth := x.caller(x.login("tadmin"))
	taSessReauth := reauthed("tadmin")
	taTokBoth, _, _ := x.token("tadmin", NewToken{
		Name: "ta-both", Scope: Scope{Role: ZoneAdmin, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
	})
	taTokDef, _, _ := x.token("tadmin", NewToken{
		Name: "ta-def", Scope: Scope{Role: ZoneAdmin, AllZones: true},
	})
	wantError(t, taSessNoReauth.Check(ctx, Request{Action: ManageDNSSECKeys, Zone: acmeZone}), nil)
	wantError(t, taSessNoReauth.Check(ctx, Request{Action: ManageTSIGKeys, Zone: acmeZone}), nil)
	wantError(t, taSessNoReauth.Check(ctx, Request{Action: ExportDNSSECKey, Zone: acmeZone}), ErrReauthRequired)
	wantError(t, taSessNoReauth.Check(ctx, Request{Action: ExportTSIGKey, Zone: acmeZone}), ErrReauthRequired)
	for _, act := range zoneKeyActions {
		wantError(t, taSessReauth.Check(ctx, Request{Action: act, Zone: acmeZone}), nil)
		wantError(t, taSessReauth.Check(ctx, Request{Action: act, Zone: otherZone}), ErrNotFound)
		wantError(t, taTokBoth.Check(ctx, Request{Action: act, Zone: acmeZone}), nil)
		wantError(t, taTokBoth.Check(ctx, Request{Action: act, Zone: otherZone}), ErrNotFound)
		wantError(t, taTokDef.Check(ctx, Request{Action: act, Zone: acmeZone}), ErrForbidden)
		wantError(t, taTokDef.Check(ctx, Request{Action: act, Zone: otherZone}), ErrNotFound)
	}
	for _, act := range globalKeyActions {
		wantError(t, taTokBoth.Check(ctx, Request{Action: act}), ErrForbidden)
	}

	// 9. Store Commit with Caller.Edit on KindTSIGKey: allowed for opt-in ManageKeys token, denied for default token,
	// and immediately revoked when the account loses ManageTSIG.
	tsigItem := store.EditItem{
		Key:     store.Key{Kind: store.KindTSIGKey, Zone: zoneA, Account: "za-full", ID: "k1"},
		Value:   store.Value{Data: json.RawMessage(`{"name":"k1"}`)},
		Private: store.Private("0123456789abcdef0123456789abcdef"),
	}
	if _, err := x.store.Commit(ctx, zaTokDef.Edit(tsigItem)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("default token Commit KindTSIGKey = %v, want ErrForbidden", err)
	}
	if _, err := x.store.Commit(ctx, zaTokBoth.Edit(tsigItem)); err != nil {
		t.Fatalf("opt-in ManageKeys token Commit KindTSIGKey = %v, want nil", err)
	}
	// Revoke za-full permission on zoneA -> zaTokBoth loses ManageTSIGKeys immediately.
	x.permit("za-full", zoneA, "")
	wantError(t, zaTokBoth.Check(ctx, Request{Action: ManageTSIGKeys, Zone: zoneA}), ErrNotFound)
	wantError(t, zaTokBoth.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), ErrNotFound)
}

func TestTSIGActionsRequireDefaultViewEditor(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA)
	x.addAccount("admin", true)
	x.addAccount("view-only-ed", false)
	x.addAccount("default-vw-ed", false)
	x.addAccount("default-ed", false)
	ctx := t.Context()
	admin := x.caller(x.login("admin"))

	explicitTSIGCap := ZoneCapabilities{ManageTSIG: true, ManageGroupsBinding: true}
	// 1. Account with views_mode=explicit, @default=none, internal=editor (even with explicit ManageTSIG: true).
	must[Permission](t)(x.SetZonePermission(ctx, admin, "view-only-ed", zoneA, PermissionInput{
		Role:         Editor,
		ViewsMode:    ViewsModeExplicit,
		Views:        map[string]Role{DefaultViewKey: None, "internal": Editor},
		Capabilities: &explicitTSIGCap,
	}, store.Version{}))

	// 2. Account with views_mode=explicit, @default=viewer, internal=editor (read-only @default must not escalate via TSIG).
	must[Permission](t)(x.SetZonePermission(ctx, admin, "default-vw-ed", zoneA, PermissionInput{
		Role:         Editor,
		ViewsMode:    ViewsModeExplicit,
		Views:        map[string]Role{DefaultViewKey: Viewer, "internal": Editor},
		Capabilities: &explicitTSIGCap,
	}, store.Version{}))

	// 3. Account with views_mode=explicit, @default=editor, internal=editor (has @default editor -> TSIG allowed).
	must[Permission](t)(x.SetZonePermission(ctx, admin, "default-ed", zoneA, PermissionInput{
		Role:         Editor,
		ViewsMode:    ViewsModeExplicit,
		Views:        map[string]Role{DefaultViewKey: Editor, "internal": Editor},
		Capabilities: &explicitTSIGCap,
	}, store.Version{}))

	for _, acct := range []string{"view-only-ed", "default-vw-ed"} {
		sess := x.caller(x.login(acct))
		must[time.Time](t)(x.Reauthenticate(ctx, sess, secret(testPassword), someone))
		tok, _, _ := x.token(acct, NewToken{
			Name:  acct + "-keys",
			Scope: Scope{Role: Editor, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
		})
		for _, c := range []*Caller{sess, tok} {
			for _, act := range []Action{ReadTSIGKeys, ManageTSIGKeys, ExportTSIGKey} {
				wantError(t, c.Check(ctx, Request{Action: act, Zone: zoneA}), ErrForbidden)
			}
		}
	}

	okSess := x.caller(x.login("default-ed"))
	wantError(t, okSess.Check(ctx, Request{Action: ReadTSIGKeys, Zone: zoneA}), nil)
	wantError(t, okSess.Check(ctx, Request{Action: ManageTSIGKeys, Zone: zoneA}), nil)
	// Default policy: web session exports TSIG key without reauth.
	wantError(t, okSess.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), nil)
	// Hardened policy: web session requires reauth before ExportTSIGKey.
	hardened := DefaultKeyPolicy()
	hardened.RequireReauthForDownload = true
	x.SetKeyPolicy(hardened)
	wantError(t, okSess.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), ErrReauthRequired)
	must[time.Time](t)(x.Reauthenticate(ctx, okSess, secret(testPassword), someone))
	wantError(t, okSess.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), nil)

	okTok, _, _ := x.token("default-ed", NewToken{
		Name:  "def-ed-keys",
		Scope: Scope{Role: Editor, AllZones: true, ManageKeys: true, ExportPrivateKeys: true},
	})
	for _, act := range []Action{ReadTSIGKeys, ManageTSIGKeys, ExportTSIGKey} {
		wantError(t, okTok.Check(ctx, Request{Action: act, Zone: zoneA}), nil)
	}
}

func TestKeyPolicyConfigurable020Modes(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA)
	x.addAccount("admin", true)
	x.addAccount("editor", false)
	x.addAccount("viewer", false)
	x.permit("editor", zoneA, Editor)
	x.permit("viewer", zoneA, Viewer)
	ctx := t.Context()

	adminSess := x.caller(x.login("admin"))
	edSess := x.caller(x.login("editor"))
	vwSess := x.caller(x.login("viewer"))

	adminPlainTok, _, _ := x.token("admin", NewToken{Name: "adm-plain", Scope: Scope{Role: Administrator, AllZones: true}})
	adminKeyTok, _, _ := x.token("admin", NewToken{Name: "adm-keys", Scope: Scope{Role: Administrator, AllZones: true, ManageKeys: true, ExportPrivateKeys: true}})
	edPlainTok, _, _ := x.token("editor", NewToken{Name: "ed-plain", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}}})
	vwPlainTok, _, _ := x.token("viewer", NewToken{Name: "vw-plain", Scope: Scope{Role: Viewer, Zones: []dns.Name{zoneA}}})
	acmeTok, _, _ := x.token("admin", NewToken{Name: "acme", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true}})

	// 1. Unified DefaultKeyPolicy active out of the box (without calling SetKeyPolicy):
	// RequireReauthForDownload=false, RequireSpecialTokenCapability=true.
	// Web sessions download/export 020 private keys WITHOUT reauth when RequireReauthForDownload=false.
	wantError(t, adminSess.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), nil)
	wantError(t, adminSess.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), nil)
	wantError(t, adminSess.Check(ctx, Request{Action: ExportTLSKey}), nil)
	wantError(t, adminSess.CanManageKeys020(ctx), nil)
	wantError(t, adminSess.CanExportPrivateKeys020(ctx), nil)
	wantError(t, edSess.CanManageKeys020(ctx), nil)
	wantError(t, edSess.CanExportPrivateKeys020(ctx), nil)
	wantError(t, vwSess.CanManageKeys020(ctx), ErrForbidden)
	wantError(t, vwSess.CanExportPrivateKeys020(ctx), ErrForbidden)
	// RotateMasterKey still requires reauth on web session (destructive DB re-encryption, not download).
	wantError(t, adminSess.Check(ctx, Request{Action: RotateMasterKey}), ErrReauthRequired)

	// RequireSpecialTokenCapability=true blocks tokens without manage_keys/export_private_keys.
	wantError(t, adminPlainTok.Check(ctx, Request{Action: ManageDNSSECKeys, Zone: zoneA}), ErrForbidden)
	wantError(t, adminPlainTok.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), ErrForbidden)
	wantError(t, adminPlainTok.CanManageKeys020(ctx), ErrForbidden)
	wantError(t, adminPlainTok.CanExportPrivateKeys020(ctx), ErrForbidden)
	wantError(t, adminKeyTok.CanManageKeys020(ctx), nil)
	wantError(t, adminKeyTok.CanExportPrivateKeys020(ctx), nil)

	// 2. Relaxed token mode: RequireSpecialTokenCapability=false allows normal role tokens
	// while STILL blocking acme_only and viewer tokens!
	relaxed := DefaultKeyPolicy()
	relaxed.RequireSpecialTokenCapability = false
	x.SetKeyPolicy(relaxed)

	wantError(t, adminPlainTok.Check(ctx, Request{Action: ManageDNSSECKeys, Zone: zoneA}), nil)
	wantError(t, adminPlainTok.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), nil)
	wantError(t, adminPlainTok.Check(ctx, Request{Action: ExportTLSKey}), nil)
	wantError(t, adminPlainTok.CanManageKeys020(ctx), nil)
	wantError(t, adminPlainTok.CanExportPrivateKeys020(ctx), nil)
	wantError(t, edPlainTok.Check(ctx, Request{Action: ManageTSIGKeys, Zone: zoneA}), nil)
	wantError(t, edPlainTok.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), nil)
	wantError(t, edPlainTok.CanManageKeys020(ctx), nil)
	wantError(t, edPlainTok.CanExportPrivateKeys020(ctx), nil)
	// Viewer and ACMEOnly remain strictly blocked!
	wantError(t, vwPlainTok.CanManageKeys020(ctx), ErrForbidden)
	wantError(t, vwPlainTok.CanExportPrivateKeys020(ctx), ErrForbidden)
	wantError(t, vwPlainTok.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), ErrForbidden)
	wantError(t, acmeTok.CanManageKeys020(ctx), ErrForbidden)
	wantError(t, acmeTok.CanExportPrivateKeys020(ctx), ErrForbidden)
	wantError(t, acmeTok.Check(ctx, Request{Action: ManageTSIGKeys, Zone: zoneA}), ErrForbidden)

	// 3. Hardened mode: RequireReauthForDownload=true + RequireSpecialTokenCapability=true.
	hardened := DefaultKeyPolicy()
	hardened.RequireReauthForDownload = true
	hardened.RequireSpecialTokenCapability = true
	x.SetKeyPolicy(hardened)

	wantError(t, adminSess.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), ErrReauthRequired)
	wantError(t, adminSess.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), ErrReauthRequired)
	wantError(t, adminSess.Check(ctx, Request{Action: ExportTLSKey}), ErrReauthRequired)
	wantError(t, adminSess.CanExportPrivateKeys020(ctx), ErrReauthRequired)
	wantError(t, adminPlainTok.CanManageKeys020(ctx), ErrForbidden)
	wantError(t, adminPlainTok.CanExportPrivateKeys020(ctx), ErrForbidden)

	must[time.Time](t)(x.Reauthenticate(ctx, adminSess, secret(testPassword), someone))
	wantError(t, adminSess.Check(ctx, Request{Action: ExportDNSSECKey, Zone: zoneA}), nil)
	wantError(t, adminSess.Check(ctx, Request{Action: ExportTSIGKey, Zone: zoneA}), nil)
	wantError(t, adminSess.Check(ctx, Request{Action: ExportTLSKey}), nil)
	wantError(t, adminSess.CanExportPrivateKeys020(ctx), nil)
}

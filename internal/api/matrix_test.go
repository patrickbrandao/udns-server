package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/api/contract"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// pending has the operations of the contract that the server does not have yet. All 163 operations of the
// contract are now active.
var pending = map[string]string{}

func ensureZoneCertIssued(x *tester) {
	x.t.Helper()
	if x.ZoneCerts == nil {
		attachTestZoneCertCoordinator(x.t, x)
	}
	z := mustName("example.com")
	if rec, err := x.store.GetZoneCertificate(x.t.Context(), z, store.DefaultZoneCertID); err == nil && rec.Data.CurrentVersion > 0 {
		return
	}
	svc := x.ZoneCerts.Service()
	if _, err := svc.ConfigureZoneCertificate(x.t.Context(), z, cert.ConfigureZoneCertRequest{
		CertID:  store.DefaultZoneCertID,
		Enabled: true,
		Actor:   cert.EditActor{Author: "test", Source: store.SourceCLI},
	}); err != nil {
		x.t.Fatal(err)
	}
	if err := x.ZoneCerts.RenewNow(x.t.Context(), z, store.DefaultZoneCertID); err != nil {
		x.t.Fatal(err)
	}
	// Keep dns01_enabled=false on the shared matrix zone so role-matrix checks verify default
	// admin/manage_certificates gating; per-record self-service is verified in zone_certs_test.go.
	f := false
	if _, err := svc.ConfigureZoneCertificate(x.t.Context(), z, cert.ConfigureZoneCertRequest{
		CertID:       store.DefaultZoneCertID,
		Enabled:      false,
		DNS01Enabled: &f,
		Actor:        cert.EditActor{Author: "test", Source: store.SourceCLI},
	}); err != nil {
		x.t.Fatal(err)
	}
}

func ensureRecordCertIssued(x *tester) {
	x.t.Helper()
	if x.ZoneCerts == nil {
		attachTestZoneCertCoordinator(x.t, x)
	}
	z := mustName("example.com")
	if rec, err := x.store.GetZoneCertificate(x.t.Context(), z, "mail.example.com"); err == nil && rec.Data.CurrentVersion > 0 {
		return
	}
	x.put("example.com", "mail", "A", "192.0.2.10")
	svc := x.ZoneCerts.Service()
	if _, err := svc.CreateRecordCertificate(x.t.Context(), z, cert.CreateRecordCertRequest{
		CertID:     "mail.example.com",
		RecordName: "mail.example.com",
		Mode:       store.ZoneCertModeACME,
		Enabled:    true,
		Actor:      cert.EditActor{Author: "test", Source: store.SourceCLI},
	}); err != nil && !errors.Is(err, cert.ErrZoneCertExists) {
		x.t.Fatal(err)
	}
	if err := x.ZoneCerts.RenewNow(x.t.Context(), z, "mail.example.com"); err != nil {
		x.t.Fatal(err)
	}
	// Ensure default cert stays dns01_enabled=false for matrix role checks.
	if rec, err := x.store.GetZoneCertificate(x.t.Context(), z, store.DefaultZoneCertID); err == nil && (rec.Data.Enabled || rec.Data.DNS01Enabled) {
		f := false
		_, _ = svc.ConfigureZoneCertificate(x.t.Context(), z, cert.ConfigureZoneCertRequest{
			CertID:       store.DefaultZoneCertID,
			Enabled:      false,
			DNS01Enabled: &f,
			Actor:        cert.EditActor{Author: "test", Source: store.SourceCLI},
		})
	}
}

func ensureSharedZoneManagedKey(x *tester) {
	x.t.Helper()
	if x.ZoneCerts == nil {
		attachTestZoneCertCoordinator(x.t, x)
	}
	z := mustName("example.com")
	if _, err := x.store.GetManagedKey(x.t.Context(), z, "shared-key"); err == nil {
		return
	}
	if _, _, err := x.ZoneCerts.Service().CreateManagedKey(x.t.Context(), cert.CreateManagedKeyRequest{
		Zone:      z,
		KeyID:     "shared-key",
		Algorithm: "ecdsa-p256",
		Usage:     "tls",
		Actor:     cert.EditActor{Author: "test", Source: store.SourceCLI},
	}); err != nil {
		x.t.Fatal(err)
	}
}

func ensureSharedGlobalManagedKey(x *tester) {
	x.t.Helper()
	if x.ZoneCerts == nil {
		attachTestZoneCertCoordinator(x.t, x)
	}
	if _, err := x.store.GetManagedKey(x.t.Context(), dns.Name{}, "shared-global"); err == nil {
		return
	}
	if _, _, err := x.ZoneCerts.Service().CreateManagedKey(x.t.Context(), cert.CreateManagedKeyRequest{
		KeyID:     "shared-global",
		Algorithm: "ecdsa-p256",
		Usage:     "tls",
		Actor:     cert.EditActor{Author: "test", Source: store.SourceCLI},
	}); err != nil {
		x.t.Fatal(err)
	}
}

func actorAccountName(who actor) string {
	acct := who.name
	for _, prefix := range []string{"ACME token of ", "export token of ", "keys token of ", "token of ", "reauth "} {
		acct = strings.TrimPrefix(acct, prefix)
	}
	return acct
}

func ensureSignedZone(x *tester, who actor) string {
	const name = "signed.example"
	if _, ok := x.store.ZoneInfo(store.ZoneKey(mustName(name))); !ok {
		x.addZone(name)
		x.act(name, store.EnableDNSSEC)
	}
	if who.name != "" && (who.Role == contract.Viewer || who.Role == contract.Editor) {
		acct := actorAccountName(who)
		pk := store.Key{Kind: store.KindPermission, Zone: mustName(name), Account: acct}
		if _, err := x.store.Store.Item(x.t.Context(), pk); err != nil {
			if _, aerr := x.store.Store.Item(x.t.Context(), store.Key{Kind: store.KindAccount, Account: acct}); aerr == nil {
				x.permit(acct, name, auth.Role(who.Role))
			}
		}
	}
	st := x.dnssec(name)
	if len(st.Keys) == 0 {
		x.t.Fatalf("signed.example has no DNSSEC key")
	}
	return st.Keys[0].ID
}

func ensureSharedTSIGKey(x *tester) string {
	zone := mustName("example.com")
	items := must[[]store.Item](x.t)(x.store.Store.Items(x.t.Context(), store.Query{Kind: store.KindTSIGKey, Zone: &zone}))
	for _, it := range items {
		if decodeTSIGKeyData(it.Value.Data).Name == "shared-tsig" {
			return it.Key.ID
		}
	}
	id, _ := x.addTSIGKey("example.com", "target", "shared-tsig")
	return id
}

func ensureInstalledTLS(x *tester) {
	if !x.tlsManager.Inspect().Present {
		certPEM, keyPEM := cachedTestTLSPair()
		if _, _, err := x.tlsManager.InstallCertificate(cert.InstallCertRequest{
			CertPEM: []byte(certPEM),
			KeyPEM:  []byte(keyPEM),
		}); err != nil {
			x.t.Fatal(err)
		}
	}
}

func ensureSharedGroup(x *tester) store.RecordGroupInfo {
	if g, ok := x.store.RecordGroup("shared-group"); ok {
		return g
	}
	return x.addGroup("shared-group")
}

func ensureSharedTenant(x *tester) auth.Tenant {
	if t, _, err := x.Auth.Tenant(x.t.Context(), x.Auth.Operator(), "shared-tenant"); err == nil {
		return t
	}
	return x.addTenant(auth.TenantInput{Slug: "shared-tenant", Name: "Shared Tenant"})
}

func ensureCatalogZone(x *tester, who actor) {
	cat := mustName("cat.example")
	if _, ok := x.store.ZoneInfo(store.ZoneKey(cat)); !ok {
		catSets := must[[]dns.RRset](x.t)(store.BuildCatalogRRsets(cat, nil, "", "", ""))
		items := []store.EditItem{{Key: store.ZoneKey(cat), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{Kind: store.ZoneKindCatalog})}}}
		for _, cs := range catSets {
			cp := cs
			items = append(items, store.EditItem{Key: store.RRsetKey(cat, cs.Name, cs.Type), Value: store.Value{RRset: &cp}})
		}
		must[store.Result](x.t)(x.store.Store.Commit(x.t.Context(), store.Edit{Author: "test", Source: store.SourceCLI, Items: items}))
	}
	if who.name != "" && (who.Role == contract.Viewer || who.Role == contract.Editor) {
		acct := actorAccountName(who)
		pk := store.Key{Kind: store.KindPermission, Zone: cat, Account: acct}
		if _, err := x.store.Store.Item(x.t.Context(), pk); err != nil {
			if _, aerr := x.store.Store.Item(x.t.Context(), store.Key{Kind: store.KindAccount, Account: acct}); aerr == nil {
				x.permit(acct, "cat.example", auth.Role(who.Role))
			}
		}
	}
}

// samples has, for each operation, a request that works for whoever may do it. It is made again for each actor, with
// what it needs: n is different in each one.
var samples = map[string]func(x *tester, who actor, n int) call{
	"getContract": func(*tester, actor, int) call { return call{path: "/openapi.json"} },
	"signIn": func(x *tester, _ actor, n int) call {
		name := fmt.Sprint("signer", n)
		x.addAccount(name, false)
		return call{path: "/session", body: map[string]any{"username": name, "password": testPassword}, remote: fmt.Sprintf("192.0.3.%d:1", n)}
	},
	"signOut": func(*tester, actor, int) call { return call{path: "/session"} },
	"reauthenticateSession": func(_ *tester, who actor, _ int) call {
		pw := newPassword
		if who.TemporaryPassword {
			pw = testPassword
		}
		return call{path: "/session/reauthenticate", body: map[string]any{"password": pw}}
	},
	"getMe": func(*tester, actor, int) call { return call{path: "/me"} },
	"changeOwnPassword": func(_ *tester, who actor, n int) call {
		current := newPassword
		if who.TemporaryPassword {
			current = testPassword
		}
		return call{path: "/me/password", body: map[string]any{"current_password": current, "new_password": fmt.Sprint("another long password ", n)}}
	},
	"getStatus": func(*tester, actor, int) call { return call{path: "/status"} },
	"listZones": func(*tester, actor, int) call { return call{path: "/zones"} },
	"createZones": func(_ *tester, _ actor, n int) call {
		return call{path: "/zones", body: map[string]any{"names": []string{fmt.Sprintf("new%d.example", n)},
			"nameservers": []string{"ns1.example.net."}, "contact": "hostmaster.example.net."}}
	},
	"getZone": func(*tester, actor, int) call { return call{path: "/zones/example.com"} },
	"deleteZone": func(x *tester, who actor, n int) call {
		if who.Role != contract.Administrator {
			return call{path: "/zones/example.com", ifMatch: x.zone("example.com").Version.String()}
		}
		zone := fmt.Sprintf("old%d.example", n)
		x.addZone(zone)
		return call{path: "/zones/" + zone, ifMatch: x.zone(zone).Version.String()}
	},
	"listViews": func(*tester, actor, int) call { return call{path: "/zones/example.com/views"} },
	"importZone": func(_ *tester, _ actor, n int) call {
		return call{
			path: "/zones/example.com/import",
			body: map[string]any{"format": "bind", "content": fmt.Sprintf("imp%d 300 IN A 192.0.2.1\n", n)},
		}
	},
	"exportZone": func(*tester, actor, int) call { return call{path: "/zones/example.com/export"} },
	"cloneZone": func(x *tester, who actor, n int) call {
		src := "example.com"
		if who.Credential == contract.SessionCredential && who.Role == contract.Administrator && !who.TemporaryPassword {
			src = fmt.Sprintf("clonesrc-%d.example.net", n)
			x.addZone(src)
		}
		return call{
			path: "/zones/" + src + "/clone",
			body: map[string]any{"target": fmt.Sprintf("clone-%d.example.net", n)},
		}
	},
	"tlsaFromPEM": func(*tester, actor, int) call {
		return call{
			path: "/tools/tlsa-from-pem",
			body: map[string]any{"pem": testSelfSignedPEM(), "usage": 3, "selector": 1, "matching": 1},
		}
	},
	"createView": func(_ *tester, _ actor, n int) call {
		return call{
			path: "/zones/example.com/views",
			body: map[string]any{"name": fmt.Sprintf("view-%d", n), "priority": 10, "networks": []string{"192.0.2.0/24"}},
		}
	},
	"getView": func(x *tester, _ actor, n int) call {
		zone := "example.com"
		if _, ok := x.store.ViewInfo(mustName(zone), "shared-view"); !ok {
			x.addView(zone, "shared-view", 10, []string{"192.0.2.0/24"}, nil)
		}
		return call{path: "/zones/example.com/views/shared-view"}
	},
	"putView": func(x *tester, _ actor, n int) call {
		zone := "example.com"
		v, ok := x.store.ViewInfo(mustName(zone), "shared-view")
		ver := v.Version.String()
		if !ok {
			ver = x.addView(zone, "shared-view", 10, []string{"192.0.2.0/24"}, nil).String()
		}
		return call{
			path:    "/zones/example.com/views/shared-view",
			ifMatch: ver,
			body:    map[string]any{"priority": (n % 100) + 1, "networks": []string{"192.0.2.0/24"}},
		}
	},
	"deleteView": func(x *tester, who actor, n int) call {
		name, ver := "shared-view", store.Version{Time: 1}.String()
		if who.Credential != contract.NoCredential && who.Credential != contract.AcmeTokenCredential &&
			!who.TemporaryPassword && who.Role == contract.Administrator {
			name = fmt.Sprintf("del-view-%d", n)
			ver = x.addView("example.com", name, 20, []string{"192.0.2.0/24"}, nil).String()
		} else if v, ok := x.store.ViewInfo(mustName("example.com"), name); ok {
			ver = v.Version.String()
		}
		return call{path: "/zones/example.com/views/" + name, ifMatch: ver}
	},
	"listGenerateRules": func(*tester, actor, int) call {
		return call{path: "/zones/example.com/generate"}
	},
	"createGenerateRule": func(_ *tester, _ actor, n int) call {
		return call{
			path: "/zones/example.com/generate",
			body: map[string]any{
				"directive": fmt.Sprintf("$GENERATE 1-5 host-%d-$ 300 IN A 192.0.2.$", n),
			},
		}
	},
	"previewGenerateRule": func(_ *tester, _ actor, _ int) call {
		return call{
			path: "/zones/example.com/generate/preview",
			body: map[string]any{
				"qname": "host-1",
				"type":  "A",
			},
		}
	},
	"updateGenerateRule": func(x *tester, _ actor, n int) call {
		gv, err := x.store.GetGenerateRule(x.t.Context(), mustName("example.com"), "", "shared-gen-rule")
		if err != nil {
			gv, _, err = x.store.CreateGenerateRule(x.t.Context(), mustName("example.com"), "", store.GenerateRule{
				ID:    "shared-gen-rule",
				Mode:  dns.GenerateModeRange,
				Start: 1,
				Stop:  5,
				Step:  1,
				LHS:   "gen-$",
				TTL:   300,
				Type:  "A",
				RHS:   "192.0.2.$",
			}, store.GenerateWriteMeta{Author: "test", Source: store.SourceCLI})
			if err != nil {
				x.t.Fatal(err)
			}
		}
		return call{
			path:    "/zones/example.com/generate/shared-gen-rule",
			ifMatch: gv.Version.String(),
			body: map[string]any{
				"directive": fmt.Sprintf("$GENERATE 1-5 gen-$ %d IN A 192.0.2.$", 300+(n%60)),
			},
		}
	},
	"deleteGenerateRule": func(x *tester, who actor, n int) call {
		id := "shared-gen-rule"
		if who.Credential != contract.NoCredential && who.Credential != contract.AcmeTokenCredential &&
			!who.TemporaryPassword && who.Role == contract.Administrator {
			id = fmt.Sprintf("del-gen-%d", n)
			if _, _, err := x.store.CreateGenerateRule(x.t.Context(), mustName("example.com"), "", store.GenerateRule{
				ID:    id,
				Mode:  dns.GenerateModeRange,
				Start: 1,
				Stop:  2,
				Step:  1,
				LHS:   fmt.Sprintf("del%d-$", n),
				TTL:   300,
				Type:  "A",
				RHS:   "192.0.2.$",
			}, store.GenerateWriteMeta{Author: "test", Source: store.SourceCLI}); err != nil {
				x.t.Fatal(err)
			}
		}
		return call{path: "/zones/example.com/generate/" + id}
	},
	"listRRsets": func(*tester, actor, int) call { return call{path: "/zones/example.com/rrsets"} },
	// The records are the ones that a token for ACME challenges may use too.
	"getRRset": func(x *tester, _ actor, n int) call {
		x.put("example.com", fmt.Sprint("_acme-challenge.get", n), "TXT", "x")
		return call{path: fmt.Sprintf("/zones/example.com/rrsets/_acme-challenge.get%d/TXT", n)}
	},
	"putRRset": func(_ *tester, _ actor, n int) call {
		return call{path: fmt.Sprintf("/zones/example.com/rrsets/_acme-challenge.put%d/TXT", n), header: http.Header{"If-None-Match": {"*"}},
			body: map[string]any{"records": []string{"x"}}}
	},
	"deleteRRset": func(x *tester, _ actor, n int) call {
		name := fmt.Sprint("_acme-challenge.del", n)
		return call{path: "/zones/example.com/rrsets/" + name + "/TXT", ifMatch: x.put("example.com", name, "TXT", "x").String()}
	},
	"createBatch": func(_ *tester, _ actor, n int) call {
		return call{path: "/zones/example.com/batches", body: map[string]any{"changes": []any{map[string]any{
			"op": "put", "name": fmt.Sprint("_acme-challenge.batch", n), "type": "TXT", "records": []string{"x"}, "version": nil}}}}
	},
	"listHistory": func(*tester, actor, int) call { return call{path: "/zones/example.com/history"} },
	"restoreZone": func(x *tester, _ actor, n int) call {
		version := x.put("example.com", fmt.Sprint("restored", n), "A", "192.0.2.1").String()
		return call{path: "/zones/example.com/restore", ifMatch: version, body: map[string]any{"scope": "batch", "batch": version}}
	},
	"getDnssec": func(*tester, actor, int) call { return call{path: "/zones/example.com/dnssec"} },
	"actOnDnssec": func(x *tester, who actor, n int) call {
		zone := "example.com"
		if who.Role == contract.Administrator && !who.TemporaryPassword {
			zone = fmt.Sprintf("secure%d.example", n)
			x.addZone(zone)
			x.act(zone, store.EnableDNSSEC)
		}
		return call{path: "/zones/" + zone + "/dnssec/set-denial", ifMatch: x.dnssec(zone).DNSSEC.Version.String(), body: map[string]any{"denial": "nsec"}}
	},
	"importDnssecKey": func(x *tester, who actor, n int) call {
		zone := "example.com"
		if who.Role == contract.Administrator && !who.TemporaryPassword && (who.Credential == contract.SessionCredential || who.ManageKeys) {
			zone = fmt.Sprintf("impdnssec%d.example", n)
			x.addZone(zone)
		}
		return call{
			path:    "/zones/" + zone + "/dnssec/keys/import",
			ifMatch: x.dnssec(zone).DNSSEC.Version.String(),
			body:    map[string]any{"private_key": generateTestECDSAPEM(x.t)},
		}
	},
	"exportDnssecKey": func(x *tester, who actor, _ int) call {
		keyID := ensureSignedZone(x, who)
		return call{
			path: "/zones/signed.example/dnssec/keys/" + keyID + "/export",
			body: map[string]any{"format": "pkcs8_encrypted_pem", "passphrase": "matrix-export-passphrase"},
		}
	},
	"setZoneQueryLog": func(x *tester, _ actor, n int) call {
		return call{
			path:    "/zones/example.com/query-log",
			ifMatch: x.zone("example.com").Version.String(),
			body:    map[string]any{"enabled": n%2 == 0, "hours": nil},
		}
	},
	"setZoneEcs": func(x *tester, _ actor, n int) call {
		return call{
			path:    "/zones/example.com/ecs",
			ifMatch: x.zone("example.com").Version.String(),
			body:    map[string]any{"enabled": n%2 == 0},
		}
	},
	"setZoneOptions": func(x *tester, _ actor, n int) call {
		return call{
			path:    "/zones/example.com/options",
			ifMatch: x.zone("example.com").Version.String(),
			body:    map[string]any{"confine_to_zone": n%2 == 0, "report_channel": nil},
		}
	},
	"setZoneTransfer": func(x *tester, _ actor, _ int) call {
		return call{
			path:    "/zones/example.com/transfer",
			ifMatch: x.zone("example.com").Version.String(),
			body: map[string]any{
				"transfer": map[string]any{
					"allow_transfer": []any{map[string]any{"cidrs": []string{"192.0.2.0/24"}, "transports": []string{"tcp"}}},
				},
			},
		}
	},
	"getZoneTransferStatus": func(*tester, actor, int) call { return call{path: "/zones/example.com/transfer-status"} },
	"resyncZone": func(x *tester, who actor, _ int) call {
		sec := mustName("sec.example")
		if _, ok := x.store.ZoneInfo(store.ZoneKey(sec)); !ok {
			zd := store.ZoneData{Kind: store.ZoneKindSecondary, Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{Address: "192.0.2.10", Port: 53, Transport: "tcp"}},
			}}
			must[store.Result](x.t)(x.store.Store.Commit(x.t.Context(), store.Edit{
				Author: "test", Source: store.SourceCLI,
				Items: []store.EditItem{{Key: store.ZoneKey(sec), Value: store.Value{Data: store.EncodeZoneData(zd)}}},
			}))
		}
		if who.name != "" && (who.Role == contract.Viewer || who.Role == contract.Editor) {
			acct := actorAccountName(who)
			pk := store.Key{Kind: store.KindPermission, Zone: sec, Account: acct}
			if _, err := x.store.Store.Item(x.t.Context(), pk); err != nil {
				if _, aerr := x.store.Store.Item(x.t.Context(), store.Key{Kind: store.KindAccount, Account: acct}); aerr == nil {
					x.permit(acct, "sec.example", auth.Role(who.Role))
				}
			}
		}
		return call{path: "/zones/sec.example/resync"}
	},
	"notifyZone": func(*tester, actor, int) call { return call{path: "/zones/example.com/notify"} },
	"listCatalogMembers": func(x *tester, who actor, _ int) call {
		ensureCatalogZone(x, who)
		return call{path: "/zones/cat.example/catalog-members"}
	},
	"addCatalogMember": func(x *tester, who actor, n int) call {
		ensureCatalogZone(x, who)
		return call{
			path:    "/zones/cat.example/catalog-members",
			ifMatch: x.zone("cat.example").Version.String(),
			body:    map[string]any{"zone": fmt.Sprintf("m%d.example", n), "group": "eu"},
		}
	},
	"deleteCatalogMember": func(x *tester, who actor, n int) call {
		ensureCatalogZone(x, who)
		m := fmt.Sprintf("delm%d.example", n)
		ci := x.zone("cat.example")
		must[store.Result](x.t)(x.store.Store.SetCatalogMembers(x.t.Context(), store.CatalogMembersChange{
			Zone:    store.ZoneKey(mustName("cat.example")),
			Base:    ci.Version,
			Members: append(slices.Clone(ci.CatalogMembers), store.CatalogMember{Zone: m}),
			Author:  "test",
			Source:  store.SourceCLI,
		}))
		return call{
			path:    "/zones/cat.example/catalog-members/" + m,
			ifMatch: x.zone("cat.example").Version.String(),
		}
	},
	"listTsigKeys": func(*tester, actor, int) call { return call{path: "/zones/example.com/tsig-keys"} },
	"createTsigKey": func(_ *tester, _ actor, n int) call {
		return call{path: "/zones/example.com/tsig-keys", body: map[string]any{
			"name": fmt.Sprintf("key-%d", n), "algorithm": tsigAlgoSHA256, "acme_only": false, "acme_name": nil, "expires_at": nil,
		}}
	},
	"updateTsigKey": func(x *tester, who actor, n int) call {
		id, version := "0123456789abcdef", store.Version{Time: 1}.String()
		if (who.Credential == contract.SessionCredential || who.ManageKeys) && !who.TemporaryPassword && auth.Role(who.Role).AtLeast(auth.Editor) {
			id, version = x.addTSIGKey("example.com", "target", fmt.Sprintf("upd-%d", n))
		}
		return call{
			path:    "/zones/example.com/tsig-keys/" + id,
			ifMatch: version,
			body:    map[string]any{"acme_only": false, "acme_name": nil, "expires_at": nil},
		}
	},
	"deleteTsigKey": func(x *tester, who actor, n int) call {
		id, version := "0123456789abcdef", store.Version{Time: 1}.String()
		if (who.Credential == contract.SessionCredential || who.ManageKeys) && !who.TemporaryPassword && auth.Role(who.Role).AtLeast(auth.Editor) {
			id, version = x.addTSIGKey("example.com", "target", fmt.Sprintf("del-%d", n))
		}
		return call{path: "/zones/example.com/tsig-keys/" + id, ifMatch: version}
	},
	"rotateTsigKey": func(x *tester, who actor, n int) call {
		id, version := "0123456789abcdef", store.Version{Time: 1}.String()
		if (who.Credential == contract.SessionCredential || who.ManageKeys) && !who.TemporaryPassword && auth.Role(who.Role).AtLeast(auth.Editor) {
			id, version = x.addTSIGKey("example.com", "target", fmt.Sprintf("rot-%d", n))
		}
		return call{
			path:    "/zones/example.com/tsig-keys/" + id + "/rotate",
			ifMatch: version,
			body:    map[string]any{"secret": nil},
		}
	},
	"exportTsigKey": func(x *tester, _ actor, _ int) call {
		id := ensureSharedTSIGKey(x)
		return call{
			path: "/zones/example.com/tsig-keys/" + id + "/export",
			body: map[string]any{"format": "base64"},
		}
	},
	"listTokens": func(*tester, actor, int) call { return call{path: "/tokens"} },
	"createToken": func(_ *tester, who actor, n int) call {
		return call{path: "/tokens", body: map[string]any{"name": fmt.Sprint("made ", n), "role": "viewer", "zones": []string{who.zone()},
			"acme_only": false, "acme_name": nil, "expires_at": nil}}
	},
	"deleteToken": func(x *tester, who actor, n int) call {
		id, version := "0123456789abcdef", store.Version{Time: 1}
		if who.session != "" && !who.TemporaryPassword {
			made, _ := x.addToken(who.session, auth.NewToken{Name: fmt.Sprint("old ", n), Scope: auth.Scope{Role: auth.Viewer, Zones: []dns.Name{mustName(who.zone())}}})
			id, version = made.ID, made.Version
		}
		return call{path: "/tokens/" + id, ifMatch: version.String()}
	},
	"listUsers": func(*tester, actor, int) call { return call{path: "/users"} },
	"createUser": func(_ *tester, _ actor, n int) call {
		return call{path: "/users", body: map[string]any{"username": fmt.Sprint("Made", n), "email": "made@example.com", "administrator": false, "password": testPassword}}
	},
	"getUser": func(*tester, actor, int) call { return call{path: "/users/target"} },
	"updateUser": func(x *tester, _ actor, n int) call {
		return call{path: "/users/target", ifMatch: x.version("target"), body: map[string]any{"email": fmt.Sprintf("t%d@example.com", n)}}
	},
	"deleteUser": func(x *tester, _ actor, n int) call {
		name := fmt.Sprint("deleted", n)
		return call{path: "/users/" + name, ifMatch: x.addAccount(name, false).Version.String()}
	},
	"listPermissions": func(*tester, actor, int) call { return call{path: "/users/target/permissions"} },
	"putPermission": func(x *tester, _ actor, n int) call {
		zone := fmt.Sprintf("put%d.example", n)
		x.addZone(zone)
		return call{path: "/users/target/permissions/" + zone, header: http.Header{"If-None-Match": {"*"}}, body: map[string]any{"role": "viewer"}}
	},
	"deletePermission": func(x *tester, _ actor, n int) call {
		zone := fmt.Sprintf("del%d.example", n)
		x.addZone(zone)
		return call{path: "/users/target/permissions/" + zone, ifMatch: x.permit("target", zone, auth.Viewer).Version.String()}
	},
	"listServers": func(*tester, actor, int) call { return call{path: "/servers"} },
	"removeServer": func(x *tester, who actor, n int) call {
		id, version := "0123456789abcdef", store.Version{Time: 1}.String()
		if who.Role == contract.Administrator && !who.TemporaryPassword && who.Credential != contract.AcmeTokenCredential {
			id = fmt.Sprintf("peer%012d", n)
			version = x.addServer(id, fmt.Sprintf("ns-%d", n), []string{"192.0.2.2:2054"}, "0.0.4")
		}
		return call{path: "/servers/" + id, ifMatch: version}
	},
	"getQueryLog": func(*tester, actor, int) call { return call{path: "/query-log"} },
	"setQueryLog": func(x *tester, _ actor, _ int) call {
		st := must[store.SwitchState](x.t)(x.store.Store.GetSwitch(x.t.Context(), store.SwitchQueryLog))
		return call{
			path:    "/query-log",
			ifMatch: strconv.FormatUint(st.Version, 10),
			body:    map[string]any{"enabled": true, "hours": 6},
		}
	},
	"listQueries":   func(*tester, actor, int) call { return call{path: "/query-log/entries"} },
	"exportQueries": func(*tester, actor, int) call { return call{path: "/query-log/export"} },
	"getDebug":      func(*tester, actor, int) call { return call{path: "/debug"} },
	"setDebug": func(x *tester, _ actor, _ int) call {
		st := must[store.SwitchState](x.t)(x.store.Store.GetSwitch(x.t.Context(), store.SwitchDebug))
		return call{
			path:    "/debug",
			ifMatch: strconv.FormatUint(st.Version, 10),
			body:    map[string]any{"enabled": true, "hours": 6},
		}
	},
	"listAudit":    func(*tester, actor, int) call { return call{path: "/audit"} },
	"listAccesses": func(*tester, actor, int) call { return call{path: "/access-log"} },
	"listRecordGroups": func(*tester, actor, int) call {
		return call{path: "/record-groups"}
	},
	"createRecordGroup": func(_ *tester, _ actor, n int) call {
		return call{
			path: "/record-groups",
			body: map[string]any{"name": fmt.Sprintf("grp-%d", n), "description": "matrix group"},
		}
	},
	"getRecordGroup": func(x *tester, _ actor, _ int) call {
		ensureSharedGroup(x)
		return call{path: "/record-groups/shared-group"}
	},
	"updateRecordGroup": func(x *tester, _ actor, n int) call {
		g := ensureSharedGroup(x)
		return call{
			path:    "/record-groups/shared-group",
			ifMatch: g.Version.String(),
			body:    map[string]any{"description": fmt.Sprintf("updated %d", n)},
		}
	},
	"deleteRecordGroup": func(x *tester, who actor, n int) call {
		if who.Role != contract.Administrator || who.TemporaryPassword || who.Credential == contract.NoCredential || who.Credential == contract.AcmeTokenCredential {
			g := ensureSharedGroup(x)
			return call{path: "/record-groups/shared-group", ifMatch: g.Version.String()}
		}
		name := fmt.Sprintf("del-grp-%d", n)
		g := x.addGroup(name)
		return call{path: "/record-groups/" + name, ifMatch: g.Version.String()}
	},
	"listGroupRRsets": func(x *tester, _ actor, _ int) call {
		ensureSharedGroup(x)
		return call{path: "/record-groups/shared-group/rrsets"}
	},
	"putGroupRRset": func(x *tester, _ actor, n int) call {
		ensureSharedGroup(x)
		return call{
			path:   fmt.Sprintf("/record-groups/shared-group/rrsets/rec%d/TXT", n),
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"records": []string{"x"}},
		}
	},
	"deleteGroupRRset": func(x *tester, _ actor, n int) call {
		ensureSharedGroup(x)
		owner := fmt.Sprintf("delrec%d", n)
		ver := x.putGroupRRset("shared-group", owner, "TXT", "x")
		return call{
			path:    "/record-groups/shared-group/rrsets/" + owner + "/TXT",
			ifMatch: ver.String(),
		}
	},
	"createGroupBatch": func(x *tester, _ actor, n int) call {
		ensureSharedGroup(x)
		return call{
			path: "/record-groups/shared-group/batches",
			body: map[string]any{"changes": []any{map[string]any{
				"op": "put", "name": fmt.Sprintf("batch%d", n), "type": "TXT", "records": []string{"x"}, "version": nil,
			}}},
		}
	},
	"listGroupZones": func(x *tester, _ actor, _ int) call {
		ensureSharedGroup(x)
		return call{path: "/record-groups/shared-group/zones"}
	},
	"attachRecordGroup": func(x *tester, _ actor, _ int) call {
		ensureSharedGroup(x)
		if z := x.zone("example.com"); slices.Contains(z.RecordGroups, "shared-group") {
			must[store.Result](x.t)(x.store.Store.DetachRecordGroup(x.t.Context(), store.DetachGroupRequest{
				Author:  "test",
				Source:  store.SourceCLI,
				Group:   "shared-group",
				Targets: []store.GroupTarget{{Zone: mustName("example.com")}},
			}))
		}
		return call{
			path: "/record-groups/shared-group/attach",
			body: map[string]any{"targets": []any{map[string]any{"zone": "example.com"}}},
		}
	},
	"detachRecordGroup": func(x *tester, _ actor, _ int) call {
		ensureSharedGroup(x)
		if z := x.zone("example.com"); !slices.Contains(z.RecordGroups, "shared-group") {
			x.attachGroup("shared-group", "example.com", "")
		}
		return call{
			path: "/record-groups/shared-group/detach",
			body: map[string]any{"targets": []any{map[string]any{"zone": "example.com"}}},
		}
	},
	"listGroupHistory": func(x *tester, _ actor, _ int) call {
		ensureSharedGroup(x)
		return call{path: "/record-groups/shared-group/history"}
	},
	"restoreRecordGroup": func(x *tester, _ actor, n int) call {
		ensureSharedGroup(x)
		ver := x.putGroupRRset("shared-group", fmt.Sprintf("rst%d", n), "A", "192.0.2.1")
		return call{
			path:    "/record-groups/shared-group/restore",
			ifMatch: ver.String(),
			body:    map[string]any{"scope": "batch", "batch": ver.String()},
		}
	},
	"getPermission": func(x *tester, _ actor, _ int) call {
		if _, err := x.Auth.Permission(x.t.Context(), x.Auth.Operator(), "target", mustName("example.com")); err != nil {
			x.permit("target", "example.com", auth.Viewer)
		}
		return call{path: "/users/target/permissions/example.com"}
	},
	"listGroupPermissions": func(*tester, actor, int) call {
		return call{path: "/users/target/group-permissions"}
	},
	"getGroupPermission": func(x *tester, _ actor, _ int) call {
		ensureSharedGroup(x)
		if _, err := x.Auth.GroupPermission(x.t.Context(), x.Auth.Operator(), "target", "shared-group"); err != nil {
			x.permitGroup("target", "shared-group", auth.GroupViewer)
		}
		return call{path: "/users/target/group-permissions/shared-group"}
	},
	"setGroupPermission": func(x *tester, _ actor, n int) call {
		grp := fmt.Sprintf("gperm-%d", n)
		x.addGroup(grp)
		return call{
			path:   "/users/target/group-permissions/" + grp,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "editor"},
		}
	},
	"deleteGroupPermission": func(x *tester, who actor, n int) call {
		ensureSharedGroup(x)
		grp := "shared-group"
		ver := store.Version{Time: 1}.String()
		if who.Credential == contract.SessionCredential && who.Role == contract.Administrator && !who.TemporaryPassword {
			grp = fmt.Sprintf("gdel-%d", n)
			x.addGroup(grp)
			ver = x.permitGroup("target", grp, auth.GroupViewer).Version.String()
		}
		return call{path: "/users/target/group-permissions/" + grp, ifMatch: ver}
	},
	"listTenants": func(x *tester, _ actor, _ int) call {
		ensureSharedTenant(x)
		return call{path: "/tenants"}
	},
	"createTenant": func(_ *tester, _ actor, n int) call {
		return call{
			path: "/tenants",
			body: map[string]any{"slug": fmt.Sprintf("ten-%d", n), "name": fmt.Sprintf("Tenant %d", n)},
		}
	},
	"getTenant": func(x *tester, _ actor, _ int) call {
		ensureSharedTenant(x)
		return call{path: "/tenants/shared-tenant"}
	},
	"updateTenant": func(x *tester, _ actor, n int) call {
		t := ensureSharedTenant(x)
		return call{
			path:    "/tenants/shared-tenant",
			ifMatch: t.Version.String(),
			body:    map[string]any{"name": fmt.Sprintf("Shared Tenant %d", n)},
		}
	},
	"deleteTenant": func(x *tester, who actor, n int) call {
		slug, ver := "shared-tenant", ensureSharedTenant(x).Version.String()
		if who.Credential == contract.SessionCredential && who.Role == contract.Administrator && !who.TemporaryPassword {
			slug = fmt.Sprintf("tdel-%d", n)
			ver = x.addTenant(auth.TenantInput{Slug: slug, Name: "Del Tenant"}).Version.String()
		}
		return call{path: "/tenants/" + slug, ifMatch: ver}
	},
	"listTenantMembers": func(x *tester, _ actor, _ int) call {
		ensureSharedTenant(x)
		return call{path: "/tenants/shared-tenant/members"}
	},
	"getTenantMember": func(x *tester, _ actor, _ int) call {
		ensureSharedTenant(x)
		if _, err := x.Auth.TenantMember(x.t.Context(), x.Auth.Operator(), "shared-tenant", "target"); err != nil {
			x.addTenantMember("shared-tenant", "target", auth.TenantViewer)
		}
		return call{path: "/tenants/shared-tenant/members/target"}
	},
	"setTenantMember": func(x *tester, _ actor, n int) call {
		ensureSharedTenant(x)
		u := fmt.Sprintf("tm-%d", n)
		x.addAccount(u, false)
		return call{
			path:   "/tenants/shared-tenant/members/" + u,
			header: http.Header{"If-None-Match": {"*"}},
			body:   map[string]any{"role": "tenant_viewer"},
		}
	},
	"deleteTenantMember": func(x *tester, who actor, n int) call {
		ensureSharedTenant(x)
		u, ver := "target", store.Version{Time: 1}.String()
		if who.Credential == contract.SessionCredential && who.Role == contract.Administrator && !who.TemporaryPassword {
			u = fmt.Sprintf("tmdel-%d", n)
			x.addAccount(u, false)
			ver = x.addTenantMember("shared-tenant", u, auth.TenantViewer).Version.String()
		}
		return call{path: "/tenants/shared-tenant/members/" + u, ifMatch: ver}
	},
	"getKeysSummary":    func(*tester, actor, int) call { return call{path: "/keys"} },
	"listAllDnssecKeys": func(*tester, actor, int) call { return call{path: "/keys/dnssec"} },
	"listAllTsigKeys":   func(*tester, actor, int) call { return call{path: "/keys/tsig"} },
	"getTlsStatus":      func(*tester, actor, int) call { return call{path: "/keys/tls"} },
	"installTlsCertificate": func(*tester, actor, int) call {
		certPEM, keyPEM := cachedTestTLSPair()
		return call{
			path: "/keys/tls/certificate",
			body: map[string]any{"cert_pem": certPEM, "key_pem": keyPEM},
		}
	},
	"generateTlsCsr": func(_ *tester, _ actor, n int) call {
		return call{
			path: "/keys/tls/csr",
			body: map[string]any{"common_name": fmt.Sprintf("ns%d.example.net", n), "sans": []string{"ns1.example.net"}, "key_algorithm": "ecdsa-p256"},
		}
	},
	"cancelTlsCsr": func(*tester, actor, int) call { return call{path: "/keys/tls/csr"} },
	"exportTlsKey": func(x *tester, _ actor, _ int) call {
		ensureInstalledTLS(x)
		return call{
			path: "/keys/tls/export",
			body: map[string]any{"target": "tls", "format": "pkcs8_encrypted_pem", "passphrase": "matrix-export-passphrase"},
		}
	},
	"renewAcmeCertificate": func(*tester, actor, int) call { return call{path: "/keys/tls/acme/renew"} },
	"rollAcmeAccountKey":   func(*tester, actor, int) call { return call{path: "/keys/tls/acme/roll-account-key"} },
	"getSystemKeysStatus":  func(*tester, actor, int) call { return call{path: "/keys/system"} },
	"generateSystemSecret": func(*tester, actor, int) call { return call{path: "/keys/system/generate-secret"} },
	"rotateMasterKey": func(*tester, actor, int) call {
		return call{
			path: "/keys/system/rotate-master-key",
			body: map[string]any{"confirm": true, "force": true},
		}
	},
	"getDomainTree": func(*tester, actor, int) call {
		return call{path: "/tree"}
	},
	"getZoneTree": func(*tester, actor, int) call {
		return call{path: "/tree/zone/example.com"}
	},
	"getGroupTree": func(x *tester, _ actor, _ int) call {
		ensureSharedGroup(x)
		return call{path: "/tree/group/shared-group"}
	},
	"searchRecords": func(*tester, actor, int) call {
		return call{path: "/search/records?q=example"}
	},

	// F23 Zone certificates (primary shortcut + full collection).
	"getZoneCertificate": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		return call{path: "/zones/example.com/certificate"}
	},
	"deleteZoneCertificate": func(x *tester, who actor, n int) call {
		ensureZoneCertIssued(x)
		if who.Credential != contract.NoCredential && who.Credential != contract.AcmeTokenCredential &&
			!who.TemporaryPassword && who.Role == contract.Administrator {
			zn := fmt.Sprintf("delcert-%d.example", n)
			x.addZone(zn)
			if _, err := x.ZoneCerts.Service().ConfigureZoneCertificate(x.t.Context(), mustName(zn), cert.ConfigureZoneCertRequest{
				CertID:  store.DefaultZoneCertID,
				Enabled: false,
				Actor:   cert.EditActor{Author: "test", Source: store.SourceCLI},
			}); err != nil {
				x.t.Fatal(err)
			}
			return call{path: "/zones/" + zn + "/certificate"}
		}
		return call{path: "/zones/example.com/certificate"}
	},
	"getZoneCertificateBundle": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		return call{path: "/zones/example.com/certificate/bundle"}
	},
	"getZoneCertificateFile": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		return call{path: "/zones/example.com/certificate/files/cert.pem"}
	},
	"configureZoneCertificate": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		return call{
			path: "/zones/example.com/certificate/config",
			body: map[string]any{"enabled": true, "dns01_enabled": false, "include_apex": true, "include_wildcard": true},
		}
	},
	"renewZoneCertificate": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		return call{path: "/zones/example.com/certificate/renew"}
	},
	"revokeZoneCertificate": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		return call{path: "/zones/example.com/certificate/revoke", body: map[string]any{"reason": "superseded", "reissue": false}}
	},
	"uploadZoneCertificate": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		certPEM, keyPEM := makeSelfSignedCertPair(x.t, []string{"example.com", "*.example.com"})
		return call{
			path: "/zones/example.com/certificate/upload",
			body: map[string]any{"cert_pem": certPEM, "private_key_pem": keyPEM},
		}
	},
	"listZoneCertificateHistory": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		return call{path: "/zones/example.com/certificate/history"}
	},
	"getZoneCertificateVersion": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		return call{path: "/zones/example.com/certificate/history/1"}
	},
	"listZoneCertificates": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		return call{path: "/zones/example.com/certificates"}
	},
	"createRecordCertificate": func(x *tester, _ actor, n int) call {
		if x.ZoneCerts == nil {
			attachTestZoneCertCoordinator(x.t, x)
		}
		return call{
			path: "/zones/example.com/certificates",
			body: map[string]any{"record_name": fmt.Sprintf("rec%d.example.com", n), "mode": "manual", "enabled": false},
		}
	},
	"getZoneCertificateById": func(x *tester, _ actor, _ int) call {
		ensureRecordCertIssued(x)
		return call{path: "/zones/example.com/certificates/mail.example.com"}
	},
	"updateZoneCertificateById": func(x *tester, _ actor, _ int) call {
		ensureRecordCertIssued(x)
		return call{
			path: "/zones/example.com/certificates/mail.example.com",
			body: map[string]any{"enabled": true},
		}
	},
	"deleteZoneCertificateById": func(x *tester, who actor, n int) call {
		ensureRecordCertIssued(x)
		cid := "mail.example.com"
		if who.Credential != contract.NoCredential && who.Credential != contract.AcmeTokenCredential &&
			!who.TemporaryPassword && who.Role == contract.Administrator {
			cid = fmt.Sprintf("delrec-%d.example.com", n)
			if _, err := x.ZoneCerts.Service().CreateRecordCertificate(x.t.Context(), mustName("example.com"), cert.CreateRecordCertRequest{
				CertID:     cid,
				RecordName: cid,
				Mode:       store.ZoneCertModeManual,
				Enabled:    false,
				Actor:      cert.EditActor{Author: "test", Source: store.SourceCLI},
			}); err != nil {
				x.t.Fatal(err)
			}
		}
		return call{path: "/zones/example.com/certificates/" + cid}
	},
	"getZoneCertificateBundleById": func(x *tester, _ actor, _ int) call {
		ensureRecordCertIssued(x)
		return call{path: "/zones/example.com/certificates/mail.example.com/bundle"}
	},
	"getZoneCertificateFileById": func(x *tester, _ actor, _ int) call {
		ensureRecordCertIssued(x)
		return call{path: "/zones/example.com/certificates/mail.example.com/files/cert.pem"}
	},
	"renewZoneCertificateById": func(x *tester, _ actor, _ int) call {
		ensureRecordCertIssued(x)
		return call{path: "/zones/example.com/certificates/mail.example.com/renew"}
	},
	"revokeZoneCertificateById": func(x *tester, _ actor, _ int) call {
		ensureRecordCertIssued(x)
		return call{path: "/zones/example.com/certificates/mail.example.com/revoke", body: map[string]any{"reason": "superseded", "reissue": false}}
	},
	"uploadZoneCertificateById": func(x *tester, _ actor, _ int) call {
		ensureRecordCertIssued(x)
		certPEM, keyPEM := makeSelfSignedCertPair(x.t, []string{"mail.example.com"})
		return call{
			path: "/zones/example.com/certificates/mail.example.com/upload",
			body: map[string]any{"cert_pem": certPEM, "private_key_pem": keyPEM},
		}
	},
	"listZoneCertificateHistoryById": func(x *tester, _ actor, _ int) call {
		ensureRecordCertIssued(x)
		return call{path: "/zones/example.com/certificates/mail.example.com/history"}
	},
	"getZoneCertificateVersionById": func(x *tester, _ actor, _ int) call {
		ensureRecordCertIssued(x)
		return call{path: "/zones/example.com/certificates/mail.example.com/history/1"}
	},

	// F23 Zone managed keys.
	"listZoneManagedKeys": func(x *tester, _ actor, _ int) call {
		ensureSharedZoneManagedKey(x)
		return call{path: "/zones/example.com/keys"}
	},
	"createZoneManagedKey": func(x *tester, _ actor, n int) call {
		if x.ZoneCerts == nil {
			attachTestZoneCertCoordinator(x.t, x)
		}
		return call{
			path: "/zones/example.com/keys",
			body: map[string]any{"key_id": fmt.Sprintf("zk-%d", n), "algorithm": "ecdsa-p256"},
		}
	},
	"getZoneManagedKey": func(x *tester, _ actor, _ int) call {
		ensureSharedZoneManagedKey(x)
		return call{path: "/zones/example.com/keys/shared-key"}
	},
	"updateZoneManagedKey": func(x *tester, _ actor, _ int) call {
		ensureSharedZoneManagedKey(x)
		return call{path: "/zones/example.com/keys/shared-key", body: map[string]any{"rotate_on_renew": false}}
	},
	"deleteZoneManagedKey": func(x *tester, who actor, n int) call {
		ensureSharedZoneManagedKey(x)
		kid := "shared-key"
		if who.Credential != contract.NoCredential && who.Credential != contract.AcmeTokenCredential &&
			!who.TemporaryPassword && who.Role == contract.Administrator {
			kid = fmt.Sprintf("delzk-%d", n)
			if _, _, err := x.ZoneCerts.Service().CreateManagedKey(x.t.Context(), cert.CreateManagedKeyRequest{
				Zone:      mustName("example.com"),
				KeyID:     kid,
				Algorithm: "ecdsa-p256",
				Actor:     cert.EditActor{Author: "test", Source: store.SourceCLI},
			}); err != nil {
				x.t.Fatal(err)
			}
		}
		return call{path: "/zones/example.com/keys/" + kid}
	},
	"rotateZoneManagedKey": func(x *tester, _ actor, _ int) call {
		ensureSharedZoneManagedKey(x)
		return call{path: "/zones/example.com/keys/shared-key/rotate", body: map[string]any{"reason": "matrix"}}
	},
	"listZoneManagedKeyVersions": func(x *tester, _ actor, _ int) call {
		ensureSharedZoneManagedKey(x)
		return call{path: "/zones/example.com/keys/shared-key/versions"}
	},
	"getZoneManagedKeyPrivate": func(x *tester, _ actor, _ int) call {
		ensureSharedZoneManagedKey(x)
		return call{path: "/zones/example.com/keys/shared-key/versions/latest/private"}
	},
	"exportZoneManagedKey": func(x *tester, _ actor, _ int) call {
		ensureSharedZoneManagedKey(x)
		return call{path: "/zones/example.com/keys/shared-key/versions/latest/export", body: map[string]any{"format": "pkcs8_pem"}}
	},
	"generateZoneManagedKeyCsr": func(x *tester, _ actor, _ int) call {
		ensureSharedZoneManagedKey(x)
		return call{path: "/zones/example.com/keys/shared-key/csr", body: map[string]any{"common_name": "example.com"}}
	},

	// F23 Global inventory, ACME profiles, and global managed keys.
	"listAllZoneCertificates": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		return call{path: "/keys/zone-certificates"}
	},
	"listZoneCertProfiles": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		return call{path: "/keys/zone-certificates/profiles"}
	},
	"rollZoneAcmeAccountKey": func(x *tester, _ actor, _ int) call {
		ensureZoneCertIssued(x)
		return call{path: "/keys/zone-certificates/accounts/letsencrypt/roll-key", body: map[string]any{"algorithm": "ecdsa-p384"}}
	},
	"listAllManagedKeys": func(x *tester, _ actor, _ int) call {
		ensureSharedZoneManagedKey(x)
		return call{path: "/keys/managed"}
	},
	"createGlobalManagedKey": func(x *tester, _ actor, n int) call {
		if x.ZoneCerts == nil {
			attachTestZoneCertCoordinator(x.t, x)
		}
		return call{
			path: "/keys/managed",
			body: map[string]any{"key_id": fmt.Sprintf("gk-%d", n), "algorithm": "ecdsa-p256"},
		}
	},
	"getGlobalManagedKey": func(x *tester, _ actor, _ int) call {
		ensureSharedGlobalManagedKey(x)
		return call{path: "/keys/managed/shared-global"}
	},
	"updateGlobalManagedKey": func(x *tester, _ actor, _ int) call {
		ensureSharedGlobalManagedKey(x)
		return call{path: "/keys/managed/shared-global", body: map[string]any{"rotate_on_renew": false}}
	},
	"deleteGlobalManagedKey": func(x *tester, who actor, n int) call {
		ensureSharedGlobalManagedKey(x)
		kid := "shared-global"
		if who.Credential != contract.NoCredential && who.Credential != contract.AcmeTokenCredential &&
			!who.TemporaryPassword && who.Role == contract.Administrator {
			kid = fmt.Sprintf("delgk-%d", n)
			if _, _, err := x.ZoneCerts.Service().CreateManagedKey(x.t.Context(), cert.CreateManagedKeyRequest{
				KeyID:     kid,
				Algorithm: "ecdsa-p256",
				Actor:     cert.EditActor{Author: "test", Source: store.SourceCLI},
			}); err != nil {
				x.t.Fatal(err)
			}
		}
		return call{path: "/keys/managed/" + kid}
	},
	"rotateGlobalManagedKey": func(x *tester, _ actor, _ int) call {
		ensureSharedGlobalManagedKey(x)
		return call{path: "/keys/managed/shared-global/rotate", body: map[string]any{"reason": "matrix"}}
	},
	"listGlobalManagedKeyVersions": func(x *tester, _ actor, _ int) call {
		ensureSharedGlobalManagedKey(x)
		return call{path: "/keys/managed/shared-global/versions"}
	},
	"getGlobalManagedKeyPrivate": func(x *tester, _ actor, _ int) call {
		ensureSharedGlobalManagedKey(x)
		return call{path: "/keys/managed/shared-global/versions/latest/private"}
	},
	"exportGlobalManagedKey": func(x *tester, _ actor, _ int) call {
		ensureSharedGlobalManagedKey(x)
		return call{path: "/keys/managed/shared-global/versions/latest/export", body: map[string]any{"format": "pkcs8_pem"}}
	},
	"generateGlobalManagedKeyCsr": func(x *tester, _ actor, _ int) call {
		ensureSharedGlobalManagedKey(x)
		return call{path: "/keys/managed/shared-global/csr", body: map[string]any{"common_name": "example.com"}}
	},
}

// actor is somebody who makes requests.
type actor struct {
	contract.Actor

	name, session, token string
}

// zone returns a zone that the actor sees. The one without a role does not see example.com, of which are the requests
// of the matrix.
func (a *actor) zone() string {
	if a.Role == "" {
		return "other.example"
	}
	return "example.com"
}

// actors creates one of each kind: every role, with a session and with a token.
func actors(x *tester) []actor {
	x.t.Helper()
	x.addZone("example.com", "other.example")
	x.addAccount("target", false)
	ensureSharedGroup(x)
	ensureSharedTenant(x)
	out := []actor{{name: "nobody"}}
	for _, role := range []auth.Role{auth.Administrator, auth.Editor, auth.Viewer, ""} {
		name := "has-no-role"
		if role != "" {
			name = string(role)
		}
		session := x.signedIn(name, role == auth.Administrator, false)
		out = append(out, actor{contract.Actor{Credential: contract.SessionCredential, Role: contract.Role(role)}, name, session, ""})
		if role == "" {
			x.permit(name, "other.example", auth.Viewer)
			continue
		}
		if role != auth.Administrator {
			x.permit(name, "example.com", role)
			x.permitGroup(name, "shared-group", auth.GroupViewer)
			x.addTenantMember("shared-tenant", name, auth.TenantViewer)
		}
		_, value := x.addToken(session, auth.NewToken{Name: "of " + name, Scope: auth.Scope{Role: role, AllZones: true}})
		out = append(out, actor{contract.Actor{Credential: contract.TokenCredential, Role: contract.Role(role)}, "token of " + name, "", value})
		if role == auth.Viewer {
			continue
		}
		_, value = x.addToken(session, auth.NewToken{Name: "ACME of " + name, Scope: auth.Scope{Role: auth.Editor, AllZones: true, ACMEOnly: true}})
		out = append(out, actor{contract.Actor{Credential: contract.AcmeTokenCredential, Role: contract.Editor}, "ACME token of " + name, "", value})

		// Reauthenticated session for sensitive key export and master-key rotation checks (specs/020).
		reauthName := "reauth-" + name
		reauthSess := x.signedIn(reauthName, role == auth.Administrator, false)
		if role != auth.Administrator {
			x.permit(reauthName, "example.com", role)
			x.permitGroup(reauthName, "shared-group", auth.GroupViewer)
			x.addTenantMember("shared-tenant", reauthName, auth.TenantViewer)
		}
		x.reauth(reauthSess, newPassword)
		out = append(out, actor{contract.Actor{Credential: contract.SessionCredential, Role: contract.Role(role), Reauthenticated: true}, "reauth " + reauthName, reauthSess, ""})

		// Opt-in tokens with manage_keys and export_private_keys (D-0071).
		_, keysTok := x.addToken(session, auth.NewToken{Name: "keys of " + name, Scope: auth.Scope{Role: role, AllZones: true, ManageKeys: true}})
		out = append(out, actor{contract.Actor{Credential: contract.TokenCredential, Role: contract.Role(role), ManageKeys: true}, "keys token of " + name, "", keysTok})
		_, exportTok := x.addToken(session, auth.NewToken{Name: "export of " + name, Scope: auth.Scope{Role: role, AllZones: true, ManageKeys: true, ExportPrivateKeys: true}})
		out = append(out, actor{contract.Actor{Credential: contract.TokenCredential, Role: contract.Role(role), ManageKeys: true, ExportPrivateKeys: true}, "export token of " + name, "", exportTok})
	}
	// The password of the one of the matrix changes, so each request of changeOwnPassword has another account.
	for _, administrator := range []bool{true, false} {
		role := contract.Viewer
		if administrator {
			role = contract.Administrator
		}
		name := "temporary-" + string(role)
		out = append(out, actor{contract.Actor{Credential: contract.SessionCredential, TemporaryPassword: true, Role: role}, name, x.signedIn(name, administrator, true), ""})
	}
	return out
}

// TestRoutesOfContract compares the routes with the contract: each operation is in one of the lists, and is declared here
// as it is there.
func TestRoutesOfContract(t *testing.T) {
	x := newTester(t)
	all := must[*contract.Contract](t)(theContract())
	var document struct {
		Paths map[string]map[string]struct {
			Parameters  []map[string]any `json:"parameters"`
			RequestBody any              `json:"requestBody"`
		} `json:"paths"`
	}
	if err := json.Unmarshal([]byte(withoutParametersOfPaths(t)), &document); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, o := range all.Operations {
		var route *route
		for i := range x.routes {
			if x.routes[i].method == o.Method && x.routes[i].path == o.Path {
				route = &x.routes[i]
			}
		}
		if (route == nil) == (pending[o.ID] == "") {
			t.Errorf("%s has to have a route or to be in the list of the pending ones, and not both", o.ID)
		}
		if route == nil {
			continue
		}
		found++
		role := contract.Role(route.role)
		if route.credentials == noCredential {
			role = contract.None
		} else if role == "" {
			role = contract.Any
		}
		open := route.credentials == noCredential
		mk, ek, reauth := route.keyFlags()
		got := []any{role, !open, !open && route.credentials != sessionOnly, route.credentials == anyCredential, route.temporary, !route.quiet, mk, ek, reauth}
		want := []any{o.MinimumRole, o.Session, o.Token, o.AcmeToken, o.TemporaryPassword, o.RenewsSession, o.ManageKeys, o.ExportPrivateKeys, o.ReauthRequired}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: role and credentials are %v, want %v", o.ID, got, want)
		}

		details := document.Paths[o.Path][strings.ToLower(o.Method)]
		if (details.RequestBody != nil) != (route.body > 0) {
			t.Errorf("%s: body of up to %d", o.ID, route.body)
		}
		version, query := noVersion, ""
		for _, p := range details.Parameters {
			switch reference := fmt.Sprint(p["$ref"], p["name"]); {
			case strings.HasSuffix(reference, "/IfMatch<nil>"):
				version = needsVersion
			case strings.HasSuffix(reference, "/IfMatchOptional<nil>"):
				version = optionalVersion
			case strings.HasSuffix(reference, "/IfMatchOrNew<nil>"):
				version = versionOrNew
			case strings.HasSuffix(reference, "/IfMatchUnlessDryRun<nil>"):
				version = unlessDryRun
			case strings.HasSuffix(reference, "/DryRun<nil>"):
				query += "dry_run "
			case strings.HasSuffix(reference, "/ViewQuery<nil>"):
				query += "view "
			case strings.HasSuffix(reference, "/AccountFilter<nil>"):
				query += "account "
			case strings.HasSuffix(reference, "/KeepHistoryQuery<nil>"):
				query += "keep_history "
			case strings.HasSuffix(reference, "/IncludePrivateQuery<nil>"):
				query += "include_private "
			case strings.HasSuffix(reference, "/EncryptedQuery<nil>"):
				query += "encrypted "
			case strings.HasSuffix(reference, "/PqcFormatQuery<nil>"):
				query += "pqc_format "
			case strings.HasSuffix(reference, "/CertStatusFilter<nil>"):
				query += "status "
			case strings.HasSuffix(reference, "/ManagedKeyScopeFilter<nil>"):
				query += "scope "
			case strings.HasSuffix(reference, "/Page<nil>"):
				query += "page "
			case strings.HasSuffix(reference, "/PerPage<nil>"):
				query += "per_page "
			case strings.HasSuffix(reference, "/Cursor<nil>"):
				query += "cursor "
			case strings.HasSuffix(reference, "/Limit<nil>"), strings.HasSuffix(reference, "/LimitOrAll<nil>"):
				query += "limit "
			case p["in"] == "query":
				query += fmt.Sprint(p["name"], " ")
			}
		}
		if version != route.version {
			t.Errorf("%s: version %d, want %d", o.ID, route.version, version)
		}
		if got := strings.Join(append(route.query, ""), " "); got != query {
			t.Errorf("%s: parameters %q, want %q", o.ID, got, query)
		}
	}
	if found != len(x.routes) {
		t.Errorf("%d of the %d routes are in the contract", found, len(x.routes))
	}
	for id := range pending {
		if !strings.Contains(string(Contract()), `"operationId": "`+id+`"`) && !strings.Contains(string(Contract()), `"operationId":"`+id+`"`) {
			t.Errorf("the pending operation %s is not in the contract", id)
		}
	}
}

// withoutParametersOfPaths returns the contract without the parameters of a whole path, which are not an operation.
func withoutParametersOfPaths(t *testing.T) string {
	t.Helper()
	var document struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(Contract(), &document); err != nil {
		t.Fatal(err)
	}
	for _, path := range document.Paths {
		delete(path, "parameters")
	}
	return string(must[[]byte](t)(json.Marshal(document)))
}

// TestRoles makes every request of the contract as everybody, and compares the answer with what the contract says that it
// is for them. A new route without a sample fails here.
func TestRoles(t *testing.T) {
	x := newTester(t)
	x.tlsManager.acmeStub = true
	everybody := actors(x)
	all := must[*contract.Contract](t)(theContract())
	n := 0
	for _, o := range all.Operations {
		if pending[o.ID] != "" {
			x.do(call{method: o.Method, path: strings.NewReplacer("{", "", "}", "").Replace(o.Path)})
			continue
		}
		sample := samples[o.ID]
		if sample == nil {
			t.Errorf("%s has no sample", o.ID)
			continue
		}
		for _, who := range everybody {
			n++
			if (o.ID == "changeOwnPassword" || o.ID == "reauthenticateSession") && who.session != "" {
				// Avoid mutating the shared actor's password or reauth state across operations.
				name := fmt.Sprint("changes", n)
				who.session = x.signedIn(name, who.Role == contract.Administrator, who.TemporaryPassword)
			}
			c := sample(x, who, n)
			c.method = o.Method
			c.session, c.token = who.session, who.token
			if o.ID == "signOut" || o.ID == "signIn" {
				c.session = "" // it would end, and the others need it
			}
			got := x.do(c)
			if status, code := o.Refusal(who.Actor); got.code() != code || status != 0 && got.status != status || status == 0 && got.status >= 400 {
				t.Errorf("%s, as %s: got %d %s, want %d %q", o.ID, who.name, got.status, got.raw, status, code)
			}
		}
	}
}

// TestRefusals breaks every request of the contract in the same ways.
func TestRefusals(t *testing.T) {
	x := newTester(t)
	x.tlsManager.acmeStub = true
	x.addZone("example.com")
	x.addAccount("target", false)
	admin := actor{contract.Actor{Credential: contract.SessionCredential, Role: contract.Administrator, Reauthenticated: true}, "admin", x.signedIn("admin", true, false), ""}
	x.reauth(admin.session, newPassword)
	_, token := x.addToken(admin.session, auth.NewToken{Name: "t", Scope: auth.Scope{Role: auth.Administrator, AllZones: true}})
	editor := x.signedIn("editor", false, false)
	permitted := map[string]bool{}
	permittedGroups := map[string]bool{}
	n := 100
	for i := range x.routes {
		route := &x.routes[i]
		o := must[*contract.Contract](t)(theContract()).Find(route.method, basePath+strings.NewReplacer("{", "", "}", "").Replace(route.path))
		n++
		good := samples[o.ID](x, admin, n)
		good.method = o.Method
		open := route.credentials == noCredential
		if !open {
			good.session = admin.session
		}
		refused := func(status int, code string, change func(*call)) {
			t.Helper()
			c := good
			c.header = good.header.Clone()
			if c.header == nil {
				c.header = http.Header{}
			}
			change(&c)
			if got := x.do(c); got.status != status || got.code() != code {
				t.Errorf("%s: got %d %s, want %d %s", o.ID, got.status, got.raw, status, code)
			}
		}

		if !open || route.signIn {
			refused(403, "insecure_connection", func(c *call) { c.plain = true })
			refused(403, "insecure_connection", func(c *call) { c.plain = true; c.session = "wrong" })
			refused(403, "insecure_connection", func(c *call) { c.plain = true; c.header.Set("X-Forwarded-Proto", "https") })
		}
		if !open {
			refused(401, "authentication_required", func(c *call) { c.session = "wrong" })
			refused(401, "authentication_required", func(c *call) { c.header.Set("Cookie", sessionCookie+"=a; "+sessionCookie+"="+admin.session) })
			refused(401, "authentication_required", func(c *call) { c.session = ""; c.header.Set("Authorization", "Basic YTpi") })
			refused(401, "invalid_token", func(c *call) { c.header.Set("Authorization", "Bearer") })
			refused(401, "invalid_token", func(c *call) { c.token = token[:len(token)-1] + "x" })
			refused(400, "malformed_request", func(c *call) { c.header["Authorization"] = []string{"Bearer " + token, "Bearer " + token} })
			refused(401, "wrong_account", func(c *call) { c.header.Set("X-UDNS-Account", "other") })
			refused(400, "malformed_request", func(c *call) { c.header["X-Udns-Account"] = []string{"admin", "admin"} })
			for _, bad := range []string{"", "   ", "%zz", "%ff"} {
				refused(400, "malformed_request", func(c *call) { c.header.Set("X-UDNS-Account", bad) })
			}
		}
		if route.role == auth.Administrator {
			if route.ofZone() {
				z := strings.Split(good.path, "/")[2]
				if !permitted[z] {
					x.permit("editor", z, auth.Editor)
					permitted[z] = true
				}
			}
			if route.ofRecordGroupItem() {
				g := strings.Split(good.path, "/")[2]
				if !permittedGroups[g] {
					x.permitGroup("editor", g, auth.GroupViewer)
					permittedGroups[g] = true
				}
			}
			// The role comes before what is wrong in the rest of the request.
			refused(403, "forbidden", func(c *call) { c.session = editor; c.path += "?nothing=1" })
		}
		if o.Method != http.MethodGet {
			refused(403, "forged_request", func(c *call) { c.noOrigin = true })
			refused(403, "forged_request", func(c *call) { c.header["X-Udns-Request"] = []string{"web", "web"} })
		}
		addQuery := func(path, kv string) string {
			if strings.Contains(path, "?") {
				return path + "&" + kv
			}
			return path + "?" + kv
		}
		refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, "nothing=1") })
		refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, "%zz") })
		for _, name := range route.query {
			refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, name+"=1&"+name+"=1") })
		}
		for _, name := range []string{"dry_run", "active", "query_log", "include_inherited", "include_disabled", "force"} {
			if slices.Contains(route.query, name) {
				for _, value := range []string{"", "1", "True", "yes"} {
					refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, name+"="+value) })
				}
			}
		}
		if slices.Contains(route.query, "search") {
			refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, "search=") })
			refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, "search="+strings.Repeat("a", 256)) })
		}
		if slices.Contains(route.query, "type") {
			filters := []string{"type=", "type=nothing", "name=", "name=a..b"}
			if route.ofZone() {
				filters = append(filters, "type=a", "name=www.example.com.")
			} else {
				filters = append(filters, "name=.")
			}
			for _, filter := range filters {
				refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, filter) })
			}
		}
		if slices.Contains(route.query, "zone") {
			for _, z := range []string{"", ".", "a..b"} {
				refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, "zone="+z) })
			}
		}
		if slices.Contains(route.query, "view") {
			for _, v := range []string{"", "default", "UPPER", "-bad", "a.b", strings.Repeat("a", 64)} {
				refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, "view="+v) })
			}
		}
		if slices.Contains(route.query, "account") {
			for _, acc := range []string{"", ".bad", "a%20b", strings.Repeat("a", 65)} {
				refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, "account="+acc) })
			}
		}
		if slices.Contains(route.query, "limit") {
			for _, limit := range []string{"", "0", "1001", "01", "-1", "a", "+1"} {
				refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, "limit="+strings.ReplaceAll(limit, "+", "%2B")) })
			}
			if slices.Contains(route.query, "cursor") {
				for _, cursor := range []string{"", "a", "AAAAAAAAAAAAAAAA", "%20"} {
					refused(400, "invalid_cursor", func(c *call) { c.path = addQuery(c.path, "cursor="+cursor) })
				}
			}
		}
		if slices.Contains(route.query, "page") {
			for _, p := range []string{"", "0", "-1", "01", "1000001", "a"} {
				refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, "page="+p) })
			}
			if slices.Contains(route.query, "cursor") {
				refused(400, "malformed_request", func(c *call) { c.path = addQuery(c.path, "page=1&cursor=abc") })
			}
		}
		if route.version != noVersion {
			if route.version != optionalVersion {
				refused(428, "version_required", func(c *call) { c.ifMatch = ""; c.header.Del("If-None-Match") })
			}
			for _, tag := range []string{"", "abc", `""`, `W/"abc"`, `"a", "b"`, `"` + strings.Repeat("a", 65) + `"`, "*"} {
				refused(400, "malformed_request", func(c *call) { c.ifMatch = ""; c.header.Del("If-None-Match"); c.header.Set("If-Match", tag) })
			}
			refused(400, "malformed_request", func(c *call) {
				c.ifMatch = ""
				c.header.Del("If-None-Match")
				c.header["If-Match"] = []string{`"a"`, `"a"`}
			})
		}
		if route.version == versionOrNew {
			refused(400, "malformed_request", func(c *call) { c.header.Set("If-None-Match", `"a"`) })
			refused(400, "malformed_request", func(c *call) { c.header.Set("If-None-Match", "*"); c.ifMatch = "a" })
		}
		if route.body == 0 {
			refused(400, "malformed_request", func(c *call) { c.body = "{}" })
			continue
		}
		for _, kind := range []string{"", "text/plain", "application/json; charset=latin1", "application/x-www-form-urlencoded", "application/json; a"} {
			refused(415, "unsupported_media_type", func(c *call) { c.header.Set("Content-Type", kind) })
		}
		refused(415, "unsupported_media_type", func(c *call) { c.header.Set("Content-Encoding", "gzip") })
		refused(413, "body_too_large", func(c *call) { c.body = strings.Repeat(" ", int(route.body)+1) })
		for _, body := range []string{"", " ", "{", "[]", "null", `"a"`, "{} {}", `{"a":1,"a":2}`, "{\"a\":\"\xff\"}", `{"a":1,}`} {
			refused(400, "malformed_request", func(c *call) { c.body = body })
		}
		// Operations whose request body has all-optional fields accept {} by contract (e.g. plaintext default export, default revoke/rotate/roll-key).
		switch o.ID {
		case "exportDnssecKey", "revokeZoneCertificate", "revokeZoneCertificateById",
			"rotateZoneManagedKey", "rotateGlobalManagedKey",
			"exportZoneManagedKey", "exportGlobalManagedKey",
			"rollZoneAcmeAccountKey":
		default:
			refused(422, "invalid_request", func(c *call) { c.body = "{}" })
		}
		refused(422, "invalid_request", func(c *call) { c.body = `{"correct horse battery":1}` })
	}
}

// TestPaths: what is not in the contract answers 404 route_not_found, and wrong methods answer 405.
func TestPaths(t *testing.T) {
	x := newTester(t)
	for _, path := range []string{"", "/", "/nothing", "/me/", "//me", "/Me", "/%6De", "/me/password/x", "/users//permissions", "/tokens/", "/zones/", "/zones/example.com/", "/zones/a/b.example", "/audit/extra"} {
		x.do(call{method: http.MethodGet, path: path}).want(404, "route_not_found")
	}
	for _, method := range []string{http.MethodHead, http.MethodPost, http.MethodOptions, "SOMETHING"} {
		got := x.do(call{method: method, path: "/me"}).want(405, "method_not_allowed")
		if got.header.Get("Allow") != "GET" {
			t.Errorf("Allow: %q", got.header.Get("Allow"))
		}
	}
	if got := x.do(call{method: http.MethodPut, path: "/session"}).want(405, "method_not_allowed"); got.header.Get("Allow") != "DELETE, POST" {
		t.Errorf("Allow: %q", got.header.Get("Allow"))
	}
}

// TestExpectedAccount checks X-UDNS-Account across every write route of the contract and all rules of D-0053:
// optional, ignored with a token, never a credential, compared by login folding (NFC + lower case), and checked
// before temporary password, zone visibility and roles.
func TestExpectedAccount(t *testing.T) {
	x := newTester(t)
	x.tlsManager.acmeStub = true
	x.addZone("example.com")
	x.addAccount("target", false)
	admin := actor{contract.Actor{Credential: contract.SessionCredential, Role: contract.Administrator, Reauthenticated: true}, "admin", x.signedIn("admin", true, false), ""}
	x.reauth(admin.session, newPassword)
	all := must[*contract.Contract](t)(theContract())

	// Every write operation of the contract that takes a session refuses a wrong X-UDNS-Account and writes nothing.
	checkedWrites := 0
	n := 500
	for _, o := range all.Operations {
		if pending[o.ID] != "" || !o.Session || o.Method == http.MethodGet {
			continue
		}
		checkedWrites++
		n++
		who := admin
		if o.ID == "changeOwnPassword" {
			name := fmt.Sprint("pw", n)
			who = actor{contract.Actor{Credential: contract.SessionCredential, Role: contract.Administrator}, name, x.signedIn(name, true, false), ""}
		}
		c := samples[o.ID](x, who, n)
		c.method = o.Method
		c.session = who.session
		if c.header == nil {
			c.header = http.Header{}
		}
		c.header.Set("X-UDNS-Account", "someone-else")
		before := x.store.commits.Load()
		got := x.do(c)
		if got.status != http.StatusUnauthorized || got.code() != "wrong_account" {
			t.Errorf("%s with wrong X-UDNS-Account: got %d %s, want 401 wrong_account", o.ID, got.status, got.raw)
		}
		if after := x.store.commits.Load(); after != before {
			t.Errorf("%s with wrong X-UDNS-Account wrote to the store (%d commits)", o.ID, after-before)
		}
		// With the matching account (and different case), the same request succeeds.
		c.header.Set("X-UDNS-Account", strings.ToUpper(who.name))
		if ok := x.do(c); ok.status >= 400 {
			t.Errorf("%s with matching X-UDNS-Account: got %d %s", o.ID, ok.status, ok.raw)
		}
	}
	if checkedWrites == 0 {
		t.Fatal("no write operations were checked")
	}

	// Normalization matches login (NFC + lower case + trim, percent-encoded UTF-8 or raw UTF-8, '+' preserved).
	jose := x.signedIn("jos\u00e9", false, false)
	for _, header := range []string{
		"jos%C3%A9", "JOS%C3%89", "jose%CC%81", "JOSE%CC%81",
		"jos\u00e9", "JOS\u00c9", "jose\u0301", "  jos%C3%A9  ",
	} {
		x.do(call{method: http.MethodGet, path: "/me", session: jose, header: http.Header{"X-Udns-Account": {header}}}).want(200, "")
	}
	for _, header := range []string{"jos%C3%A8", "admin", "jose"} {
		x.do(call{method: http.MethodGet, path: "/me", session: jose, header: http.Header{"X-Udns-Account": {header}}}).want(401, "wrong_account")
	}
	plus := x.signedIn("a+b@example.com", false, false)
	for _, header := range []string{"a%2Bb%40example.com", "a+b@example.com", "A+B@EXAMPLE.COM"} {
		x.do(call{method: http.MethodGet, path: "/me", session: plus, header: http.Header{"X-Udns-Account": {header}}}).want(200, "")
	}

	// Never counts as a credential: without a valid session, authentication_required wins.
	x.do(call{method: http.MethodGet, path: "/me", header: http.Header{"X-Udns-Account": {"admin"}}}).want(401, "authentication_required")
	x.do(call{method: http.MethodGet, path: "/me", session: "not-a-session", header: http.Header{"X-Udns-Account": {"admin"}}}).want(401, "authentication_required")

	// Ignored with a token, also when a session cookie is sent alongside it (token wins).
	_, tok := x.addToken(admin.session, auth.NewToken{Name: "tok", Scope: auth.Scope{Role: auth.Administrator, AllZones: true}})
	x.do(call{method: http.MethodGet, path: "/me", token: tok, header: http.Header{"X-Udns-Account": {"someone-else"}}}).want(200, "")
	x.do(call{method: http.MethodGet, path: "/me", token: tok, session: admin.session, header: http.Header{"X-Udns-Account": {"someone-else"}}}).want(200, "")

	// Optional: a session without X-UDNS-Account still works.
	x.do(call{method: http.MethodGet, path: "/me", session: admin.session}).want(200, "")

	// Checked before temporary password, zone visibility (404) and zone role (403).
	temp := x.signedIn("tempuser", false, true)
	x.do(call{method: http.MethodGet, path: "/zones", session: temp, header: http.Header{"X-Udns-Account": {"admin"}}}).want(401, "wrong_account")
	viewer := x.signedIn("justviewer", false, false)
	x.permit("justviewer", "example.com", auth.Viewer)
	x.do(call{method: http.MethodPost, path: "/zones/example.com/batches", session: viewer,
		header: http.Header{"X-Udns-Account": {"admin"}},
		body:   map[string]any{"changes": []any{map[string]any{"op": "put", "name": "a", "type": "A", "records": []string{"192.0.2.1"}, "version": nil}}},
	}).want(401, "wrong_account")
	outsider := x.signedIn("outsider", false, false)
	x.do(call{method: http.MethodGet, path: "/zones/example.com", session: outsider, header: http.Header{"X-Udns-Account": {"admin"}}}).want(401, "wrong_account")
}

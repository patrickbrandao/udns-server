package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	upgradeZoneName = "upgrade.views.test"
	upgradeZoneFQDN = "upgrade.views.test."
	upgradeTSIGID   = "tsig-v010-1"
	upgradeTSIGName = "legacy-key"
)

// upgradeMeta captures the pre-upgrade 0.1.0 database state to assert zero data loss after upgrade and restart.
type upgradeMeta struct {
	Zone       string   `json:"zone"`
	AdminToken string   `json:"admin_token"`
	DSRecords  []string `json:"ds_records"`
	TSIGID     string   `json:"tsig_id"`
	TSIGName   string   `json:"tsig_name"`
}

// seedV010Database creates a SQLite database matching the exact 0.1.0 schema (user_version 6, 0 views)
// populated with a DNSSEC-signed NSEC3 zone, records, admin+viewer accounts, an API token, and a TSIG key.
func seedV010Database(ctx context.Context, dir, adminPass, viewerPass, metaPath string, out io.Writer) error {
	db, err := store.Open(ctx, dir)
	if err != nil {
		return fmt.Errorf("open store %s: %w", dir, err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = db.Close()
		}
	}()

	mgr := auth.New(db, auth.Options{SessionIdle: time.Hour, SessionMax: 24 * time.Hour})
	defer mgr.Close()

	// Create admin with permanent password.
	bootAdmin := config.NewSecret("v010-boot-secret-pass-1")
	permAdmin := config.NewSecret(adminPass)
	if _, err := mgr.CreateFirstAdministrator(ctx, "admin", bootAdmin); err != nil {
		return fmt.Errorf("create admin: %w", err)
	}
	adminSess, err := mgr.Login(ctx, "admin", bootAdmin, loopbackAddr())
	if err != nil {
		return fmt.Errorf("login bootstrap admin: %w", err)
	}
	if _, err := mgr.ChangePassword(ctx, adminSess.Value, loopbackAddr(), bootAdmin, permAdmin); err != nil {
		return fmt.Errorf("set permanent admin password: %w", err)
	}
	adminSess, err = mgr.Login(ctx, "admin", permAdmin, loopbackAddr())
	if err != nil {
		return fmt.Errorf("re-login admin: %w", err)
	}
	adminCaller, err := mgr.Session(ctx, adminSess.Value)
	if err != nil {
		return fmt.Errorf("resolve admin caller: %w", err)
	}

	// Create persistent API token for admin.
	_, tokSecret, err := mgr.CreateToken(ctx, adminCaller, auth.NewToken{
		Name:  "v010-admin-token",
		Scope: auth.Scope{AllZones: true, Role: auth.Administrator},
	})
	if err != nil {
		return fmt.Errorf("create v010 token: %w", err)
	}

	// Seed zone + records (no views).
	origin, err := dns.ParseName(upgradeZoneFQDN)
	if err != nil {
		return err
	}
	soa, err := dns.ParseRRset(origin, dns.TypeSOA, 300, []string{
		"ns1.upgrade.views.test. hostmaster.upgrade.views.test. 1 3600 600 86400 60",
	}, origin)
	if err != nil {
		return err
	}
	ns, err := dns.ParseRRset(origin, dns.TypeNS, 300, []string{
		"ns1.upgrade.views.test.", "ns2.upgrade.views.test.",
	}, origin)
	if err != nil {
		return err
	}
	www, err := dns.ParseRRset(mustParseName("www."+upgradeZoneFQDN), dns.TypeA, 300, []string{"192.0.2.10"}, origin)
	if err != nil {
		return err
	}
	v6, err := dns.ParseRRset(mustParseName("v6."+upgradeZoneFQDN), dns.TypeAAAA, 300, []string{"2001:db8::10"}, origin)
	if err != nil {
		return err
	}
	txt, err := dns.ParseRRset(mustParseName("note."+upgradeZoneFQDN), dns.TypeTXT, 300, []string{`"v010-preserved"`}, origin)
	if err != nil {
		return err
	}
	mx, err := dns.ParseRRset(origin, dns.TypeMX, 300, []string{"10 mail.upgrade.views.test."}, origin)
	if err != nil {
		return err
	}

	tsigPayload, err := json.Marshal(map[string]any{
		"name":       upgradeTSIGName,
		"algorithm":  "hmac-sha256",
		"acme_only":  false,
		"created_at": time.Now().UTC().Truncate(time.Second),
	})
	if err != nil {
		return err
	}
	tsigSecret := []byte("v010-tsig-shared-secret-32-bytes")

	if _, err := db.Commit(ctx, store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(origin), Value: store.Value{Data: []byte("{}")}},
			{Key: store.RRsetKey(origin, origin, dns.TypeSOA), Value: store.Value{RRset: &soa}},
			{Key: store.RRsetKey(origin, origin, dns.TypeNS), Value: store.Value{RRset: &ns}},
			{Key: store.RRsetKey(origin, www.Name, dns.TypeA), Value: store.Value{RRset: &www}},
			{Key: store.RRsetKey(origin, v6.Name, dns.TypeAAAA), Value: store.Value{RRset: &v6}},
			{Key: store.RRsetKey(origin, txt.Name, dns.TypeTXT), Value: store.Value{RRset: &txt}},
			{Key: store.RRsetKey(origin, origin, dns.TypeMX), Value: store.Value{RRset: &mx}},
			{
				Key:     store.Key{Kind: store.KindTSIGKey, Zone: origin.Lower(), Account: "admin", ID: upgradeTSIGID},
				Value:   store.Value{Data: tsigPayload},
				Private: store.Private(tsigSecret),
			},
		},
	}); err != nil {
		return fmt.Errorf("commit v010 zone and TSIG key: %w", err)
	}

	// Enable DNSSEC NSEC3 on the 0.1.0 zone and capture DS records.
	st, err := db.DNSSEC(store.ZoneKey(origin))
	if err != nil {
		return fmt.Errorf("read dnssec state: %w", err)
	}
	made, err := dnssec.GenerateKey()
	if err != nil {
		return fmt.Errorf("generate dnssec key: %w", err)
	}
	if _, err := db.ChangeDNSSEC(ctx, store.DNSSECChange{
		Author: "admin",
		Source: store.SourceAPI,
		Zone:   store.ZoneKey(origin),
		Base:   st.Version,
		Action: store.EnableDNSSEC,
		Denial: store.DenialNSEC3,
		NewKey: store.NewDNSSECKey{
			Algorithm: dnssec.Algorithm,
			PublicKey: made.Public().AppendData(nil),
			Private:   made.Secret(),
		},
	}); err != nil {
		return fmt.Errorf("enable v010 dnssec: %w", err)
	}
	dsWire := made.Public().DS(origin)
	dsText := string(dns.AppendData(nil, dns.TypeDS, dsWire))

	// Create viewer account with permanent password and viewer permission on the zone.
	bootViewer := config.NewSecret("v010-boot-secret-pass-2")
	permViewer := config.NewSecret(viewerPass)
	if _, err := mgr.CreateAccount(ctx, adminCaller, auth.NewAccount{
		Name:     "viewer",
		Password: bootViewer,
	}); err != nil {
		return fmt.Errorf("create viewer: %w", err)
	}
	if _, err := mgr.SetPermission(ctx, adminCaller, "viewer", origin, auth.Viewer, store.Version{}); err != nil {
		return fmt.Errorf("grant viewer permission: %w", err)
	}
	vSess, err := mgr.Login(ctx, "viewer", bootViewer, loopbackAddr())
	if err != nil {
		return fmt.Errorf("login bootstrap viewer: %w", err)
	}
	if _, err := mgr.ChangePassword(ctx, vSess.Value, loopbackAddr(), bootViewer, permViewer); err != nil {
		return fmt.Errorf("set permanent viewer password: %w", err)
	}

	// Confirm via internal/store that the v0.1.0 zone has 0 named views before closing.
	views, err := db.ListViews(ctx, origin)
	if err != nil {
		return fmt.Errorf("list v010 views: %w", err)
	}
	if len(views) != 0 {
		return fmt.Errorf("v0.1.0 seed must have 0 views, got %d", len(views))
	}

	if err := db.Close(); err != nil {
		return fmt.Errorf("close v010 store: %w", err)
	}
	closed = true

	// Assert via SQLite file header (SQLite file format §1.3) that schema user_version == 6.
	if err := verifyV010SQLiteSchema(filepath.Join(dir, "udns.db")); err != nil {
		return err
	}

	meta := upgradeMeta{
		Zone:       upgradeZoneName,
		AdminToken: tokSecret.Reveal(),
		DSRecords:  []string{dsText},
		TSIGID:     upgradeTSIGID,
		TSIGName:   upgradeTSIGName,
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(metaPath, raw, 0o600); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "views [upgrade]: seeded v0.1.0 SQLite DB (schema=0006, 0 views, DNSSEC DS=%s)\n", dsText)
	return nil
}

func verifyV010SQLiteSchema(dbPath string) error {
	f, err := os.Open(dbPath) //nolint:gosec // G304: explicit seeded test database path
	if err != nil {
		return fmt.Errorf("open sqlite file %s: %w", dbPath, err)
	}
	defer func() { _ = f.Close() }()

	var hdr [100]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return fmt.Errorf("read sqlite header %s: %w", dbPath, err)
	}
	if string(hdr[:16]) != "SQLite format 3\x00" {
		return fmt.Errorf("%s is not a SQLite 3 database", dbPath)
	}
	uv := binary.BigEndian.Uint32(hdr[60:64])
	if uv != 6 {
		return fmt.Errorf("expected v0.1.0 schema user_version=6, got %d", uv)
	}
	appID := binary.BigEndian.Uint32(hdr[68:72])
	if appID == 0 {
		return fmt.Errorf("expected non-zero udns SQLite application_id in %s", dbPath)
	}
	return nil
}

func loadUpgradeMeta(path string) (upgradeMeta, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: explicit path passed via CLI flag
	if err != nil {
		return upgradeMeta{}, fmt.Errorf("read upgrade meta %s: %w", path, err)
	}
	var m upgradeMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return upgradeMeta{}, fmt.Errorf("parse upgrade meta %s: %w", path, err)
	}
	return m, nil
}

// checkUpgrade verifies that a running udns-server opened on a 0.1.0 database preserved 100% of data.
// When addViews is true, it creates 2 named views + overrides; when false (post-restart), it verifies
// that both the original 0.1.0 data and the newly added views + overrides survived restart.
func checkUpgrade(ctx context.Context, baseURL, dnsAddr, adminPass, viewerPass, metaPath, clientCIDR string, addViews bool, out io.Writer) error {
	meta, err := loadUpgradeMeta(metaPath)
	if err != nil {
		return err
	}
	cli := newAPIClient(10 * time.Second)

	// 1. Pre-existing admin password, viewer password, and v0.1.0 API token must all work.
	adminCookie, err := cli.signIn(ctx, baseURL, "admin", adminPass)
	if err != nil {
		return fmt.Errorf("admin login after upgrade: %w", err)
	}
	viewerCookie, err := cli.signIn(ctx, baseURL, "viewer", viewerPass)
	if err != nil {
		return fmt.Errorf("viewer login after upgrade: %w", err)
	}

	// Read GET /dnssec with v0.1.0 token and verify DS (from API or derived from published DNSKEY) matches byte-for-byte.
	code, raw, _, err := cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/zones/"+meta.Zone+"/dnssec", "", meta.AdminToken, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET dnssec with v0.1.0 token: status=%d err=%w body=%s", code, err, raw)
	}
	dsEntries, err := extractDSEntries(meta.Zone, raw)
	if err != nil {
		return fmt.Errorf("extract DS for %s: %w", meta.Zone, err)
	}
	var gotDS []string
	for _, d := range dsEntries {
		gotDS = append(gotDS, fmt.Sprintf("%d %d %d %s", d.Tag, d.Algorithm, d.DigestType, d.Digest))
	}
	if !slices.Equal(gotDS, meta.DSRecords) {
		return fmt.Errorf("DNSSEC DS changed across upgrade: got=%v want=%v", gotDS, meta.DSRecords)
	}

	// Verify viewer can read the zone records.
	code, raw, _, err = cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/zones/"+meta.Zone+"/rrsets/www/A", viewerCookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("viewer GET www/A: status=%d err=%w body=%s", code, err, raw)
	}
	if !bytesContains(raw, "192.0.2.10") {
		return fmt.Errorf("www/A missing 192.0.2.10: %s", string(raw))
	}

	// Verify TSIG key survived upgrade.
	code, raw, _, err = cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/zones/"+meta.Zone+"/tsig-keys", adminCookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET tsig-keys: status=%d err=%w body=%s", code, err, raw)
	}
	if !bytesContains(raw, meta.TSIGName) {
		return fmt.Errorf("TSIG key %q missing after upgrade: %s", meta.TSIGName, string(raw))
	}

	// Verify accounts survived upgrade.
	code, raw, _, err = cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/users", adminCookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET users: status=%d err=%w body=%s", code, err, raw)
	}
	if !bytesContains(raw, `"viewer"`) || !bytesContains(raw, `"admin"`) {
		return fmt.Errorf("accounts missing after upgrade: %s", string(raw))
	}

	// Wait for DNSSEC signing to finish and verify DNS answers with DO=1.
	if addViews {
		if err := waitDNSAnswer(ctx, dnsAddr, "www."+upgradeZoneFQDN, dns.TypeA, "192.0.2.10", true, 15*time.Second); err != nil {
			return fmt.Errorf("pre-view DNS check: %w", err)
		}
		if err := waitDNSAnswer(ctx, dnsAddr, "v6."+upgradeZoneFQDN, dns.TypeAAAA, "2001:db8::10", true, 5*time.Second); err != nil {
			return fmt.Errorf("pre-view AAAA check: %w", err)
		}
		if err := waitDNSAnswer(ctx, dnsAddr, "note."+upgradeZoneFQDN, dns.TypeTXT, `"v010-preserved"`, true, 5*time.Second); err != nil {
			return fmt.Errorf("pre-view TXT check: %w", err)
		}

		// Add 2 named views and an override for www/A in view "corp".
		viewsToCreate := []map[string]any{
			{"name": "corp", "priority": 10, "networks": []string{clientCIDR}},
			{"name": "geo-br", "priority": 20, "countries": []string{"BR"}},
		}
		for _, v := range viewsToCreate {
			code, raw, _, err := cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/zones/"+meta.Zone+"/views", "", meta.AdminToken, nil, v)
			if err != nil || code != http.StatusCreated {
				return fmt.Errorf("create view %v: status=%d err=%w body=%s", v["name"], code, err, raw)
			}
		}
		code, raw, _, err = cli.doJSON(ctx, http.MethodPut, baseURL+"/api/v1/zones/"+meta.Zone+"/rrsets/www/A?view=corp",
			"", meta.AdminToken, map[string]string{"If-None-Match": "*"}, map[string]any{
				"ttl":     300,
				"records": []string{"198.51.100.42"},
			})
		if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
			return fmt.Errorf("override www/A in corp: status=%d err=%w body=%s", code, err, raw)
		}
		if err := waitDNSAnswer(ctx, dnsAddr, "www."+upgradeZoneFQDN, dns.TypeA, "198.51.100.42", true, 15*time.Second); err != nil {
			return fmt.Errorf("corp view DNS check: %w", err)
		}
		_, _ = fmt.Fprintln(out, "views [upgrade]: verified v0.1.0 data intact and added 2 views + override")
		return nil
	}

	// Post-restart verification: both views and override must still exist and answer.
	code, raw, _, err = cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/zones/"+meta.Zone+"/views", "", meta.AdminToken, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET views post-restart: status=%d err=%w body=%s", code, err, raw)
	}
	if !bytesContains(raw, `"corp"`) || !bytesContains(raw, `"geo-br"`) {
		return fmt.Errorf("views missing post-restart: %s", string(raw))
	}
	if err := waitDNSAnswer(ctx, dnsAddr, "www."+upgradeZoneFQDN, dns.TypeA, "198.51.100.42", true, 15*time.Second); err != nil {
		return fmt.Errorf("post-restart corp view DNS check: %w", err)
	}
	if err := waitDNSAnswer(ctx, dnsAddr, "v6."+upgradeZoneFQDN, dns.TypeAAAA, "2001:db8::10", true, 5*time.Second); err != nil {
		return fmt.Errorf("post-restart inherited AAAA check: %w", err)
	}
	_, _ = fmt.Fprintln(out, "views [upgrade]: verified full v0.1.0 + views preservation across restart")
	return nil
}

func mustParseName(s string) dns.Name {
	n, err := dns.ParseName(s)
	if err != nil {
		panic(err)
	}
	return n
}

func bytesContains(b []byte, sub string) bool {
	return len(sub) == 0 || indexString(string(b), sub) >= 0
}

func indexString(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// waitDNSAnswer polls a DNS server over UDP (DO=1) until the answer contains wantVal (and RRSIG when requireSig).
func waitDNSAnswer(ctx context.Context, dnsAddr, qname string, qtype dns.Type, wantVal string, requireSig bool, timeout time.Duration) error {
	wire, err := buildDNSQuery(0x1234, qname, qtype, true)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		rep, err := exchangeDNS(qctx, "udp", dnsAddr, "", wire)
		cancel()
		switch {
		case err != nil:
			lastErr = err
		case rep.Header.RCode != dns.RCodeNoError:
			lastErr = fmt.Errorf("rcode=%s", rep.Header.RCode)
		default:
			vals, hasSig := extractAnswerValues(&rep, qtype)
			if slices.Contains(vals, wantVal) && (!requireSig || hasSig) {
				return nil
			}
			lastErr = fmt.Errorf("got vals=%v hasSig=%v (want %q requireSig=%v)", vals, hasSig, wantVal, requireSig)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	if lastErr == nil {
		lastErr = errors.New("timed out")
	}
	return fmt.Errorf("waitDNSAnswer(%s %s @%s): %w", qname, qtype, dnsAddr, lastErr)
}

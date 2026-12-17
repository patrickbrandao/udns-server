package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func main() {
	if err := runMain(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "backup-e2e: %v\n", err)
		os.Exit(1)
	}
}

func runMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: backup <cert|provision|s3-download|tamper|verify-restored|delete-zone|verify-zone-restored|setup-selfacme-dns|verify-selfacme|check-metrics> [flags]")
	}
	switch args[0] {
	case "cert":
		return cmdCert(args[1:], out)
	case "provision":
		return cmdProvision(ctx, args[1:], out)
	case "s3-download":
		return cmdS3Download(ctx, args[1:], out)
	case "tamper":
		return cmdTamper(args[1:], out)
	case "verify-restored":
		return cmdVerifyRestored(ctx, args[1:], out)
	case "delete-zone":
		return cmdDeleteZone(ctx, args[1:], out)
	case "verify-zone-restored":
		return cmdVerifyZoneRestored(ctx, args[1:], out)
	case "setup-selfacme-dns":
		return cmdSetupSelfACMEDNS(ctx, args[1:], out)
	case "verify-selfacme":
		return cmdVerifySelfACME(ctx, args[1:], out)
	case "check-metrics":
		return cmdCheckMetrics(ctx, args[1:], out)
	case "pick-ips":
		return cmdPickIPs(args[1:], out)
	case "check-cli":
		return cmdCheckCLI(args[1:], out)
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func cmdCert(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("cert", flag.ContinueOnError)
	dir := fs.String("dir", "", "output directory for PKI and pebble-config.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("cert requires -dir")
	}
	if err := generateTestPKI(*dir); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "backup: generated test PKI in %s\n", *dir)
	return nil
}

func cmdProvision(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("provision", flag.ContinueOnError)
	apiURL := fs.String("api", "", "origin HTTPS API URL")
	dnsAddr := fs.String("dns", "", "origin DNS UDP address")
	caPath := fs.String("ca", "", "CA cert path")
	user := fs.String("user", "admin", "admin username")
	pass := fs.String("pass", "", "initial admin password")
	serverID := fs.String("server-id", "", "origin server ID")
	stateOut := fs.String("out", "", "output state JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *apiURL == "" || *dnsAddr == "" || *pass == "" || *stateOut == "" {
		return errors.New("provision requires -api, -dns, -pass, and -out")
	}
	hc, err := newHTTPClientWithCA(*caPath, 20*time.Second)
	if err != nil {
		return err
	}
	cli := &apiClient{base: *apiURL, http: hc}

	permAdminPass := *pass + "-Perm1"
	adminCookie, err := cli.signInAndSetPermanentPassword(ctx, *user, *pass, permAdminPass)
	if err != nil {
		return err
	}
	adminToken, err := cli.createToken(ctx, adminCookie, "backup-admin-tok", "administrator", nil)
	if err != nil {
		return err
	}

	// Create two zones: nsec3.backup.test (NSEC3) and nsec.backup.test (NSEC).
	for _, z := range []string{"nsec3.backup.test", "nsec.backup.test"} {
		code, raw, _, err := cli.doJSON(ctx, http.MethodPost, "/api/v1/zones", "", adminToken, "", "", map[string]any{
			"names":       []string{z},
			"nameservers": []string{"ns1.backup.test."},
			"contact":     "hostmaster.backup.test.",
		})
		if err != nil || code != http.StatusCreated {
			return fmt.Errorf("create zone %s: status=%d err=%w body=%s", z, code, err, raw)
		}
	}

	// Populate records on both zones.
	rrsets := []struct {
		zone, name, typ string
		records         []string
	}{
		{"nsec3.backup.test", "www", "A", []string{"192.0.2.10", "192.0.2.11"}},
		{"nsec3.backup.test", "ipv6", "AAAA", []string{"2001:db8::10"}},
		{"nsec3.backup.test", "txt", "TXT", []string{`"backup-e2e-nsec3-record"`}},
		{"nsec3.backup.test", "mail", "MX", []string{"10 mail.nsec3.backup.test."}},
		{"nsec.backup.test", "app", "A", []string{"198.51.100.20"}},
		{"nsec.backup.test", "info", "TXT", []string{`"backup-e2e-nsec-record"`}},
	}
	for _, r := range rrsets {
		p := fmt.Sprintf("/api/v1/zones/%s/rrsets/%s/%s", r.zone, r.name, r.typ)
		code, raw, _, err := cli.doJSON(ctx, http.MethodPut, p, "", adminToken, "", "*", map[string]any{
			"ttl":     300,
			"records": r.records,
		})
		if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
			return fmt.Errorf("put %s: status=%d err=%w body=%s", p, code, err, raw)
		}
	}

	// Enable DNSSEC on both zones: nsec3.backup.test keeps default nsec3; nsec.backup.test switches to nsec.
	for _, z := range []string{"nsec3.backup.test", "nsec.backup.test"} {
		_, etag, err := cli.getDNSSEC(ctx, adminToken, z)
		if err != nil {
			return err
		}
		code, raw, _, err := cli.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+z+"/dnssec/enable", "", adminToken, etag, "", map[string]any{})
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("enable dnssec %s: status=%d err=%w body=%s", z, code, err, raw)
		}
	}
	_, nsecEtag, err := cli.getDNSSEC(ctx, adminToken, "nsec.backup.test")
	if err != nil {
		return err
	}
	code, raw, _, err := cli.doJSON(ctx, http.MethodPost, "/api/v1/zones/nsec.backup.test/dnssec/set-denial", "", adminToken, nsecEtag, "", map[string]any{
		"denial": "nsec",
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("set-denial nsec: status=%d err=%w body=%s", code, err, raw)
	}

	// Create TSIG keys on both zones (requires web session cookie per specs/010).
	var tsigKeyName, tsigSecret string
	for _, z := range []string{"nsec3.backup.test", "nsec.backup.test"} {
		code, raw, _, err := cli.doJSON(ctx, http.MethodPost, "/api/v1/zones/"+z+"/tsig-keys", adminCookie, "", "", "", map[string]any{
			"name":       "tsig-key",
			"algorithm":  "hmac-sha256",
			"acme_only":  false,
			"acme_name":  nil,
			"expires_at": nil,
		})
		if err != nil || code != http.StatusCreated {
			return fmt.Errorf("create tsig key in %s: status=%d err=%w body=%s", z, code, err, raw)
		}
		if z == "nsec3.backup.test" {
			var resp struct {
				TSIGKey struct {
					KeyName string `json:"key_name"`
				} `json:"tsig_key"`
				Secret string `json:"secret"`
			}
			if err := json.Unmarshal(raw, &resp); err != nil || resp.TSIGKey.KeyName == "" || resp.Secret == "" {
				return fmt.Errorf("parse tsig key response in %s: err=%w body=%s", z, err, raw)
			}
			tsigKeyName = resp.TSIGKey.KeyName
			tsigSecret = resp.Secret
		}
	}

	// Create editor and viewer accounts with permissions and API tokens (requires web session cookie).
	editorInitPass := "EditorInit-Backup2026!"
	editorPermPass := "EditorPerm-Backup2026!" //nolint:gosec // G101: ephemeral test-only password
	viewerInitPass := "ViewerInit-Backup2026!"
	viewerPermPass := "ViewerPerm-Backup2026!" //nolint:gosec // G101: ephemeral test-only password

	for _, u := range []struct{ name, pass, zone, role string }{
		{"editor-bkp", editorInitPass, "nsec3.backup.test", "editor"},
		{"viewer-bkp", viewerInitPass, "nsec.backup.test", "viewer"},
	} {
		code, raw, _, err := cli.doJSON(ctx, http.MethodPost, "/api/v1/users", adminCookie, "", "", "", map[string]any{
			"username":      u.name,
			"email":         u.name + "@backup.test",
			"administrator": false,
			"password":      u.pass,
		})
		if err != nil || code != http.StatusCreated {
			return fmt.Errorf("create user %s: status=%d err=%w body=%s", u.name, code, err, raw)
		}
		code, raw, _, err = cli.doJSON(ctx, http.MethodPut, "/api/v1/users/"+u.name+"/permissions/"+u.zone, adminCookie, "", "", "*", map[string]any{
			"role": u.role,
		})
		if err != nil || (code != http.StatusOK && code != http.StatusCreated) {
			return fmt.Errorf("grant %s on %s: status=%d err=%w body=%s", u.role, u.zone, code, err, raw)
		}
	}

	editorCookie, err := cli.signInAndSetPermanentPassword(ctx, "editor-bkp", editorInitPass, editorPermPass)
	if err != nil {
		return err
	}
	editorToken, err := cli.createToken(ctx, editorCookie, "editor-bkp-tok", "editor", []string{"nsec3.backup.test"})
	if err != nil {
		return err
	}

	viewerCookie, err := cli.signInAndSetPermanentPassword(ctx, "viewer-bkp", viewerInitPass, viewerPermPass)
	if err != nil {
		return err
	}
	viewerToken, err := cli.createToken(ctx, viewerCookie, "viewer-bkp-tok", "viewer", []string{"nsec.backup.test"})
	if err != nil {
		return err
	}

	// Capture DS records and signed DNS answers from origin server.
	st := backupState{
		OrigServerID: *serverID,
		AdminUser:    *user,
		AdminPass:    permAdminPass,
		AdminToken:   adminToken,
		EditorUser:   "editor-bkp",
		EditorPass:   editorPermPass,
		EditorToken:  editorToken,
		ViewerUser:   "viewer-bkp",
		ViewerPass:   viewerPermPass,
		ViewerToken:  viewerToken,
		TSIGKeyName:  tsigKeyName,
		TSIGSecret:   tsigSecret,
		Zones:        make(map[string]dnssecState),
		DNSAnswers:   make(map[string][]string),
	}
	for _, z := range []string{"nsec3.backup.test", "nsec.backup.test"} {
		ds, _, err := cli.getDNSSEC(ctx, adminToken, z)
		if err != nil {
			return err
		}
		if len(ds.Keys) == 0 {
			return fmt.Errorf("zone %s has no DNSSEC keys after enabling DNSSEC", z)
		}
		if len(ds.DS) == 0 {
			computed, err := computeDSFromKeys(z, ds.Keys)
			if err != nil {
				return err
			}
			ds.DS = computed
		}
		st.Zones[z] = ds
	}
	if st.Zones["nsec3.backup.test"].Denial != "nsec3" || st.Zones["nsec.backup.test"].Denial != "nsec" {
		return fmt.Errorf("unexpected denial modes: nsec3=%q nsec=%q",
			st.Zones["nsec3.backup.test"].Denial, st.Zones["nsec.backup.test"].Denial)
	}

	dnsChecks := []struct {
		key   string
		fqdn  string
		qtype dns.Type
		want  []string
	}{
		{"www.nsec3.backup.test./A", "www.nsec3.backup.test.", dns.TypeA, []string{"192.0.2.10", "192.0.2.11"}},
		{"txt.nsec3.backup.test./TXT", "txt.nsec3.backup.test.", dns.TypeTXT, []string{`"backup-e2e-nsec3-record"`}},
		{"app.nsec.backup.test./A", "app.nsec.backup.test.", dns.TypeA, []string{"198.51.100.20"}},
		{"info.nsec.backup.test./TXT", "info.nsec.backup.test.", dns.TypeTXT, []string{`"backup-e2e-nsec-record"`}},
	}
	for _, dc := range dnsChecks {
		if err := waitDNSAnswer(ctx, *dnsAddr, dc.fqdn, dc.qtype, dns.RCodeNoError, dc.want, true, 15*time.Second); err != nil {
			return fmt.Errorf("origin DNS check failed: %w", err)
		}
		st.DNSAnswers[dc.key] = dc.want
	}
	// Also capture DNSKEY sets for both zones so we can compare exact public keys after restore.
	for _, z := range []string{"nsec3.backup.test.", "nsec.backup.test."} {
		rcode, keys, hasRRSIG, err := queryDNS(ctx, *dnsAddr, z, dns.TypeDNSKEY)
		if err != nil || rcode != dns.RCodeNoError || len(keys) == 0 || !hasRRSIG {
			return fmt.Errorf("origin DNSKEY %s: rcode=%s len=%d rrsig=%t err=%w", z, rcode, len(keys), hasRRSIG, err)
		}
		st.DNSAnswers[z+"/DNSKEY"] = keys
	}

	encoded, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*stateOut, encoded, 0o600); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "backup: provisioned orig1 (2 signed zones NSEC3+NSEC, 2 TSIG keys, 3 accounts, 3 tokens, DS tags %d & %d)\n",
		st.Zones["nsec3.backup.test"].DS[0].KeyTag, st.Zones["nsec.backup.test"].DS[0].KeyTag)
	return nil
}

func cmdS3Download(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("s3-download", flag.ContinueOnError)
	endpoint := fs.String("endpoint", "", "S3 endpoint URL")
	bucket := fs.String("bucket", "", "S3 bucket")
	region := fs.String("region", "us-east-1", "S3 region")
	access := fs.String("access", "", "S3 access key")
	secret := fs.String("secret", "", "S3 secret key")
	key := fs.String("key", "", "S3 object key")
	outFile := fs.String("out", "", "destination file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *endpoint == "" || *bucket == "" || *access == "" || *secret == "" || *key == "" || *outFile == "" {
		return errors.New("s3-download requires -endpoint, -bucket, -access, -secret, -key, and -out")
	}
	data, err := s3DownloadIndependent(ctx, *endpoint, *bucket, *region, *access, *secret, *key, nil)
	if err != nil {
		return err
	}
	if len(data) < 64 {
		return fmt.Errorf("downloaded S3 backup too small (%d bytes)", len(data))
	}
	// Prove the backup object stored in S3 is encrypted (no SQLite header or zone plaintext).
	if err := assertNoPlaintextLeak(data, []string{"SQLite format 3", "nsec3.backup.test", "nsec.backup.test", "backup-e2e-nsec3-record"}); err != nil {
		return err
	}
	if err := os.WriteFile(*outFile, data, 0o644); err != nil { //nolint:gosec // G306: mounted read-only into restore container user 10001
		return err
	}
	_, _ = fmt.Fprintf(out, "backup: downloaded encrypted backup from S3 (%s, %d bytes, verified no plaintext leak)\n", *key, len(data))
	return nil
}

func cmdTamper(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("tamper", flag.ContinueOnError)
	inPath := fs.String("in", "", "input backup file")
	outBody := fs.String("out-body", "", "output file with 1 bit flipped in ciphertext")
	outHdr := fs.String("out-hdr", "", "output file with 1 bit flipped in header AAD (CreatedAt)")
	outSchema := fs.String("out-schema", "", "optional output file with 1 bit flipped in schema version")
	checkEmpty := fs.String("check-empty", "", "optional directory that must remain empty")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *checkEmpty != "" {
		return checkEmptyDir(*checkEmpty)
	}
	if *inPath == "" || *outBody == "" || *outHdr == "" {
		return errors.New("tamper requires -in, -out-body, and -out-hdr (or -check-empty)")
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		return err
	}
	if len(raw) < 40 {
		return fmt.Errorf("backup file too short (%d bytes)", len(raw))
	}
	bodyCopy := append([]byte(nil), raw...)
	bodyCopy[len(bodyCopy)-1] ^= 0x01
	if err := os.WriteFile(*outBody, bodyCopy, 0o644); err != nil { //nolint:gosec // G306: test artifact mounted into container
		return err
	}
	// Flip 1 bit of CreatedAt (bytes 14..21), which parseHeader accepts unconditionally so
	// rejection proves AES-256-GCM AAD authentication over the header.
	hdrCopy := append([]byte(nil), raw...)
	hdrCopy[21] ^= 0x01
	if err := os.WriteFile(*outHdr, hdrCopy, 0o644); err != nil { //nolint:gosec // G306: test artifact mounted into container
		return err
	}
	if *outSchema != "" {
		schemaCopy := append([]byte(nil), raw...)
		schemaCopy[10] ^= 0x01
		if err := os.WriteFile(*outSchema, schemaCopy, 0o644); err != nil { //nolint:gosec // G306: test artifact mounted into container
			return err
		}
	}
	_, _ = fmt.Fprintf(out, "backup: created 1-bit tampered copies (%s, %s)\n", *outBody, *outHdr)
	return nil
}

func loadState(path string) (backupState, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: test state file
	if err != nil {
		return backupState{}, err
	}
	var st backupState
	if err := json.Unmarshal(raw, &st); err != nil {
		return backupState{}, err
	}
	return st, nil
}

func cmdVerifyRestored(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify-restored", flag.ContinueOnError)
	apiURL := fs.String("api", "", "new1 HTTPS API URL")
	dnsAddr := fs.String("dns", "", "new1 DNS UDP address")
	peerAPI := fs.String("peer-api", "", "new2 HTTPS API URL")
	peerDNS := fs.String("peer-dns", "", "new2 DNS UDP address")
	caPath := fs.String("ca", "", "CA cert path")
	statePath := fs.String("state", "", "state JSON path")
	newID := fs.String("new-server-id", "", "new1 ServerID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *apiURL == "" || *dnsAddr == "" || *peerAPI == "" || *peerDNS == "" || *statePath == "" || *newID == "" {
		return errors.New("verify-restored requires -api, -dns, -peer-api, -peer-dns, -state, and -new-server-id")
	}
	st, err := loadState(*statePath)
	if err != nil {
		return err
	}
	if *newID == st.OrigServerID {
		return fmt.Errorf("restored server kept original ServerID %s; must get a new ServerID (specs/015:45)", *newID)
	}
	hc, err := newHTTPClientWithCA(*caPath, 20*time.Second)
	if err != nil {
		return err
	}

	// Verify both new1 (restored founder) and new2 (fresh empty peer joined to new group).
	nodes := []struct {
		name string
		api  *apiClient
		dns  string
	}{
		{"new1", &apiClient{base: *apiURL, http: hc}, *dnsAddr},
		{"new2", &apiClient{base: *peerAPI, http: hc}, *peerDNS},
	}

	for _, n := range nodes {
		// 1. Exact same DS records (from API or derived from DNSKEY) and denial mode on both signed zones.
		for zone, wantDS := range st.Zones {
			got, _, err := n.api.getDNSSEC(ctx, st.AdminToken, zone)
			if err != nil {
				return fmt.Errorf("%s: %w", n.name, err)
			}
			gotDS := got.DS
			if len(gotDS) == 0 && len(got.Keys) > 0 {
				gotDS, err = computeDSFromKeys(zone, got.Keys)
				if err != nil {
					return fmt.Errorf("%s: %w", n.name, err)
				}
			}
			if !equalDS(gotDS, wantDS.DS) {
				return fmt.Errorf("%s: zone %s DS mismatch: got %+v, want %+v", n.name, zone, gotDS, wantDS.DS)
			}
			if got.Denial != wantDS.Denial {
				return fmt.Errorf("%s: zone %s denial=%q, want %q", n.name, zone, got.Denial, wantDS.Denial)
			}
		}

		// 2. Identical signed DNS answers (DO=1) including DNSKEY and RRsets.
		dnsExpect := []struct {
			key   string
			fqdn  string
			qtype dns.Type
		}{
			{"www.nsec3.backup.test./A", "www.nsec3.backup.test.", dns.TypeA},
			{"txt.nsec3.backup.test./TXT", "txt.nsec3.backup.test.", dns.TypeTXT},
			{"app.nsec.backup.test./A", "app.nsec.backup.test.", dns.TypeA},
			{"info.nsec.backup.test./TXT", "info.nsec.backup.test.", dns.TypeTXT},
			{"nsec3.backup.test./DNSKEY", "nsec3.backup.test.", dns.TypeDNSKEY},
			{"nsec.backup.test./DNSKEY", "nsec.backup.test.", dns.TypeDNSKEY},
		}
		for _, de := range dnsExpect {
			if err := waitDNSAnswer(ctx, n.dns, de.fqdn, de.qtype, dns.RCodeNoError, st.DNSAnswers[de.key], true, 20*time.Second); err != nil {
				return fmt.Errorf("%s: %w", n.name, err)
			}
		}

		// 3. Restored TSIG key exists.
		code, raw, _, err := n.api.doJSON(ctx, http.MethodGet, "/api/v1/zones/nsec3.backup.test/tsig-keys", "", st.AdminToken, "", "", nil)
		if err != nil || code != http.StatusOK || !strings.Contains(string(raw), st.TSIGKeyName) {
			return fmt.Errorf("%s: restored TSIG key %q missing: status=%d err=%w body=%s", n.name, st.TSIGKeyName, code, err, raw)
		}
	}

	// 3b. Exercise the restored TSIG key (re-encrypted under new1's fresh master.key without the
	// old master.key) by signing a real RFC 2136 DNS UPDATE against new1 and confirming it serves
	// and propagates to new2 with DNSSEC signatures.
	if st.TSIGKeyName == "" || st.TSIGSecret == "" {
		return errors.New("state missing TSIG key name or secret for post-restore DNS UPDATE check")
	}
	if err := sendSignedUpdate(ctx, *dnsAddr, "nsec3.backup.test.", "tsig-restored.nsec3.backup.test.", "192.0.2.88", st.TSIGKeyName+".", st.TSIGSecret); err != nil {
		return fmt.Errorf("restored TSIG DNS UPDATE on new1 failed: %w", err)
	}
	for _, n := range nodes {
		if err := waitDNSAnswer(ctx, n.dns, "tsig-restored.nsec3.backup.test.", dns.TypeA, dns.RCodeNoError, []string{"192.0.2.88"}, true, 15*time.Second); err != nil {
			return fmt.Errorf("%s: TSIG-updated record did not serve/sync after --new-group restore: %w", n.name, err)
		}
	}

	// 4. Restored accounts and API tokens work with their original permissions.
	new1API := nodes[0].api
	// Viewer token reads nsec.backup.test and is refused on write.
	code, raw, _, err := new1API.doJSON(ctx, http.MethodGet, "/api/v1/zones/nsec.backup.test", "", st.ViewerToken, "", "", nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("restored viewer token GET zone failed: status=%d err=%w body=%s", code, err, raw)
	}
	code, _, _, err = new1API.doJSON(ctx, http.MethodPut, "/api/v1/zones/nsec.backup.test/rrsets/nope/A", "", st.ViewerToken, "", "*", map[string]any{
		"records": []string{"192.0.2.99"},
	})
	if err != nil || code != http.StatusForbidden {
		return fmt.Errorf("restored viewer token PUT should be 403, got status=%d err=%w", code, err)
	}
	// Editor token edits nsec3.backup.test and propagates to new2.
	code, raw, _, err = new1API.doJSON(ctx, http.MethodPut, "/api/v1/zones/nsec3.backup.test/rrsets/postrestore/A", "", st.EditorToken, "", "*", map[string]any{
		"ttl":     120,
		"records": []string{"192.0.2.77"},
	})
	if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
		return fmt.Errorf("restored editor token PUT failed: status=%d err=%w body=%s", code, err, raw)
	}
	if err := waitDNSAnswer(ctx, *peerDNS, "postrestore.nsec3.backup.test.", dns.TypeA, dns.RCodeNoError, []string{"192.0.2.77"}, true, 15*time.Second); err != nil {
		return fmt.Errorf("post-restore edit did not sync from new1 to new2: %w", err)
	}
	// Restored editor password login also works.
	if _, err := new1API.signInAndSetPermanentPassword(ctx, st.EditorUser, st.EditorPass, st.EditorPass); err != nil {
		return fmt.Errorf("restored editor password login failed: %w", err)
	}

	_, _ = fmt.Fprintf(out, "backup: --new-group verified (new ServerID %s != %s, identical DS & DNSKEY on new1+new2, accounts/tokens/TSIG working, new2 synced)\n",
		*newID, st.OrigServerID)
	return nil
}

func cmdDeleteZone(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("delete-zone", flag.ContinueOnError)
	apiURL := fs.String("api", "", "HTTPS API URL")
	caPath := fs.String("ca", "", "CA cert path")
	statePath := fs.String("state", "", "state JSON path")
	zone := fs.String("zone", "", "zone to delete")
	dnsCSV := fs.String("dns", "", "comma-separated DNS UDP addresses to confirm REFUSED")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *apiURL == "" || *statePath == "" || *zone == "" {
		return errors.New("delete-zone requires -api, -state, and -zone")
	}
	st, err := loadState(*statePath)
	if err != nil {
		return err
	}
	hc, err := newHTTPClientWithCA(*caPath, 20*time.Second)
	if err != nil {
		return err
	}
	cli := &apiClient{base: *apiURL, http: hc}
	code, raw, hdr, err := cli.doJSON(ctx, http.MethodGet, "/api/v1/zones/"+*zone, "", st.AdminToken, "", "", nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("get zone %s before delete: status=%d err=%w body=%s", *zone, code, err, raw)
	}
	etag := strings.Trim(hdr.Get("ETag"), `"`)
	code, raw, _, err = cli.doJSON(ctx, http.MethodDelete, "/api/v1/zones/"+*zone, "", st.AdminToken, etag, "", nil)
	if err != nil || code != http.StatusNoContent {
		return fmt.Errorf("delete zone %s: status=%d err=%w body=%s", *zone, code, err, raw)
	}
	for addr := range strings.SplitSeq(*dnsCSV, ",") {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		if err := waitDNSAnswer(ctx, addr, "app."+*zone+".", dns.TypeA, dns.RCodeRefused, nil, false, 15*time.Second); err != nil {
			return fmt.Errorf("deleted zone %s still answered at %s: %w", *zone, addr, err)
		}
	}
	_, _ = fmt.Fprintf(out, "backup: deleted zone %s and confirmed removal across group\n", *zone)
	return nil
}

func cmdVerifyZoneRestored(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify-zone-restored", flag.ContinueOnError)
	dnsCSV := fs.String("dns", "", "comma-separated DNS UDP addresses")
	statePath := fs.String("state", "", "state JSON path")
	zone := fs.String("zone", "", "restored zone name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dnsCSV == "" || *statePath == "" || *zone == "" {
		return errors.New("verify-zone-restored requires -dns, -state, and -zone")
	}
	st, err := loadState(*statePath)
	if err != nil {
		return err
	}
	for addr := range strings.SplitSeq(*dnsCSV, ",") {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		if err := waitDNSAnswer(ctx, addr, "app."+*zone+".", dns.TypeA, dns.RCodeNoError, st.DNSAnswers["app."+*zone+"./A"], false, 20*time.Second); err != nil {
			return err
		}
		if err := waitDNSAnswer(ctx, addr, "info."+*zone+".", dns.TypeTXT, dns.RCodeNoError, st.DNSAnswers["info."+*zone+"./TXT"], false, 20*time.Second); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(out, "backup: --zone %s restored and propagated to all peers\n", *zone)
	return nil
}

func cmdSetupSelfACMEDNS(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("setup-selfacme-dns", flag.ContinueOnError)
	apiURL := fs.String("api", "", "DNS server HTTPS API URL")
	dnsAddr := fs.String("dns", "", "DNS UDP address")
	caPath := fs.String("ca", "", "CA cert path")
	statePath := fs.String("state", "", "state JSON path")
	http01IP := fs.String("http01-ip", "", "IP of acme-http01 container")
	alpn01IP := fs.String("alpn01-ip", "", "IP of acme-alpn01 container")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *apiURL == "" || *dnsAddr == "" || *statePath == "" || *http01IP == "" || *alpn01IP == "" {
		return errors.New("setup-selfacme-dns requires -api, -dns, -state, -http01-ip, and -alpn01-ip")
	}
	st, err := loadState(*statePath)
	if err != nil {
		return err
	}
	hc, err := newHTTPClientWithCA(*caPath, 20*time.Second)
	if err != nil {
		return err
	}
	cli := &apiClient{base: *apiURL, http: hc}

	code, raw, _, err := cli.doJSON(ctx, http.MethodPost, "/api/v1/zones", "", st.AdminToken, "", "", map[string]any{
		"names":       []string{"selfacme.test"},
		"nameservers": []string{"ns1.selfacme.test."},
		"contact":     "hostmaster.selfacme.test.",
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create selfacme.test: status=%d err=%w body=%s", code, err, raw)
	}
	for _, rec := range []struct{ name, ip string }{
		{"http01", *http01IP},
		{"alpn01", *alpn01IP},
	} {
		code, raw, _, err := cli.doJSON(ctx, http.MethodPut, "/api/v1/zones/selfacme.test/rrsets/"+rec.name+"/A", "", st.AdminToken, "", "*", map[string]any{
			"ttl":     60,
			"records": []string{rec.ip},
		})
		if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
			return fmt.Errorf("put %s.selfacme.test A: status=%d err=%w body=%s", rec.name, code, err, raw)
		}
		if err := waitDNSAnswer(ctx, *dnsAddr, rec.name+".selfacme.test.", dns.TypeA, dns.RCodeNoError, []string{rec.ip}, false, 10*time.Second); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(out, "backup: configured selfacme.test DNS (http01=%s, alpn01=%s)\n", *http01IP, *alpn01IP)
	return nil
}

func cmdVerifySelfACME(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify-selfacme", flag.ContinueOnError)
	label := fs.String("label", "", "challenge label")
	httpsAddr := fs.String("https", "", "published HTTPS host:port")
	serverName := fs.String("server-name", "", "expected certificate hostname")
	metricsURL := fs.String("metrics", "", "metrics URL")
	pebbleMgmt := fs.String("pebble-mgmt", "", "Pebble management URL")
	caPath := fs.String("ca", "", "CA cert path for Pebble management TLS")
	timeout := fs.Duration("timeout", 45*time.Second, "issuance wait timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *label == "" || *httpsAddr == "" || *serverName == "" || *pebbleMgmt == "" {
		return errors.New("verify-selfacme requires -label, -https, -server-name, and -pebble-mgmt")
	}
	return verifySelfACMEServer(ctx, *label, *httpsAddr, *serverName, *metricsURL, *pebbleMgmt, *caPath, *timeout, out)
}

func cmdCheckMetrics(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("check-metrics", flag.ContinueOnError)
	metricsURL := fs.String("metrics", "", "metrics base URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *metricsURL == "" {
		return errors.New("check-metrics requires -metrics")
	}
	return checkBackupMetrics(ctx, *metricsURL, out)
}

func cmdPickIPs(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("pick-ips", flag.ContinueOnError)
	subnet := fs.String("subnet", "", "Docker bridge IPv4 CIDR subnet")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *subnet == "" {
		return errors.New("pick-ips requires -subnet")
	}
	ip1, ip2, err := pickSubnetIPs(*subnet)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "%s %s\n", ip1, ip2)
	return nil
}

func cmdCheckCLI(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("check-cli", flag.ContinueOnError)
	kind := fs.String("kind", "", "CLI JSON kind: status|create|list|verify|restore-new|restore-zone")
	file := fs.String("file", "", "JSON output file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kind == "" || *file == "" {
		return errors.New("check-cli requires -kind and -file")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	switch *kind {
	case "status":
		var v struct {
			ServerID string `json:"server_id"`
			Ready    bool   `json:"ready"`
			Error    string `json:"error"`
		}
		if err := json.Unmarshal(raw, &v); err != nil || v.Error != "" || v.ServerID == "" || !v.Ready {
			return fmt.Errorf("invalid status JSON: err=%w body=%s", err, raw)
		}
		_, _ = fmt.Fprintln(out, v.ServerID)
		return nil
	case "create":
		var v struct {
			Backup *struct {
				Path       string `json:"path"`
				SizeBytes  int64  `json:"size_bytes"`
				S3Uploaded bool   `json:"s3_uploaded"`
				S3Key      string `json:"s3_key"`
				S3Error    string `json:"s3_error"`
			} `json:"backup"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(raw, &v); err != nil || v.Error != "" || v.Backup == nil ||
			!v.Backup.S3Uploaded || v.Backup.S3Key == "" || v.Backup.Path == "" || v.Backup.SizeBytes <= 0 {
			return fmt.Errorf("invalid backup create JSON: err=%w body=%s", err, raw)
		}
		_, _ = fmt.Fprintf(out, "%s %s\n", v.Backup.Path, v.Backup.S3Key)
		return nil
	case "list":
		var v struct {
			Backups []struct {
				Destination string `json:"destination"`
				Name        string `json:"name"`
				SizeBytes   int64  `json:"size_bytes"`
			} `json:"backups"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(raw, &v); err != nil || v.Error != "" {
			return fmt.Errorf("invalid backup list JSON: err=%w body=%s", err, raw)
		}
		hasLocal, hasS3 := false, false
		for _, b := range v.Backups {
			if b.Destination == "local" && b.SizeBytes > 0 {
				hasLocal = true
			}
			if b.Destination == "s3" && b.SizeBytes > 0 {
				hasS3 = true
			}
		}
		if !hasLocal || !hasS3 {
			return fmt.Errorf("backup list missing destinations (local=%t, s3=%t): %s", hasLocal, hasS3, raw)
		}
		_, _ = fmt.Fprintf(out, "backup: list verified (%d entries, local+s3 present)\n", len(v.Backups))
		return nil
	case "verify":
		var v struct {
			Valid  bool `json:"valid"`
			Backup *struct {
				Zones    int `json:"zones"`
				RRsets   int `json:"rrsets"`
				Accounts int `json:"accounts"`
				Batches  int `json:"batches"`
			} `json:"backup"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(raw, &v); err != nil || v.Error != "" || !v.Valid || v.Backup == nil ||
			v.Backup.Zones < 2 || v.Backup.RRsets < 6 || v.Backup.Accounts < 3 || v.Backup.Batches < 1 {
			return fmt.Errorf("invalid backup verify JSON: err=%w body=%s", err, raw)
		}
		_, _ = fmt.Fprintf(out, "backup: verify passed (zones=%d rrsets=%d accounts=%d batches=%d)\n",
			v.Backup.Zones, v.Backup.RRsets, v.Backup.Accounts, v.Backup.Batches)
		return nil
	case "restore-new":
		var v struct {
			Mode     string `json:"mode"`
			NewGroup *struct {
				NewServerID store.ServerID `json:"new_server_id"`
			} `json:"new_group"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(raw, &v); err != nil || v.Error != "" || v.Mode != "new-group" || v.NewGroup == nil || v.NewGroup.NewServerID == 0 {
			return fmt.Errorf("invalid backup restore --new-group JSON: err=%w body=%s", err, raw)
		}
		_, _ = fmt.Fprintln(out, v.NewGroup.NewServerID.String())
		return nil
	case "restore-zone":
		var v struct {
			Mode        string `json:"mode"`
			ZoneRestore *struct {
				Zone           string `json:"zone"`
				Created        bool   `json:"created"`
				RRsetsRestored int    `json:"rrsets_restored"`
			} `json:"zone_restore"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(raw, &v); err != nil || v.Error != "" || v.Mode != "zone" || v.ZoneRestore == nil ||
			!v.ZoneRestore.Created || v.ZoneRestore.RRsetsRestored <= 0 {
			return fmt.Errorf("invalid backup restore --zone JSON: err=%w body=%s", err, raw)
		}
		_, _ = fmt.Fprintf(out, "backup: restore --zone %s applied (%d rrsets)\n", v.ZoneRestore.Zone, v.ZoneRestore.RRsetsRestored)
		return nil
	default:
		return fmt.Errorf("unknown check-cli kind %q", *kind)
	}
}

var _ = slices.Equal[[]string]

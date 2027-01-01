package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	certPullHTTPTimeout = 30 * time.Second
	certPullMaxBody     = 8 << 20 // 8 MiB
	certETagFilename    = ".udns-etag"
	maxTokenFileBytes   = 4096
)

type certLocalRequest struct {
	Zone      string `json:"zone"`
	CertID    string `json:"cert_id,omitempty"`
	TimeoutMS int64  `json:"timeout_ms,omitempty"`
}

type certLocalStatusResult struct {
	Zone           string                `json:"zone"`
	CertID         string                `json:"cert_id"`
	Scope          string                `json:"scope,omitempty"`
	Mode           string                `json:"mode,omitempty"`
	Enabled        bool                  `json:"enabled"`
	DNS01Enabled   bool                  `json:"dns01_enabled"`
	Profile        string                `json:"profile,omitempty"`
	Status         string                `json:"status"`
	CurrentVersion uint64                `json:"current_version"`
	KeyID          string                `json:"key_id,omitempty"`
	KeyVersion     uint64                `json:"key_version,omitempty"`
	KeyAlgorithm   string                `json:"key_algorithm,omitempty"`
	SANs           []string              `json:"sans,omitempty"`
	Issuer         string                `json:"issuer,omitempty"`
	Serial         string                `json:"serial,omitempty"`
	NotBefore      *time.Time            `json:"not_before,omitempty"`
	NotAfter       *time.Time            `json:"not_after,omitempty"`
	ETag           string                `json:"etag,omitempty"`
	Hashes         *store.ZoneCertHashes `json:"hashes,omitempty"`
	LastError      string                `json:"last_error,omitempty"`
	LastErrorCode  string                `json:"last_error_code,omitempty"`
	FailureCount   int                   `json:"failure_count,omitempty"`
	NextAttemptAt  *time.Time            `json:"next_attempt_at,omitempty"`
	Error          string                `json:"error,omitempty"`
}

type certPullResult struct {
	Zone          string     `json:"zone"`
	CertID        string     `json:"cert_id"`
	Status        string     `json:"status"` // "updated" or "not_modified"
	Version       uint64     `json:"version,omitempty"`
	ETag          string     `json:"etag,omitempty"`
	KeyAlgorithm  string     `json:"key_algorithm,omitempty"`
	NotAfter      *time.Time `json:"not_after,omitempty"`
	OutDir        string     `json:"out_dir"`
	ReloadRan     bool       `json:"reload_ran"`
	ReloadCommand string     `json:"reload_command,omitempty"`
}

func certLocalStatusFromRecord(rec store.ZoneCertificateRecord) certLocalStatusResult {
	d := rec.Data
	st := string(d.Status)
	if st == "" {
		st = string(store.ZoneCertStatusDisabled)
	}
	return certLocalStatusResult{
		Zone:           strings.TrimSuffix(rec.Zone.Lower().String(), "."),
		CertID:         rec.CertID,
		Scope:          string(d.Scope),
		Mode:           string(d.Mode),
		Enabled:        d.Enabled,
		DNS01Enabled:   d.DNS01Enabled,
		Profile:        d.Profile,
		Status:         st,
		CurrentVersion: d.CurrentVersion,
		KeyID:          d.KeyID,
		KeyVersion:     d.KeyVersion,
		KeyAlgorithm:   d.KeyAlgorithm,
		SANs:           d.SANs,
		Issuer:         d.Issuer,
		Serial:         d.Serial,
		NotBefore:      d.NotBefore,
		NotAfter:       d.NotAfter,
		ETag:           d.ETag,
		Hashes:         d.Hashes,
		LastError:      d.LastError,
		LastErrorCode:  d.LastErrorCode,
		FailureCount:   d.FailureCount,
		NextAttemptAt:  d.NextAttemptAt,
	}
}

func (s *server) handleCertStatusLocal(ctx context.Context, req certLocalRequest) certLocalStatusResult {
	zone, err := dns.ParseName(strings.TrimSpace(req.Zone))
	if err != nil || zone.IsRoot() {
		return certLocalStatusResult{Error: "invalid zone name"}
	}
	zone = zone.Lower()
	certID := normalizeCLICertID(req.CertID)
	if _, ok := s.db.ZoneInfo(store.ZoneKey(zone)); !ok {
		return certLocalStatusResult{Error: fmt.Sprintf("zone %s not found", strings.TrimSuffix(zone.String(), "."))}
	}
	rec, err := s.db.GetZoneCertificate(ctx, zone, certID)
	if errors.Is(err, store.ErrNotFound) {
		if certID == store.DefaultZoneCertID {
			return certLocalStatusResult{
				Zone:   strings.TrimSuffix(zone.String(), "."),
				CertID: store.DefaultZoneCertID,
				Scope:  string(store.ZoneCertScopeZone),
				Mode:   string(store.ZoneCertModeACME),
				Status: string(store.ZoneCertStatusDisabled),
			}
		}
		return certLocalStatusResult{Error: fmt.Sprintf("certificate %q not found in zone %s", certID, strings.TrimSuffix(zone.String(), "."))}
	}
	if err != nil {
		return certLocalStatusResult{Error: err.Error()}
	}
	return certLocalStatusFromRecord(rec)
}

func (s *server) handleCertRenewLocal(ctx context.Context, req certLocalRequest) certLocalStatusResult {
	zone, err := dns.ParseName(strings.TrimSpace(req.Zone))
	if err != nil || zone.IsRoot() {
		return certLocalStatusResult{Error: "invalid zone name"}
	}
	zone = zone.Lower()
	certID := normalizeCLICertID(req.CertID)
	if s.zoneCertCoord == nil {
		return certLocalStatusResult{Error: "zone certificates coordinator is not initialized"}
	}
	if err := s.zoneCertCoord.RenewNow(ctx, zone, certID); err != nil {
		return certLocalStatusResult{Error: err.Error()}
	}
	return s.handleCertStatusLocal(ctx, req)
}

func normalizeCLICertID(raw string) string {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if s == "" {
		return store.DefaultZoneCertID
	}
	return s
}

func runCertStatus(sys *system, args []string) int {
	fs := newFlagSet("cert status", "--zone <zone> [--cert <id>] [--config <file>] [--json]",
		"Show the current status of a zone or record TLS certificate via the local server socket (or offline database).")
	cfgPath := fs.configFlag()
	zoneFlag := fs.String("zone", "", "DNS zone name (required)")
	certFlag := fs.String("cert", store.DefaultZoneCertID, "certificate identifier (default or record FQDN)")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if strings.TrimSpace(*zoneFlag) == "" {
		code, _ := fs.fail(sys, programName+" cert status: --zone is required\n")
		return code
	}
	if code, done := fs.checkConfig(sys, *cfgPath); done {
		return code
	}
	cfg, _, err := sys.loadConfig(*cfgPath)
	if err != nil {
		printf(sys.stderr, "%s cert status: %v\n", programName, err)
		return exitFailure
	}
	req := certLocalRequest{Zone: *zoneFlag, CertID: normalizeCLICertID(*certFlag)}
	ctx, cancel := context.WithTimeout(context.Background(), localTime)
	defer cancel()

	var res certLocalStatusResult
	askErr := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, localCertStatus, req, &res)
	if askErr != nil {
		if !isSocketUnavailable(askErr) {
			printf(sys.stderr, "%s cert status: %v\n", programName, askErr)
			return exitFailure
		}
		db, msg := sys.openOfflineDatabase(ctx, cfg.DataDir, askErr)
		if msg != "" {
			printf(sys.stderr, "%s cert status: %s\n", programName, msg)
			return exitFailure
		}
		res = (&server{db: db}).handleCertStatusLocal(ctx, req)
		_ = db.Close()
	}
	if res.Error != "" {
		if *asJSON {
			return writeJSON(sys, "cert status", res, exitFailure)
		}
		printf(sys.stderr, "%s cert status: %s\n", programName, res.Error)
		return exitFailure
	}
	if *asJSON {
		return writeJSON(sys, "cert status", res, exitOK)
	}
	printCertStatusHuman(sys.stdout, res)
	return exitOK
}

func runCertRenew(sys *system, args []string) int {
	fs := newFlagSet("cert renew", "--zone <zone> [--cert <id>] [--config <file>] [--timeout <duration>] [--json]",
		"Trigger immediate delegation check, issuance, or renewal for a zone or record certificate on the running server.")
	cfgPath := fs.configFlag()
	zoneFlag := fs.String("zone", "", "DNS zone name (required)")
	certFlag := fs.String("cert", store.DefaultZoneCertID, "certificate identifier (default or record FQDN)")
	timeoutFlag := fs.Duration("timeout", 2*time.Minute, "maximum wait duration for renewal")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if strings.TrimSpace(*zoneFlag) == "" {
		code, _ := fs.fail(sys, programName+" cert renew: --zone is required\n")
		return code
	}
	if *timeoutFlag <= 0 {
		code, _ := fs.fail(sys, programName+" cert renew: --timeout must be positive\n")
		return code
	}
	if code, done := fs.checkConfig(sys, *cfgPath); done {
		return code
	}
	cfg, _, err := sys.loadConfig(*cfgPath)
	if err != nil {
		printf(sys.stderr, "%s cert renew: %v\n", programName, err)
		return exitFailure
	}
	req := certLocalRequest{
		Zone:      *zoneFlag,
		CertID:    normalizeCLICertID(*certFlag),
		TimeoutMS: timeoutFlag.Milliseconds(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeoutFlag+5*time.Second)
	defer cancel()

	var res certLocalStatusResult
	if err := localDoJSON(ctx, filepath.Join(cfg.DataDir, localSocket), http.MethodPost, localCertRenew, req, &res); err != nil {
		printf(sys.stderr, "%s cert renew: could not contact running server: %v\n", programName, err)
		return exitFailure
	}
	if res.Error != "" {
		if *asJSON {
			return writeJSON(sys, "cert renew", res, exitFailure)
		}
		printf(sys.stderr, "%s cert renew: %s\n", programName, res.Error)
		return exitFailure
	}
	if *asJSON {
		return writeJSON(sys, "cert renew", res, exitOK)
	}
	printCertStatusHuman(sys.stdout, res)
	return exitOK
}

func printCertStatusHuman(w io.Writer, res certLocalStatusResult) {
	printf(w, "Zone:            %s\n", res.Zone)
	printf(w, "Certificate ID:  %s\n", res.CertID)
	printf(w, "Status:          %s\n", res.Status)
	printf(w, "Mode:            %s (enabled=%t, dns01_enabled=%t)\n", res.Mode, res.Enabled, res.DNS01Enabled)
	if res.Profile != "" {
		printf(w, "Profile:         %s\n", res.Profile)
	}
	if res.CurrentVersion > 0 {
		printf(w, "Version:         v%d (key %s v%d, %s)\n", res.CurrentVersion, res.KeyID, res.KeyVersion, res.KeyAlgorithm)
	}
	if len(res.SANs) > 0 {
		printf(w, "SANs:            %s\n", strings.Join(res.SANs, ", "))
	}
	if res.Issuer != "" {
		printf(w, "Issuer:          %s\n", res.Issuer)
	}
	if res.NotAfter != nil {
		printf(w, "Valid Until:     %s\n", res.NotAfter.UTC().Format(time.RFC3339))
	}
	if res.ETag != "" {
		printf(w, "ETag:            %s\n", res.ETag)
	}
	if res.LastError != "" {
		printf(w, "Last Error:      %s (%s)\n", res.LastError, res.LastErrorCode)
	}
}

func runCertPull(sys *system, args []string) int {
	fs := newFlagSet("cert pull", "--url <url> --zone <zone> --out <dir> [--token <tok> | --token-file <file>] [--cert <id>] [--reload-cmd <cmd>] [--once | --watch --interval 5m] [--ca-file <pem>] [--json]",
		"Pull a zone or record TLS certificate bundle from a udns-server API with ETag/304 caching,\n"+
			"SHA-256 verification of all files, private/public key match validation, atomic file writes\n"+
			"(0600 on privkey.pem, 0644 on public files and SHA256SUMS), and optional post-update reload command.")
	urlFlag := fs.String("url", "", "API base URL (defaults to UDNS_API_URL)")
	tokenFlag := fs.String("token", "", "API bearer token (defaults to UDNS_API_TOKEN)")
	tokenFileFlag := fs.String("token-file", "", "file containing the API bearer token")
	zoneFlag := fs.String("zone", "", "DNS zone name (required)")
	certFlag := fs.String("cert", store.DefaultZoneCertID, "certificate identifier (default or record FQDN)")
	outFlag := fs.String("out", "", "output directory for PEM files and SHA256SUMS (required)")
	reloadCmdFlag := fs.String("reload-cmd", "", "shell command to execute only when files are updated")
	onceFlag := fs.Bool("once", true, "pull once and exit (default)")
	watchFlag := fs.Bool("watch", false, "continuously poll on --interval until interrupted")
	intervalFlag := fs.Duration("interval", 5*time.Minute, "poll interval in --watch mode")
	caFileFlag := fs.String("ca-file", "", "custom CA certificate PEM file for HTTPS")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}

	baseURL := strings.TrimSpace(*urlFlag)
	if baseURL == "" {
		if env, ok := sys.lookupEnv("UDNS_API_URL"); ok {
			baseURL = strings.TrimSpace(env)
		}
	}
	if baseURL == "" {
		code, _ := fs.fail(sys, programName+" cert pull: --url (or UDNS_API_URL) is required\n")
		return code
	}
	parsedURL, err := url.Parse(baseURL)
	if err != nil || (parsedURL.Scheme != "https" && parsedURL.Scheme != "http") || parsedURL.Host == "" {
		code, _ := fs.fail(sys, programName+" cert pull: --url must be a valid http(s) URL\n")
		return code
	}

	tokenVal := strings.TrimSpace(*tokenFlag)
	if *tokenFileFlag != "" {
		if tokenVal != "" {
			code, _ := fs.fail(sys, programName+" cert pull: specify only one of --token or --token-file\n")
			return code
		}
		tok, rerr := readCertPullTokenFile(*tokenFileFlag, sys.stderr)
		if rerr != nil {
			printf(sys.stderr, "%s cert pull: read --token-file: %v\n", programName, rerr)
			return exitFailure
		}
		tokenVal = tok
	}
	if tokenVal == "" {
		if env, ok := sys.lookupEnv("UDNS_API_TOKEN"); ok {
			tokenVal = strings.TrimSpace(env)
		}
	}
	if tokenVal == "" {
		code, _ := fs.fail(sys, programName+" cert pull: --token, --token-file, or UDNS_API_TOKEN is required\n")
		return code
	}
	zoneRaw := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(*zoneFlag)), ".")
	if zoneRaw == "" {
		code, _ := fs.fail(sys, programName+" cert pull: --zone is required\n")
		return code
	}
	outDir := strings.TrimSpace(*outFlag)
	if outDir == "" {
		code, _ := fs.fail(sys, programName+" cert pull: --out is required\n")
		return code
	}
	if parsedURL.Scheme == "http" && !isLoopbackHost(parsedURL.Hostname()) {
		printf(sys.stderr, "%s cert pull: warning: using unencrypted http:// for non-loopback host %q; bearer token and private key will be transmitted in plaintext\n", programName, parsedURL.Hostname())
	}
	if !*watchFlag && !*onceFlag {
		code, _ := fs.fail(sys, programName+" cert pull: cannot set both --once=false and --watch=false\n")
		return code
	}
	if *watchFlag && *intervalFlag <= 0 {
		code, _ := fs.fail(sys, programName+" cert pull: --interval must be positive\n")
		return code
	}
	certID := normalizeCLICertID(*certFlag)

	client, err := buildCertPullHTTPClient(*caFileFlag)
	if err != nil {
		printf(sys.stderr, "%s cert pull: %v\n", programName, err)
		return exitFailure
	}
	opts := certPullOptions{
		BaseURL:   strings.TrimRight(baseURL, "/"),
		Token:     tokenVal,
		Zone:      zoneRaw,
		CertID:    certID,
		OutDir:    outDir,
		ReloadCmd: *reloadCmdFlag,
		Client:    client,
	}

	if !*watchFlag && *onceFlag {
		res, perr := pullCertificateOnce(context.Background(), opts)
		if perr != nil {
			printf(sys.stderr, "%s cert pull: %v\n", programName, perr)
			return exitFailure
		}
		emitCertPullOutput(sys, *asJSON, res)
		return exitOK
	}

	sigs := sys.subscribe()
	defer sigs.release()
	for {
		res, perr := pullCertificateOnce(sigs.ctx, opts)
		if perr != nil {
			if sigs.ctx.Err() != nil {
				return exitOK
			}
			printf(sys.stderr, "%s cert pull: %v\n", programName, perr)
		} else {
			emitCertPullOutput(sys, *asJSON, res)
		}
		timer := sys.newTimer(*intervalFlag)
		select {
		case <-sigs.ctx.Done():
			timer.Stop()
			return exitOK
		case <-timer.C:
		}
	}
}

func readCertPullTokenFile(path string, stderr io.Writer) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: explicit user CLI --token-file path
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("must be a regular file")
	}
	if info.Size() > maxTokenFileBytes {
		return "", fmt.Errorf("exceeds maximum size of %d bytes", maxTokenFileBytes)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 && stderr != nil {
		printf(stderr, "%s cert pull: warning: --token-file %q has overly permissive mode %04o; recommend 0600\n", programName, path, perm)
	}
	rawTok, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	defer clear(rawTok)
	if err != nil {
		return "", err
	}
	if len(rawTok) > maxTokenFileBytes {
		return "", fmt.Errorf("exceeds maximum size of %d bytes", maxTokenFileBytes)
	}
	return strings.TrimSpace(string(rawTok)), nil
}

func emitCertPullOutput(sys *system, asJSON bool, res certPullResult) {
	if asJSON {
		_ = writeJSON(sys, "cert pull", res, exitOK)
		return
	}
	if res.Status == "not_modified" {
		printf(sys.stdout, "%s/%s: not modified (etag=%s)\n", res.Zone, res.CertID, res.ETag)
		return
	}
	printf(sys.stdout, "%s/%s: updated to v%d (%s) in %s (reload_ran=%t)\n",
		res.Zone, res.CertID, res.Version, res.KeyAlgorithm, res.OutDir, res.ReloadRan)
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.IsLoopback()
}

func normalizedOrigin(u *url.URL) (scheme, host, port string) {
	scheme = strings.ToLower(u.Scheme)
	host = strings.ToLower(u.Hostname())
	port = u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return scheme, host, port
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	as, ah, ap := normalizedOrigin(a)
	bs, bh, bp := normalizedOrigin(b)
	return as == bs && ah == bh && ap == bp
}

func buildCertPullHTTPClient(caFile string) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(caFile) != "" {
		pemBytes, err := os.ReadFile(caFile) //nolint:gosec // G304: explicit user CLI --ca-file path
		if err != nil {
			return nil, fmt.Errorf("read --ca-file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("--ca-file contains no valid PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout: certPullHTTPTimeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			for _, prev := range via {
				if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
					return errors.New("refusing redirect downgrade from https to http")
				}
			}
			if len(via) > 0 && !sameOrigin(via[0].URL, req.URL) {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}, nil
}

type certPullOptions struct {
	BaseURL   string
	Token     string
	Zone      string
	CertID    string
	OutDir    string
	ReloadCmd string
	Client    *http.Client
}

func buildBundleURL(baseURL, zone, certID string) string {
	b := strings.TrimRight(baseURL, "/")
	if !strings.HasSuffix(b, "/api/v1") {
		b += "/api/v1"
	}
	escZone := url.PathEscape(zone)
	if certID == "" || certID == store.DefaultZoneCertID {
		return b + "/zones/" + escZone + "/certificate/bundle"
	}
	return b + "/zones/" + escZone + "/certificates/" + url.PathEscape(certID) + "/bundle"
}

func pullCertificateOnce(ctx context.Context, opts certPullOptions) (certPullResult, error) {
	endpoint := buildBundleURL(opts.BaseURL, opts.Zone, opts.CertID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return certPullResult{}, err
	}
	req.Header.Set("Authorization", "Bearer "+opts.Token)
	req.Header.Set("Accept", "application/json")

	etagPath := filepath.Join(opts.OutDir, certETagFilename)
	var cachedETag string
	if raw, rerr := os.ReadFile(etagPath); rerr == nil { //nolint:gosec // G304: bounded to user --out directory
		cachedETag = strings.TrimSpace(string(raw))
		if cachedETag != "" {
			req.Header.Set("If-None-Match", cachedETag)
		}
	}

	resp, err := opts.Client.Do(req)
	if err != nil {
		return certPullResult{}, fmt.Errorf("request %s: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified {
		et := resp.Header.Get("ETag")
		if et == "" {
			et = cachedETag
		}
		return certPullResult{
			Zone:   opts.Zone,
			CertID: opts.CertID,
			Status: "not_modified",
			ETag:   et,
			OutDir: opts.OutDir,
		}, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, certPullMaxBody+1))
	defer clear(body)
	if err != nil {
		return certPullResult{}, fmt.Errorf("read response: %w", err)
	}
	if len(body) > certPullMaxBody {
		return certPullResult{}, errors.New("certificate bundle exceeds maximum allowed size")
	}
	if resp.StatusCode != http.StatusOK {
		var prob struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(body, &prob) == nil && prob.Code != "" {
			return certPullResult{}, fmt.Errorf("server returned %d (%s): %s", resp.StatusCode, prob.Code, prob.Detail)
		}
		return certPullResult{}, fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}

	var bundle struct {
		Zone         string                `json:"zone"`
		CertID       string                `json:"cert_id"`
		CertVersion  uint64                `json:"cert_version"`
		KeyAlgorithm string                `json:"key_algorithm"`
		NotAfter     *time.Time            `json:"not_after"`
		PrivateKey   string                `json:"private_key"`
		PublicKey    string                `json:"public_key"`
		Certificate  string                `json:"certificate"`
		Intermediate string                `json:"intermediate"`
		Fullchain    string                `json:"fullchain"`
		SHA256SUMS   string                `json:"sha256sums"`
		Hashes       *store.ZoneCertHashes `json:"hashes"`
		ETag         string                `json:"etag"`
	}
	if err := json.Unmarshal(body, &bundle); err != nil {
		return certPullResult{}, fmt.Errorf("decode bundle JSON: %w", err)
	}
	privBytes := []byte(bundle.PrivateKey)
	defer clear(privBytes)
	pubBytes := []byte(bundle.PublicKey)
	certBytes := []byte(bundle.Certificate)
	chainBytes := []byte(bundle.Intermediate)
	fullchainBytes := []byte(bundle.Fullchain)

	if len(privBytes) == 0 || len(pubBytes) == 0 || len(certBytes) == 0 || len(fullchainBytes) == 0 {
		return certPullResult{}, errors.New("incomplete certificate bundle received from server")
	}

	// 1. Validate ALL 6 SHA-256 hashes and SHA256SUMS integrity before touching disk (specs/025).
	computed := cert.ComputeZoneCertHashes(privBytes, pubBytes, certBytes, chainBytes, fullchainBytes)
	if bundle.Hashes == nil {
		return certPullResult{}, errors.New("bundle missing hashes object")
	}
	if !strings.EqualFold(computed.PrivateKeySHA256, bundle.Hashes.PrivateKeySHA256) ||
		!strings.EqualFold(computed.PublicKeySHA256, bundle.Hashes.PublicKeySHA256) ||
		!strings.EqualFold(computed.CertificateSHA256, bundle.Hashes.CertificateSHA256) ||
		!strings.EqualFold(computed.IntermediateSHA256, bundle.Hashes.IntermediateSHA256) ||
		!strings.EqualFold(computed.FullchainSHA256, bundle.Hashes.FullchainSHA256) ||
		!strings.EqualFold(computed.BundleSHA256, bundle.Hashes.BundleSHA256) {
		return certPullResult{}, errors.New("SHA-256 verification failed: bundle contents do not match reported hashes")
	}
	wantSums := cert.FormatSHA256SUMS(computed)
	if strings.TrimSpace(bundle.SHA256SUMS) != strings.TrimSpace(wantSums) {
		return certPullResult{}, errors.New("SHA256SUMS verification failed: manifest does not match computed hashes")
	}

	// 2. Validate cryptographic correspondence between leaf certificate and private key (classical & PQC).
	privKey, err := cert.ParseAsymmetricPrivateKey(privBytes, nil)
	if err != nil {
		return certPullResult{}, fmt.Errorf("parse private key: %w", err)
	}
	defer privKey.Clear()
	leafBlock, _ := pem.Decode(certBytes)
	if leafBlock == nil || leafBlock.Type != "CERTIFICATE" {
		return certPullResult{}, errors.New("invalid leaf certificate PEM")
	}
	certSPKI, err := cert.ExtractCertSPKIDER(leafBlock.Bytes)
	if err != nil {
		return certPullResult{}, fmt.Errorf("extract leaf certificate public key: %w", err)
	}
	if !cert.PublicKeysMatch(certSPKI, privKey.SPKIDER()) {
		return certPullResult{}, errors.New("private key does not match leaf certificate public key")
	}

	// 3. Atomic write (tmp + chmod + fsync + rename) with 0600 on privkey.pem and 0644 on public files.
	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil { //nolint:gosec // G301: output dir holds public PEMs; privkey.pem is 0600
		return certPullResult{}, fmt.Errorf("create output directory: %w", err)
	}
	etag := strings.TrimSpace(bundle.ETag)
	if etag == "" {
		etag = resp.Header.Get("ETag")
	}
	if etag == "" {
		etag = cert.FormatETag(computed.BundleSHA256)
	}

	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"privkey.pem", privBytes, 0o600},
		{"pubkey.pem", pubBytes, 0o644},
		{"cert.pem", certBytes, 0o644},
		{"chain.pem", chainBytes, 0o644},
		{"fullchain.pem", fullchainBytes, 0o644},
		{"SHA256SUMS", []byte(wantSums), 0o644},
	}
	for _, f := range files {
		if err := writeFileAtomic(filepath.Join(opts.OutDir, f.name), f.data, f.mode); err != nil {
			return certPullResult{}, fmt.Errorf("write %s: %w", f.name, err)
		}
	}

	// 4. Only after all certificate files are safely synced and renamed, run --reload-cmd.
	reloadRan := false
	if strings.TrimSpace(opts.ReloadCmd) != "" {
		cmd := exec.CommandContext(ctx, "sh", "-c", opts.ReloadCmd) //nolint:gosec // G204: user-supplied --reload-cmd for nginx/haproxy reload
		if out, rerr := cmd.CombinedOutput(); rerr != nil {
			return certPullResult{}, fmt.Errorf("reload command failed: %w: %s", rerr, strings.TrimSpace(string(out)))
		}
		reloadRan = true
	}

	// 5. Persist .udns-etag only after --reload-cmd succeeds so failed reloads are retried on the next pull.
	if err := writeFileAtomic(etagPath, []byte(etag+"\n"), 0o644); err != nil {
		return certPullResult{}, fmt.Errorf("write %s: %w", certETagFilename, err)
	}

	return certPullResult{
		Zone:          opts.Zone,
		CertID:        opts.CertID,
		Status:        "updated",
		Version:       bundle.CertVersion,
		ETag:          etag,
		KeyAlgorithm:  bundle.KeyAlgorithm,
		NotAfter:      bundle.NotAfter,
		OutDir:        opts.OutDir,
		ReloadRan:     reloadRan,
		ReloadCommand: opts.ReloadCmd,
	}, nil
}

func writeFileAtomic(dest string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".udns-cert-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	if df, derr := os.Open(dir); derr == nil { //nolint:gosec // G304: directory of caller's --out file
		_ = df.Sync()
		_ = df.Close()
	}
	success = true
	return nil
}

package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"
)

func mergeExtraYAML(extraYAML, key, val string) string {
	// If key shares the top-level section with extraYAML (e.g. zone_certificates.*),
	// merge it under the existing top-level key so YAML has no duplicate section.
	top, rest, ok := strings.Cut(key, ".")
	if ok && strings.HasPrefix(extraYAML, top+":\n") {
		return extraYAML + "  " + rest + ": " + val + "\n"
	}
	return extraYAML + yamlFor(key, val)
}

func TestDurationYearUnitAndRetentionCertificates(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"1y":    365 * day,
		"5y":    5 * 365 * day,
		"30y":   30 * 365 * day,
		"1y30d": 395 * day,
	} {
		got, err := parseDuration(in)
		if err != nil || got != want {
			t.Errorf("parseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}

	c := mustLoad(t, "", nil)
	if c.Retention.Certificates != DefaultRetentionCertificates {
		t.Fatalf("default retention.certificates = %v, want %v", c.Retention.Certificates, DefaultRetentionCertificates)
	}

	// Inclusive boundaries: 90d and 30y must pass.
	cMin := mustLoad(t, "", env{"UDNS_RETENTION_CERTIFICATES": "90d"})
	if cMin.Retention.Certificates != MinRetentionCertificates {
		t.Errorf("min retention.certificates = %v, want %v", cMin.Retention.Certificates, MinRetentionCertificates)
	}
	cMax := mustLoad(t, "", env{"UDNS_RETENTION_CERTIFICATES": "30y"})
	if cMax.Retention.Certificates != MaxRetentionCertificates {
		t.Errorf("max retention.certificates = %v, want %v", cMax.Retention.Certificates, MaxRetentionCertificates)
	}

	// Out of range: 89d and 31y must fail.
	for _, bad := range []string{"89d", "31y", "10951d", "0y"} {
		_, err := load(t, "retention:\n  certificates: "+bad+"\n", nil)
		if err == nil {
			t.Errorf("retention.certificates=%q accepted, want error", bad)
		}
		_, err = load(t, "", env{"UDNS_RETENTION_CERTIFICATES": bad})
		if err == nil {
			t.Errorf("UDNS_RETENTION_CERTIFICATES=%q accepted, want error", bad)
		}
	}
}

func TestF23KeysAndMCPDefaults(t *testing.T) {
	c := mustLoad(t, "", nil)
	k := c.Keys
	if k.RequireReauthForDownload || k.RequireEncryptedExport || k.ZoneCertRequireSpecialCapability {
		t.Fatalf("unexpected key defaults: %+v", k)
	}
	if !k.RequireSpecialTokenCapability {
		t.Fatalf("expected require_special_token_capability default true")
	}
	if k.AllowRSA16384Generate {
		t.Fatalf("expected allow_rsa_16384_generate default false")
	}
	if !c.MCP.ZoneCertificatesPrivateKey {
		t.Fatalf("expected mcp.zone_certificates_private_key default true")
	}

	// Default letsencrypt profile is always pre-populated when not overridden.
	le, ok := c.ZoneCertificates.Profiles[DefaultZoneCertProfile]
	if !ok {
		t.Fatal("default letsencrypt profile missing")
	}
	if le.Directory != DefaultZoneCertDirectory ||
		le.ChallengeType != ACMEChallengeDNS01 ||
		!slices.Equal(le.CAAIdentities, []string{"letsencrypt.org"}) ||
		le.AccountKeyAlgorithm != "auto" ||
		!le.EffectiveAutoRotateOnCAReject() ||
		!le.EffectiveARIEnabled() ||
		le.AcceptTerms {
		t.Fatalf("unexpected default letsencrypt profile: %+v", le)
	}
}

func TestZoneCertificatesProfilesFullAndRedaction(t *testing.T) {
	dir := t.TempDir()
	eabVal := base64.RawURLEncoding.EncodeToString([]byte("test-inline-eab-hmac-value-9876543210"))
	eabFromFileVal := base64.URLEncoding.EncodeToString([]byte("test-file-eab-hmac-value-1234567890"))
	eabFile := writeFile(t, dir, "eab.hmac", eabFromFileVal+"\n", 0o600)

	yamlText := fmt.Sprintf(`
zone_certificates:
  enabled: true
  default_enabled: true
  default_profile: gts
  default_include_apex: true
  default_include_wildcard: false
  default_key_algorithm: ml-dsa-65
  default_rotate_on_renew: true
  renew_before_fraction: 0.25
  max_sans_per_cert: 40
  max_certs_per_zone: 200
  require_quorum: false
  delegation_check:
    mode: resolvers
    resolvers:
      - 1.1.1.1:53
      - 8.8.8.8:53
    timeout: 15s
  profiles:
    letsencrypt:
      accept_terms: true
      email: ops@example.net
    gts:
      directory: https://dv.acme-v02.api.pki.goog/directory?chain_attributes=ecc
      email: pki@example.net
      accept_terms: true
      eab_kid: kid-gts-01
      eab_hmac_key: %q
      acme_profile: standard
      preferred_chain: GTS Root R4
      challenge_type: dns-account-01
      caa_identities:
        - pki.goog
        - letsencrypt.org
      account_key_algorithm: ml-dsa-65
      default_key_algorithm: ecdsa-p384
      auto_rotate_on_ca_reject: true
      ari_enabled: false
      pqc_leaf_supported: false
    stepca:
      directory: https://ca.internal:9000/acme/acme/directory
      accept_terms: true
      eab_kid: kid-step-01
      eab_hmac_key_file: %q
      ca_bundle_file: /etc/udns/step-root.crt
      challenge_type: dns-01
      account_key_algorithm: ml-dsa-87
      default_key_algorithm: mldsa65-ecdsa-p384-sha512
      auto_rotate_on_ca_reject: false
      ari_enabled: true
      pqc_leaf_supported: true
      delegation_check:
        mode: disabled
`, eabVal, eabFile)

	path := writeFile(t, dir, "config.yaml", yamlText, 0o600)
	c, err := Load(env{}.options(path))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	zc := c.ZoneCertificates
	if !zc.Enabled || !zc.DefaultEnabled || zc.DefaultProfile != "gts" ||
		!zc.DefaultIncludeApex || zc.DefaultIncludeWildcard ||
		zc.DefaultKeyAlgorithm != "ml-dsa-65" || !zc.DefaultRotateOnRenew ||
		zc.RenewBeforeFraction != 0.25 || zc.MaxSANsPerCert != 40 ||
		zc.MaxCertsPerZone != 200 || zc.RequireQuorum ||
		zc.DelegationCheck.Mode != DelegationCheckResolvers ||
		!slices.Equal(zc.DelegationCheck.Resolvers, []string{"1.1.1.1:53", "8.8.8.8:53"}) ||
		zc.DelegationCheck.Timeout != 15*time.Second {
		t.Fatalf("unexpected zone_certificates: %+v", zc)
	}

	le := zc.Profiles["letsencrypt"]
	if le.Directory != DefaultZoneCertDirectory || !le.AcceptTerms || le.Email != "ops@example.net" ||
		!slices.Equal(le.CAAIdentities, []string{"letsencrypt.org"}) {
		t.Fatalf("unexpected letsencrypt profile: %+v", le)
	}

	gts := zc.Profiles["gts"]
	if gts.Directory != "https://dv.acme-v02.api.pki.goog/directory?chain_attributes=ecc" ||
		gts.EABKID != "kid-gts-01" || gts.EABHMACKey.Reveal() != eabVal ||
		gts.ACMEProfile != "standard" || gts.PreferredChain != "GTS Root R4" ||
		gts.ChallengeType != ACMEChallengeDNSAccount01 ||
		!slices.Equal(gts.CAAIdentities, []string{"pki.goog", "letsencrypt.org"}) ||
		gts.AccountKeyAlgorithm != "ml-dsa-65" || gts.DefaultKeyAlgorithm != "ecdsa-p384" ||
		!gts.EffectiveAutoRotateOnCAReject() || gts.EffectiveARIEnabled() || gts.PQCLeafSupported {
		t.Fatalf("unexpected gts profile: %+v", gts)
	}

	step := zc.Profiles["stepca"]
	if step.EABHMACKey.Reveal() != eabFromFileVal ||
		step.CABundleFile != "/etc/udns/step-root.crt" ||
		step.AccountKeyAlgorithm != "ml-dsa-87" ||
		step.DefaultKeyAlgorithm != "mldsa65-ecdsa-p384-sha512" ||
		step.EffectiveAutoRotateOnCAReject() || !step.EffectiveARIEnabled() ||
		!step.PQCLeafSupported ||
		step.DelegationCheck == nil || step.DelegationCheck.Mode != DelegationCheckDisabled {
		t.Fatalf("unexpected stepca profile: %+v", step)
	}

	// Verify absolute redaction of EAB HMAC secrets in every output form.
	checkNoEABLeak := func(what, text string) {
		t.Helper()
		if strings.Contains(text, eabVal) || strings.Contains(text, eabFromFileVal) {
			t.Errorf("%s leaked EAB HMAC key:\n%s", what, text)
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		checkNoEABLeak("fmt "+verb, fmt.Sprintf(verb, c))
		checkNoEABLeak("fmt profile "+verb, fmt.Sprintf(verb, gts))
	}
	if j, err := json.Marshal(c); err != nil {
		t.Fatal(err)
	} else {
		checkNoEABLeak("JSON config", string(j))
	}
	if y, err := yaml.Marshal(c); err != nil {
		t.Fatal(err)
	} else {
		checkNoEABLeak("YAML config", string(y))
	}
	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("cfg", "cfg", c, "gts", gts)
	checkNoEABLeak("slog", logBuf.String())

	entries := c.Entries()
	ej, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	checkNoEABLeak("Entries JSON", string(ej))

	foundGTSSecret := false
	foundStepSecret := false
	for _, e := range entries {
		if e.Key == "zone_certificates.profiles.gts.eab_hmac_key" {
			foundGTSSecret = true
			if !e.Secret || e.Value != Redacted {
				t.Errorf("gts eab_hmac_key entry = %+v, want redacted secret", e)
			}
		}
		if e.Key == "zone_certificates.profiles.stepca.eab_hmac_key" {
			foundStepSecret = true
			if !e.Secret || e.Value != Redacted {
				t.Errorf("stepca eab_hmac_key entry = %+v, want redacted secret", e)
			}
		}
	}
	if !foundGTSSecret || !foundStepSecret {
		t.Errorf("expected profile secret entries in Entries(): gts=%v step=%v", foundGTSSecret, foundStepSecret)
	}

	// Open permissions on eab_hmac_key_file generate a warning without revealing path/content.
	openFile := writeFile(t, dir, "eab-open.hmac", eabFromFileVal+"\n", 0o644)
	openYAML := fmt.Sprintf("zone_certificates:\n  profiles:\n    stepca:\n      directory: https://ca.internal/dir\n      eab_kid: k1\n      eab_hmac_key_file: %q\n", openFile)
	cOpen := mustLoad(t, openYAML, nil)
	if !hasWarning(cOpen, "can be accessed by other users") {
		t.Errorf("expected permission warning for open eab_hmac_key_file, got %v", cOpen.Warnings())
	}
	for _, w := range cOpen.Warnings() {
		checkNoEABLeak("warning", w)
		if strings.Contains(w, openFile) {
			t.Errorf("warning leaked secret file path: %s", w)
		}
	}
}

func TestZoneCertificatesValidationErrors(t *testing.T) {
	dir := t.TempDir()
	validB64A := base64.RawURLEncoding.EncodeToString([]byte("valid-secret-key-material-A"))
	validB64B := base64.RawURLEncoding.EncodeToString([]byte("valid-secret-key-material-B"))
	eabFile := writeFile(t, dir, "eab.hmac", validB64A+"\n", 0o600)

	tests := []struct {
		name     string
		yaml     string
		env      env
		key      string
		msg      string
		noRepeat string
	}{
		{
			name: "enabled without accept_terms on default letsencrypt",
			yaml: "zone_certificates:\n  enabled: true\n",
			key:  "accept_terms",
			msg:  "accepting the terms of service",
		},
		{
			name: "enabled with nonexistent default_profile",
			yaml: "zone_certificates:\n  enabled: true\n  default_profile: missing\n",
			key:  "zone_certificates.default_profile",
			msg:  "does not match any configured profile",
		},
		{
			name: "enabled with custom profile missing accept_terms",
			yaml: "zone_certificates:\n  enabled: true\n  default_profile: custom\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n",
			key:  "zone_certificates.profiles.custom.accept_terms",
			msg:  "accepting the terms of service",
		},
		{
			name:     "http directory rejected",
			yaml:     "zone_certificates:\n  profiles:\n    custom:\n      directory: http://acme.example.net/secret-path\n",
			key:      "zone_certificates.profiles.custom.directory",
			msg:      "must use https://",
			noRepeat: "secret-path",
		},
		{
			name:     "directory with credentials rejected without echoing",
			yaml:     "zone_certificates:\n  profiles:\n    custom:\n      directory: https://user:topsecretpass@acme.example.net/dir\n",
			key:      "zone_certificates.profiles.custom.directory",
			msg:      "must not contain a user name or password",
			noRepeat: "topsecretpass",
		},
		{
			name:     "directory with fragment rejected",
			yaml:     "zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir#fragsecret\n",
			key:      "zone_certificates.profiles.custom.directory",
			msg:      "must not contain a fragment",
			noRepeat: "fragsecret",
		},
		{
			name:     "directory with empty hostname and port rejected",
			yaml:     "zone_certificates:\n  profiles:\n    custom:\n      directory: https://:443/secret-dir\n",
			key:      "zone_certificates.profiles.custom.directory",
			msg:      "the host is missing",
			noRepeat: "secret-dir",
		},
		{
			name: "custom profile missing directory",
			yaml: "zone_certificates:\n  profiles:\n    custom:\n      accept_terms: true\n",
			key:  "zone_certificates.profiles.custom.directory",
			msg:  "is required",
		},
		{
			name: "eab_kid without eab_hmac_key",
			yaml: "zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      eab_kid: kid-1\n",
			key:  "zone_certificates.profiles.custom.eab_kid",
			msg:  "set both eab_kid and eab_hmac_key",
		},
		{
			name:     "eab_hmac_key without eab_kid",
			yaml:     fmt.Sprintf("zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      eab_hmac_key: %s\n", validB64A),
			key:      "zone_certificates.profiles.custom.eab_hmac_key",
			msg:      "set both eab_kid and eab_hmac_key",
			noRepeat: validB64A,
		},
		{
			name:     "eab_hmac_key and eab_hmac_key_file both set",
			yaml:     fmt.Sprintf("zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      eab_kid: k1\n      eab_hmac_key: %s\n      eab_hmac_key_file: %q\n", validB64B, eabFile),
			key:      "zone_certificates.profiles.custom.eab_hmac_key",
			msg:      "the secret is defined twice",
			noRepeat: validB64B,
		},
		{
			name:     "eab_hmac_key with space rejected without leak",
			yaml:     "zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      eab_kid: k1\n      eab_hmac_key: \"bad secret value\"\n",
			key:      "zone_certificates.profiles.custom.eab_hmac_key",
			msg:      "spaces or control characters",
			noRepeat: "bad secret",
		},
		{
			name:     "eab_hmac_key with invalid base64url rejected without leak",
			yaml:     "zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      eab_kid: k1\n      eab_hmac_key: \"not+valid/base64!secret\"\n",
			key:      "zone_certificates.profiles.custom.eab_hmac_key",
			msg:      "valid base64url",
			noRepeat: "not+valid",
		},
		{
			name:     "eab_hmac_key with invalid base64url padding rejected without leak",
			yaml:     "zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      eab_kid: k1\n      eab_hmac_key: \"YWJjZGVm=\"\n",
			key:      "zone_certificates.profiles.custom.eab_hmac_key",
			msg:      "valid base64url",
			noRepeat: "YWJjZGVm",
		},
		{
			name: "global delegation_check resolvers mode with empty resolvers",
			yaml: "zone_certificates:\n  delegation_check:\n    mode: resolvers\n",
			key:  "zone_certificates.delegation_check.resolvers",
			msg:  "must not be empty",
		},
		{
			name: "profile delegation_check resolvers mode with empty resolvers",
			yaml: "zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      delegation_check:\n        mode: resolvers\n",
			key:  "zone_certificates.profiles.custom.delegation_check.resolvers",
			msg:  "must not be empty",
		},
		{
			name: "invalid challenge_type",
			yaml: "zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      challenge_type: http-01\n",
			key:  "zone_certificates.profiles.custom.challenge_type",
			msg:  "unknown challenge_type",
		},
		{
			name: "invalid account_key_algorithm",
			yaml: "zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      account_key_algorithm: ml-kem-768\n",
			key:  "zone_certificates.profiles.custom.account_key_algorithm",
			msg:  "unknown account_key_algorithm",
		},
		{
			name: "invalid profile default_key_algorithm",
			yaml: "zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      default_key_algorithm: x25519\n",
			key:  "zone_certificates.profiles.custom.default_key_algorithm",
			msg:  "unknown key algorithm",
		},
		{
			name: "invalid caa_identities",
			yaml: "zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      caa_identities: [\"bad_domain!\"]\n",
			key:  "zone_certificates.profiles.custom.caa_identities",
			msg:  "invalid CAA identity",
		},
		{
			name:     "unknown key in profile never echoed",
			yaml:     "zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      bogus_secret_key: 1\n",
			key:      "zone_certificates.profiles.custom",
			msg:      "unknown key in this section",
			noRepeat: "bogus_secret_key",
		},
		{
			name:     "unknown key in profile delegation_check never echoed",
			yaml:     "zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      delegation_check:\n        bogus_del_key: 1\n",
			key:      "zone_certificates.profiles.custom.delegation_check",
			msg:      "unknown key in this section",
			noRepeat: "bogus_del_key",
		},
		{
			name:     "invalid profile name never echoed",
			yaml:     "zone_certificates:\n  profiles:\n    BadSecretName!:\n      directory: https://acme.example.net/dir\n",
			key:      "zone_certificates.profiles",
			msg:      "invalid profile name",
			noRepeat: "BadSecretName",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := load(t, tt.yaml, tt.env)
			wantProblem(t, err, "", tt.key, tt.msg)
			if tt.noRepeat != "" && strings.Contains(err.Error(), tt.noRepeat) {
				t.Errorf("error repeated %q: %v", tt.noRepeat, err)
			}
		})
	}
}

func TestZoneCertificatesRestartRequired(t *testing.T) {
	secOne := base64.RawURLEncoding.EncodeToString([]byte("secret-one-eab-hmac"))
	secTwo := base64.RawURLEncoding.EncodeToString([]byte("secret-two-eab-hmac"))
	base := mustLoad(t, fmt.Sprintf(`
zone_certificates:
  profiles:
    custom:
      directory: https://acme.example.net/dir
      eab_kid: kid-1
      eab_hmac_key: %s
`, secOne), nil)
	same := mustLoad(t, fmt.Sprintf(`
zone_certificates:
  profiles:
    custom:
      directory: https://acme.example.net/dir
      eab_kid: kid-1
      eab_hmac_key: %s
`, secOne), nil)
	if req := RestartRequired(base, same); len(req) != 0 {
		t.Errorf("identical profiles required restart: %v", req)
	}

	diffSecret := mustLoad(t, fmt.Sprintf(`
zone_certificates:
  profiles:
    custom:
      directory: https://acme.example.net/dir
      eab_kid: kid-1
      eab_hmac_key: %s
`, secTwo), nil)
	req := RestartRequired(base, diffSecret)
	if !slices.Equal(req, []string{"zone_certificates.profiles.custom"}) {
		t.Errorf("changed profile secret RestartRequired = %v, want [zone_certificates.profiles.custom]", req)
	}
	if strings.Contains(strings.Join(req, ","), secTwo) {
		t.Errorf("RestartRequired leaked secret: %v", req)
	}

	// Ensure config file with profile secret and world-readable mode warns.
	dir := t.TempDir()
	p := writeFile(t, dir, "config.yaml", fmt.Sprintf("zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      eab_kid: kid-1\n      eab_hmac_key: %s\n", secOne), 0o644)
	c, err := Load(env{}.options(p))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !hasWarning(c, "holds secrets and other users can access it") {
		t.Errorf("expected config file secret mode warning, got %v", c.Warnings())
	}
	_ = os.Chmod(p, 0o600)
}

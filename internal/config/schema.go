package config

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth/rules"
)

// Profile selects the defaults that differ between a host installation and the
// Docker image (specs/003 and specs/016).
type Profile int

// Profiles.
const (
	ProfileHost Profile = iota
	ProfileContainer
)

// String returns the name of the set of defaults, as shown to the operator: "host" or
// "image".
func (p Profile) String() string {
	if p == ProfileContainer {
		return "image"
	}
	return "host"
}

// DefaultPath returns the configuration file read when neither --config nor
// UDNS_CONFIG is given.
func (p Profile) DefaultPath() string {
	if p == ProfileContainer {
		return "/data/config.yaml"
	}
	return "/etc/udns/server/config.yaml"
}

// defaults holds what the default values depend on.
type defaults struct {
	profile  Profile
	hostname string
}

// pick returns host on a host installation and container in the Docker image.
func (d defaults) pick(host, container string) string {
	if d.profile == ProfileContainer {
		return container
	}
	return host
}

// field describes one configuration key: its variable, its default and how it is
// read and shown. A list field uses setList; every other field uses set.
type field struct {
	key    string
	env    string
	secret bool
	list   bool
	// tag is the YAML tag, besides !!str and !!null, that the value may carry
	// explicitly; "" for none.
	tag       string
	def       func(defaults) string
	set       func(c *Config, v string) error
	setList   func(c *Config, items []string) error
	show      func(c *Config) string
	secretVal func(c *Config) Secret
	// emptyTurnsOff is set on the listening addresses: an empty variable turns the
	// service off instead of counting as not set (specs/016, D-0053).
	emptyTurnsOff bool
}

func constant(v string) func(defaults) string {
	return func(defaults) string { return v }
}

func stringField(key, env string, def func(defaults) string, p func(*Config) *string, parse func(string) (string, error)) field {
	return field{
		key: key, env: env, def: def,
		set: func(c *Config, v string) error {
			if parse != nil && v != "" {
				var err error
				if v, err = parse(v); err != nil {
					return err
				}
			}
			*p(c) = v
			return nil
		},
		show: func(c *Config) string { return *p(c) },
	}
}

func listenField(key, env string, def func(defaults) string, p func(*Config) *string) field {
	f := stringField(key, env, def, p, parseListen)
	f.emptyTurnsOff = true
	return f
}

func boolField(key, env string, p func(*Config) *bool) field {
	return boolFieldDefault(key, env, "false", p)
}

func boolFieldDefault(key, env, def string, p func(*Config) *bool) field {
	return field{
		key: key, env: env, tag: "!!bool", def: constant(def),
		set: func(c *Config, v string) error {
			b, err := parseBool(v)
			*p(c) = b
			return err
		},
		show: func(c *Config) string { return strconv.FormatBool(*p(c)) },
	}
}

func intField(key, env, def string, lo, hi int, p func(*Config) *int) field {
	return field{
		key: key, env: env, tag: "!!int", def: constant(def),
		set: func(c *Config, v string) error {
			n, err := parseInt(v, lo, hi)
			*p(c) = n
			return err
		},
		show: func(c *Config) string { return strconv.Itoa(*p(c)) },
	}
}

func floatField(key, env, def string, lo, hi float64, p func(*Config) *float64) field {
	return field{
		key: key, env: env, tag: "!!float", def: constant(def),
		set: func(c *Config, v string) error {
			f, err := parseFloat(v, lo, hi)
			*p(c) = f
			return err
		},
		show: func(c *Config) string { return strconv.FormatFloat(*p(c), 'f', -1, 64) },
	}
}

func durationField(key, env, def string, p func(*Config) *time.Duration) field {
	return field{
		key: key, env: env, def: constant(def),
		set: func(c *Config, v string) error {
			d, err := parseDuration(v)
			*p(c) = d
			return err
		},
		show: func(c *Config) string { return formatDuration(*p(c)) },
	}
}

func durationRangeField(key, env, def string, lo, hi time.Duration, p func(*Config) *time.Duration) field {
	return field{
		key: key, env: env, def: constant(def),
		set: func(c *Config, v string) error {
			d, err := parseDurationRange(v, lo, hi)
			*p(c) = d
			return err
		},
		show: func(c *Config) string { return formatDuration(*p(c)) },
	}
}

// secretField reads a secret. check validates the value and must not include it in
// the error.
func secretField(key, env string, p func(*Config) *Secret, check func(string) error) field {
	return field{
		key: key, env: env, secret: true, def: constant(""),
		set: func(c *Config, v string) error {
			if v != "" && check != nil {
				if err := check(v); err != nil {
					return err
				}
			}
			*p(c) = NewSecret(v)
			return nil
		},
		show:      func(c *Config) string { return p(c).String() },
		secretVal: func(c *Config) Secret { return *p(c) },
	}
}

func prefixListField(key, env string, p func(*Config) *[]netip.Prefix) field {
	return field{
		key: key, env: env, list: true, def: constant(""),
		setList: func(c *Config, items []string) error {
			out := make([]netip.Prefix, 0, len(items))
			for _, s := range items {
				pfx, err := parsePrefix(s)
				if err != nil {
					return &itemError{index: len(out), err: err}
				}
				out = append(out, pfx)
			}
			*p(c) = out
			return nil
		},
		show: func(c *Config) string {
			parts := make([]string, len(*p(c)))
			for i, pfx := range *p(c) {
				parts[i] = pfx.String()
			}
			return strings.Join(parts, ",")
		},
	}
}

func remoteListField(key, env string, p func(*Config) *[]string) field {
	return field{
		key: key, env: env, list: true, def: constant(""),
		setList: func(c *Config, items []string) error {
			out, _, err := checkRemotes(items)
			if err != nil {
				return err
			}
			*p(c) = out
			return nil
		},
		show: func(c *Config) string { return strings.Join(*p(c), ",") },
	}
}

// checkRemotes reads a list of addresses of other servers and refuses a repeated
// one. It also returns the index used to find repeated addresses.
func checkRemotes(items []string) ([]string, *addressIndex, error) {
	out := make([]string, 0, len(items))
	index := &addressIndex{first: make(map[string]int, len(items))}
	for _, s := range items {
		addr, err := parseRemote(s)
		if err != nil {
			return nil, index, &itemError{index: len(out), err: err}
		}
		if first, repeated := index.add(addr, len(out)); repeated {
			return nil, index, &itemError{index: len(out), err: fmt.Errorf("the address repeats item %d", first+1)}
		}
		out = append(out, addr)
	}
	return out, index, nil
}

// addressIndex finds the first item of a list with a given address. It is a map, so
// that a long list is checked in linear time, and lookups counts its uses, so that
// tests prove it without measuring time: one lookup per item.
type addressIndex struct {
	first   map[string]int
	lookups int
}

// add records addr as item i, or returns the item that already holds it.
func (x *addressIndex) add(addr string, i int) (first int, repeated bool) {
	x.lookups++
	if first, repeated = x.first[addr]; repeated {
		return first, true
	}
	x.first[addr] = i
	return 0, false
}

func destinationsField(key, env, def string, p func(*Config) *[]LogDestination) field {
	return destinationsFieldWith(key, env, def, false, p)
}

func destinationsFieldWith(key, env, def string, allowDNSTAP bool, p func(*Config) *[]LogDestination) field {
	return field{
		key: key, env: env, list: true, def: constant(def),
		setList: func(c *Config, items []string) error {
			out := make([]LogDestination, 0, len(items))
			for _, s := range items {
				d := LogDestination(s)
				switch d {
				case DestFile, DestSyslog, DestSyslogRemote, DestStdout:
				case DestDNSTAP:
					if !allowDNSTAP {
						return &itemError{index: len(out),
							err: errors.New("dnstap destination is only supported for log.query")}
					}
				default:
					if allowDNSTAP {
						return &itemError{index: len(out),
							err: errors.New("unknown log destination; use file, syslog, syslog-remote, stdout or dnstap")}
					}
					return &itemError{index: len(out),
						err: errors.New("unknown log destination; use file, syslog, syslog-remote or stdout")}
				}
				if first := slices.Index(out, d); first >= 0 {
					return &itemError{index: len(out), err: fmt.Errorf("the destination repeats item %d", first+1)}
				}
				out = append(out, d)
			}
			*p(c) = out
			return nil
		},
		show: func(c *Config) string {
			parts := make([]string, len(*p(c)))
			for i, d := range *p(c) {
				parts[i] = string(d)
			}
			return strings.Join(parts, ",")
		},
	}
}

// checkServerName validates server.name.
func checkServerName(s string) (string, error) {
	if !validHostname(s) {
		return "", errors.New("invalid server name; use a host name made of letters, digits, hyphens and dots, " +
			"such as ns1.example.net")
	}
	return strings.TrimSuffix(s, "."), nil
}

// checkReportChannel validates dns.report_channel (RFC 9567 agent domain).
func checkReportChannel(s string) (string, error) {
	if !validHostname(s) {
		return "", errors.New("invalid report channel domain; use a non-root host name such as report.example.net")
	}
	return strings.ToLower(strings.TrimSuffix(s, ".")), nil
}

func defaultReusePort(defaults) string {
	return strconv.FormatBool(runtime.GOOS == "linux")
}

// checkGroupSecret requires a group secret long enough to resist guessing.
func checkGroupSecret(s string) error {
	if len(s) < 32 {
		return fmt.Errorf("the group secret has %d characters; it must have at least 32 (generate one with 'udns-server group secret')", len(s))
	}
	return nil
}

// checkPassword applies the length rule of specs/010. The other rules are checked
// when the account is created.
func checkPassword(s string) error {
	n := rules.PasswordLength(s)
	if n < rules.MinPassword || n > rules.MaxPassword {
		return fmt.Errorf("the password has %d characters; it must have from %d to %d", n, rules.MinPassword, rules.MaxPassword)
	}
	return nil
}

// checkUsername applies the rule of every account, so that the first administrator of a valid configuration
// can always be created.
func checkUsername(s string) (string, error) {
	if s == "" {
		return s, nil
	}
	if err := rules.AccountName(strings.ToLower(rules.NFC(s))); err != nil {
		return "", fmt.Errorf("invalid user name: %w", err)
	}
	return s, nil
}

func checkBackupKey(s string) error {
	b, err := decodeKey(s)
	clear(b)
	return err
}

// checkS3Endpoint accepts the URL of the S3 service, without query nor fragment.
// Credentials go in their own keys, which are secrets.
func checkS3Endpoint(s string) (string, error) {
	v, err := parseURL(s)
	if errors.Is(err, errURLCredentials) {
		return "", errors.New("the endpoint must not contain credentials; use backup.s3.access_key and backup.s3.secret_key")
	}
	return v, err
}

// checkS3Prefix accepts a path of the bucket, without empty, "." or ".." parts.
// Control characters are refused before, with every value that is not secret
// (unsafeText).
func checkS3Prefix(s string) (string, error) {
	s = strings.Trim(s, "/")
	if s == "" {
		return "", nil
	}
	for part := range strings.SplitSeq(s, "/") {
		if part == "" || part == "." || part == ".." {
			return "", errors.New("invalid prefix; use a path such as backups/udns, without empty, \".\" or \"..\" parts")
		}
	}
	return s, nil
}

// checkS3Credential accepts printable characters without spaces. The error never
// includes the value.
func checkS3Credential(s string) error {
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return errors.New("the credential contains spaces or control characters")
		}
	}
	return nil
}

// cleanPath cleans a path. A NUL character, like every control character, is refused
// before, with every value that is not secret (unsafeText).
func cleanPath(s string) (string, error) {
	return filepath.Clean(s), nil
}

// fields lists every configuration key, in the order of specs/016. It is the
// contract of the configuration: changing a key or variable name is a public
// contract change.
var fields = []field{
	stringField("server.name", "UDNS_SERVER_NAME", func(d defaults) string { return d.hostname },
		func(c *Config) *string { return &c.Server.Name }, checkServerName),
	stringField("data_dir", "UDNS_DATA_DIR", func(d defaults) string { return d.pick("/var/lib/udns/server", "/data") },
		func(c *Config) *string { return &c.DataDir }, cleanPath),

	listenField("dns.listen", "UDNS_DNS_LISTEN", func(d defaults) string { return d.pick(":53", ":2053") },
		func(c *Config) *string { return &c.DNS.Listen }),
	intField("dns.rate_limit", "UDNS_DNS_RATE_LIMIT", "20", 0, 1000000, func(c *Config) *int { return &c.DNS.RateLimit }),
	intField("dns.rate_limit_network", "UDNS_DNS_RATE_LIMIT_NETWORK", "200", 0, 1000000,
		func(c *Config) *int { return &c.DNS.RateLimitNetwork }),
	prefixListField("dns.rate_limit_exempt", "UDNS_DNS_RATE_LIMIT_EXEMPT",
		func(c *Config) *[]netip.Prefix { return &c.DNS.RateLimitExempt }),
	prefixListField("dns.proxy_protocol", "UDNS_DNS_PROXY_PROTOCOL",
		func(c *Config) *[]netip.Prefix { return &c.DNS.ProxyProtocol }),
	firewallListField("dns.firewall", "UDNS_DNS_FIREWALL",
		func(c *Config) *[]string { return &c.DNS.Firewall }),
	boolField("dns.confine_to_zone", "UDNS_DNS_CONFINE_TO_ZONE",
		func(c *Config) *bool { return &c.DNS.ConfineToZone }),
	stringField("dns.report_channel", "UDNS_DNS_REPORT_CHANNEL", constant(""),
		func(c *Config) *string { return &c.DNS.ReportChannel }, checkReportChannel),
	{
		key: "dns.reuseport", env: "UDNS_DNS_REUSEPORT", tag: "!!bool", def: defaultReusePort,
		set: func(c *Config, v string) error {
			b, err := parseBool(v)
			c.DNS.ReusePort = b
			return err
		},
		show: func(c *Config) string { return strconv.FormatBool(c.DNS.ReusePort) },
	},
	intField("dns.udp_batch_size", "UDNS_DNS_UDP_BATCH_SIZE", "64", 1, 1024,
		func(c *Config) *int { return &c.DNS.UDPBatchSize }),
	boolField("dns.ip_freebind", "UDNS_DNS_IP_FREEBIND",
		func(c *Config) *bool { return &c.DNS.IPFreebind }),
	intField("dns.udp_rcvbuf", "UDNS_DNS_UDP_RCVBUF", "0", 0, 134217728,
		func(c *Config) *int { return &c.DNS.UDPRcvBuf }),
	intField("dns.udp_sndbuf", "UDNS_DNS_UDP_SNDBUF", "0", 0, 134217728,
		func(c *Config) *int { return &c.DNS.UDPSndBuf }),
	boolField("dns.tcp_fastopen", "UDNS_DNS_TCP_FASTOPEN",
		func(c *Config) *bool { return &c.DNS.TCPFastOpen }),
	durationField("dns.tcp_overload_timeout", "UDNS_DNS_TCP_OVERLOAD_TIMEOUT", "500ms",
		func(c *Config) *time.Duration { return &c.DNS.TCPOverloadTimeout }),

	intField("dnssec.dynamic_cache_size", "UDNS_DNSSEC_DYNAMIC_CACHE_SIZE", "16384", 0, 262144,
		func(c *Config) *int { return &c.DNSSEC.DynamicCacheSize }),
	durationRangeField("dnssec.dynamic_sig_ttl", "UDNS_DNSSEC_DYNAMIC_SIG_TTL", "6h", time.Hour, 24*time.Hour,
		func(c *Config) *time.Duration { return &c.DNSSEC.DynamicSigTTL }),
	intField("dnssec.dynamic_sign_rate", "UDNS_DNSSEC_DYNAMIC_SIGN_RATE", "2000", 0, 1000000,
		func(c *Config) *int { return &c.DNSSEC.DynamicSignRate }),
	intField("dnssec.dynamic_sign_rate_per_net", "UDNS_DNSSEC_DYNAMIC_SIGN_RATE_PER_NET", "50", 0, 1000000,
		func(c *Config) *int { return &c.DNSSEC.DynamicSignRatePerNet }),

	stringField("geoip.file", "UDNS_GEOIP_FILE", constant(""),
		func(c *Config) *string { return &c.GeoIP.File }, cleanPath),

	listenField("http.listen", "UDNS_HTTP_LISTEN", func(d defaults) string { return d.pick(":80", ":2080") },
		func(c *Config) *string { return &c.HTTP.Listen }),
	prefixListField("http.trusted_proxies", "UDNS_TRUSTED_PROXIES",
		func(c *Config) *[]netip.Prefix { return &c.HTTP.TrustedProxies }),
	stringField("http.unix_socket", "UDNS_HTTP_UNIX_SOCKET", constant(""),
		func(c *Config) *string { return &c.HTTP.UnixSocket }, checkUnixSocketPath),

	listenField("https.listen", "UDNS_HTTPS_LISTEN", func(d defaults) string { return d.pick(":443", ":2443") },
		func(c *Config) *string { return &c.HTTPS.Listen }),
	stringField("https.cert_file", "UDNS_HTTPS_CERT_FILE", constant(""),
		func(c *Config) *string { return &c.HTTPS.CertFile }, cleanPath),
	stringField("https.key_file", "UDNS_HTTPS_KEY_FILE", constant(""),
		func(c *Config) *string { return &c.HTTPS.KeyFile }, cleanPath),
	boolField("https.acme.enabled", "UDNS_HTTPS_ACME_ENABLED", func(c *Config) *bool { return &c.HTTPS.ACME.Enabled }),
	stringField("https.acme.email", "UDNS_HTTPS_ACME_EMAIL", constant(""),
		func(c *Config) *string { return &c.HTTPS.ACME.Email }, parseEmail),
	stringField("https.acme.directory", "UDNS_HTTPS_ACME_DIRECTORY", constant(""),
		func(c *Config) *string { return &c.HTTPS.ACME.Directory }, parseURL),
	boolField("https.acme.accept_terms", "UDNS_HTTPS_ACME_ACCEPT_TERMS",
		func(c *Config) *bool { return &c.HTTPS.ACME.AcceptTerms }),

	listenField("dot.listen", "UDNS_DOT_LISTEN", constant(""),
		func(c *Config) *string { return &c.DoT.Listen }),
	listenField("doq.listen", "UDNS_DOQ_LISTEN", constant(""),
		func(c *Config) *string { return &c.DoQ.Listen }),
	boolField("doh.enabled", "UDNS_DOH_ENABLED",
		func(c *Config) *bool { return &c.DoH.Enabled }),
	boolFieldDefault("doh.http3", "UDNS_DOH_HTTP3", "true",
		func(c *Config) *bool { return &c.DoH.HTTP3 }),

	intField("api.max_all_items", "UDNS_API_MAX_ALL_ITEMS", strconv.Itoa(DefaultAPIMaxAllItems),
		MinAPIMaxAllItems, MaxAPIMaxAllItems,
		func(c *Config) *int { return &c.API.MaxAllItems }),

	{
		key: "mcp.key_management", env: "UDNS_MCP_KEY_MANAGEMENT", def: constant(MCPKeyManagementLifecycle),
		set: func(c *Config, v string) error {
			switch m := strings.ToLower(v); m {
			case MCPKeyManagementDisabled, MCPKeyManagementLifecycle, MCPKeyManagementFull:
				c.MCP.KeyManagement = m
				return nil
			}
			return errors.New("unknown mcp.key_management mode; use disabled, lifecycle or full")
		},
		show: func(c *Config) string { return c.MCP.KeyManagement },
	},
	boolFieldDefault("mcp.zone_certificates_private_key", "UDNS_MCP_ZONE_CERTIFICATES_PRIVATE_KEY", "true",
		func(c *Config) *bool { return &c.MCP.ZoneCertificatesPrivateKey }),

	boolField("keys.require_reauth_for_download", "UDNS_KEYS_REQUIRE_REAUTH_FOR_DOWNLOAD",
		func(c *Config) *bool { return &c.Keys.RequireReauthForDownload }),
	boolField("keys.require_encrypted_export", "UDNS_KEYS_REQUIRE_ENCRYPTED_EXPORT",
		func(c *Config) *bool { return &c.Keys.RequireEncryptedExport }),
	boolField("keys.zone_cert_require_special_capability", "UDNS_KEYS_ZONE_CERT_REQUIRE_SPECIAL_CAPABILITY",
		func(c *Config) *bool { return &c.Keys.ZoneCertRequireSpecialCapability }),
	boolFieldDefault("keys.require_special_token_capability", "UDNS_KEYS_REQUIRE_SPECIAL_TOKEN_CAPABILITY", "true",
		func(c *Config) *bool { return &c.Keys.RequireSpecialTokenCapability }),
	boolField("keys.allow_rsa_16384_generate", "UDNS_KEYS_ALLOW_RSA_16384_GENERATE",
		func(c *Config) *bool { return &c.Keys.AllowRSA16384Generate }),

	boolField("zone_certificates.enabled", "UDNS_ZONE_CERTIFICATES_ENABLED",
		func(c *Config) *bool { return &c.ZoneCertificates.Enabled }),
	boolField("zone_certificates.default_enabled", "UDNS_ZONE_CERTIFICATES_DEFAULT_ENABLED",
		func(c *Config) *bool { return &c.ZoneCertificates.DefaultEnabled }),
	stringField("zone_certificates.default_profile", "UDNS_ZONE_CERTIFICATES_DEFAULT_PROFILE", constant(DefaultZoneCertProfile),
		func(c *Config) *string { return &c.ZoneCertificates.DefaultProfile }, checkZoneCertProfileName),
	boolFieldDefault("zone_certificates.default_include_apex", "UDNS_ZONE_CERTIFICATES_DEFAULT_INCLUDE_APEX", "true",
		func(c *Config) *bool { return &c.ZoneCertificates.DefaultIncludeApex }),
	boolFieldDefault("zone_certificates.default_include_wildcard", "UDNS_ZONE_CERTIFICATES_DEFAULT_INCLUDE_WILDCARD", "true",
		func(c *Config) *bool { return &c.ZoneCertificates.DefaultIncludeWildcard }),
	stringField("zone_certificates.default_key_algorithm", "UDNS_ZONE_CERTIFICATES_DEFAULT_KEY_ALGORITHM", constant("auto"),
		func(c *Config) *string { return &c.ZoneCertificates.DefaultKeyAlgorithm }, checkZoneCertLeafAlgorithm),
	boolField("zone_certificates.default_rotate_on_renew", "UDNS_ZONE_CERTIFICATES_DEFAULT_ROTATE_ON_RENEW",
		func(c *Config) *bool { return &c.ZoneCertificates.DefaultRotateOnRenew }),
	floatField("zone_certificates.renew_before_fraction", "UDNS_ZONE_CERTIFICATES_RENEW_BEFORE_FRACTION", "0.333",
		MinZoneCertRenewBeforeFraction, MaxZoneCertRenewBeforeFraction,
		func(c *Config) *float64 { return &c.ZoneCertificates.RenewBeforeFraction }),
	intField("zone_certificates.max_sans_per_cert", "UDNS_ZONE_CERTIFICATES_MAX_SANS_PER_CERT", strconv.Itoa(DefaultZoneCertMaxSANsPerCert),
		MinZoneCertMaxSANsPerCert, MaxZoneCertMaxSANsPerCert,
		func(c *Config) *int { return &c.ZoneCertificates.MaxSANsPerCert }),
	intField("zone_certificates.max_certs_per_zone", "UDNS_ZONE_CERTIFICATES_MAX_CERTS_PER_ZONE", strconv.Itoa(DefaultZoneCertMaxCertsPerZone),
		MinZoneCertMaxCertsPerZone, MaxZoneCertMaxCertsPerZone,
		func(c *Config) *int { return &c.ZoneCertificates.MaxCertsPerZone }),
	boolFieldDefault("zone_certificates.require_quorum", "UDNS_ZONE_CERTIFICATES_REQUIRE_QUORUM", "true",
		func(c *Config) *bool { return &c.ZoneCertificates.RequireQuorum }),
	stringField("zone_certificates.delegation_check.mode", "UDNS_ZONE_CERTIFICATES_DELEGATION_CHECK_MODE", constant(DelegationCheckIterative),
		func(c *Config) *string { return &c.ZoneCertificates.DelegationCheck.Mode }, checkDelegationCheckMode),
	remoteListField("zone_certificates.delegation_check.resolvers", "UDNS_ZONE_CERTIFICATES_DELEGATION_CHECK_RESOLVERS",
		func(c *Config) *[]string { return &c.ZoneCertificates.DelegationCheck.Resolvers }),
	stringField("zone_certificates.delegation_check.root_hints_file", "UDNS_ZONE_CERTIFICATES_DELEGATION_CHECK_ROOT_HINTS_FILE", constant(""),
		func(c *Config) *string { return &c.ZoneCertificates.DelegationCheck.RootHintsFile }, cleanPath),
	durationRangeField("zone_certificates.delegation_check.timeout", "UDNS_ZONE_CERTIFICATES_DELEGATION_CHECK_TIMEOUT", "10s",
		MinDelegationCheckTimeout, MaxDelegationCheckTimeout,
		func(c *Config) *time.Duration { return &c.ZoneCertificates.DelegationCheck.Timeout }),

	intField("transfer.max_concurrent", "UDNS_TRANSFER_MAX_CONCURRENT", "16", 1, 1024,
		func(c *Config) *int { return &c.Transfer.MaxConcurrent }),
	durationField("transfer.timeout", "UDNS_TRANSFER_TIMEOUT", "30s",
		func(c *Config) *time.Duration { return &c.Transfer.Timeout }),
	{
		key: "transfer.max_zone_size", env: "UDNS_TRANSFER_MAX_ZONE_SIZE", def: constant("64MB"),
		set: func(c *Config, v string) error {
			n, err := parseSize(v)
			c.Transfer.MaxZoneSize = n
			return err
		},
		show: func(c *Config) string { return formatSize(c.Transfer.MaxZoneSize) },
	},
	durationField("transfer.ixfr_fallback_ttl", "UDNS_TRANSFER_IXFR_FALLBACK_TTL", "24h",
		func(c *Config) *time.Duration { return &c.Transfer.IXFRFallbackTTL }),
	durationField("transfer.min_refresh", "UDNS_TRANSFER_MIN_REFRESH", "60s",
		func(c *Config) *time.Duration { return &c.Transfer.MinRefresh }),
	durationField("transfer.max_refresh", "UDNS_TRANSFER_MAX_REFRESH", "24h",
		func(c *Config) *time.Duration { return &c.Transfer.MaxRefresh }),
	durationField("transfer.min_retry", "UDNS_TRANSFER_MIN_RETRY", "30s",
		func(c *Config) *time.Duration { return &c.Transfer.MinRetry }),
	durationField("transfer.max_retry", "UDNS_TRANSFER_MAX_RETRY", "1h",
		func(c *Config) *time.Duration { return &c.Transfer.MaxRetry }),
	durationField("transfer.min_expire", "UDNS_TRANSFER_MIN_EXPIRE", "1h",
		func(c *Config) *time.Duration { return &c.Transfer.MinExpire }),
	durationField("transfer.max_expire", "UDNS_TRANSFER_MAX_EXPIRE", "30d",
		func(c *Config) *time.Duration { return &c.Transfer.MaxExpire }),
	intField("transfer.max_xfr_expand", "UDNS_TRANSFER_MAX_XFR_EXPAND", "4096", 0, 65536,
		func(c *Config) *int { return &c.Transfer.MaxXFRExpand }),

	listenField("sync.listen", "UDNS_SYNC_LISTEN", constant(":2054"), func(c *Config) *string { return &c.Sync.Listen }),
	remoteListField("sync.advertise", "UDNS_SYNC_ADVERTISE", func(c *Config) *[]string { return &c.Sync.Advertise }),
	remoteListField("sync.peers", "UDNS_SYNC_PEERS", func(c *Config) *[]string { return &c.Sync.Peers }),
	boolField("sync.new_group", "UDNS_SYNC_NEW_GROUP", func(c *Config) *bool { return &c.Sync.NewGroup }),
	secretField("sync.group_secret", "UDNS_SYNC_GROUP_SECRET",
		func(c *Config) *Secret { return &c.Sync.GroupSecret }, checkGroupSecret),
	secretField("sync.group_secret_previous", "UDNS_SYNC_GROUP_SECRET_PREVIOUS",
		func(c *Config) *Secret { return &c.Sync.GroupSecretPrevious }, checkGroupSecret),

	stringField("admin.username", "UDNS_ADMIN_USERNAME", constant(""),
		func(c *Config) *string { return &c.Admin.Username }, checkUsername),
	secretField("admin.password", "UDNS_ADMIN_PASSWORD", func(c *Config) *Secret { return &c.Admin.Password }, checkPassword),

	durationField("auth.session_idle", "UDNS_AUTH_SESSION_IDLE", "30m", func(c *Config) *time.Duration { return &c.Auth.SessionIdle }),
	durationField("auth.session_max", "UDNS_AUTH_SESSION_MAX", "24h", func(c *Config) *time.Duration { return &c.Auth.SessionMax }),

	{
		key: "log.level", env: "UDNS_LOG_LEVEL", def: constant("info"),
		set: func(c *Config, v string) error {
			switch l := LogLevel(strings.ToLower(v)); l {
			case LevelDebug, LevelInfo, LevelWarn, LevelError:
				c.Log.Level = l
				return nil
			}
			return errors.New("unknown log level; use debug, info, warn or error")
		},
		show: func(c *Config) string { return string(c.Log.Level) },
	},
	destinationsField("log.service", "UDNS_LOG_SERVICE", "stdout", func(c *Config) *[]LogDestination { return &c.Log.Service }),
	destinationsFieldWith("log.query", "UDNS_LOG_QUERY", "file", true, func(c *Config) *[]LogDestination { return &c.Log.Query }),
	destinationsField("log.debug", "UDNS_LOG_DEBUG", "file", func(c *Config) *[]LogDestination { return &c.Log.Debug }),
	stringField("log.file.dir", "UDNS_LOG_FILE_DIR", constant("logs"),
		func(c *Config) *string { return &c.Log.File.Dir }, cleanPath),
	{
		key: "log.file.max_size", env: "UDNS_LOG_FILE_MAX_SIZE", def: constant("1GB"),
		set: func(c *Config, v string) error {
			n, err := parseSize(v)
			c.Log.File.MaxSize = n
			return err
		},
		show: func(c *Config) string { return formatSize(c.Log.File.MaxSize) },
	},
	durationField("log.file.max_age", "UDNS_LOG_FILE_MAX_AGE", "7d", func(c *Config) *time.Duration { return &c.Log.File.MaxAge }),
	{
		key: "log.syslog.address", env: "UDNS_LOG_SYSLOG_ADDRESS", def: constant(""),
		set: func(c *Config, v string) error {
			c.Log.Syslog = Syslog{}
			if v == "" {
				return nil
			}
			network, addr, err := parseSyslogAddress(v)
			if err == nil {
				c.Log.Syslog = Syslog{Network: network, Address: addr}
			}
			return err
		},
		show: func(c *Config) string {
			if c.Log.Syslog.Network == "" {
				return ""
			}
			return c.Log.Syslog.Network + "://" + c.Log.Syslog.Address
		},
	},
	{
		key: "log.dnstap.address", env: "UDNS_LOG_DNSTAP_ADDRESS", def: constant(""),
		set: func(c *Config, v string) error {
			c.Log.DNSTAP.Network = ""
			c.Log.DNSTAP.Address = ""
			if v == "" {
				return nil
			}
			network, addr, err := parseDNSTAPAddress(v)
			if err == nil {
				c.Log.DNSTAP.Network = network
				c.Log.DNSTAP.Address = addr
			}
			return err
		},
		show: func(c *Config) string {
			if c.Log.DNSTAP.Network == "" {
				return ""
			}
			return c.Log.DNSTAP.Network + "://" + c.Log.DNSTAP.Address
		},
	},
	stringField("log.dnstap.tls_ca_file", "UDNS_LOG_DNSTAP_TLS_CA_FILE", constant(""),
		func(c *Config) *string { return &c.Log.DNSTAP.TLSCAFile }, cleanPath),
	stringField("log.dnstap.tls_cert_file", "UDNS_LOG_DNSTAP_TLS_CERT_FILE", constant(""),
		func(c *Config) *string { return &c.Log.DNSTAP.TLSCertFile }, cleanPath),
	stringField("log.dnstap.tls_key_file", "UDNS_LOG_DNSTAP_TLS_KEY_FILE", constant(""),
		func(c *Config) *string { return &c.Log.DNSTAP.TLSKeyFile }, cleanPath),
	stringField("log.dnstap.identity", "UDNS_LOG_DNSTAP_IDENTITY", constant(""),
		func(c *Config) *string { return &c.Log.DNSTAP.Identity }, func(s string) (string, error) {
			if len(s) > 255 {
				return "", errors.New("dnstap identity must be at most 255 bytes")
			}
			return s, nil
		}),

	listenField("metrics.listen", "UDNS_METRICS_LISTEN", constant("127.0.0.1:2055"),
		func(c *Config) *string { return &c.Metrics.Listen }),
	boolField("metrics.inhibit_zero", "UDNS_METRICS_INHIBIT_ZERO",
		func(c *Config) *bool { return &c.Metrics.InhibitZero }),

	durationField("retention.history", "UDNS_RETENTION_HISTORY", "90d", func(c *Config) *time.Duration { return &c.Retention.History }),
	durationField("retention.acme_history", "UDNS_RETENTION_ACME_HISTORY", "7d", func(c *Config) *time.Duration { return &c.Retention.ACMEHistory }),
	durationField("retention.access", "UDNS_RETENTION_ACCESS", "365d", func(c *Config) *time.Duration { return &c.Retention.Access }),
	durationField("retention.audit", "UDNS_RETENTION_AUDIT", "365d", func(c *Config) *time.Duration { return &c.Retention.Audit }),
	durationField("retention.sync_min", "UDNS_RETENTION_SYNC_MIN", "7d", func(c *Config) *time.Duration { return &c.Retention.SyncMin }),
	durationField("retention.profiles", "UDNS_RETENTION_PROFILES", "7d", func(c *Config) *time.Duration { return &c.Retention.Profiles }),
	durationField("retention.ixfr_min", "UDNS_RETENTION_IXFR_MIN", "24h", func(c *Config) *time.Duration { return &c.Retention.IXFRMin }),
	durationRangeField("retention.certificates", "UDNS_RETENTION_CERTIFICATES", "5y",
		MinRetentionCertificates, MaxRetentionCertificates,
		func(c *Config) *time.Duration { return &c.Retention.Certificates }),

	secretField("backup.key", "UDNS_BACKUP_KEY", func(c *Config) *Secret { return &c.Backup.Key }, checkBackupKey),
	{
		key: "backup.schedule", env: "UDNS_BACKUP_SCHEDULE", def: constant("03:00"),
		set: func(c *Config, v string) error {
			t, err := parseClock(v)
			c.Backup.Schedule = t
			return err
		},
		show: func(c *Config) string { return c.Backup.Schedule.String() },
	},
	intField("backup.local.keep", "UDNS_BACKUP_LOCAL_KEEP", "7", 1, 10000, func(c *Config) *int { return &c.Backup.Local.Keep }),
	stringField("backup.s3.endpoint", "UDNS_BACKUP_S3_ENDPOINT", constant(""),
		func(c *Config) *string { return &c.Backup.S3.Endpoint }, checkS3Endpoint),
	stringField("backup.s3.bucket", "UDNS_BACKUP_S3_BUCKET", constant(""),
		func(c *Config) *string { return &c.Backup.S3.Bucket }, checkBucket),
	stringField("backup.s3.prefix", "UDNS_BACKUP_S3_PREFIX", constant(""),
		func(c *Config) *string { return &c.Backup.S3.Prefix }, checkS3Prefix),
	stringField("backup.s3.region", "UDNS_BACKUP_S3_REGION", constant(""),
		func(c *Config) *string { return &c.Backup.S3.Region }, checkRegion),
	secretField("backup.s3.access_key", "UDNS_BACKUP_S3_ACCESS_KEY", func(c *Config) *Secret { return &c.Backup.S3.AccessKey }, checkS3Credential),
	secretField("backup.s3.secret_key", "UDNS_BACKUP_S3_SECRET_KEY", func(c *Config) *Secret { return &c.Backup.S3.SecretKey }, checkS3Credential),
	durationField("backup.s3.max_age", "UDNS_BACKUP_S3_MAX_AGE", "30d", func(c *Config) *time.Duration { return &c.Backup.S3.MaxAge }),
}

// checkBucket accepts the S3 bucket name rules: 3 to 63 lowercase letters, digits,
// dots and hyphens, starting and ending with a letter or digit.
func checkBucket(s string) (string, error) {
	bad := errors.New("invalid bucket name; use 3 to 63 lowercase letters, digits, dots and hyphens, starting and " +
		"ending with a letter or a digit")
	if len(s) < 3 || len(s) > 63 {
		return "", bad
	}
	for i := range len(s) {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !alnum && ((c != '.' && c != '-') || i == 0 || i == len(s)-1) {
			return "", bad
		}
	}
	return s, nil
}

func checkRegion(s string) (string, error) {
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return "", errors.New("invalid region; use lowercase letters, digits and hyphens, such as us-east-1")
		}
	}
	return s, nil
}

// fileSuffix and envFileSuffix name the forms of a secret that point to a file.
const (
	fileSuffix    = "_file"
	envFileSuffix = "_FILE"
)

// configEnv is the variable that names the configuration file. It is not a key.
const configEnv = "UDNS_CONFIG"

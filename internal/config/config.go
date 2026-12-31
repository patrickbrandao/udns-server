// Package config reads the local configuration of a server: a YAML file and UDNS_*
// environment variables, which take precedence (specs/016, D-0030).
//
// Only what belongs to one server lives here. Zones, accounts and permissions live in
// the database. Load returns a validated Config, or an *Error that lists every problem
// with where it was found and why it was refused.
package config

import (
	"log/slog"
	"net/netip"
	"time"
)

// Config is the validated configuration of one server. Every field holds its final
// value: the default, the file value or the environment value, in that order of
// precedence. Secrets are of type Secret, which never prints its value.
type Config struct {
	// Path is the configuration file that was read, or "" when there was none.
	Path string

	Server           Server
	DataDir          string
	DNS              DNS
	DNSSEC           DNSSEC
	GeoIP            GeoIP
	HTTP             HTTP
	HTTPS            HTTPS
	DoT              DoT
	DoQ              DoQ
	DoH              DoH
	API              APIConfig `yaml:"api"`
	MCP              MCPConfig
	Keys             KeysConfig
	ZoneCertificates ZoneCertificatesConfig
	Transfer         Transfer
	Sync             Sync
	Admin            Admin
	Auth             Auth
	Log              Log
	Metrics          Metrics
	Retention        Retention
	Backup           Backup

	sources          map[string]string
	explicitProfiles []string
	warnings         []string
}

// Server identifies this server.
type Server struct {
	// Name is the name of this server in the group, in logs and in the HTTPS
	// certificate obtained by ACME.
	Name string
}

// DNS configures the DNS service.
type DNS struct {
	// Listen is the UDP and TCP address of the DNS service; "" turns it off.
	Listen string
	// RateLimit is the number of identical responses per second and source network;
	// 0 turns the limit off.
	RateLimit int
	// RateLimitNetwork is the number of responses, identical or not, per second and source
	// network; 0 turns the limit off.
	RateLimitNetwork int
	// RateLimitExempt lists the source networks exempt from both limits.
	RateLimitExempt []netip.Prefix
	// ProxyProtocol lists the trusted L4 proxies allowed to send PROXY Protocol v1/v2
	// headers on UDP and TCP DNS sockets (specs/016, D-0056). Never applies to DoT.
	ProxyProtocol []netip.Prefix
	// Firewall lists edge drop rules evaluated before answering DNS queries (specs/016, D-0056).
	// Each rule has space-separated clauses: cidr:<prefix>, qtype:<TYPE>, qname:<exact|*.suffix>.
	Firewall []string
	// ConfineToZone isolates each hosted zone so answers never follow CNAME/DNAME or emit
	// Additional records belonging to another local zone (default false, F16, D-0063).
	ConfineToZone bool
	// ReportChannel is the optional global RFC 9567 monitoring agent domain (empty = off, F16, D-0063).
	ReportChannel string
	// ReusePort enables multiple SO_REUSEPORT UDP sockets per CPU on Linux (default true on Linux, F16).
	ReusePort bool
	// UDPBatchSize controls recvmmsg/sendmmsg batch size on Linux UDP readers (default 64, F16).
	UDPBatchSize int
	// IPFreebind enables IP_FREEBIND/IPV6_FREEBIND on DNS sockets for anycast VIPs on Linux (F16).
	IPFreebind bool
	// UDPRcvBuf sets SO_RCVBUF on UDP sockets in bytes (0 = optimized default 2 MiB, F16).
	UDPRcvBuf int
	// UDPSndBuf sets SO_SNDBUF on UDP sockets in bytes (0 = optimized default 2 MiB, F16).
	UDPSndBuf int
	// TCPFastOpen enables TCP_FASTOPEN on Linux TCP/DoT listening sockets (F16).
	TCPFastOpen bool
	// TCPOverloadTimeout is the adaptive idle timeout used when active TCP/DoT connections
	// exceed 50% of the connection limit (default 500ms, F16).
	TCPOverloadTimeout time.Duration
}

// DNSSEC configures DNSSEC on-the-fly signing for zones with dynamic $GENERATE or
// Auto-PTR rules (specs/016, specs/023 §4.A, D-0072). Static zones remain fully
// pre-signed and do not use these settings.
type DNSSEC struct {
	// DynamicCacheSize is the LRU cache capacity (entries) for on-the-fly RRSIGs and
	// RFC 4470 NSEC proofs (default 16384; 0 disables the cache).
	DynamicCacheSize int
	// DynamicSigTTL is the signature validity window added to now for on-the-fly
	// signatures (default 6h; valid range 1h..24h).
	DynamicSigTTL time.Duration
	// DynamicSignRate is the global rate limit in on-the-fly cryptographic signatures
	// per second (default 2000; 0 turns the global limit off).
	DynamicSignRate int
	// DynamicSignRatePerNet is the per-source-network (IPv4 /24, IPv6 /56) rate limit
	// in on-the-fly signatures per second (default 50; 0 turns the per-network limit off).
	DynamicSignRatePerNet int
}

// GeoIP configures the optional GeoIP database used for country-based views
// (specs/017, D-0053).
type GeoIP struct {
	// File is the path to an operator-provided MaxMind DB (.mmdb) file; "" turns
	// country-based view matching off.
	File string
}

// Enabled reports whether a GeoIP database path is configured.
func (g GeoIP) Enabled() bool {
	return g.File != ""
}

// HTTP configures the plain HTTP service.
type HTTP struct {
	// Listen is the TCP address of the HTTP service; "" turns it off.
	Listen string
	// TrustedProxies lists the reverse proxies whose X-Forwarded-* headers are trusted.
	TrustedProxies []netip.Prefix
	// UnixSocket is an optional Unix domain socket path for serving HTTP/API/DoH behind a
	// local reverse proxy (specs/016, D-0056).
	UnixSocket string
}

// HTTPS configures the HTTPS service and its certificate.
type HTTPS struct {
	// Listen is the TCP address of the HTTPS service; "" turns it off. HTTPS starts
	// only with a certificate file or ACME.
	Listen string
	// CertFile and KeyFile are the PEM certificate and key; both or neither.
	CertFile string
	KeyFile  string
	ACME     ACME
}

// Enabled reports whether the HTTPS service starts: it has an address and a
// certificate source.
func (h HTTPS) Enabled() bool {
	return h.Listen != "" && (h.CertFile != "" || h.ACME.Enabled)
}

// ACME configures the certificate of the server obtained by ACME (specs/003).
type ACME struct {
	Enabled bool
	Email   string
	// Directory is the URL of the ACME directory; "" means the public issuer chosen
	// in phase F4.
	Directory   string
	AcceptTerms bool
}

// DoT configures DNS over TLS (RFC 7858, specs/018, D-0053).
type DoT struct {
	// Listen is the TCP address of the DoT service; "" turns it off.
	Listen string
}

// Enabled reports whether the DoT service is configured to listen.
func (d DoT) Enabled() bool {
	return d.Listen != ""
}

// DoQ configures DNS over QUIC (RFC 9250, specs/018, D-0061).
type DoQ struct {
	// Listen is the UDP address of the DoQ service; "" turns it off.
	Listen string
}

// Enabled reports whether the DoQ service is configured to listen.
func (d DoQ) Enabled() bool {
	return d.Listen != ""
}

// DoH configures DNS over HTTPS (RFC 8484, specs/018, D-0053, D-0061).
type DoH struct {
	// Enabled turns on /dns-query on the HTTP/HTTPS server.
	Enabled bool
	// HTTP3 enables DoH over HTTP/3 (RFC 9114) on UDP of https.listen with Alt-Svc when
	// HTTPS and DoH are active (default true, D-0061).
	HTTP3 bool
}

// Default and valid bounds for api.max_all_items (specs/016, specs/024, D-0073).
const (
	DefaultAPIMaxAllItems = 10000
	MinAPIMaxAllItems     = 1
	MaxAPIMaxAllItems     = 100000
)

// APIConfig configures the HTTP API server (specs/016, specs/024, D-0073).
type APIConfig struct {
	// MaxAllItems caps the number of items returned in a single list-all
	// response (per_page=all or limit=all; default 10000, valid range 1..100000).
	MaxAllItems int `yaml:"max_all_items"`
}

// MCPKeyManagement modes for mcp.key_management (specs/016, specs/020 §6, D-0071).
const (
	MCPKeyManagementDisabled  = "disabled"
	MCPKeyManagementLifecycle = "lifecycle"
	MCPKeyManagementFull      = "full"
)

// MCPConfig configures the Model Context Protocol server (specs/016, specs/020 §6, specs/025 §8, D-0071, D-0074).
type MCPConfig struct {
	// KeyManagement controls which private-key tools are exposed over MCP (/mcp):
	// "disabled", "lifecycle" (default), or "full" (includes private key export tools
	// for tokens with export_private_keys: true).
	KeyManagement string
	// ZoneCertificatesPrivateKey controls whether authorized MCP tokens may download
	// private keys for zone/record certificates and domain keys of specs/025 without
	// passphrase (default true, D-0074).
	ZoneCertificatesPrivateKey bool
}

// KeysConfig configures private-key download, export and generation policies
// (specs/016, specs/025 §8, D-0074).
type KeysConfig struct {
	// RequireReauthForDownload requires recent web session reauthentication before
	// downloading private keys (default false).
	RequireReauthForDownload bool
	// RequireEncryptedExport requires a passphrase (>= 12 chars) and PBES2 encryption
	// on private-key exports (default false).
	RequireEncryptedExport bool
	// ZoneCertRequireSpecialCapability requires explicit download_zone_certificates: true
	// on all API/MCP tokens, including admins/editors (default false).
	ZoneCertRequireSpecialCapability bool
	// RequireSpecialTokenCapability requires manage_keys/export_private_keys on API/MCP
	// tokens for DNSSEC/TSIG/server-TLS keys of specs/020 (default true).
	RequireSpecialTokenCapability bool
	// AllowRSA16384Generate allows generating 16384-bit RSA keys in the server vault
	// (default false; importing pre-existing RSA-16384 keys is always accepted).
	AllowRSA16384Generate bool
}

// Defaults and bounds for zone_certificates.* and retention.certificates (specs/016, specs/025, D-0074).
const (
	DefaultRetentionCertificates = 5 * 365 * 24 * time.Hour  // 5y (1825d)
	MinRetentionCertificates     = 90 * 24 * time.Hour       // 90d
	MaxRetentionCertificates     = 30 * 365 * 24 * time.Hour // 30y (10950d)

	DefaultZoneCertProfile             = "letsencrypt"
	DefaultZoneCertDirectory           = "https://acme-v02.api.letsencrypt.org/directory"
	DefaultZoneCertRenewBeforeFraction = 0.333
	MinZoneCertRenewBeforeFraction     = 0.05
	MaxZoneCertRenewBeforeFraction     = 0.8
	DefaultZoneCertMaxSANsPerCert      = 25
	MinZoneCertMaxSANsPerCert          = 1
	MaxZoneCertMaxSANsPerCert          = 100
	DefaultZoneCertMaxCertsPerZone     = 50
	MinZoneCertMaxCertsPerZone         = 1
	MaxZoneCertMaxCertsPerZone         = 1000
	DefaultDelegationCheckTimeout      = 10 * time.Second
	MinDelegationCheckTimeout          = time.Second
	MaxDelegationCheckTimeout          = 60 * time.Second

	DelegationCheckIterative = "iterative"
	DelegationCheckResolvers = "resolvers"
	DelegationCheckDisabled  = "disabled"

	ACMEChallengeDNS01        = "dns-01"
	ACMEChallengeDNSAccount01 = "dns-account-01"
	ACMEChallengeDNSPersist01 = "dns-persist-01"
)

// DelegationCheckConfig configures pre-flight global DNS delegation verification
// before creating ACME orders (specs/025 §4, D-0074).
type DelegationCheckConfig struct {
	Mode          string
	Resolvers     []string
	RootHintsFile string
	Timeout       time.Duration
}

// ZoneCertProfileConfig configures one named ACME provider profile under
// zone_certificates.profiles.<name> (specs/016, specs/025 §5, D-0074).
type ZoneCertProfileConfig struct {
	Directory            string
	Email                string
	AcceptTerms          bool
	EABKID               string
	EABHMACKey           Secret
	CABundleFile         string
	ACMEProfile          string
	PreferredChain       string
	ChallengeType        string
	CAAIdentities        []string
	AccountKeyAlgorithm  string
	DefaultKeyAlgorithm  string
	AutoRotateOnCAReject *bool
	ARIEnabled           *bool
	PQCLeafSupported     bool
	DelegationCheck      *DelegationCheckConfig
}

// EffectiveAutoRotateOnCAReject returns AutoRotateOnCAReject when explicitly set, or true by default.
func (p ZoneCertProfileConfig) EffectiveAutoRotateOnCAReject() bool {
	if p.AutoRotateOnCAReject == nil {
		return true
	}
	return *p.AutoRotateOnCAReject
}

// EffectiveARIEnabled returns ARIEnabled when explicitly set, or true by default.
func (p ZoneCertProfileConfig) EffectiveARIEnabled() bool {
	if p.ARIEnabled == nil {
		return true
	}
	return *p.ARIEnabled
}

// ZoneCertificatesConfig configures automatic zone and per-record TLS certificates
// (specs/016, specs/025, D-0074).
type ZoneCertificatesConfig struct {
	Enabled                bool
	DefaultEnabled         bool
	DefaultProfile         string
	DefaultIncludeApex     bool
	DefaultIncludeWildcard bool
	DefaultKeyAlgorithm    string
	DefaultRotateOnRenew   bool
	RenewBeforeFraction    float64
	MaxSANsPerCert         int
	MaxCertsPerZone        int
	RequireQuorum          bool
	DelegationCheck        DelegationCheckConfig
	Profiles               map[string]ZoneCertProfileConfig
}

// Transfer configures zone transfers (AXFR/IXFR/XoT/XoQ) for Primary and Secondary zones (specs/019, D-0062, D-0063).
type Transfer struct {
	// MaxConcurrent limits concurrent inbound/outbound transfers (default 16).
	MaxConcurrent int
	// Timeout bounds each transfer attempt (default 30s).
	Timeout time.Duration
	// MaxZoneSize caps the wire/memory size accepted for a transferred zone (default 64MB).
	MaxZoneSize int64
	// IXFRFallbackTTL is the in-memory negative cache TTL for primaries that reject IXFR or
	// repeatedly fall back to AXFR (default 24h, F16, D-0063).
	IXFRFallbackTTL time.Duration
	// MinRefresh, MaxRefresh, MinRetry, MaxRetry, MinExpire, MaxExpire clamp Secondary SOA
	// timers into [min, max] ranges before applying [90%, 100%] jitter (F16, D-0063).
	MinRefresh time.Duration
	MaxRefresh time.Duration
	MinRetry   time.Duration
	MaxRetry   time.Duration
	MinExpire  time.Duration
	MaxExpire  time.Duration
	// MaxXFRExpand caps the maximum number of synthetic $GENERATE records expanded
	// during outbound AXFR when a rule sets expand_in_xfr: true (default 4096; 0 refuses
	// expansion in AXFR; F21, specs/023 §4.B, D-0072).
	MaxXFRExpand int
}

// Sync configures the synchronization with the other servers of the group (specs/008).
type Sync struct {
	// Listen is the TCP address of the synchronization service; "" turns it off.
	Listen string
	// Advertise lists the host:port addresses where the other servers reach this
	// one; empty means detected.
	Advertise []string
	// Peers lists the host:port addresses of known servers of the group.
	Peers []string
	// NewGroup creates a new group on a server without data.
	NewGroup bool
	// GroupSecret authenticates the servers of the group.
	GroupSecret Secret
	// GroupSecretPrevious is also accepted while the secret is being replaced.
	GroupSecretPrevious Secret
}

// Admin holds the credentials of the first administrator (specs/010).
type Admin struct {
	Username string
	Password Secret
}

// Auth configures web sessions.
type Auth struct {
	SessionIdle time.Duration
	SessionMax  time.Duration
}

// LogLevel is the minimum level of service logs.
type LogLevel string

// Log levels.
const (
	LevelDebug LogLevel = "debug"
	LevelInfo  LogLevel = "info"
	LevelWarn  LogLevel = "warn"
	LevelError LogLevel = "error"
)

// Slog returns the equivalent log/slog level.
func (l LogLevel) Slog() slog.Level {
	switch l {
	case LevelDebug:
		return slog.LevelDebug
	case LevelWarn:
		return slog.LevelWarn
	case LevelError:
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// LogDestination is where a type of log is written.
type LogDestination string

// Log destinations (specs/014).
const (
	DestFile         LogDestination = "file"
	DestSyslog       LogDestination = "syslog"
	DestSyslogRemote LogDestination = "syslog-remote"
	DestStdout       LogDestination = "stdout"
	DestDNSTAP       LogDestination = "dnstap"
)

// Log configures the logs (specs/014).
type Log struct {
	Level LogLevel
	// Service, Query and Debug list the destinations of each type of log. An empty
	// list discards that type.
	Service []LogDestination
	Query   []LogDestination
	Debug   []LogDestination
	File    LogFile
	Syslog  Syslog
	DNSTAP  DNSTAP
}

// DNSTAP configures the pure-Go DNSTAP query log destination (F17, D-0064, specs/014, specs/016).
type DNSTAP struct {
	// Network is "unix", "tcp" or "tls"; "" when no address is set.
	Network string
	// Address is the Unix socket path (for "unix") or host:port (for "tcp"/"tls").
	Address     string
	TLSCAFile   string
	TLSCertFile string
	TLSKeyFile  string
	// Identity overrides the DNSTAP identity string (defaults to server.name when empty).
	Identity string
}

// LogFile configures the log files.
type LogFile struct {
	// Dir is the folder of the log files. A relative value is resolved against the
	// data folder.
	Dir string
	// MaxSize is the size, in bytes, at which a file is rotated.
	MaxSize int64
	// MaxAge is how long rotated files are kept.
	MaxAge time.Duration
}

// Syslog configures the remote syslog destination.
type Syslog struct {
	// Network is "udp", "tcp" or "tls"; "" when no address is set.
	Network string
	// Address is the host:port of the remote syslog server.
	Address string
}

// Metrics configures the metrics and health endpoint.
type Metrics struct {
	// Listen is the TCP address of /metrics, /healthz and /readyz; "" turns it off.
	Listen string
	// InhibitZero omits zero-valued series for sparsely used DNS query types and response codes
	// to reduce Prometheus cardinality (F17, D-0064, specs/014).
	InhibitZero bool
}

// Retention holds the retention periods of specs/004.
type Retention struct {
	History      time.Duration
	ACMEHistory  time.Duration
	Access       time.Duration
	Audit        time.Duration
	SyncMin      time.Duration
	Profiles     time.Duration
	IXFRMin      time.Duration
	Certificates time.Duration
}

// Backup configures the automatic backups (specs/015).
type Backup struct {
	// Key is the 32-byte backup key, written as 64 hexadecimal digits or in base64.
	// Without it, there is no automatic backup.
	Key Secret
	// Schedule is the daily start time, in UTC.
	Schedule ClockTime
	Local    BackupLocal
	S3       BackupS3
}

// KeyBytes returns the 32 bytes of the backup key, and false when no key is set.
func (b Backup) KeyBytes() ([]byte, bool) {
	if !b.Key.IsSet() {
		return nil, false
	}
	key, err := decodeKey(b.Key.Reveal())
	if err != nil {
		return nil, false
	}
	return key, true
}

// BackupLocal configures the local copies.
type BackupLocal struct {
	// Keep is the number of copies kept in the backups/ folder.
	Keep int
}

// BackupS3 configures the copies sent to S3.
type BackupS3 struct {
	Endpoint  string
	Bucket    string
	Prefix    string
	Region    string
	AccessKey Secret
	SecretKey Secret
	MaxAge    time.Duration
}

// Enabled reports whether copies are sent to S3.
func (s BackupS3) Enabled() bool {
	return s.Endpoint != ""
}

// ClockTime is a time of day, in UTC.
type ClockTime struct {
	Hour   int
	Minute int
}

// String returns the time as HH:MM.
func (t ClockTime) String() string {
	return twoDigits(t.Hour) + ":" + twoDigits(t.Minute)
}

func twoDigits(n int) string {
	return string([]byte{byte('0' + n/10%10), byte('0' + n%10)})
}

// Warnings returns the problems that do not prevent the server from starting, such
// as a secret file readable by other users.
func (c *Config) Warnings() []string {
	return append([]string(nil), c.warnings...)
}

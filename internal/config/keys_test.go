package config

import (
	"maps"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	testSecret     = "0123456789abcdef0123456789abcdef-current"
	testSecretPrev = "fedcba9876543210fedcba9876543210-previous"
	testBackupKey  = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	testPassword   = "correct horse battery"
)

// s3Base holds the variables that a complete S3 destination needs.
var s3Base = env{
	"UDNS_BACKUP_S3_ENDPOINT":   "https://s3.example.net",
	"UDNS_BACKUP_S3_BUCKET":     "udns-backups",
	"UDNS_BACKUP_S3_ACCESS_KEY": "test-access-key",
	"UDNS_BACKUP_S3_SECRET_KEY": "test-secret-key",
}

func s3Without(name string) env {
	e := maps.Clone(s3Base)
	delete(e, name)
	return e
}

// keyCase tests one key: its default, a file value, a variable value and an invalid
// value (specs/016, "Critérios de aceite").
type keyCase struct {
	key          string
	def          string // shown default on a host
	defContainer string // shown default in the Docker image, when it differs
	fileYAML     string // YAML value in the file
	fileWant     string
	envVal       string
	envWant      string
	invalid      string // invalid value, as a variable and quoted in the file
	invalidMsg   string
	extra        env                    // variables the valid and invalid values need
	extraYAML    string                 // additional YAML sections required by cross-key validation
	secret       func(c *Config) Secret // for secrets, the value to compare
}

var keyCases = []keyCase{
	{key: "server.name", def: testHostname, fileYAML: "ns1.example.net", fileWant: "ns1.example.net",
		envVal: "ns2.example.net.", envWant: "ns2.example.net", invalid: "bad_name!", invalidMsg: "invalid server name"},
	{key: "data_dir", def: "/var/lib/udns/server", defContainer: "/data", fileYAML: "/srv/udns", fileWant: "/srv/udns",
		envVal: "/srv/udns/../other/", envWant: "/srv/other", invalid: "a\x00b", invalidMsg: "control character"},
	{key: "dns.listen", def: ":53", defContainer: ":2053", fileYAML: `"127.0.0.1:5353"`, fileWant: "127.0.0.1:5353",
		envVal: "127.0.0.2:5300", envWant: "127.0.0.2:5300", invalid: ":99999", invalidMsg: "port must be a number"},
	{key: "dns.rate_limit", def: "20", fileYAML: "50", fileWant: "50", envVal: "0", envWant: "0",
		invalid: "-1", invalidMsg: "out of range"},
	{key: "dns.rate_limit_network", def: "200", fileYAML: "500", fileWant: "500", envVal: "0", envWant: "0",
		invalid: "many", invalidMsg: "invalid number"},
	{key: "dns.rate_limit_exempt", def: "", fileYAML: "[192.0.2.0/24, 2001:db8::1]", fileWant: "192.0.2.0/24,2001:db8::1/128",
		envVal: "198.51.100.7/24, 10.0.0.1", envWant: "198.51.100.0/24,10.0.0.1/32", invalid: "300.1.1.1", invalidMsg: "invalid network"},
	{key: "dns.proxy_protocol", def: "", fileYAML: "[10.0.0.1/32, 192.0.2.0/24]", fileWant: "10.0.0.1/32,192.0.2.0/24",
		envVal: "198.51.100.1", envWant: "198.51.100.1/32", invalid: "999.0.0.1", invalidMsg: "invalid network"},
	{key: "dns.firewall", def: "", fileYAML: `["cidr:203.0.113.0/24", "qtype:ANY qname:*.bad.example"]`, fileWant: "cidr:203.0.113.0/24,qtype:ANY qname:*.bad.example",
		envVal: "qtype:ANY, cidr:198.51.100.1/32", envWant: "qtype:ANY,cidr:198.51.100.1/32", invalid: "bogus:123", invalidMsg: "unknown firewall clause"},
	{key: "dns.confine_to_zone", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "dns.report_channel", def: "", fileYAML: "report.example.net.", fileWant: "report.example.net",
		envVal: "agent.example.org", envWant: "agent.example.org", invalid: "bad_host!", invalidMsg: "invalid report channel domain"},
	{key: "dns.reuseport", def: strconv.FormatBool(runtime.GOOS == "linux"), fileYAML: "false", fileWant: "false", envVal: "true", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "dns.udp_batch_size", def: "64", fileYAML: "32", fileWant: "32", envVal: "128", envWant: "128",
		invalid: "0", invalidMsg: "out of range"},
	{key: "dns.ip_freebind", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "dns.udp_rcvbuf", def: "0", fileYAML: "4194304", fileWant: "4194304", envVal: "1048576", envWant: "1048576",
		invalid: "-1", invalidMsg: "out of range"},
	{key: "dns.udp_sndbuf", def: "0", fileYAML: "4194304", fileWant: "4194304", envVal: "1048576", envWant: "1048576",
		invalid: "-1", invalidMsg: "out of range"},
	{key: "dns.tcp_fastopen", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "dns.tcp_overload_timeout", def: "500ms", fileYAML: "250ms", fileWant: "250ms", envVal: "1s", envWant: "1s",
		invalid: "0s", invalidMsg: "greater than zero"},
	{key: "dnssec.dynamic_cache_size", def: "16384", fileYAML: "32768", fileWant: "32768", envVal: "0", envWant: "0",
		invalid: "-1", invalidMsg: "out of range"},
	{key: "dnssec.dynamic_sig_ttl", def: "6h", fileYAML: "2h", fileWant: "2h", envVal: "24h", envWant: "24h",
		invalid: "30m", invalidMsg: "out of range"},
	{key: "dnssec.dynamic_sign_rate", def: "2000", fileYAML: "5000", fileWant: "5000", envVal: "0", envWant: "0",
		invalid: "-1", invalidMsg: "out of range"},
	{key: "dnssec.dynamic_sign_rate_per_net", def: "50", fileYAML: "100", fileWant: "100", envVal: "0", envWant: "0",
		invalid: "-1", invalidMsg: "out of range"},
	{key: "geoip.file", def: "", fileYAML: "/etc/udns/GeoLite2-Country.mmdb", fileWant: "/etc/udns/GeoLite2-Country.mmdb",
		envVal: "/var/lib/udns/../geoip/country.mmdb", envWant: "/var/lib/geoip/country.mmdb", invalid: "a\x00b", invalidMsg: "control character"},
	{key: "http.listen", def: ":80", defContainer: ":2080", fileYAML: `"[::1]:8080"`, fileWant: "[::1]:8080",
		envVal: "localhost:8081", envWant: "localhost:8081", invalid: "nohost", invalidMsg: "invalid address"},
	{key: "http.trusted_proxies", def: "", fileYAML: "\n    - 172.16.0.0/12\n    - 192.0.2.10", fileWant: "172.16.0.0/12,192.0.2.10/32",
		envVal: "10.0.0.0/8", envWant: "10.0.0.0/8", invalid: "10.0.0.0/33", invalidMsg: "invalid network"},
	{key: "http.unix_socket", def: "", fileYAML: "/run/udns/http.sock", fileWant: "/run/udns/http.sock",
		envVal: "/var/run/udns/../http.sock", envWant: "/var/run/http.sock", invalid: "relative.sock", invalidMsg: "must be absolute"},
	{key: "https.listen", def: ":443", defContainer: ":2443", fileYAML: `":8443"`, fileWant: ":8443",
		envVal: ":9443", envWant: ":9443", invalid: "192.0.2.1", invalidMsg: "invalid address"},
	{key: "https.cert_file", def: "", fileYAML: "/etc/udns/cert.pem", fileWant: "/etc/udns/cert.pem",
		envVal: "/etc/udns/../tls/cert.pem", envWant: "/etc/tls/cert.pem", invalid: "a\x00b", invalidMsg: "control character",
		extra: env{"UDNS_HTTPS_KEY_FILE": "/etc/udns/key.pem"}},
	{key: "https.key_file", def: "", fileYAML: "/etc/udns/key.pem", fileWant: "/etc/udns/key.pem",
		envVal: "/etc/tls/key.pem", envWant: "/etc/tls/key.pem", invalid: "a\x00b", invalidMsg: "control character",
		extra: env{"UDNS_HTTPS_CERT_FILE": "/etc/udns/cert.pem"}},
	{key: "https.acme.enabled", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean", extra: env{"UDNS_HTTPS_ACME_ACCEPT_TERMS": "true"}},
	{key: "https.acme.email", def: "", fileYAML: "ops@example.net", fileWant: "ops@example.net",
		envVal: "dns@example.org", envWant: "dns@example.org", invalid: "not-an-email", invalidMsg: "invalid e-mail"},
	{key: "https.acme.directory", def: "", fileYAML: "https://acme.example.net/directory", fileWant: "https://acme.example.net/directory",
		envVal: "http://pebble:14000/dir", envWant: "http://pebble:14000/dir", invalid: "ftp://acme.example.net", invalidMsg: "invalid URL"},
	{key: "https.acme.accept_terms", def: "false", fileYAML: "true", fileWant: "true", envVal: "false", envWant: "false",
		invalid: "yes", invalidMsg: "invalid boolean"},
	{key: "dot.listen", def: "", fileYAML: `":853"`, fileWant: ":853", envVal: "[::]:2853", envWant: "[::]:2853",
		invalid: ":99999", invalidMsg: "port must be a number",
		extra: env{"UDNS_HTTPS_CERT_FILE": "/etc/udns/cert.pem", "UDNS_HTTPS_KEY_FILE": "/etc/udns/key.pem"}},
	{key: "doq.listen", def: "", fileYAML: `":853"`, fileWant: ":853", envVal: "[::]:2853", envWant: "[::]:2853",
		invalid: ":99999", invalidMsg: "port must be a number",
		extra: env{"UDNS_HTTPS_CERT_FILE": "/etc/udns/cert.pem", "UDNS_HTTPS_KEY_FILE": "/etc/udns/key.pem"}},
	{key: "doh.enabled", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "doh.http3", def: "true", fileYAML: "false", fileWant: "false", envVal: "FALSE", envWant: "false",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "api.max_all_items", def: "10000", fileYAML: "50", fileWant: "50", envVal: "100000", envWant: "100000",
		invalid: "0", invalidMsg: "out of range"},
	{key: "mcp.key_management", def: "lifecycle", fileYAML: "disabled", fileWant: "disabled", envVal: "FULL", envWant: "full",
		invalid: "unsafe", invalidMsg: "unknown mcp.key_management mode"},
	{key: "mcp.zone_certificates_private_key", def: "true", fileYAML: "false", fileWant: "false", envVal: "FALSE", envWant: "false",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "keys.require_reauth_for_download", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "keys.require_encrypted_export", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "keys.zone_cert_require_special_capability", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "keys.require_special_token_capability", def: "true", fileYAML: "false", fileWant: "false", envVal: "FALSE", envWant: "false",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "keys.allow_rsa_" + "16384_generate", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "zone_certificates.enabled", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean",
		extraYAML: "zone_certificates:\n  profiles:\n    letsencrypt:\n      accept_terms: true\n"},
	{key: "zone_certificates.default_enabled", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "zone_certificates.default_profile", def: "letsencrypt", fileYAML: "step-ca", fileWant: "step-ca", envVal: "gts_prod", envWant: "gts_prod",
		invalid: "Bad Profile!", invalidMsg: "invalid profile name"},
	{key: "zone_certificates.default_include_apex", def: "true", fileYAML: "false", fileWant: "false", envVal: "FALSE", envWant: "false",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "zone_certificates.default_include_wildcard", def: "true", fileYAML: "false", fileWant: "false", envVal: "FALSE", envWant: "false",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "zone_certificates.default_key_algorithm", def: "auto", fileYAML: "ml-dsa-65", fileWant: "ml-dsa-65", envVal: "rsa", envWant: "rsa-4096",
		invalid: "ml-kem-768", invalidMsg: "unknown key algorithm"},
	{key: "zone_certificates.default_rotate_on_renew", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "zone_certificates.renew_before_fraction", def: "0.333", fileYAML: "0.25", fileWant: "0.25", envVal: "0.5", envWant: "0.5",
		invalid: "0.95", invalidMsg: "out of range"},
	{key: "zone_certificates.max_sans_per_cert", def: "25", fileYAML: "50", fileWant: "50", envVal: "100", envWant: "100",
		invalid: "0", invalidMsg: "out of range"},
	{key: "zone_certificates.max_certs_per_zone", def: "50", fileYAML: "100", fileWant: "100", envVal: "1000", envWant: "1000",
		invalid: "0", invalidMsg: "out of range"},
	{key: "zone_certificates.require_quorum", def: "true", fileYAML: "false", fileWant: "false", envVal: "FALSE", envWant: "false",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "zone_certificates.delegation_check.mode", def: "iterative", fileYAML: "disabled", fileWant: "disabled", envVal: "RESOLVERS", envWant: "resolvers",
		invalid: "recursive", invalidMsg: "unknown delegation_check.mode",
		extra: env{"UDNS_ZONE_CERTIFICATES_DELEGATION_CHECK_RESOLVERS": "1.1.1.1:53"}},
	{key: "zone_certificates.delegation_check.resolvers", def: "", fileYAML: `["1.1.1.1:53", "8.8.8.8:53"]`, fileWant: "1.1.1.1:53,8.8.8.8:53",
		envVal: "9.9.9.9:53,[2606:4700:4700::1111]:53", envWant: "9.9.9.9:53,[2606:4700:4700::1111]:53",
		invalid: ":53", invalidMsg: "host is missing"},
	{key: "zone_certificates.delegation_check.root_hints_file", def: "", fileYAML: "/etc/udns/root.hints", fileWant: "/etc/udns/root.hints",
		envVal: "/etc/udns/../hints/named.root", envWant: "/etc/hints/named.root", invalid: "a\x00b", invalidMsg: "control character"},
	{key: "zone_certificates.delegation_check.timeout", def: "10s", fileYAML: "5s", fileWant: "5s", envVal: "30s", envWant: "30s",
		invalid: "120s", invalidMsg: "out of range"},
	{key: "transfer.max_concurrent", def: "16", fileYAML: "32", fileWant: "32", envVal: "8", envWant: "8",
		invalid: "0", invalidMsg: "out of range"},
	{key: "transfer.timeout", def: "30s", fileYAML: "1m", fileWant: "1m", envVal: "45s", envWant: "45s",
		invalid: "0s", invalidMsg: "greater than zero"},
	{key: "transfer.max_zone_size", def: "64MB", fileYAML: "128MB", fileWant: "128MB", envVal: "32MB", envWant: "32MB",
		invalid: "0B", invalidMsg: "invalid size"},
	{key: "transfer.ixfr_fallback_ttl", def: "24h", fileYAML: "12h", fileWant: "12h", envVal: "48h", envWant: "2d",
		invalid: "0s", invalidMsg: "greater than zero"},
	{key: "transfer.min_refresh", def: "1m", fileYAML: "30s", fileWant: "30s", envVal: "2m", envWant: "2m",
		invalid: "0s", invalidMsg: "greater than zero"},
	{key: "transfer.max_refresh", def: "24h", fileYAML: "12h", fileWant: "12h", envVal: "6h", envWant: "6h",
		invalid: "0s", invalidMsg: "greater than zero"},
	{key: "transfer.min_retry", def: "30s", fileYAML: "15s", fileWant: "15s", envVal: "1m", envWant: "1m",
		invalid: "0s", invalidMsg: "greater than zero"},
	{key: "transfer.max_retry", def: "1h", fileYAML: "30m", fileWant: "30m", envVal: "2h", envWant: "2h",
		invalid: "0s", invalidMsg: "greater than zero"},
	{key: "transfer.min_expire", def: "1h", fileYAML: "30m", fileWant: "30m", envVal: "2h", envWant: "2h",
		invalid: "0s", invalidMsg: "greater than zero"},
	{key: "transfer.max_expire", def: "30d", fileYAML: "14d", fileWant: "14d", envVal: "7d", envWant: "7d",
		invalid: "0s", invalidMsg: "greater than zero"},
	{key: "transfer.max_xfr_expand", def: "4096", fileYAML: "8192", fileWant: "8192", envVal: "0", envWant: "0",
		invalid: "-1", invalidMsg: "out of range"},
	{key: "sync.listen", def: ":2054", fileYAML: `"0.0.0.0:3054"`, fileWant: "0.0.0.0:3054", envVal: "[::]:3055", envWant: "[::]:3055",
		invalid: ":0", invalidMsg: "port must be a number"},
	{key: "sync.advertise", def: "", fileYAML: "[ns1.example.net:2054, \"192.0.2.1:2054\"]", fileWant: "ns1.example.net:2054,192.0.2.1:2054",
		envVal: "[2001:db8::1]:2054", envWant: "[2001:db8::1]:2054", invalid: ":2054", invalidMsg: "host is missing"},
	{key: "sync.peers", def: "", fileYAML: "\n    - ns2.example.net:2054", fileWant: "ns2.example.net:2054",
		envVal: "ns2.example.net:2054,ns3.example.net:2054", envWant: "ns2.example.net:2054,ns3.example.net:2054",
		invalid: "ns2.example.net", invalidMsg: "invalid address", extra: env{"UDNS_SYNC_GROUP_SECRET": testSecret}},
	{key: "sync.new_group", def: "false", fileYAML: "true", fileWant: "true", envVal: "true", envWant: "true",
		invalid: "2", invalidMsg: "invalid boolean"},
	{key: "sync.group_secret", def: "", fileYAML: strconv.Quote(testSecret), fileWant: testSecret,
		envVal: testSecret, envWant: testSecret, invalid: "short-secret", invalidMsg: "at least 32",
		secret: func(c *Config) Secret { return c.Sync.GroupSecret }},
	{key: "sync.group_secret_previous", def: "", fileYAML: testSecretPrev, fileWant: testSecretPrev,
		envVal: testSecretPrev, envWant: testSecretPrev, invalid: "short-secret", invalidMsg: "at least 32",
		extra:  env{"UDNS_SYNC_GROUP_SECRET": testSecret},
		secret: func(c *Config) Secret { return c.Sync.GroupSecretPrevious }},
	{key: "admin.username", def: "", fileYAML: "admin", fileWant: "admin", envVal: "root@example.net", envWant: "root@example.net",
		invalid: "has space", invalidMsg: "invalid user name", extra: env{"UDNS_ADMIN_PASSWORD": testPassword}},
	{key: "admin.password", def: "", fileYAML: strconv.Quote(testPassword), fileWant: testPassword,
		envVal: testPassword + "!", envWant: testPassword + "!", invalid: "too-short", invalidMsg: "from 12 to 128",
		extra:  env{"UDNS_ADMIN_USERNAME": "admin"},
		secret: func(c *Config) Secret { return c.Admin.Password }},
	{key: "auth.session_idle", def: "30m", fileYAML: "15m", fileWant: "15m", envVal: "1h30m", envWant: "90m",
		invalid: "30", invalidMsg: "invalid duration"},
	{key: "auth.session_max", def: "24h", fileYAML: "12h", fileWant: "12h", envVal: "2d", envWant: "2d",
		invalid: "1w", invalidMsg: "unknown unit"},
	{key: "log.level", def: "info", fileYAML: "debug", fileWant: "debug", envVal: "WARN", envWant: "warn",
		invalid: "trace", invalidMsg: "unknown log level"},
	{key: "log.service", def: "stdout", fileYAML: "[stdout, file]", fileWant: "stdout,file", envVal: "syslog", envWant: "syslog",
		invalid: "kafka", invalidMsg: "unknown log destination"},
	{key: "log.query", def: "file", fileYAML: "[]", fileWant: "", envVal: "file, stdout", envWant: "file,stdout",
		invalid: "file,file", invalidMsg: "item 2: the destination repeats item 1"},
	{key: "log.debug", def: "file", fileYAML: "syslog-remote", fileWant: "syslog-remote", envVal: "stdout", envWant: "stdout",
		invalid: "nowhere", invalidMsg: "unknown log destination", extra: env{"UDNS_LOG_SYSLOG_ADDRESS": "udp://192.0.2.5:514"}},
	{key: "log.file.dir", def: "/var/lib/udns/server/logs", defContainer: "/data/logs", fileYAML: "/var/log/udns",
		fileWant: "/var/log/udns", envVal: "custom-logs", envWant: "/var/lib/udns/server/custom-logs",
		invalid: "a\x00b", invalidMsg: "control character"},
	{key: "log.file.max_size", def: "1GB", fileYAML: "100MB", fileWant: "100MB", envVal: "512kb", envWant: "512KB",
		invalid: "1PB", invalidMsg: "invalid size"},
	{key: "log.file.max_age", def: "7d", fileYAML: "36h", fileWant: "36h", envVal: "14d", envWant: "14d",
		invalid: "-1d", invalidMsg: "invalid duration"},
	{key: "log.syslog.address", def: "", fileYAML: "tls://logs.example.net:6514", fileWant: "tls://logs.example.net:6514",
		envVal: "tcp://192.0.2.5:514", envWant: "tcp://192.0.2.5:514", invalid: "http://logs.example.net:514",
		invalidMsg: "invalid syslog address"},
	{key: "log.dnstap.address", def: "", fileYAML: "unix:///run/udns/dnstap.sock", fileWant: "unix:///run/udns/dnstap.sock",
		envVal: "tcp://192.0.2.5:6000", envWant: "tcp://192.0.2.5:6000", invalid: "http://192.0.2.5:6000",
		invalidMsg: "invalid dnstap address"},
	{key: "log.dnstap.tls_ca_file", def: "", fileYAML: "/etc/udns/dnstap-ca.pem", fileWant: "/etc/udns/dnstap-ca.pem",
		envVal: "/etc/udns/../dnstap/ca.pem", envWant: "/etc/dnstap/ca.pem", invalid: "a\x00b", invalidMsg: "control character",
		extra: env{"UDNS_LOG_DNSTAP_ADDRESS": "tls://192.0.2.5:6000"}},
	{key: "log.dnstap.tls_cert_file", def: "", fileYAML: "/etc/udns/dnstap.crt", fileWant: "/etc/udns/dnstap.crt",
		envVal: "/etc/udns/../dnstap/client.crt", envWant: "/etc/dnstap/client.crt", invalid: "a\x00b", invalidMsg: "control character",
		extra: env{"UDNS_LOG_DNSTAP_ADDRESS": "tls://192.0.2.5:6000", "UDNS_LOG_DNSTAP_TLS_KEY_FILE": "/etc/udns/dnstap.key"}},
	{key: "log.dnstap.tls_key_file", def: "", fileYAML: "/etc/udns/dnstap.key", fileWant: "/etc/udns/dnstap.key",
		envVal: "/etc/udns/../dnstap/client.key", envWant: "/etc/dnstap/client.key", invalid: "a\x00b", invalidMsg: "control character",
		extra: env{"UDNS_LOG_DNSTAP_ADDRESS": "tls://192.0.2.5:6000", "UDNS_LOG_DNSTAP_TLS_CERT_FILE": "/etc/udns/dnstap.crt"}},
	{key: "log.dnstap.identity", def: "", fileYAML: "ns1-edge", fileWant: "ns1-edge",
		envVal: "ns2-edge", envWant: "ns2-edge", invalid: strings.Repeat("a", 256), invalidMsg: "at most 255"},
	{key: "metrics.listen", def: "127.0.0.1:2055", fileYAML: `"[::1]:9100"`, fileWant: "[::1]:9100", envVal: "127.0.0.1:9101", envWant: "127.0.0.1:9101",
		invalid: "localhost", invalidMsg: "invalid address"},
	{key: "metrics.inhibit_zero", def: "false", fileYAML: "true", fileWant: "true", envVal: "TRUE", envWant: "true",
		invalid: "maybe", invalidMsg: "invalid boolean"},
	{key: "retention.history", def: "90d", fileYAML: "30d", fileWant: "30d", envVal: "180d", envWant: "180d",
		invalid: "0d", invalidMsg: "greater than zero"},
	{key: "retention.acme_history", def: "7d", fileYAML: "1d", fileWant: "24h", envVal: "48h", envWant: "2d",
		invalid: "seven days", invalidMsg: "invalid duration"},
	{key: "retention.access", def: "365d", fileYAML: "180d", fileWant: "180d", envVal: "730d", envWant: "730d",
		invalid: "1w", invalidMsg: "unknown unit"},
	{key: "retention.audit", def: "365d", fileYAML: "400d", fileWant: "400d", envVal: "90d", envWant: "90d",
		invalid: "d", invalidMsg: "invalid duration"},
	{key: "retention.sync_min", def: "7d", fileYAML: "14d", fileWant: "14d", envVal: "10d", envWant: "10d",
		invalid: "0s", invalidMsg: "greater than zero"},
	{key: "retention.profiles", def: "7d", fileYAML: "3d", fileWant: "3d", envVal: "12h", envWant: "12h",
		invalid: "99999999999999999d", invalidMsg: "too long"},
	{key: "retention.ixfr_min", def: "24h", fileYAML: "48h", fileWant: "2d", envVal: "12h", envWant: "12h",
		invalid: "0s", invalidMsg: "greater than zero"},
	{key: "retention.certificates", def: "1825d", fileYAML: "10y", fileWant: "3650d", envVal: "90d", envWant: "90d",
		invalid: "30d", invalidMsg: "out of range"},
	{key: "backup.key", def: "", fileYAML: testBackupKey, fileWant: testBackupKey,
		envVal: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", envWant: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		invalid: "AAEC", invalidMsg: "must have 32",
		secret: func(c *Config) Secret { return c.Backup.Key }},
	{key: "backup.schedule", def: "03:00", fileYAML: `"04:30"`, fileWant: "04:30", envVal: "23:59", envWant: "23:59",
		invalid: "24:00", invalidMsg: "invalid time"},
	{key: "backup.local.keep", def: "7", fileYAML: "14", fileWant: "14", envVal: "1", envWant: "1",
		invalid: "0", invalidMsg: "out of range"},
	{key: "backup.s3.endpoint", def: "", fileYAML: "https://s3.us-east-1.amazonaws.com", fileWant: "https://s3.us-east-1.amazonaws.com",
		envVal: "http://minio:9000", envWant: "http://minio:9000", invalid: "s3.example.net", invalidMsg: "invalid URL",
		extra: s3Without("UDNS_BACKUP_S3_ENDPOINT")},
	{key: "backup.s3.bucket", def: "", fileYAML: "my.bucket-1", fileWant: "my.bucket-1", envVal: "other", envWant: "other",
		invalid: "A_B", invalidMsg: "invalid bucket name", extra: s3Without("UDNS_BACKUP_S3_BUCKET")},
	{key: "backup.s3.prefix", def: "", fileYAML: "/udns/backups/", fileWant: "udns/backups", envVal: "prod", envWant: "prod",
		invalid: "a/../b", invalidMsg: "invalid prefix", extra: s3Base},
	{key: "backup.s3.region", def: "", fileYAML: "us-east-1", fileWant: "us-east-1", envVal: "eu-west-3", envWant: "eu-west-3",
		invalid: "US EAST", invalidMsg: "invalid region", extra: s3Base},
	{key: "backup.s3.access_key", def: "", fileYAML: "test-access-from-file", fileWant: "test-access-from-file", envVal: "test-access-from-env", envWant: "test-access-from-env",
		invalid: "has space", invalidMsg: "spaces or control characters", extra: s3Without("UDNS_BACKUP_S3_ACCESS_KEY"),
		secret: func(c *Config) Secret { return c.Backup.S3.AccessKey }},
	{key: "backup.s3.secret_key", def: "", fileYAML: "secretfromfile", fileWant: "secretfromfile",
		envVal: "secretfromenv", envWant: "secretfromenv", invalid: "has\ttab", invalidMsg: "spaces or control characters",
		extra:  s3Without("UDNS_BACKUP_S3_SECRET_KEY"),
		secret: func(c *Config) Secret { return c.Backup.S3.SecretKey }},
	{key: "backup.s3.max_age", def: "30d", fileYAML: "60d", fileWant: "60d", envVal: "1d", envWant: "24h",
		invalid: "30x", invalidMsg: "unknown unit"},
}

func TestEveryKeyHasCase(t *testing.T) {
	cases := map[string]bool{}
	for _, kc := range keyCases {
		if cases[kc.key] {
			t.Errorf("key %s has two cases", kc.key)
		}
		cases[kc.key] = true
		fieldFor(t, kc.key)
	}
	for _, f := range fields {
		if !cases[f.key] {
			t.Errorf("key %s has no test case", f.key)
		}
	}
}

func TestFieldsMatchVariables(t *testing.T) {
	for _, f := range fields {
		want := "UDNS_" + strings.ToUpper(strings.NewReplacer(".", "_").Replace(f.key))
		if f.key == "http.trusted_proxies" {
			want = "UDNS_TRUSTED_PROXIES" // named this way in specs/016
		}
		if f.env != want {
			t.Errorf("key %s has variable %s, want %s", f.key, f.env, want)
		}
		if (f.set == nil) == (f.setList == nil) || (f.list != (f.setList != nil)) || f.show == nil || f.def == nil {
			t.Errorf("key %s is incomplete", f.key)
		}
	}
}

// got returns the value of a key: the shown value, or the secret value.
func (kc keyCase) got(t *testing.T, c *Config) string {
	t.Helper()
	if kc.secret != nil {
		if v := shown(t, c, kc.key); v != "" && v != Redacted {
			t.Errorf("%s is shown as %q", kc.key, v)
		}
		return kc.secret(c).Reveal()
	}
	return shown(t, c, kc.key)
}

func TestKeys(t *testing.T) {
	for _, kc := range keyCases {
		f := fieldFor(t, kc.key)
		t.Run(kc.key, func(t *testing.T) {
			t.Run("default", func(t *testing.T) {
				c := mustLoad(t, "", nil)
				if got := kc.got(t, c); got != kc.def {
					t.Errorf("default = %q, want %q", got, kc.def)
				}
				if src := source(t, c, kc.key); src != "default" {
					t.Errorf("source = %q, want default", src)
				}
				want := kc.def
				if kc.defContainer != "" {
					want = kc.defContainer
				}
				o := env{}.options(writeFile(t, t.TempDir(), "empty.yaml", "", 0o600))
				o.Profile = ProfileContainer
				c, err := Load(o)
				if err != nil {
					t.Fatal(err)
				}
				if got := kc.got(t, c); got != want {
					t.Errorf("container default = %q, want %q", got, want)
				}
			})

			t.Run("file", func(t *testing.T) {
				yml := yamlFor(kc.key, kc.fileYAML)
				if kc.extraYAML != "" {
					yml = mergeExtraYAML(kc.extraYAML, kc.key, kc.fileYAML)
				}
				c := mustLoad(t, yml, maps.Clone(kc.extra))
				if got := kc.got(t, c); got != kc.fileWant {
					t.Errorf("file value = %q, want %q", got, kc.fileWant)
				}
				if src := source(t, c, kc.key); !strings.HasPrefix(src, "file ") || !strings.Contains(src, "config.yaml:") {
					t.Errorf("source = %q, want the file position", src)
				}
			})

			t.Run("env", func(t *testing.T) {
				e := maps.Clone(kc.extra)
				if e == nil {
					e = env{}
				}
				e[f.env] = kc.envVal
				c := mustLoad(t, kc.extraYAML, e)
				if got := kc.got(t, c); got != kc.envWant {
					t.Errorf("variable value = %q, want %q", got, kc.envWant)
				}
				if src := source(t, c, kc.key); src != "env "+f.env {
					t.Errorf("source = %q, want env %s", src, f.env)
				}

				// The variable takes precedence over the file.
				yml := yamlFor(kc.key, kc.fileYAML)
				if kc.extraYAML != "" {
					yml = mergeExtraYAML(kc.extraYAML, kc.key, kc.fileYAML)
				}
				c = mustLoad(t, yml, e)
				if got := kc.got(t, c); got != kc.envWant {
					t.Errorf("variable over file = %q, want %q", got, kc.envWant)
				}
			})

			t.Run("invalid", func(t *testing.T) {
				_, err := load(t, yamlFor(kc.key, strconv.Quote(kc.invalid)), maps.Clone(kc.extra))
				wantProblem(t, err, "config.yaml:", kc.key, kc.invalidMsg)

				e := maps.Clone(kc.extra)
				if e == nil {
					e = env{}
				}
				e[f.env] = kc.invalid
				_, err = load(t, "", e)
				wantProblem(t, err, f.env, kc.key, kc.invalidMsg)
				if f.secret && strings.Contains(err.Error(), kc.invalid) {
					t.Errorf("the error shows the secret: %v", err)
				}
			})
		})
	}
}

func TestACMEDirectoryRequiresHTTPS(t *testing.T) {
	// When ACME is enabled, http:// directory URLs must be rejected (matching cert.NewACME).
	_, err := load(t, "https:\n  acme:\n    enabled: true\n    accept_terms: true\n    directory: http://pebble:14000/dir\n", nil)
	wantProblem(t, err, "config.yaml:", "https.acme.directory", "https://")

	_, err = load(t, "", env{
		"UDNS_HTTPS_ACME_ENABLED":      "true",
		"UDNS_HTTPS_ACME_ACCEPT_TERMS": "true",
		"UDNS_HTTPS_ACME_DIRECTORY":    "http://pebble:14000/dir",
	})
	wantProblem(t, err, "UDNS_HTTPS_ACME_DIRECTORY", "https.acme.directory", "https://")

	// Valid https:// (any case) and empty directory still pass when ACME is enabled.
	for _, dir := range []string{"", "https://acme.example.net/directory", "HTTPS://acme.example.net/directory"} {
		c := mustLoad(t, "", env{
			"UDNS_HTTPS_ACME_ENABLED":      "true",
			"UDNS_HTTPS_ACME_ACCEPT_TERMS": "true",
			"UDNS_HTTPS_ACME_DIRECTORY":    dir,
		})
		if c.HTTPS.ACME.Directory != dir {
			t.Errorf("directory = %q, want %q", c.HTTPS.ACME.Directory, dir)
		}
	}

	// When ACME is disabled, an unused http:// directory is still allowed by key parsing.
	c := mustLoad(t, "", env{"UDNS_HTTPS_ACME_DIRECTORY": "http://pebble:14000/dir"})
	if c.HTTPS.ACME.Directory != "http://pebble:14000/dir" {
		t.Errorf("disabled ACME directory = %q", c.HTTPS.ACME.Directory)
	}
}

func TestMCPKeyManagement(t *testing.T) {
	// Default must be "lifecycle" (specs/016, specs/020 §6, D-0071).
	c := mustLoad(t, "", nil)
	if c.MCP.KeyManagement != MCPKeyManagementLifecycle {
		t.Fatalf("default mcp.key_management = %q, want %q", c.MCP.KeyManagement, MCPKeyManagementLifecycle)
	}

	// All documented values work via YAML and environment variable (case-insensitive).
	for _, mode := range []string{MCPKeyManagementDisabled, MCPKeyManagementLifecycle, MCPKeyManagementFull} {
		cf := mustLoad(t, "mcp:\n  key_management: "+mode+"\n", nil)
		if cf.MCP.KeyManagement != mode {
			t.Errorf("yaml mcp.key_management = %q, want %q", cf.MCP.KeyManagement, mode)
		}
		ce := mustLoad(t, "", env{"UDNS_MCP_KEY_MANAGEMENT": strings.ToUpper(mode)})
		if ce.MCP.KeyManagement != mode {
			t.Errorf("env UDNS_MCP_KEY_MANAGEMENT = %q, want %q", ce.MCP.KeyManagement, mode)
		}
	}

	// Environment variable overrides YAML.
	c = mustLoad(t, "mcp:\n  key_management: disabled\n", env{"UDNS_MCP_KEY_MANAGEMENT": "full"})
	if c.MCP.KeyManagement != MCPKeyManagementFull {
		t.Errorf("env over yaml = %q, want %q", c.MCP.KeyManagement, MCPKeyManagementFull)
	}

	// Unknown values are refused without echoing the invalid value.
	badVal := "super-secret-invalid-mode"
	_, err := load(t, "mcp:\n  key_management: "+badVal+"\n", nil)
	wantProblem(t, err, "config.yaml:", "mcp.key_management", "use disabled, lifecycle or full")
	if strings.Contains(err.Error(), badVal) {
		t.Errorf("error leaked invalid value: %v", err)
	}

	_, err = load(t, "", env{"UDNS_MCP_KEY_MANAGEMENT": badVal})
	wantProblem(t, err, "UDNS_MCP_KEY_MANAGEMENT", "mcp.key_management", "use disabled, lifecycle or full")
	if strings.Contains(err.Error(), badVal) {
		t.Errorf("error leaked invalid value: %v", err)
	}

	// Changing mcp.key_management requires a restart (not in SIGHUP reloadableKeys).
	if IsReloadable("mcp.key_management") {
		t.Error("mcp.key_management must require restart, not SIGHUP reload")
	}
	base := mustLoad(t, "mcp:\n  key_management: lifecycle\n", nil)
	next := mustLoad(t, "mcp:\n  key_management: full\n", nil)
	if req := RestartRequired(base, next); !strings.Contains(strings.Join(req, ","), "mcp.key_management") {
		t.Errorf("RestartRequired = %v, want mcp.key_management", req)
	}
}

func TestF21DynamicDNSSECAndTransferConfig(t *testing.T) {
	// Defaults on both host and container profiles (specs/016, specs/023 §4, D-0072).
	c := mustLoad(t, "", nil)
	if c.DNSSEC.DynamicCacheSize != 16384 ||
		c.DNSSEC.DynamicSigTTL != 6*time.Hour ||
		c.DNSSEC.DynamicSignRate != 2000 ||
		c.DNSSEC.DynamicSignRatePerNet != 50 ||
		c.Transfer.MaxXFRExpand != 4096 {
		t.Fatalf("unexpected defaults: dnssec=%+v max_xfr_expand=%d", c.DNSSEC, c.Transfer.MaxXFRExpand)
	}

	// Explicit 0 disables cache / rate limits / AXFR expansion, distinct from omitting the key.
	zerosYAML := `
dnssec:
  dynamic_cache_size: 0
  dynamic_sig_ttl: 1h
  dynamic_sign_rate: 0
  dynamic_sign_rate_per_net: 0
transfer:
  max_xfr_expand: 0
`
	cz := mustLoad(t, zerosYAML, nil)
	if cz.DNSSEC.DynamicCacheSize != 0 ||
		cz.DNSSEC.DynamicSigTTL != time.Hour ||
		cz.DNSSEC.DynamicSignRate != 0 ||
		cz.DNSSEC.DynamicSignRatePerNet != 0 ||
		cz.Transfer.MaxXFRExpand != 0 {
		t.Fatalf("explicit lower bounds failed: dnssec=%+v max_xfr_expand=%d", cz.DNSSEC, cz.Transfer.MaxXFRExpand)
	}
	for _, key := range []string{
		"dnssec.dynamic_cache_size",
		"dnssec.dynamic_sig_ttl",
		"dnssec.dynamic_sign_rate",
		"dnssec.dynamic_sign_rate_per_net",
		"transfer.max_xfr_expand",
	} {
		if src := source(t, cz, key); !strings.HasPrefix(src, "file ") {
			t.Errorf("%s source = %q, want file source", key, src)
		}
	}

	// Upper inclusive bounds via YAML and env (including 1d == 24h and 60m == 1h).
	maxYAML := `
dnssec:
  dynamic_cache_size: 262144
  dynamic_sig_ttl: 1d
  dynamic_sign_rate: 1000000
  dynamic_sign_rate_per_net: 1000000
transfer:
  max_xfr_expand: 65536
`
	cmax := mustLoad(t, maxYAML, nil)
	if cmax.DNSSEC.DynamicCacheSize != 262144 ||
		cmax.DNSSEC.DynamicSigTTL != 24*time.Hour ||
		cmax.DNSSEC.DynamicSignRate != 1000000 ||
		cmax.DNSSEC.DynamicSignRatePerNet != 1000000 ||
		cmax.Transfer.MaxXFRExpand != 65536 {
		t.Fatalf("upper bounds YAML failed: dnssec=%+v max_xfr_expand=%d", cmax.DNSSEC, cmax.Transfer.MaxXFRExpand)
	}

	// Compound and minute forms within 1h..24h.
	for _, tt := range []struct {
		raw  string
		want time.Duration
	}{
		{"60m", time.Hour},
		{"3600s", time.Hour},
		{"1h30m", 90 * time.Minute},
		{"24h", 24 * time.Hour},
		{"1d", 24 * time.Hour},
	} {
		cd := mustLoad(t, "", env{"UDNS_DNSSEC_DYNAMIC_SIG_TTL": tt.raw})
		if cd.DNSSEC.DynamicSigTTL != tt.want {
			t.Errorf("dynamic_sig_ttl=%q -> %v, want %v", tt.raw, cd.DNSSEC.DynamicSigTTL, tt.want)
		}
	}

	// Env overrides YAML (including env "0" overriding non-zero YAML) while empty env does not override.
	cov := mustLoad(t, maxYAML, env{
		"UDNS_DNSSEC_DYNAMIC_CACHE_SIZE":        "0",
		"UDNS_DNSSEC_DYNAMIC_SIG_TTL":           "12h",
		"UDNS_DNSSEC_DYNAMIC_SIGN_RATE":         "0",
		"UDNS_DNSSEC_DYNAMIC_SIGN_RATE_PER_NET": "",
		"UDNS_TRANSFER_MAX_XFR_EXPAND":          "0",
	})
	if cov.DNSSEC.DynamicCacheSize != 0 ||
		cov.DNSSEC.DynamicSigTTL != 12*time.Hour ||
		cov.DNSSEC.DynamicSignRate != 0 ||
		cov.DNSSEC.DynamicSignRatePerNet != 1000000 ||
		cov.Transfer.MaxXFRExpand != 0 {
		t.Fatalf("env precedence failed: dnssec=%+v max_xfr_expand=%d", cov.DNSSEC, cov.Transfer.MaxXFRExpand)
	}
	if src := source(t, cov, "dnssec.dynamic_sign_rate_per_net"); !strings.HasPrefix(src, "file ") {
		t.Errorf("empty env overrode YAML source: %q", src)
	}

	// Invalid boundary and malformed values are refused in both YAML and env without echoing the value.
	badCases := []struct {
		key  string
		envK string
		val  string
		msg  string
	}{
		{"dnssec.dynamic_cache_size", "UDNS_DNSSEC_DYNAMIC_CACHE_SIZE", "-1", "from 0 to 262144"},
		{"dnssec.dynamic_cache_size", "UDNS_DNSSEC_DYNAMIC_CACHE_SIZE", "262145", "from 0 to 262144"},
		{"dnssec.dynamic_cache_size", "UDNS_DNSSEC_DYNAMIC_CACHE_SIZE", "notanumber", "invalid number"},
		{"dnssec.dynamic_sig_ttl", "UDNS_DNSSEC_DYNAMIC_SIG_TTL", "0s", "greater than zero"},
		{"dnssec.dynamic_sig_ttl", "UDNS_DNSSEC_DYNAMIC_SIG_TTL", "30m", "from 1h to 24h"},
		{"dnssec.dynamic_sig_ttl", "UDNS_DNSSEC_DYNAMIC_SIG_TTL", "59m59s", "from 1h to 24h"},
		{"dnssec.dynamic_sig_ttl", "UDNS_DNSSEC_DYNAMIC_SIG_TTL", "24h1s", "from 1h to 24h"},
		{"dnssec.dynamic_sig_ttl", "UDNS_DNSSEC_DYNAMIC_SIG_TTL", "25h", "from 1h to 24h"},
		{"dnssec.dynamic_sig_ttl", "UDNS_DNSSEC_DYNAMIC_SIG_TTL", "2d", "from 1h to 24h"},
		{"dnssec.dynamic_sig_ttl", "UDNS_DNSSEC_DYNAMIC_SIG_TTL", "-2h", "invalid duration"},
		{"dnssec.dynamic_sig_ttl", "UDNS_DNSSEC_DYNAMIC_SIG_TTL", "1w", "unknown unit"},
		{"dnssec.dynamic_sign_rate", "UDNS_DNSSEC_DYNAMIC_SIGN_RATE", "-1", "from 0 to 1000000"},
		{"dnssec.dynamic_sign_rate", "UDNS_DNSSEC_DYNAMIC_SIGN_RATE", "1000001", "from 0 to 1000000"},
		{"dnssec.dynamic_sign_rate", "UDNS_DNSSEC_DYNAMIC_SIGN_RATE", "fast", "invalid number"},
		{"dnssec.dynamic_sign_rate_per_net", "UDNS_DNSSEC_DYNAMIC_SIGN_RATE_PER_NET", "-1", "from 0 to 1000000"},
		{"dnssec.dynamic_sign_rate_per_net", "UDNS_DNSSEC_DYNAMIC_SIGN_RATE_PER_NET", "1000001", "from 0 to 1000000"},
		{"dnssec.dynamic_sign_rate_per_net", "UDNS_DNSSEC_DYNAMIC_SIGN_RATE_PER_NET", "many", "invalid number"},
		{"transfer.max_xfr_expand", "UDNS_TRANSFER_MAX_XFR_EXPAND", "-1", "from 0 to 65536"},
		{"transfer.max_xfr_expand", "UDNS_TRANSFER_MAX_XFR_EXPAND", "65537", "from 0 to 65536"},
		{"transfer.max_xfr_expand", "UDNS_TRANSFER_MAX_XFR_EXPAND", "huge", "invalid number"},
	}
	for _, bc := range badCases {
		_, err := load(t, yamlFor(bc.key, strconv.Quote(bc.val)), nil)
		wantProblem(t, err, "config.yaml:", bc.key, bc.msg)
		if len(bc.val) >= 4 && strings.Contains(err.Error(), bc.val) {
			t.Errorf("%s YAML error echoed %q: %v", bc.key, bc.val, err)
		}

		_, err = load(t, "", env{bc.envK: bc.val})
		wantProblem(t, err, bc.envK, bc.key, bc.msg)
		if len(bc.val) >= 4 && strings.Contains(err.Error(), bc.val) {
			t.Errorf("%s env error echoed %q: %v", bc.envK, bc.val, err)
		}
	}

	// An invalid YAML value (out-of-range duration) is still refused when overridden by a valid env value.
	_, err := load(t, "dnssec:\n  dynamic_sig_ttl: 30m\n", env{"UDNS_DNSSEC_DYNAMIC_SIG_TTL": "6h"})
	wantProblem(t, err, "config.yaml:2:3", "dnssec.dynamic_sig_ttl", "from 1h to 24h")

	// Unknown key in dnssec section and unknown UDNS_DNSSEC_* env var are refused.
	_, err = load(t, "dnssec:\n  unknown_key: 1\n", nil)
	wantProblem(t, err, "config.yaml:2:3", "dnssec", "unknown key in this section")
	_, err = load(t, "", env{"UDNS_DNSSEC_UNKNOWN_KEY": "1"})
	wantProblem(t, err, "UDNS_DNSSEC_UNKNOWN_KEY", "", "unknown variable")

	// All 5 keys require restart on change (not SIGHUP-reloadable).
	f21Keys := []string{
		"dnssec.dynamic_cache_size",
		"dnssec.dynamic_sig_ttl",
		"dnssec.dynamic_sign_rate",
		"dnssec.dynamic_sign_rate_per_net",
		"transfer.max_xfr_expand",
	}
	for _, k := range f21Keys {
		if IsReloadable(k) {
			t.Errorf("%s must require restart, not SIGHUP reload", k)
		}
	}
	if req := RestartRequired(cz, cmax); !slices.Equal(req, f21Keys) {
		t.Errorf("RestartRequired = %v, want %v", req, f21Keys)
	}
}

func TestF22APIMaxAllItemsConfig(t *testing.T) {
	// Default must be 10000 (DefaultAPIMaxAllItems) when api section is omitted (D-0034, D-0073).
	c := mustLoad(t, "", nil)
	if c.API.MaxAllItems != DefaultAPIMaxAllItems || DefaultAPIMaxAllItems != 10000 {
		t.Fatalf("default api.max_all_items = %d, want %d", c.API.MaxAllItems, DefaultAPIMaxAllItems)
	}
	if src := source(t, c, "api.max_all_items"); src != "default" {
		t.Errorf("default source = %q, want default", src)
	}

	// Empty api section falls back cleanly to default.
	cEmpty := mustLoad(t, "api:\n", nil)
	if cEmpty.API.MaxAllItems != DefaultAPIMaxAllItems {
		t.Fatalf("empty api section max_all_items = %d, want %d", cEmpty.API.MaxAllItems, DefaultAPIMaxAllItems)
	}

	// Valid YAML values across inclusive bounds 1..100000 (including small deterministic caps).
	for _, want := range []int{MinAPIMaxAllItems, 5, 50, DefaultAPIMaxAllItems, MaxAPIMaxAllItems} {
		cf := mustLoad(t, "api:\n  max_all_items: "+strconv.Itoa(want)+"\n", nil)
		if cf.API.MaxAllItems != want {
			t.Errorf("yaml api.max_all_items = %d, want %d", cf.API.MaxAllItems, want)
		}
		if src := source(t, cf, "api.max_all_items"); !strings.HasPrefix(src, "file ") {
			t.Errorf("yaml source = %q, want file source", src)
		}
		if got := shown(t, cf, "api.max_all_items"); got != strconv.Itoa(want) {
			t.Errorf("shown(api.max_all_items) = %q, want %q", got, strconv.Itoa(want))
		}
	}

	// Environment variable UDNS_API_MAX_ALL_ITEMS overrides YAML, while empty env does not.
	cEnv := mustLoad(t, "api:\n  max_all_items: 500\n", env{"UDNS_API_MAX_ALL_ITEMS": "50"})
	if cEnv.API.MaxAllItems != 50 {
		t.Errorf("env over yaml = %d, want 50", cEnv.API.MaxAllItems)
	}
	if src := source(t, cEnv, "api.max_all_items"); src != "env UDNS_API_MAX_ALL_ITEMS" {
		t.Errorf("env source = %q, want env UDNS_API_MAX_ALL_ITEMS", src)
	}

	cEmptyEnv := mustLoad(t, "api:\n  max_all_items: 500\n", env{"UDNS_API_MAX_ALL_ITEMS": ""})
	if cEmptyEnv.API.MaxAllItems != 500 {
		t.Errorf("empty env over yaml = %d, want 500", cEmptyEnv.API.MaxAllItems)
	}
	if src := source(t, cEmptyEnv, "api.max_all_items"); !strings.HasPrefix(src, "file ") {
		t.Errorf("empty env overrode YAML source: %q", src)
	}

	// Invalid boundary and non-integer values are refused in both YAML and env without echoing the value.
	badCases := []struct {
		val string
		msg string
	}{
		{"0", "from 1 to 100000"},
		{"-1", "from 1 to 100000"},
		{"-500", "from 1 to 100000"},
		{"100001", "from 1 to 100000"},
		{"999999999", "from 1 to 100000"},
		{"all", "invalid number"},
		{"10.5", "invalid number"},
		{"notanumber", "invalid number"},
	}
	for _, bc := range badCases {
		_, err := load(t, "api:\n  max_all_items: "+strconv.Quote(bc.val)+"\n", nil)
		wantProblem(t, err, "config.yaml:2:3", "api.max_all_items", bc.msg)
		if len(bc.val) >= 4 && strings.Contains(err.Error(), bc.val) {
			t.Errorf("YAML error echoed %q: %v", bc.val, err)
		}

		_, err = load(t, "", env{"UDNS_API_MAX_ALL_ITEMS": bc.val})
		wantProblem(t, err, "UDNS_API_MAX_ALL_ITEMS", "api.max_all_items", bc.msg)
		if len(bc.val) >= 4 && strings.Contains(err.Error(), bc.val) {
			t.Errorf("env error echoed %q: %v", bc.val, err)
		}
	}

	// Explicit null scalar on api.max_all_items is refused.
	_, err := load(t, "api:\n  max_all_items:\n", nil)
	wantProblem(t, err, "config.yaml:2:3", "api.max_all_items", "invalid number")

	// An invalid YAML value is still refused when overridden by a valid env value.
	_, err = load(t, "api:\n  max_all_items: 0\n", env{"UDNS_API_MAX_ALL_ITEMS": "50"})
	wantProblem(t, err, "config.yaml:2:3", "api.max_all_items", "from 1 to 100000")

	// Unknown key under api section and unknown UDNS_API_* variable are refused without echoing unknown YAML key.
	_, err = load(t, "api:\n  secret_bogus_key: 1\n", nil)
	wantProblem(t, err, "config.yaml:2:3", "api", "unknown key in this section")
	if strings.Contains(err.Error(), "secret_bogus_key") {
		t.Errorf("unknown key leaked in error: %v", err)
	}
	_, err = load(t, "", env{"UDNS_API_UNKNOWN_KEY": "1"})
	wantProblem(t, err, "UDNS_API_UNKNOWN_KEY", "", "unknown variable")

	// Changing api.max_all_items requires a restart (not in SIGHUP reloadableKeys).
	if IsReloadable("api.max_all_items") {
		t.Error("api.max_all_items must require restart, not SIGHUP reload")
	}
	base := mustLoad(t, "api:\n  max_all_items: 10000\n", nil)
	next := mustLoad(t, "api:\n  max_all_items: 25000\n", nil)
	if req := RestartRequired(base, next); !slices.Equal(req, []string{"api.max_all_items"}) {
		t.Errorf("RestartRequired = %v, want [api.max_all_items]", req)
	}
}

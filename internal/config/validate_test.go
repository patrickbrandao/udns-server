package config

import (
	"strings"
	"testing"
)

func TestCombinations(t *testing.T) {
	tests := []struct {
		name            string
		yaml            string
		env             env
		where, key, msg string
	}{
		{name: "certificate without key", env: env{"UDNS_HTTPS_CERT_FILE": "/c.pem"},
			where: "UDNS_HTTPS_CERT_FILE", key: "https.cert_file, https.key_file", msg: "both the certificate and the key"},
		{name: "key without certificate", yaml: "https:\n  key_file: /k.pem\n",
			where: "config.yaml:2:3", key: "https.cert_file, https.key_file", msg: "or neither"},
		{name: "files and ACME", env: env{"UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem",
			"UDNS_HTTPS_ACME_ENABLED": "true", "UDNS_HTTPS_ACME_ACCEPT_TERMS": "true"},
			where: "UDNS_HTTPS_ACME_ENABLED, UDNS_HTTPS_CERT_FILE", key: "https.acme.enabled, https.cert_file", msg: "not both"},
		{name: "ACME without terms", env: env{"UDNS_HTTPS_ACME_ENABLED": "true"},
			key: "https.acme.accept_terms", msg: "accepting the terms of service"},
		{name: "ACME without HTTPS, DoT or DoQ", yaml: "https:\n  listen: \"\"\n",
			env:   env{"UDNS_HTTPS_ACME_ENABLED": "true", "UDNS_HTTPS_ACME_ACCEPT_TERMS": "true"},
			where: "config.yaml:2:3", key: "https.listen", msg: "HTTPS, DoT or DoQ service, which are all off"},
		{name: "DoQ without TLS", yaml: "doq:\n  listen: \":853\"\n",
			where: "config.yaml:2:3", key: "doq.listen", msg: "DoQ requires a TLS certificate"},
		{name: "DoQ collides with DNS UDP",
			env: env{"UDNS_DNS_LISTEN": ":5353", "UDNS_DOQ_LISTEN": ":5353", "UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"},
			key: "dns.listen, doq.listen", msg: "same UDP port"},
		{name: "DoQ collides with DoH HTTP/3 UDP",
			env: env{"UDNS_HTTPS_LISTEN": ":4443", "UDNS_DOQ_LISTEN": ":4443", "UDNS_DOH_ENABLED": "true", "UDNS_DOH_HTTP3": "true", "UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"},
			key: "doq.listen, https.listen", msg: "same UDP port"},
		{name: "ACME with DoT only and no HTTP or HTTPS",
			yaml:  "http:\n  listen: \"\"\nhttps:\n  listen: \"\"\ndot:\n  listen: \":853\"\n",
			env:   env{"UDNS_HTTPS_ACME_ENABLED": "true", "UDNS_HTTPS_ACME_ACCEPT_TERMS": "true"},
			where: "UDNS_HTTPS_ACME_ENABLED",
			key:   "https.acme.enabled, http.listen, https.listen",
			msg:   "ACME requires http.listen (HTTP-01) or https.listen (TLS-ALPN-01)"},
		{name: "DoT without TLS", yaml: "dot:\n  listen: \":853\"\n",
			where: "config.yaml:2:3", key: "dot.listen", msg: "DoT requires a TLS certificate"},
		{name: "DoT without TLS via env", env: env{"UDNS_DOT_LISTEN": ":2853"},
			where: "UDNS_DOT_LISTEN", key: "dot.listen", msg: "DoT requires a TLS certificate"},
		{name: "DoT with certificate only (no key)", env: env{"UDNS_DOT_LISTEN": ":853", "UDNS_HTTPS_CERT_FILE": "/c.pem"},
			where: "UDNS_DOT_LISTEN", key: "dot.listen", msg: "DoT requires a TLS certificate"},
		{name: "DoH without HTTP or HTTPS", yaml: "http:\n  listen: \"\"\nhttps:\n  listen: \"\"\ndoh:\n  enabled: true\n",
			where: "config.yaml:6:3", key: "doh.enabled", msg: "DoH requires http.listen, http.unix_socket or https.listen"},
		{name: "DoH without HTTP or HTTPS via env",
			env:   env{"UDNS_HTTP_LISTEN": "", "UDNS_HTTPS_LISTEN": "", "UDNS_DOH_ENABLED": "true"},
			where: "UDNS_DOH_ENABLED", key: "doh.enabled, http.listen, http.unix_socket, https.listen", msg: "DoH requires http.listen, http.unix_socket or https.listen"},
		{name: "DoT collides with DNS",
			env: env{"UDNS_DOT_LISTEN": "127.0.0.1:53", "UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"},
			key: "dns.listen, dot.listen", msg: "same TCP port"},
		{name: "DoT collides with HTTP",
			env: env{"UDNS_DOT_LISTEN": ":80", "UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"},
			key: "dot.listen, http.listen", msg: "same TCP port"},
		{name: "DoT collides with HTTPS",
			env: env{"UDNS_DOT_LISTEN": ":443", "UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"},
			key: "dot.listen, https.listen", msg: "same TCP port"},
		{name: "DoT collides with sync",
			env: env{"UDNS_DOT_LISTEN": "[::]:2054", "UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"},
			key: "dot.listen, sync.listen", msg: "same TCP port"},
		{name: "DoT collides with metrics",
			env: env{"UDNS_DOT_LISTEN": "127.0.0.1:2055", "UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"},
			key: "dot.listen, metrics.listen", msg: "same TCP port"},
		{name: "geoip.file with invisible character in YAML",
			yaml:  "geoip:\n  file: \"/etc/udns/geo\u200bip.mmdb\"\n",
			where: "config.yaml:2:3", key: "geoip.file", msg: "an invisible character"},
		{name: "geoip.file with invisible character in env",
			env:   env{"UDNS_GEOIP_FILE": "/etc/udns/geo\ufeffip.mmdb"},
			where: "UDNS_GEOIP_FILE", key: "geoip.file", msg: "an invisible character"},
		{name: "peers without secret", env: env{"UDNS_SYNC_PEERS": "ns2.example.net:2054"},
			where: "UDNS_SYNC_PEERS", key: "sync.peers, sync.group_secret", msg: "group secret is required"},
		{name: "previous without current", env: env{"UDNS_SYNC_GROUP_SECRET_PREVIOUS": testSecretPrev},
			key: "sync.group_secret_previous, sync.group_secret", msg: "without the current one"},
		{name: "previous equals current", env: env{"UDNS_SYNC_GROUP_SECRET_PREVIOUS": testSecret, "UDNS_SYNC_GROUP_SECRET": testSecret},
			key: "sync.group_secret_previous", msg: "equals the current one"},
		{name: "username without password", env: env{"UDNS_ADMIN_USERNAME": "admin"},
			key: "admin.username, admin.password", msg: "or neither"},
		{name: "password without username", env: env{"UDNS_ADMIN_PASSWORD": testPassword},
			key: "admin.username, admin.password", msg: "or neither"},
		{name: "password with username", env: env{"UDNS_ADMIN_USERNAME": "Horse", "UDNS_ADMIN_PASSWORD": testPassword},
			where: "UDNS_ADMIN_PASSWORD", key: "admin.password", msg: "must not contain the user name"},
		{name: "common password", env: env{"UDNS_ADMIN_USERNAME": "admin", "UDNS_ADMIN_PASSWORD": "Passwordpassword"},
			where: "UDNS_ADMIN_PASSWORD", key: "admin.password", msg: "this password is too common"},
		{name: "user name with a character that no account may have",
			env:   env{"UDNS_ADMIN_USERNAME": "ro/ot", "UDNS_ADMIN_PASSWORD": testPassword},
			where: "UDNS_ADMIN_USERNAME", key: "admin.username", msg: "invalid user name: a user name has up to 64 letters, digits"},
		{name: "long user name", env: env{"UDNS_ADMIN_USERNAME": strings.Repeat("a", 65), "UDNS_ADMIN_PASSWORD": testPassword},
			where: "UDNS_ADMIN_USERNAME", key: "admin.username", msg: "invalid user name"},
		{name: "idle longer than maximum", yaml: "auth:\n  session_idle: 2h\n  session_max: 1h\n",
			key: "auth.session_idle, auth.session_max", msg: "the idle time is longer than the maximum session time"},
		{name: "syslog-remote without address", env: env{"UDNS_LOG_QUERY": "syslog-remote"},
			where: "UDNS_LOG_QUERY", key: "log.syslog.address", msg: "log.syslog.address is empty"},
		{name: "incomplete S3", env: env{"UDNS_BACKUP_S3_BUCKET": "bucket"},
			where: "UDNS_BACKUP_S3_BUCKET", key: "backup.s3.access_key, backup.s3.endpoint, backup.s3.secret_key",
			msg: "required to send backups to S3"},
		{name: "S3 without bucket", env: s3Without("UDNS_BACKUP_S3_BUCKET"), key: "backup.s3.bucket", msg: "required"},
		{name: "S3 endpoint with credentials", env: env{"UDNS_BACKUP_S3_ENDPOINT": urlWithPassword("user", "pass", "s3.example.net", "")},
			key: "backup.s3.endpoint", msg: "must not contain credentials"},
		{name: "same port", env: env{"UDNS_HTTP_LISTEN": ":8080", "UDNS_HTTPS_LISTEN": "127.0.0.1:8080"},
			key: "http.listen, https.listen", msg: "both services use the same TCP port"},
		{name: "DNS and sync on the same port", env: env{"UDNS_DNS_LISTEN": "[::]:2054"},
			key: "dns.listen, sync.listen", msg: "same TCP port"},
		{name: "empty data folder", yaml: "data_dir: \"\"\n", where: "config.yaml:1:1", key: "data_dir", msg: "is required"},
		{name: "empty log folder", yaml: "log:\n  file:\n    dir: \"\"\n", where: "config.yaml:3:5", key: "log.file.dir",
			msg: "is required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := load(t, tt.yaml, tt.env)
			wantProblem(t, err, tt.where, tt.key, tt.msg)
			if strings.Contains(err.Error(), testPassword) || strings.Contains(err.Error(), testSecret) ||
				strings.Contains(err.Error(), "pass@") {
				t.Errorf("the error shows a secret: %v", err)
			}
		})
	}
}

func TestValidCombinations(t *testing.T) {
	tests := []struct {
		name string
		env  env
	}{
		{"certificate files", env{"UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"}},
		{"ACME", env{"UDNS_HTTPS_ACME_ENABLED": "true", "UDNS_HTTPS_ACME_ACCEPT_TERMS": "true",
			"UDNS_HTTPS_ACME_EMAIL": "ops@example.net"}},
		{"group member", env{"UDNS_SYNC_PEERS": "ns1.example.net:2054", "UDNS_SYNC_GROUP_SECRET": testSecret}},
		{"secret rotation", env{"UDNS_SYNC_GROUP_SECRET": testSecret, "UDNS_SYNC_GROUP_SECRET_PREVIOUS": testSecretPrev}},
		{"first administrator", env{"UDNS_SYNC_NEW_GROUP": "true", "UDNS_SYNC_GROUP_SECRET": testSecret,
			"UDNS_ADMIN_USERNAME": "admin", "UDNS_ADMIN_PASSWORD": testPassword}},
		{"remote syslog", env{"UDNS_LOG_SERVICE": "stdout,syslog-remote", "UDNS_LOG_SYSLOG_ADDRESS": "tls://logs.example.net:6514"}},
		{"S3", s3Base},
		{"same port, different hosts", env{"UDNS_HTTP_LISTEN": "192.0.2.1:8080", "UDNS_HTTPS_LISTEN": "192.0.2.2:8080"}},
		{"DoT with certificate files", env{"UDNS_DOT_LISTEN": ":853", "UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"}},
		{"DoT with ACME", env{"UDNS_DOT_LISTEN": ":853", "UDNS_HTTPS_ACME_ENABLED": "true", "UDNS_HTTPS_ACME_ACCEPT_TERMS": "true"}},
		{"DoT with ACME and HTTPS off", env{"UDNS_HTTPS_LISTEN": "", "UDNS_DOT_LISTEN": ":853", "UDNS_HTTPS_ACME_ENABLED": "true", "UDNS_HTTPS_ACME_ACCEPT_TERMS": "true"}},
		{"DoT with cert files and HTTPS off", env{"UDNS_HTTPS_LISTEN": "", "UDNS_DOT_LISTEN": ":853", "UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"}},
		{"DoT same port different host as HTTPS", env{"UDNS_DOT_LISTEN": "192.0.2.1:853", "UDNS_HTTPS_LISTEN": "192.0.2.2:853", "UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"}},
		{"DoH with HTTPS cert files", env{"UDNS_DOH_ENABLED": "true", "UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"}},
		{"DoH with HTTPS ACME only", env{"UDNS_DOH_ENABLED": "true", "UDNS_HTTP_LISTEN": "", "UDNS_HTTPS_ACME_ENABLED": "true", "UDNS_HTTPS_ACME_ACCEPT_TERMS": "true"}},
		{"DoH with HTTP and trusted proxies", env{"UDNS_DOH_ENABLED": "true", "UDNS_HTTPS_LISTEN": "", "UDNS_TRUSTED_PROXIES": "172.16.0.0/12"}},
		{"DoH with http.unix_socket only and trusted proxies", env{
			"UDNS_DNS_LISTEN": "", "UDNS_HTTP_LISTEN": "", "UDNS_HTTPS_LISTEN": "", "UDNS_SYNC_LISTEN": "",
			"UDNS_HTTP_UNIX_SOCKET": "/run/udns/http.sock", "UDNS_DOH_ENABLED": "true", "UDNS_TRUSTED_PROXIES": "127.0.0.1/32",
		}},
		{"DoH with http.unix_socket and HTTPS cert files", env{
			"UDNS_HTTP_LISTEN": "", "UDNS_HTTP_UNIX_SOCKET": "/run/udns/http.sock",
			"UDNS_DOH_ENABLED": "true", "UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem",
		}},
		{"GeoIP database path", env{"UDNS_GEOIP_FILE": "/etc/udns/GeoLite2-Country.mmdb"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := mustLoad(t, "", tt.env)
			if hasWarning(c, "ignored") || hasWarning(c, "cannot join") || hasWarning(c, "syslog-remote") ||
				hasWarning(c, "doh.enabled") || hasWarning(c, "certificate is not used") {
				t.Errorf("unexpected warnings: %v", c.Warnings())
			}
		})
	}

	// Services are turned off by an empty address in the file, or in its variable
	// (TestEmptyListenVariableTurnsServiceOff); one of them must stay on
	// (TestEveryServiceOff, D-0053).
	off := mustLoad(t, "dns:\n  listen: \"\"\nhttp:\n  listen: \"\"\nhttps:\n  listen: \"\"\n"+
		"metrics:\n  listen: \"\"\n", nil)
	if off.DNS.Listen != "" || off.HTTP.Listen != "" || off.HTTPS.Listen != "" || off.Sync.Listen == "" || off.Metrics.Listen != "" {
		t.Errorf("services not off: %+v %+v %+v %+v %+v", off.DNS, off.HTTP, off.HTTPS, off.Sync, off.Metrics)
	}
}

// admin.username is checked as the name of the account that it becomes (rules.Fold): the accents go into their letters, and only then
// come the small letters. A dotted capital I typed apart is one letter, i; the other way around it would be two characters.
func TestAdminUsernameFolded(t *testing.T) {
	for _, tt := range []struct {
		name string
		n    int
		ok   bool
	}{{"64 letters", 64, true}, {"65 letters", 65, false}} {
		_, err := load(t, "", env{"UDNS_SYNC_NEW_GROUP": "true", "UDNS_ADMIN_USERNAME": strings.Repeat("I\u0307", tt.n), "UDNS_ADMIN_PASSWORD": testPassword})
		if tt.ok != (err == nil) {
			t.Errorf("%s: %v", tt.name, err)
		}
		if !tt.ok {
			wantProblem(t, err, "UDNS_ADMIN_USERNAME", "admin.username", "invalid user name")
		}
	}
}

// The length of admin.password is counted as in internal/auth/rules, where an accent typed apart from its letter is not one more
// character.
func TestAdminPasswordLength(t *testing.T) {
	for _, tt := range []struct {
		name, password string
		ok             bool
	}{
		{"12 composed", "\u00e9\u00e0\u00f5 plumbers", true},
		{"12 apart", "e\u0301a\u0300o\u0303 plumbers", true},
		{"11 apart", "e\u0301a\u0300o\u0303 plumber", false},
		{"128 apart", strings.Repeat("e\u0301", 128), true},
		{"129 apart", strings.Repeat("e\u0301", 129), false},
	} {
		_, err := load(t, "", env{"UDNS_SYNC_NEW_GROUP": "true", "UDNS_ADMIN_USERNAME": "root", "UDNS_ADMIN_PASSWORD": tt.password})
		if tt.ok != (err == nil) {
			t.Errorf("%s: %v", tt.name, err)
		}
		if !tt.ok {
			wantProblem(t, err, "UDNS_ADMIN_PASSWORD", "admin.password", "it must have from 12 to 128")
		}
	}
}

func TestWarnings(t *testing.T) {
	tests := []struct {
		name string
		env  env
		want string
	}{
		{"no backup key", env{}, "backup.key is not set: there are no automatic backups"},
		{"S3 without backup key", s3Base, "so nothing is sent to S3"},
		{"new group without secret", env{"UDNS_SYNC_NEW_GROUP": "true"}, "other servers cannot join"},
		{"administrator without new group", env{"UDNS_ADMIN_USERNAME": "admin", "UDNS_ADMIN_PASSWORD": testPassword},
			"they are ignored here"},
		{"unused syslog address", env{"UDNS_LOG_SYSLOG_ADDRESS": "udp://192.0.2.5:514"}, "no log type uses"},
		{"metrics on every address", env{"UDNS_METRICS_LISTEN": ":2055"}, "metrics.listen (set in UDNS_METRICS_LISTEN) is reachable"},
		{"metrics on a public address", env{"UDNS_METRICS_LISTEN": "192.0.2.1:2055"}, "reachable from other machines"},
		{"metrics on a host name", env{"UDNS_METRICS_LISTEN": "metrics.example.net:2055"}, "reachable from other machines"},
		{"DoH on HTTP without HTTPS or trusted proxies",
			env{"UDNS_DOH_ENABLED": "true", "UDNS_HTTPS_LISTEN": ""},
			"DoH in production requires HTTPS or a trusted reverse proxy"},
		{"DoH on HTTP with unconfigured HTTPS and no trusted proxies",
			env{"UDNS_DOH_ENABLED": "true"},
			"DoH in production requires HTTPS or a trusted reverse proxy"},
		{"DoH on http.unix_socket without HTTPS or trusted proxies",
			env{"UDNS_DOH_ENABLED": "true", "UDNS_HTTP_LISTEN": "", "UDNS_HTTPS_LISTEN": "", "UDNS_HTTP_UNIX_SOCKET": "/run/udns/http.sock"},
			"DoH in production requires HTTPS or a trusted reverse proxy"},
		{"DoH on http.unix_socket with unconfigured HTTPS and no trusted proxies",
			env{"UDNS_DOH_ENABLED": "true", "UDNS_HTTP_LISTEN": "", "UDNS_HTTP_UNIX_SOCKET": "/run/udns/http.sock"},
			"DoH in production requires HTTPS or a trusted reverse proxy"},
		{"DoH with HTTP off and HTTPS without certificate",
			env{"UDNS_DOH_ENABLED": "true", "UDNS_HTTP_LISTEN": ""},
			"doh.enabled is true with http.listen and http.unix_socket empty and no TLS certificate configured"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := mustLoad(t, "", tt.env)
			if !hasWarning(c, tt.want) {
				t.Errorf("warnings = %v, want %q", c.Warnings(), tt.want)
			}
		})
	}

	for _, addr := range []string{"127.0.0.1:2055", "[::1]:2055", "localhost:2055"} {
		c := mustLoad(t, "", env{"UDNS_METRICS_LISTEN": addr, "UDNS_BACKUP_KEY": testBackupKey})
		if len(c.Warnings()) != 0 {
			t.Errorf("metrics.listen %q: warnings = %v", addr, c.Warnings())
		}
	}
}

func TestDerivedValues(t *testing.T) {
	c := mustLoad(t, "", env{"UDNS_HTTPS_ACME_ENABLED": "true", "UDNS_HTTPS_ACME_ACCEPT_TERMS": "true",
		"UDNS_BACKUP_KEY": testBackupKey})
	if !c.HTTPS.Enabled() {
		t.Error("HTTPS with ACME is not enabled")
	}
	key, ok := c.Backup.KeyBytes()
	if !ok || len(key) != 32 || key[31] != 0x1f {
		t.Errorf("KeyBytes = %x, %v", key, ok)
	}
	if c.Backup.S3.Enabled() {
		t.Error("S3 enabled without an endpoint")
	}

	d := mustLoad(t, "", s3Base)
	if d.HTTPS.Enabled() {
		t.Error("HTTPS enabled without a certificate")
	}
	if _, ok := d.Backup.KeyBytes(); ok {
		t.Error("KeyBytes without a key")
	}
	if !d.Backup.S3.Enabled() {
		t.Error("S3 not enabled")
	}
	if _, ok := (Backup{Key: NewSecret("bad")}).KeyBytes(); ok {
		t.Error("KeyBytes accepted an invalid key")
	}

	e := mustLoad(t, "https:\n  listen: \"\"\n", env{"UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"})
	if e.HTTPS.Enabled() {
		t.Error("HTTPS enabled without an address")
	}
	if e.DoT.Enabled() || e.GeoIP.Enabled() {
		t.Error("DoT or GeoIP enabled by default")
	}

	f := mustLoad(t, "", env{
		"UDNS_GEOIP_FILE":      "/etc/udns/GeoLite2-Country.mmdb",
		"UDNS_DOT_LISTEN":      ":853",
		"UDNS_DOH_ENABLED":     "true",
		"UDNS_HTTPS_CERT_FILE": "/c.pem",
		"UDNS_HTTPS_KEY_FILE":  "/k.pem",
	})
	if !f.GeoIP.Enabled() || !f.DoT.Enabled() || !f.DoH.Enabled {
		t.Errorf("GeoIP=%v DoT=%v DoH=%v, want all enabled", f.GeoIP.Enabled(), f.DoT.Enabled(), f.DoH.Enabled)
	}

	// DoT + ACME with https.listen empty is valid when http.listen is active (HTTP-01).
	g := mustLoad(t, "https:\n  listen: \"\"\n", env{
		"UDNS_DOT_LISTEN":              ":853",
		"UDNS_HTTPS_ACME_ENABLED":      "true",
		"UDNS_HTTPS_ACME_ACCEPT_TERMS": "true",
	})
	if !g.DoT.Enabled() || g.HTTPS.Enabled() || !g.HTTPS.ACME.Enabled {
		t.Errorf("DoT+ACME with HTTP-01: DoT=%v HTTPS=%v ACME=%v", g.DoT.Enabled(), g.HTTPS.Enabled(), g.HTTPS.ACME.Enabled)
	}
}

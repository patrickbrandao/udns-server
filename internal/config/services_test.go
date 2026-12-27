package config

import (
	"path/filepath"
	"strings"
	"testing"
)

const (
	allServingKeys  = "dns.listen, dot.listen, doq.listen, http.listen, http.unix_socket, https.listen, sync.listen"
	everyServiceOff = "every service is off"
	composeHint     = "${VAR:-}"
	dnsOffWarning   = "the DNS service is off, and this server answers no DNS queries"
	syncOffWarning  = "they cannot connect to it"
	httpsOffWarning = "the certificate is not used"
)

// servingVars are the variables of the four serving addresses that are on by default.
var servingVars = []string{"UDNS_DNS_LISTEN", "UDNS_HTTP_LISTEN", "UDNS_HTTPS_LISTEN", "UDNS_SYNC_LISTEN"}

// offInFile turns off the given listening keys in a YAML file.
func offInFile(keys ...string) string {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(yamlFor(k, `""`))
	}
	return b.String()
}

// offInEnv turns off the given variables.
func offInEnv(e env, vars ...string) env {
	out := env{}
	for k, v := range e {
		out[k] = v
	}
	for _, v := range vars {
		out[v] = ""
	}
	return out
}

func TestEveryServiceOff(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		env     env
		where   []string
		compose bool
	}{
		{name: "file", yaml: offInFile("dns.listen", "http.listen", "https.listen", "sync.listen"),
			where: []string{"config.yaml:2:3", "config.yaml:4:3", "config.yaml:6:3", "config.yaml:8:3"}},
		{name: "file, metrics off too", yaml: offInFile("dns.listen", "http.listen", "https.listen", "sync.listen", "metrics.listen"),
			where: []string{"config.yaml:2:3", "config.yaml:8:3"}},
		{name: "variables", env: offInEnv(nil, servingVars...), where: servingVars, compose: true},
		{name: "variables, metrics off too", env: offInEnv(nil, append(servingVars, "UDNS_METRICS_LISTEN")...),
			where: servingVars, compose: true},
		{name: "variables over the file", yaml: "dns:\n  listen: \":5353\"\n", env: offInEnv(nil, servingVars...),
			where: servingVars, compose: true},
		{name: "file and variables", yaml: offInFile("dns.listen", "http.listen"),
			env:   offInEnv(nil, "UDNS_HTTPS_LISTEN", "UDNS_SYNC_LISTEN"),
			where: []string{"config.yaml:2:3", "config.yaml:4:3", "UDNS_HTTPS_LISTEN", "UDNS_SYNC_LISTEN"}, compose: true},
		{name: "dot turned off by variable over file", yaml: offInFile("dns.listen", "http.listen", "https.listen", "sync.listen") + "dot:\n  listen: \":853\"\n",
			env:   offInEnv(nil, "UDNS_DOT_LISTEN"),
			where: []string{"config.yaml:2:3", "UDNS_DOT_LISTEN"}, compose: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, profile := range []Profile{ProfileHost, ProfileContainer} {
				path := writeFile(t, t.TempDir(), "config.yaml", tt.yaml, 0o600)
				e := tt.env
				if e == nil {
					e = env{}
				}
				o := e.options(path)
				o.Profile = profile
				c, err := Load(o)
				if c != nil {
					t.Fatalf("profile %v: Load succeeded with every service off", profile)
				}
				ps := problems(t, err)
				if len(ps) != 1 {
					t.Fatalf("profile %v: %d problems, want 1:\n%v", profile, len(ps), err)
				}
				p := ps[0]
				if p.Key != allServingKeys || !strings.Contains(p.Message, everyServiceOff) {
					t.Errorf("profile %v: problem = %q", profile, p)
				}
				for _, w := range tt.where {
					if !strings.Contains(p.Where, w) {
						t.Errorf("profile %v: where = %q, want %q in it", profile, p.Where, w)
					}
				}
				if got := strings.Contains(p.Message, composeHint); got != tt.compose {
					t.Errorf("profile %v: Compose hint shown = %v, want %v: %q", profile, got, tt.compose, p.Message)
				}
			}
		})
	}
}

// TestEveryServiceOffWarnsNothingMore checks that the warnings about each service
// turned off do not repeat the error, and that the message never shows a value.
func TestEveryServiceOffWarnsNothingMore(t *testing.T) {
	e := offInEnv(env{"UDNS_SYNC_PEERS": "ns2.example.net:2054", "UDNS_SYNC_GROUP_SECRET": testSecret,
		"UDNS_HTTPS_CERT_FILE": "/etc/udns/server/cert.pem", "UDNS_HTTPS_KEY_FILE": "/etc/udns/server/key.pem"},
		servingVars...)
	_, err := load(t, "", e)
	ps := problems(t, err)
	if len(ps) != 1 || !strings.Contains(ps[0].Message, everyServiceOff) {
		t.Fatalf("problems = %v, want only the error about every service", err)
	}
	for _, s := range []string{dnsOffWarning, syncOffWarning, httpsOffWarning, testSecret, "ns2.example.net", "cert.pem"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("the error contains %q: %v", s, err)
		}
	}
}

// TestOneServiceOn checks that any of the five serving addresses alone is enough,
// with the metrics address on or off.
func TestOneServiceOn(t *testing.T) {
	for i, key := range []string{"dns.listen", "http.listen", "https.listen", "sync.listen"} {
		var others []string
		var otherVars []string
		for j, k := range []string{"dns.listen", "http.listen", "https.listen", "sync.listen"} {
			if j != i {
				others = append(others, k)
				otherVars = append(otherVars, servingVars[j])
			}
		}
		for _, metricsOff := range []bool{false, true} {
			fileKeys, vars := others, otherVars
			if metricsOff {
				fileKeys = append(append([]string(nil), others...), "metrics.listen")
				vars = append(append([]string(nil), otherVars...), "UDNS_METRICS_LISTEN")
			}
			if c, err := load(t, offInFile(fileKeys...), nil); err != nil || shown(t, c, key) == "" {
				t.Errorf("%s alone, in the file (metrics off: %v): %v", key, metricsOff, err)
			}
			if c, err := load(t, "", offInEnv(nil, vars...)); err != nil || shown(t, c, key) == "" {
				t.Errorf("%s alone, by variables (metrics off: %v): %v", key, metricsOff, err)
			}
		}
	}

	// dot.listen alone (with TLS configured) is also enough to serve DNS.
	certs := env{"UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"}
	for _, metricsOff := range []bool{false, true} {
		fileKeys := []string{"dns.listen", "http.listen", "https.listen", "sync.listen"}
		vars := append([]string(nil), servingVars...)
		if metricsOff {
			fileKeys = append(fileKeys, "metrics.listen")
			vars = append(vars, "UDNS_METRICS_LISTEN")
		}
		if c, err := load(t, offInFile(fileKeys...)+"dot:\n  listen: \":853\"\n", certs); err != nil || c.DoT.Listen != ":853" {
			t.Errorf("dot.listen alone, in the file (metrics off: %v): %v", metricsOff, err)
		}
		e := offInEnv(certs, vars...)
		e["UDNS_DOT_LISTEN"] = ":853"
		if c, err := load(t, "", e); err != nil || c.DoT.Listen != ":853" {
			t.Errorf("dot.listen alone, by variables (metrics off: %v): %v", metricsOff, err)
		}
	}

	// http.unix_socket alone is also enough to serve HTTP/API/MCP/DoH.
	for _, metricsOff := range []bool{false, true} {
		fileKeys := []string{"dns.listen", "https.listen", "sync.listen"}
		vars := append([]string(nil), servingVars...)
		if metricsOff {
			fileKeys = append(fileKeys, "metrics.listen")
			vars = append(vars, "UDNS_METRICS_LISTEN")
		}
		yaml := offInFile(fileKeys...) + "http:\n  listen: \"\"\n  unix_socket: /run/udns/http.sock\n"
		if c, err := load(t, yaml, nil); err != nil || c.HTTP.UnixSocket != "/run/udns/http.sock" {
			t.Errorf("http.unix_socket alone, in the file (metrics off: %v): %v", metricsOff, err)
		}
		e := offInEnv(nil, vars...)
		e["UDNS_HTTP_UNIX_SOCKET"] = "/run/udns/http.sock"
		if c, err := load(t, "", e); err != nil || c.HTTP.UnixSocket != "/run/udns/http.sock" {
			t.Errorf("http.unix_socket alone, by variables (metrics off: %v): %v", metricsOff, err)
		}
	}
}

func TestServiceOffWarnings(t *testing.T) {
	peers := env{"UDNS_SYNC_PEERS": "ns2.example.net:2054", "UDNS_SYNC_GROUP_SECRET": testSecret}
	certs := env{"UDNS_HTTPS_CERT_FILE": "/etc/udns/server/cert.pem", "UDNS_HTTPS_KEY_FILE": "/etc/udns/server/key.pem"}
	certsYAML := "https:\n  cert_file: /etc/udns/server/cert.pem\n  key_file: /etc/udns/server/key.pem\n"
	tests := []struct {
		name string
		yaml string
		env  env
		want string // "" when no warning about a service turned off is expected
	}{
		{name: "DNS off in the file", yaml: offInFile("dns.listen"),
			want: "dns.listen is empty (set in "},
		{name: "DNS off by a variable", env: env{"UDNS_DNS_LISTEN": ""},
			want: "dns.listen is empty (set in UDNS_DNS_LISTEN): " + dnsOffWarning},
		{name: "sync off with peers, in the file", yaml: offInFile("sync.listen") + "  peers: [ns2.example.net:2054]\n",
			env: env{"UDNS_SYNC_GROUP_SECRET": testSecret}, want: "sync.listen is empty (set in "},
		{name: "sync off with peers, by a variable", env: offInEnv(peers, "UDNS_SYNC_LISTEN"),
			want: "sync.listen is empty (set in UDNS_SYNC_LISTEN) while sync.peers is set: this server connects to " +
				"the other servers, but " + syncOffWarning},
		{name: "HTTPS off with certificate files, in the file", yaml: certsYAML + "  listen: \"\"\n",
			want: "https.listen is empty (set in "},
		{name: "HTTPS off with certificate files, by a variable", env: offInEnv(certs, "UDNS_HTTPS_LISTEN"),
			want: "https.listen is empty (set in UDNS_HTTPS_LISTEN) while https.cert_file and https.key_file are " +
				"set: the HTTPS service is off, and " + httpsOffWarning},
		{name: "sync off without peers, in the file", yaml: offInFile("sync.listen")},
		{name: "sync off without peers, by a variable", env: env{"UDNS_SYNC_LISTEN": ""}},
		{name: "peers with sync on", env: peers},
		{name: "HTTPS off without certificate, in the file", yaml: offInFile("https.listen")},
		{name: "HTTPS off without certificate, by a variable", env: env{"UDNS_HTTPS_LISTEN": ""}},
		{name: "certificate with HTTPS on", env: certs},
		{name: "HTTPS off with certificate files used by DoT", env: env{
			"UDNS_HTTPS_LISTEN": "", "UDNS_DOT_LISTEN": ":853",
			"UDNS_HTTPS_CERT_FILE": "/etc/udns/server/cert.pem", "UDNS_HTTPS_KEY_FILE": "/etc/udns/server/key.pem",
		}},
		{name: "DNS off with DoT on", env: env{
			"UDNS_DNS_LISTEN": "", "UDNS_DOT_LISTEN": ":853",
			"UDNS_HTTPS_CERT_FILE": "/etc/udns/server/cert.pem", "UDNS_HTTPS_KEY_FILE": "/etc/udns/server/key.pem",
		}},
		{name: "DNS off with DoH on", env: env{
			"UDNS_DNS_LISTEN": "", "UDNS_DOH_ENABLED": "true",
			"UDNS_HTTPS_CERT_FILE": "/etc/udns/server/cert.pem", "UDNS_HTTPS_KEY_FILE": "/etc/udns/server/key.pem",
		}},
		{name: "DNS off with DoH on http.unix_socket only", env: env{
			"UDNS_DNS_LISTEN": "", "UDNS_HTTP_LISTEN": "", "UDNS_HTTPS_LISTEN": "", "UDNS_SYNC_LISTEN": "",
			"UDNS_HTTP_UNIX_SOCKET": "/run/udns/http.sock", "UDNS_DOH_ENABLED": "true",
		}},
		{name: "DNS off with http.unix_socket only and DoH off", env: env{
			"UDNS_DNS_LISTEN": "", "UDNS_HTTP_LISTEN": "", "UDNS_HTTPS_LISTEN": "", "UDNS_SYNC_LISTEN": "",
			"UDNS_HTTP_UNIX_SOCKET": "/run/udns/http.sock",
		}, want: "dns.listen is empty (set in UDNS_DNS_LISTEN): " + dnsOffWarning},
		{name: "HTTP and metrics off", env: env{"UDNS_HTTP_LISTEN": "", "UDNS_METRICS_LISTEN": ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := mustLoad(t, tt.yaml, tt.env)
			var found []string
			for _, w := range c.Warnings() {
				if strings.Contains(w, dnsOffWarning) || strings.Contains(w, syncOffWarning) ||
					strings.Contains(w, httpsOffWarning) {
					found = append(found, w)
				}
			}
			switch {
			case tt.want == "" && len(found) > 0:
				t.Errorf("unexpected warnings: %v", found)
			case tt.want != "" && (len(found) != 1 || !strings.Contains(found[0], tt.want)):
				t.Errorf("warnings = %v, want one with %q", c.Warnings(), tt.want)
			}
			if tt.yaml != "" && tt.want != "" && !strings.Contains(found[0], "config.yaml:") {
				t.Errorf("the warning does not name the file: %q", found[0])
			}
			for _, w := range found {
				if strings.Contains(w, testSecret) || strings.Contains(w, "ns2.example.net") || strings.Contains(w, "cert.pem") {
					t.Errorf("the warning shows a value: %q", w)
				}
			}
		})
	}
}

// TestDefaultsWarnNothing checks that the defaults of both profiles, and the
// example file, give no warning at all once a backup key is set.
func TestDefaultsWarnNothing(t *testing.T) {
	for _, profile := range []Profile{ProfileHost, ProfileContainer} {
		o := env{"UDNS_BACKUP_KEY": testBackupKey}.options("")
		o.Profile = profile
		o.Path = writeFile(t, t.TempDir(), "config.yaml", "", 0o600)
		c, err := Load(o)
		if err != nil {
			t.Fatalf("profile %v: %v", profile, err)
		}
		if len(c.Warnings()) != 0 {
			t.Errorf("profile %v: warnings = %v", profile, c.Warnings())
		}
	}

	example := filepath.Join("..", "..", "deploy", "examples", "config.yaml")
	c, err := Load(env{"UDNS_BACKUP_KEY": testBackupKey}.options(example))
	if err != nil {
		t.Fatalf("the example is refused: %v", err)
	}
	if len(c.Warnings()) != 0 {
		t.Errorf("example: warnings = %v", c.Warnings())
	}
}

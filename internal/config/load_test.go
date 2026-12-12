package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolvePath(t *testing.T) {
	tests := []struct {
		name         string
		flag         string
		env          env
		profile      Profile
		want         string
		wantExplicit bool
	}{
		{name: "host default", want: "/etc/udns/server/config.yaml"},
		{name: "container default", profile: ProfileContainer, want: "/data/config.yaml"},
		{name: "variable", env: env{"UDNS_CONFIG": "/srv/udns.yaml"}, want: "/srv/udns.yaml", wantExplicit: true},
		{name: "empty variable", env: env{"UDNS_CONFIG": ""}, want: "/etc/udns/server/config.yaml"},
		{name: "option over variable", flag: "/opt/a.yaml", env: env{"UDNS_CONFIG": "/srv/udns.yaml"},
			want: "/opt/a.yaml", wantExplicit: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := tt.env.options(tt.flag)
			o.Profile = tt.profile
			got, explicit := ResolvePath(o)
			if got != tt.want || explicit != tt.wantExplicit {
				t.Errorf("ResolvePath = %q, %v; want %q, %v", got, explicit, tt.want, tt.wantExplicit)
			}
		})
	}
}

func TestResolvePathProcessEnvironment(t *testing.T) {
	t.Setenv("UDNS_CONFIG", "/from/process.yaml")
	if got, explicit := ResolvePath(Options{}); got != "/from/process.yaml" || !explicit {
		t.Errorf("ResolvePath = %q, %v", got, explicit)
	}
}

func TestLoadProcessEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("UDNS_CONFIG", writeFile(t, dir, "config.yaml", "dns:\n  rate_limit: 7\n", 0o600))
	t.Setenv("UDNS_LOG_LEVEL", "error")
	c, err := Load(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS.RateLimit != 7 || c.Log.Level != LevelError {
		t.Errorf("rate_limit = %d, level = %s", c.DNS.RateLimit, c.Log.Level)
	}
	host, _ := os.Hostname()
	if validHostname(host) && c.Server.Name != strings.TrimSuffix(host, ".") {
		t.Errorf("server.name = %q, want the machine name %q", c.Server.Name, host)
	}
}

func TestConfigFileOptional(t *testing.T) {
	// The default file is optional; a missing explicit file is an error.
	o := env{}.options("")
	o.Profile = ProfileContainer
	if _, err := os.Stat(o.Profile.DefaultPath()); err == nil {
		t.Skip("the default container path exists on this machine")
	}
	c, err := Load(o)
	if err != nil {
		t.Fatalf("Load without file: %v", err)
	}
	if c.Path != "" {
		t.Errorf("Path = %q, want none", c.Path)
	}

	missing := filepath.Join(t.TempDir(), "missing.yaml")
	_, err = Load(env{}.options(missing))
	wantProblem(t, err, missing, "", "cannot read the configuration file")

	_, err = Load(env{"UDNS_CONFIG": missing}.options(""))
	wantProblem(t, err, missing, "", "no such file")
}

func TestConfigFileErrors(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(env{}.options(dir))
	wantProblem(t, err, dir, "", "not a regular file")

	big := writeFile(t, dir, "big.yaml", "# "+strings.Repeat("x", maxConfigSize)+"\n", 0o600)
	_, err = Load(env{}.options(big))
	wantProblem(t, err, big, "", "larger than 1MB")
}

func TestEmptyAndCommentOnlyFiles(t *testing.T) {
	for _, text := range []string{"", "\n\n", "# nothing\n# here\n", "---\n"} {
		c, err := load(t, text, nil)
		if err != nil {
			t.Errorf("%q: %v", text, err)
			continue
		}
		if !strings.HasSuffix(c.Path, "config.yaml") {
			t.Errorf("Path = %q", c.Path)
		}
	}
}

func TestFileStructureProblems(t *testing.T) {
	tests := []struct {
		name, yaml, where, key, msg string
	}{
		{"unknown top key", "dns:\n  listen: \":53\"\nlisten: x\n", "config.yaml:3:1", "", "unknown key at the top level"},
		{"unknown nested key", "dns:\n  listn: \":53\"\n", "config.yaml:2:3", "dns", "unknown key in this section"},
		{"unknown section", "dnss:\n  listen: \":53\"\n", "config.yaml:1:1", "", "unknown key at the top level"},
		{"_file of a non-secret", "dns:\n  listen_file: /x\n", "config.yaml:2:3", "dns", "unknown key in this section"},
		{"duplicate key", "dns:\n  rate_limit: 1\n  rate_limit: 2\n", "config.yaml:3:3", "dns.rate_limit", "defined twice; the first is at line 2"},
		{"top level list", "- a\n- b\n", "config.yaml:1:1", "", "the top level must be a mapping"},
		{"section as value", "dns: 53\n", "config.yaml:1:6", "dns", "must be a mapping of keys"},
		{"mapping as value", "dns:\n  listen:\n    port: 53\n", "config.yaml:2:3", "dns.listen", "expected a single value"},
		{"list as single value", "dns:\n  listen: [\":53\"]\n", "config.yaml:2:3", "dns.listen", "expected a single value"},
		{"nested list item", "dns:\n  rate_limit_exempt:\n    - [10.0.0.0/8]\n", "config.yaml:3:7", "dns.rate_limit_exempt", "single values"},
		{"alias", "a: &x 5\n", "config.yaml:1:1", "", "unknown key at the top level"},
		{"anchor on value", "dns:\n  rate_limit: &x 5\n", "config.yaml:2:3", "dns.rate_limit", "anchors and aliases"},
		{"alias value", "dns:\n  rate_limit: 5\nhttp:\n  listen: *x\n", "config.yaml", "", "invalid YAML"},
		{"complex key", "? [a, b]\n: c\n", "config.yaml:1:3", "", "plain names"},
		{"invalid yaml", "dns: {\n", "config.yaml", "", "invalid YAML"},
		{"two documents", "dns:\n  rate_limit: 1\n---\ndns:\n  rate_limit: 2\n", "config.yaml", "", "invalid YAML"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := load(t, tt.yaml, nil)
			wantProblem(t, err, tt.where, tt.key, tt.msg)
		})
	}
}

func TestNullValues(t *testing.T) {
	c := mustLoad(t, "server:\ndns:\n  listen:\n  rate_limit_exempt:\nsync:\n  group_secret:\n", nil)
	if c.DNS.Listen != "" || len(c.DNS.RateLimitExempt) != 0 || c.Sync.GroupSecret.IsSet() {
		t.Errorf("null values: listen %q, exempt %v, secret set %v", c.DNS.Listen, c.DNS.RateLimitExempt, c.Sync.GroupSecret.IsSet())
	}
	if c.Server.Name != testHostname {
		t.Errorf("an empty section changed server.name to %q", c.Server.Name)
	}
}

func TestListFromScalarInFile(t *testing.T) {
	c := mustLoad(t, "http:\n  trusted_proxies: 10.0.0.1, 10.0.0.2\n", nil)
	if got := shown(t, c, "http.trusted_proxies"); got != "10.0.0.1/32,10.0.0.2/32" {
		t.Errorf("trusted_proxies = %q", got)
	}
}

func TestUnknownVariable(t *testing.T) {
	_, err := load(t, "", env{"UDNS_DNS_LISTN": ":53", "UDNS_SERVER_NAME_FILE": "/x", "OTHER": "1"})
	wantProblem(t, err, "UDNS_DNS_LISTN", "", "unknown variable")
	wantProblem(t, err, "UDNS_SERVER_NAME_FILE", "", "unknown variable")
	if n := len(problems(t, err)); n != 2 {
		t.Errorf("problems = %d, want 2: %v", n, err)
	}

	// UDNS_CONFIG and the _FILE forms of secrets are known.
	dir := t.TempDir()
	secret := writeFile(t, dir, "secret", testSecret, 0o600)
	cfg := writeFile(t, dir, "config.yaml", "", 0o600)
	if _, err := Load(env{"UDNS_CONFIG": cfg, "UDNS_SYNC_GROUP_SECRET_FILE": secret}.options("")); err != nil {
		t.Error(err)
	}
}

func TestEveryProblemIsReported(t *testing.T) {
	_, err := load(t, "dns:\n  rate_limit: x\n  bogus: 1\n", env{"UDNS_LOG_LEVEL": "loud"})
	ps := problems(t, err)
	if len(ps) != 3 {
		t.Fatalf("problems = %v, want 3", ps)
	}
	text := err.Error()
	for _, want := range []string{"invalid configuration:\n  ", "config.yaml:2:3: dns.rate_limit: invalid number",
		"config.yaml:3:3: dns: unknown key in this section", "UDNS_LOG_LEVEL: log.level: unknown log level"} {
		if !strings.Contains(text, want) {
			t.Errorf("error lacks %q:\n%s", want, text)
		}
	}
}

func TestInvalidFileValueOverriddenByVariable(t *testing.T) {
	// A wrong value in the file is refused even when a variable overrides it.
	_, err := load(t, "dns:\n  rate_limit: lots\n", env{"UDNS_DNS_RATE_LIMIT": "10"})
	wantProblem(t, err, "config.yaml:2:3", "dns.rate_limit", "invalid number")
}

func TestDefaultServerNameProblems(t *testing.T) {
	o := env{}.options(writeFile(t, t.TempDir(), "c.yaml", "", 0o600))
	o.Hostname = func() (string, error) { return "", errors.New("no name") }
	_, err := Load(o)
	wantProblem(t, err, "", "server.name", "is required")

	o.Hostname = func() (string, error) { return "bad_host", nil }
	_, err = Load(o)
	wantProblem(t, err, "default (machine name)", "server.name", "invalid server name")

	// A configured name does not need the machine name.
	o.LookupEnv = func(k string) (string, bool) {
		if k == "UDNS_SERVER_NAME" {
			return "ns1.example.net", true
		}
		return "", false
	}
	if _, err := Load(o); err != nil {
		t.Error(err)
	}
}

// secretKeys are the keys of secrets, with a valid value and what they need.
var secretKeys = []struct {
	key   string
	value string
	other string // another valid value
	extra env
}{
	{"sync.group_secret", testSecret, testSecretPrev, nil},
	{"sync.group_secret_previous", testSecretPrev, "another-previous-secret-0123456789", env{"UDNS_SYNC_GROUP_SECRET": testSecret}},
	{"admin.password", testPassword, "another long password", env{"UDNS_ADMIN_USERNAME": "admin"}},
	{"backup.key", testBackupKey, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", nil},
	{"backup.s3.access_key", "test-access-key", "test-access-other", s3Without("UDNS_BACKUP_S3_ACCESS_KEY")},
	{"backup.s3.secret_key", "test-secret-key", "otherSecretKey", s3Without("UDNS_BACKUP_S3_SECRET_KEY")},
}

func TestEverySecretHasFileFormCase(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range secretKeys {
		seen[s.key] = true
	}
	for _, f := range fields {
		if f.secret != seen[f.key] {
			t.Errorf("key %s: secret %v, in secretKeys %v", f.key, f.secret, seen[f.key])
		}
	}
}

func TestSecretFileForms(t *testing.T) {
	for _, s := range secretKeys {
		f := fieldFor(t, s.key)
		reveal := func(c *Config) string {
			for _, kc := range keyCases {
				if kc.key == s.key {
					return kc.secret(c).Reveal()
				}
			}
			t.Fatalf("no key case for %s", s.key)
			return ""
		}
		withExtra := func(e env) env {
			for k, v := range s.extra {
				e[k] = v
			}
			return e
		}

		t.Run(s.key, func(t *testing.T) {
			dir := t.TempDir()
			secretPath := writeFile(t, dir, "secret.txt", s.value+"\r\n", 0o600)
			last := s.key[strings.LastIndex(s.key, ".")+1:]

			t.Run("file key with absolute path", func(t *testing.T) {
				c := mustLoad(t, yamlFor(s.key+"_file", secretPath), withExtra(env{}))
				if got := reveal(c); got != s.value {
					t.Errorf("value = %q, want the file content without the line break", got)
				}
				if src := source(t, c, s.key); !strings.Contains(src, "config.yaml:") {
					t.Errorf("source = %q", src)
				}
			})

			t.Run("file key with relative path", func(t *testing.T) {
				writeFile(t, dir, "rel.secret", s.value+"\n", 0o600)
				cfg := writeFile(t, dir, "config.yaml", yamlFor(s.key+"_file", "rel.secret"), 0o600)
				c, err := Load(withExtra(env{}).options(cfg))
				if err != nil {
					t.Fatal(err)
				}
				if got := reveal(c); got != s.value {
					t.Errorf("value = %q", got)
				}
			})

			t.Run("_FILE variable", func(t *testing.T) {
				c := mustLoad(t, "", withExtra(env{f.env + "_FILE": secretPath}))
				if got := reveal(c); got != s.value {
					t.Errorf("value = %q", got)
				}
				if src := source(t, c, s.key); src != "env "+f.env+"_FILE" {
					t.Errorf("source = %q", src)
				}
			})

			t.Run("_FILE variable over file value", func(t *testing.T) {
				c := mustLoad(t, yamlFor(s.key, s.other), withExtra(env{f.env + "_FILE": secretPath}))
				if got := reveal(c); got != s.value {
					t.Errorf("value = %q", got)
				}
			})

			t.Run("both forms in the file", func(t *testing.T) {
				text := yamlFor(s.key, "x") + strings.Repeat("  ", strings.Count(s.key, ".")) + last + "_file: " + secretPath + "\n"
				_, err := load(t, text, withExtra(env{}))
				wantProblem(t, err, "config.yaml:", s.key, "defined twice")
			})

			t.Run("both forms in variables", func(t *testing.T) {
				_, err := load(t, "", withExtra(env{f.env: s.value, f.env + "_FILE": secretPath}))
				wantProblem(t, err, f.env, s.key, "defined twice")
				if strings.Contains(err.Error(), s.value) {
					t.Errorf("the error shows the secret: %v", err)
				}
			})

			t.Run("empty forms are not set", func(t *testing.T) {
				c := mustLoad(t, yamlFor(s.key+"_file", `""`), env{f.env + "_FILE": ""})
				if reveal(c) != "" {
					t.Error("an empty _file form set the secret")
				}
			})

			t.Run("missing file", func(t *testing.T) {
				missing := filepath.Join(dir, "missing")
				_, err := load(t, "", withExtra(env{f.env + "_FILE": missing}))
				wantProblem(t, err, f.env+"_FILE", s.key, "the secret file named by "+f.env+"_FILE does not exist")
				if strings.Contains(err.Error(), missing) {
					t.Errorf("the error shows the path: %v", err)
				}
			})

			t.Run("empty file", func(t *testing.T) {
				empty := writeFile(t, dir, "empty", "\n", 0o600)
				_, err := load(t, "", withExtra(env{f.env + "_FILE": empty}))
				wantProblem(t, err, f.env+"_FILE", s.key, "is empty")
			})

			t.Run("invalid content", func(t *testing.T) {
				bad := writeFile(t, dir, "bad", "x y", 0o600)
				_, err := load(t, "", withExtra(env{f.env + "_FILE": bad}))
				wantProblem(t, err, f.env+"_FILE", s.key, "")
				if strings.Contains(err.Error(), "x y") {
					t.Errorf("the error shows the secret: %v", err)
				}
			})

			t.Run("open permissions warn", func(t *testing.T) {
				open := writeFile(t, dir, "open", s.value, 0o644)
				c := mustLoad(t, "", withExtra(env{f.env + "_FILE": open}))
				if !hasWarning(c, "the secret file named by "+f.env+"_FILE can be accessed by other users (mode 0644)") {
					t.Errorf("warnings = %v", c.Warnings())
				}
			})
		})
	}
}

func TestSecretFileErrors(t *testing.T) {
	dir := t.TempDir()
	_, err := load(t, "", env{"UDNS_BACKUP_KEY_FILE": dir})
	wantProblem(t, err, "UDNS_BACKUP_KEY_FILE", "backup.key", "not a regular file")

	big := writeFile(t, dir, "big", strings.Repeat("a", maxSecretSize+1), 0o600)
	_, err = load(t, "", env{"UDNS_BACKUP_KEY_FILE": big})
	wantProblem(t, err, "UDNS_BACKUP_KEY_FILE", "backup.key", "larger than 64KB")
}

func TestConfigFileWithSecretPermissions(t *testing.T) {
	dir := t.TempDir()
	withSecret := writeFile(t, dir, "secret.yaml", "sync:\n  group_secret: "+testSecret+"\n", 0o644)
	c, err := Load(env{}.options(withSecret))
	if err != nil {
		t.Fatal(err)
	}
	if !hasWarning(c, "holds secrets and other users can access it (mode 0644)") {
		t.Errorf("warnings = %v", c.Warnings())
	}

	// specs/003 fixes mode 0600: any group or other bit warns.
	for _, mode := range []os.FileMode{0o640, 0o660, 0o604, 0o601, 0o610} {
		f := writeFile(t, dir, "group.yaml", "sync:\n  group_secret: "+testSecret+"\n", mode)
		if c, err := Load(env{}.options(f)); err != nil || !hasWarning(c, "holds secrets") {
			t.Errorf("mode %04o: no warning (%v)", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		f := writeFile(t, dir, "restricted.yaml", "sync:\n  group_secret: "+testSecret+"\n", mode)
		if c, err := Load(env{}.options(f)); err != nil || hasWarning(c, "holds secrets") {
			t.Errorf("mode %04o: warned or failed (%v)", mode, err)
		}
	}

	noSecret := writeFile(t, dir, "plain.yaml", "dns:\n  rate_limit: 5\n", 0o644)
	if c, _ := Load(env{}.options(noSecret)); hasWarning(c, "holds secrets") {
		t.Errorf("warned for a file without secrets: %v", c.Warnings())
	}

	fileForm := writeFile(t, dir, "fileform.yaml", "sync:\n  group_secret_file: /nonexistent\n", 0o644)
	if _, err := Load(env{}.options(fileForm)); err == nil {
		t.Error("a missing secret file was accepted")
	}
}

func TestExampleConfig(t *testing.T) {
	path := filepath.Join("..", "..", "deploy", "examples", "config.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load(env{}.options(path))
	if err != nil {
		t.Fatalf("the example is refused: %v", err)
	}

	// The example holds the host defaults.
	d := mustLoad(t, "", nil)
	for i, e := range c.Entries() {
		if e.Key == "server.name" {
			continue
		}
		if de := d.Entries()[i]; e.Value != de.Value {
			t.Errorf("%s = %q in the example, default %q", e.Key, e.Value, de.Value)
		}
	}

	// Every key is documented, secrets in their _file form, and no secret has a value.
	text := string(data)
	for _, f := range fields {
		name := f.key[strings.LastIndex(f.key, ".")+1:]
		if f.secret {
			name += fileSuffix
		}
		if !strings.Contains(text, " "+name+":") && !strings.Contains(text, "\n"+name+":") {
			t.Errorf("the example does not mention %s", f.key)
		}
	}
	if c.Sync.GroupSecret.IsSet() || c.Admin.Password.IsSet() || c.Backup.Key.IsSet() ||
		c.Backup.S3.AccessKey.IsSet() || c.Backup.S3.SecretKey.IsSet() {
		t.Error("the example sets a secret")
	}
}

package config

import (
	"slices"
	"strings"
	"testing"
)

func TestReloadableKeysAreValidSchemaKeys(t *testing.T) {
	keys := ReloadableKeys()
	if len(keys) == 0 {
		t.Fatal("ReloadableKeys is empty")
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[k] {
			t.Errorf("ReloadableKeys contains duplicate %q", k)
		}
		seen[k] = true
		fieldFor(t, k)
		if !IsReloadable(k) {
			t.Errorf("IsReloadable(%q) = false, want true", k)
		}
	}

	// Mutating the returned slice must not affect subsequent calls.
	keys[0] = "mutated"
	if IsReloadable("mutated") {
		t.Error("mutating ReloadableKeys() affected IsReloadable")
	}

	for _, k := range []string{
		"geoip.file",
		"log.level",
		"http.trusted_proxies",
		"https.cert_file",
		"https.key_file",
		"sync.group_secret",
		"sync.group_secret_previous",
	} {
		if !IsReloadable(k) {
			t.Errorf("IsReloadable(%q) = false, want true", k)
		}
	}

	for _, k := range []string{
		"dot.listen",
		"doh.enabled",
		"dns.listen",
		"http.listen",
		"https.listen",
		"sync.listen",
		"metrics.listen",
		"unknown.key",
	} {
		if IsReloadable(k) {
			t.Errorf("IsReloadable(%q) = true, want false", k)
		}
	}
}

func TestRestartRequired(t *testing.T) {
	certs := env{"UDNS_HTTPS_CERT_FILE": "/c.pem", "UDNS_HTTPS_KEY_FILE": "/k.pem"}

	t.Run("nil configs", func(t *testing.T) {
		c := mustLoad(t, "", nil)
		if got := RestartRequired(nil, c); len(got) != 0 {
			t.Errorf("RestartRequired(nil, c) = %v, want empty", got)
		}
		if got := RestartRequired(c, nil); len(got) != 0 {
			t.Errorf("RestartRequired(c, nil) = %v, want empty", got)
		}
	})

	t.Run("geoip.file is reloadable on SIGHUP", func(t *testing.T) {
		dir := t.TempDir()
		p := writeFile(t, dir, "config.yaml", "geoip:\n  file: /etc/udns/old.mmdb\n", 0o600)
		running, err := Load(env{}.options(p))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, dir, "config.yaml", "geoip:\n  file: /etc/udns/new.mmdb\n", 0o600)
		next, err := Load(env{}.options(p))
		if err != nil {
			t.Fatal(err)
		}
		if got := RestartRequired(running, next); len(got) != 0 {
			t.Errorf("changing geoip.file required restart: %v", got)
		}

		// Switching geoip.file from file to env or turning it off is also reloadable.
		envNext, err := Load(env{"UDNS_GEOIP_FILE": "/srv/geo.mmdb"}.options(p))
		if err != nil {
			t.Fatal(err)
		}
		if got := RestartRequired(running, envNext); len(got) != 0 {
			t.Errorf("switching geoip.file source required restart: %v", got)
		}
	})

	t.Run("dot.listen and doh.enabled require restart", func(t *testing.T) {
		dir := t.TempDir()
		p := writeFile(t, dir, "config.yaml", "", 0o600)
		running, err := Load(certs.options(p))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, dir, "config.yaml", "geoip:\n  file: /srv/country.mmdb\ndot:\n  listen: \":853\"\ndoh:\n  enabled: true\n", 0o600)
		next, err := Load(certs.options(p))
		if err != nil {
			t.Fatal(err)
		}
		got := RestartRequired(running, next)
		want := []string{"dot.listen", "doh.enabled"}
		if !slices.Equal(got, want) {
			t.Errorf("RestartRequired = %v, want %v", got, want)
		}
	})

	t.Run("line shifts in the same file do not require restart", func(t *testing.T) {
		dir := t.TempDir()
		p := writeFile(t, dir, "config.yaml", "dot:\n  listen: \":853\"\ndoh:\n  enabled: true\n", 0o600)
		running, err := Load(certs.options(p))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, dir, "config.yaml", "# comment added on top\n\ndot:\n  listen: \":853\"\ndoh:\n  enabled: true\n", 0o600)
		next, err := Load(certs.options(p))
		if err != nil {
			t.Fatal(err)
		}
		if got := RestartRequired(running, next); len(got) != 0 {
			t.Errorf("line shift required restart: %v", got)
		}
	})

	t.Run("source kind change requires restart", func(t *testing.T) {
		dir := t.TempDir()
		p := writeFile(t, dir, "config.yaml", "doh:\n  enabled: true\n", 0o600)
		running, err := Load(certs.options(p))
		if err != nil {
			t.Fatal(err)
		}
		e := env{
			"UDNS_HTTPS_CERT_FILE": "/c.pem",
			"UDNS_HTTPS_KEY_FILE":  "/k.pem",
			"UDNS_DOH_ENABLED":     "true",
		}
		next, err := Load(e.options(p))
		if err != nil {
			t.Fatal(err)
		}
		if got := RestartRequired(running, next); !slices.Equal(got, []string{"doh.enabled"}) {
			t.Errorf("source kind change = %v, want [doh.enabled]", got)
		}
	})

	t.Run("secret change detected without revealing value", func(t *testing.T) {
		running := mustLoad(t, "", env{
			"UDNS_BACKUP_KEY":        testBackupKey,
			"UDNS_SYNC_GROUP_SECRET": testSecret,
		})
		otherBackupKey := "101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f"
		next := mustLoad(t, "", env{
			"UDNS_BACKUP_KEY":        otherBackupKey,
			"UDNS_SYNC_GROUP_SECRET": testSecretPrev, // reloadable
		})
		got := RestartRequired(running, next)
		if !slices.Equal(got, []string{"backup.key"}) {
			t.Errorf("RestartRequired = %v, want [backup.key]", got)
		}
		joined := strings.Join(got, ",")
		if strings.Contains(joined, otherBackupKey) || strings.Contains(joined, testBackupKey) {
			t.Errorf("RestartRequired leaked a secret: %q", joined)
		}
	})
}

func TestSourceKind(t *testing.T) {
	tests := map[string]string{
		"default":                      "default",
		"env UDNS_DOT_LISTEN":          "env UDNS_DOT_LISTEN",
		"file /etc/config.yaml:4:3":    "file /etc/config.yaml",
		"file /dir:1/config.yaml:12:5": "file /dir:1/config.yaml",
		"file no-colon":                "file no-colon",
		"file config.yaml:x:3":         "file config.yaml:x:3",
		"file config.yaml:3":           "file config.yaml:3",
	}
	for in, want := range tests {
		if got := sourceKind(in); got != want {
			t.Errorf("sourceKind(%q) = %q, want %q", in, got, want)
		}
	}
}

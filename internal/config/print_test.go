package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// allSecrets sets every secret, so that a test can look for their values.
var allSecrets = env{
	"UDNS_SYNC_NEW_GROUP":             "true",
	"UDNS_SYNC_GROUP_SECRET":          testSecret,
	"UDNS_SYNC_GROUP_SECRET_PREVIOUS": testSecretPrev,
	"UDNS_ADMIN_USERNAME":             "admin",
	"UDNS_ADMIN_PASSWORD":             testPassword,
	"UDNS_BACKUP_KEY":                 testBackupKey,
	"UDNS_BACKUP_S3_ENDPOINT":         "https://s3.example.net",
	"UDNS_BACKUP_S3_BUCKET":           "udns-backups",
	"UDNS_BACKUP_S3_ACCESS_KEY":       "test-access-key-value",
	"UDNS_BACKUP_S3_SECRET_KEY":       "test-secret-key-value",
}

var secretValues = []string{testSecret, testSecretPrev, testPassword, testBackupKey, "test-access-key-value", "test-secret-key-value"}

func assertNoSecret(t *testing.T, what, text string) {
	t.Helper()
	for _, s := range secretValues {
		if strings.Contains(text, s) {
			t.Errorf("%s shows the secret %q:\n%s", what, s, text)
		}
	}
}

func TestPrintingNeverShowsSecrets(t *testing.T) {
	c := mustLoad(t, "", allSecrets)
	if c.Sync.GroupSecret.Reveal() != testSecret {
		t.Fatal("the secret was not loaded")
	}

	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		assertNoSecret(t, verb, fmt.Sprintf(verb, c))
		assertNoSecret(t, verb+" of value", fmt.Sprintf(verb, *c))
		assertNoSecret(t, verb+" of secret", fmt.Sprintf(verb, c.Admin.Password))
	}

	j, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecret(t, "JSON", string(j))
	if !strings.Contains(string(j), `"GroupSecret":"[redacted]"`) {
		t.Errorf("JSON does not mark the secret as redacted: %s", j)
	}

	y, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecret(t, "YAML", string(y))

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("config", "password", c.Admin.Password, "backup", c.Backup)
	logger.Info("config", "config", c)
	assertNoSecret(t, "slog", buf.String())

	entries := c.Entries()
	e, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecret(t, "entries", string(e))
	for _, en := range entries {
		if en.Secret && en.Value != Redacted {
			t.Errorf("entry %s = %q, want %q", en.Key, en.Value, Redacted)
		}
	}
}

func TestSecretType(t *testing.T) {
	var empty Secret
	if empty.IsSet() || empty.String() != "" || empty.Reveal() != "" {
		t.Error("the zero Secret is set")
	}
	s := NewSecret("value")
	if !s.IsSet() || s.Reveal() != "value" || s.String() != Redacted {
		t.Error("NewSecret")
	}
	if got := fmt.Sprintf("%#v", s); got != `config.Secret("[redacted]")` {
		t.Errorf("%%#v = %s", got)
	}
	if got := s.LogValue().String(); got != Redacted {
		t.Errorf("LogValue = %s", got)
	}
	if !s.Equal(NewSecret("value")) || s.Equal(NewSecret("other")) || s.Equal(empty) {
		t.Error("Equal")
	}
}

func TestEntries(t *testing.T) {
	c := mustLoad(t, "dns:\n  rate_limit: 5\n", env{"UDNS_LOG_LEVEL": "debug", "UDNS_BACKUP_KEY": testBackupKey})
	entries := c.Entries()
	keys := Keys()
	if len(entries) != len(fields) || len(keys) != len(fields) {
		t.Fatalf("entries = %d, keys = %d, fields = %d", len(entries), len(keys), len(fields))
	}
	for i, e := range entries {
		if e.Key != fields[i].key || keys[i].Key != e.Key || keys[i].Env != e.Env || keys[i].Secret != e.Secret {
			t.Errorf("entry %d = %+v, key %+v", i, e, keys[i])
		}
		switch e.Key {
		case "dns.rate_limit":
			if e.Value != "5" || !strings.HasPrefix(e.Source, "file ") || !strings.HasSuffix(e.Source, "config.yaml:2:3") {
				t.Errorf("dns.rate_limit = %+v", e)
			}
		case "log.level":
			if e.Value != "debug" || e.Source != "env UDNS_LOG_LEVEL" {
				t.Errorf("log.level = %+v", e)
			}
		case "backup.key":
			if e.Value != Redacted || !e.Secret || e.Env != "UDNS_BACKUP_KEY" {
				t.Errorf("backup.key = %+v", e)
			}
		case "sync.group_secret":
			if e.Value != "" || e.Source != "default" {
				t.Errorf("sync.group_secret = %+v", e)
			}
		}
	}
}

func TestErrorText(t *testing.T) {
	one := &Error{Problems: []Problem{{Where: "f.yaml:1:1", Key: "dns.listen", Message: "bad"}}}
	if got := one.Error(); got != "invalid configuration: f.yaml:1:1: dns.listen: bad" {
		t.Errorf("one = %q", got)
	}
	two := &Error{Problems: []Problem{{Message: "first"}, {Key: "k", Message: "second"}}}
	if got := two.Error(); got != "invalid configuration:\n  first\n  k: second" {
		t.Errorf("two = %q", got)
	}
}

func TestLogLevel(t *testing.T) {
	for l, want := range map[LogLevel]slog.Level{
		LevelDebug: slog.LevelDebug, LevelInfo: slog.LevelInfo, LevelWarn: slog.LevelWarn,
		LevelError: slog.LevelError, "": slog.LevelInfo,
	} {
		if got := l.Slog(); got != want {
			t.Errorf("%q.Slog() = %v, want %v", l, got, want)
		}
	}
}

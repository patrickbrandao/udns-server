package config

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const testHostname = "host1.example.net"

// urlWithPassword returns an https URL whose user information holds a user name and
// a fake password, which the URL keys must refuse.
func urlWithPassword(user, password, host, path string) string {
	u := url.URL{Scheme: "https", User: url.UserPassword(user, password), Host: host, Path: path}
	return u.String()
}

// env is a fake environment.
type env map[string]string

func (e env) options(path string) Options {
	return Options{
		Path: path,
		LookupEnv: func(k string) (string, bool) {
			v, ok := e[k]
			return v, ok
		},
		Environ: func() []string {
			out := make([]string, 0, len(e))
			for k, v := range e {
				out = append(out, k+"="+v)
			}
			sort.Strings(out)
			return out
		},
		Hostname: func() (string, error) { return testHostname, nil },
	}
}

// writeFile writes content to name in dir with the given mode and returns its path.
func writeFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// yamlFor writes a YAML document that sets the dotted key to the YAML value.
func yamlFor(key, val string) string {
	parts := strings.Split(key, ".")
	var b strings.Builder
	for i, p := range parts {
		b.WriteString(strings.Repeat("  ", i))
		b.WriteString(p)
		b.WriteString(":")
		if i == len(parts)-1 {
			b.WriteString(" ")
			b.WriteString(val)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// load writes yamlText to a config file and loads it with e. An empty yamlText
// gives an empty file, which sets nothing.
func load(t *testing.T, yamlText string, e env) (*Config, error) {
	t.Helper()
	path := writeFile(t, t.TempDir(), "config.yaml", yamlText, 0o600)
	if e == nil {
		e = env{}
	}
	return Load(e.options(path))
}

func mustLoad(t *testing.T, yamlText string, e env) *Config {
	t.Helper()
	c, err := load(t, yamlText, e)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

// problems returns the problems of a Load error, or fails the test.
func problems(t *testing.T, err error) []Problem {
	t.Helper()
	var cerr *Error
	if !errors.As(err, &cerr) {
		t.Fatalf("error = %v, want *Error", err)
	}
	return cerr.Problems
}

// wantProblem fails unless err has a problem whose where, key and message contain
// the given texts.
func wantProblem(t *testing.T, err error, where, key, msg string) {
	t.Helper()
	if err == nil {
		t.Fatalf("Load succeeded, want a problem with %q", msg)
	}
	for _, p := range problems(t, err) {
		if strings.Contains(p.Where, where) && strings.Contains(p.Key, key) && strings.Contains(p.Message, msg) {
			return
		}
	}
	t.Fatalf("no problem with where %q, key %q and message %q in:\n%v", where, key, msg, err)
}

func shown(t *testing.T, c *Config, key string) string {
	t.Helper()
	for _, e := range c.Entries() {
		if e.Key == key {
			return e.Value
		}
	}
	t.Fatalf("key %s not found", key)
	return ""
}

func source(t *testing.T, c *Config, key string) string {
	t.Helper()
	for _, e := range c.Entries() {
		if e.Key == key {
			return e.Source
		}
	}
	t.Fatalf("key %s not found", key)
	return ""
}

func fieldFor(t *testing.T, key string) *field {
	t.Helper()
	for i := range fields {
		if fields[i].key == key {
			return &fields[i]
		}
	}
	t.Fatalf("key %s not found", key)
	return nil
}

func hasWarning(c *Config, text string) bool {
	for _, w := range c.Warnings() {
		if strings.Contains(w, text) {
			return true
		}
	}
	return false
}

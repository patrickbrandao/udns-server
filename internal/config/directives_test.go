package config

import (
	"strconv"
	"strings"
	"testing"
)

// The tests of this file hold the findings of the review of task 034 (task 035).

// TestBadCharacterPlaceWithEveryBreak reproduces the review: the place of a character
// that YAML does not allow counted lines only by LF, while the YAML reader and fileText
// count CR, NEL, LS and PS too. With "\r" the problem said 1:47 for a character of the
// third line.
func TestBadCharacterPlaceWithEveryBreak(t *testing.T) {
	for _, br := range yamlBreaks {
		text := strings.ReplaceAll("log:\n  level: debug\ndata_dir: /srv/é\x01\n", "\n", br)
		_, err := load(t, text, nil)
		if p := problems(t, err); len(p) != 1 || !strings.HasSuffix(p[0].Where, "config.yaml:3:17") ||
			!strings.Contains(p[0].Message, "a character that YAML does not allow") {
			t.Errorf("break %q: %v", br, err)
		}
	}
}

// TestNonSpecificTag reproduces the review: the non-specific tag "!" made a value of
// one line be refused as a value of several lines. It is refused as a tag that no key
// accepts, and no value of several lines, nor below its key, is accepted with it.
func TestNonSpecificTag(t *testing.T) {
	for _, tt := range []struct{ yaml, where, key string }{
		{"data_dir: ! /srv/a\n", "config.yaml:1:11", "data_dir"},
		{"data_dir: ! \"/srv/a\"\n", "config.yaml:1:11", "data_dir"},
		{"data_dir: !   '/srv/a' # comment\n", "config.yaml:1:11", "data_dir"},
		{"data_dir: !\n  /srv/a\n", "config.yaml:1:11", "data_dir"},
		{"data_dir: ! \"/srv/a\n  b\"\n", "config.yaml:1:11", "data_dir"},
		{"data_dir:\n  ! /srv/a\n", "config.yaml:2:3", "data_dir"},
		{"dns:\n  rate_limit_exempt:\n    - ! 10.0.0.1\n", "config.yaml:3:7", "dns.rate_limit_exempt"},
		{"admin:\n  username: root\n  password: ! " + strconv.Quote(testPassword) + "\n", "config.yaml:3:13", "admin.password"},
	} {
		_, err := load(t, tt.yaml, nil)
		if p := problems(t, err); len(p) != 1 {
			t.Errorf("%q: %v", tt.yaml, err)
			continue
		}
		problemAt(t, err, tt.where, tt.key, errTagMismatch)
		if strings.Contains(err.Error(), testPassword) {
			t.Errorf("%q: the error shows the password", tt.yaml)
		}
	}
	// Other tags of one line are as before.
	if c := mustLoad(t, "data_dir: !!str /srv/a\n", nil); c.DataDir != "/srv/a" {
		t.Errorf("data_dir = %q", c.DataDir)
	}
}

// TestYAMLDirectives reproduces the review: a %YAML directive with a version that the
// reader does not accept was reported as an error of structure. %YAML 1.1 and %TAG are
// accepted.
func TestYAMLDirectives(t *testing.T) {
	for _, tt := range []struct{ yaml, where, msg string }{
		{"%YAML 1.2\n---\ndata_dir: /srv/a\n", "config.yaml:1:1", errYAMLVersion},
		{"%YAML 1.2 # comment\r\n---\r\ndata_dir: /srv/a\r\n", "config.yaml:1:1", errYAMLVersion},
		{"# udns-server\n\n%YAML 1.0\n---\ndata_dir: /srv/a\n", "config.yaml:3:1", errYAMLVersion},
		{"%YAML 2.0\n---\ndata_dir: /srv/a\n", "config.yaml:1:1", errYAMLVersion},
		{"%YAML 1.1\n%YAML 1.1\n---\ndata_dir: /srv/a\n", "config.yaml:2:1", errYAMLDirectiveRepeated},
		{"%YAML 1.1\n%YAML 1.2\n---\ndata_dir: /srv/a\n", "config.yaml:2:1", errYAMLVersion},
	} {
		_, err := load(t, tt.yaml, nil)
		if p := problems(t, err); len(p) != 1 || !strings.HasSuffix(p[0].Where, tt.where) || p[0].Message != tt.msg {
			t.Errorf("%q: %v", tt.yaml, err)
		}
		if strings.Contains(err.Error(), "1.2") || strings.Contains(err.Error(), "2.0") || strings.Contains(err.Error(), "1.0") {
			t.Errorf("%q: the error repeats the version: %v", tt.yaml, err)
		}
	}
	for _, text := range []string{
		"%YAML 1.1\n---\ndata_dir: /srv/a\n",
		"%TAG !e! tag:example.net,2000:\n---\ndata_dir: /srv/a\n",
	} {
		if c := mustLoad(t, text, nil); c.DataDir != "/srv/a" {
			t.Errorf("%q: data_dir = %q", text, c.DataDir)
		}
	}
	// Other errors of structure keep their message.
	_, err := load(t, "a:\n  p: {x\n", nil)
	wantProblem(t, err, "config.yaml:3:1", "", "invalid YAML structure")
}

func TestYAMLDirectiveOf(t *testing.T) {
	s := newFileText([]byte("%YAML 1.2\n%YAML\nx: 1\n%TAG ! x\n"))
	for line, want := range map[int]string{1: "1.2", 2: "", 3: "", 4: "", 9: ""} {
		if v, ok := s.yamlDirective(line); v != want || ok != (want != "") {
			t.Errorf("line %d: %q, %v; want %q", line, v, ok, want)
		}
	}
}

// TestNonSpecificTagOnEveryNode reproduces the review of task 035: the tag "!" was
// refused only on a value, and a key, a section, a list or the whole document with it
// was accepted. It is refused on every node (task 043).
func TestNonSpecificTagOnEveryNode(t *testing.T) {
	for _, tt := range []struct{ yaml, where, key, msg string }{
		{"! data_dir: /srv/a\n", "config.yaml:1:1", "", "keys must be plain names"},
		{"log:\n  ! level: info\n", "config.yaml:2:3", "log", "keys must be plain names"},
		{"{! data_dir: /srv/a}\n", "config.yaml:1:2", "", "keys must be plain names"},
		{"log: !\n  level: info\n", "config.yaml:1:6", "log", errTagMismatch},
		{"log: !\n", "config.yaml:1:6", "log", errTagMismatch},
		{"--- !\nlog:\n  level: info\n", "config.yaml:1:5", "", errTagMismatch},
		{"!\nlog:\n  level: info\n", "config.yaml:1:1", "", errTagMismatch},
		{"! {data_dir: /srv/a}\n", "config.yaml:1:1", "", errTagMismatch},
		{"--- !\n", "config.yaml:1:5", "", errTagMismatch},
		{"http:\n  trusted_proxies: ! [10.0.0.0/8]\n", "config.yaml:2:20", "http.trusted_proxies", errTagMismatch},
		{"http:\n  trusted_proxies: !\n    - 10.0.0.0/8\n", "config.yaml:2:20", "http.trusted_proxies", errTagMismatch},
		{"http:\n  trusted_proxies: [! 10.0.0.0/8]\n", "config.yaml:2:21", "http.trusted_proxies", errTagMismatch},
	} {
		_, err := load(t, tt.yaml, nil)
		if p := problems(t, err); len(p) != 1 {
			t.Errorf("%q: %v", tt.yaml, err)
			continue
		}
		problemAt(t, err, tt.where, tt.key, tt.msg)
	}
	// The same documents without the tag, or with !!map and !!seq, are accepted.
	for _, text := range []string{
		"data_dir: /srv/a\n", "log: !!map\n  level: info\n", "--- !!map\nlog:\n  level: info\n",
		"http:\n  trusted_proxies: !!seq [10.0.0.0/8]\n", "log: !!null\n",
	} {
		mustLoad(t, text, nil)
	}
}

// TestYAMLDirectiveOutOfPlace reproduces the review of task 035: a single %YAML 1.1
// after the start of the document was reported as repeated. The message says where the
// directive belongs.
func TestYAMLDirectiveOutOfPlace(t *testing.T) {
	for _, tt := range []struct{ yaml, where, msg string }{
		{"data_dir: /srv/a\n%YAML 1.1\n", "config.yaml:2:1", errYAMLDirectivePlace},
		{"data_dir: /srv/a\n%YAML 1.1\n---\nlog:\n  level: info\n", "config.yaml:2:1", errYAMLDirectivePlace},
		{"%YAML 1.1\n---\ndata_dir: /srv/a\n%YAML 1.1\n---\nlog:\n  level: info\n", "config.yaml:4:1", errYAMLDirectivePlace},
		{"log:\n  level: info\n%YAML 1.1 # one directive only\n", "config.yaml:3:1", errYAMLDirectivePlace},
		{"# a comment\n\n%YAML 1.1\n%YAML 1.1\n---\ndata_dir: /srv/a\n", "config.yaml:4:1", errYAMLDirectiveRepeated},
		{"%YAML 1.1\n%TAG !e! tag:example.net,2000:\n%YAML 1.1\n---\ndata_dir: /srv/a\n", "config.yaml:3:1",
			errYAMLDirectiveRepeated},
		{"data_dir: /srv/a\n%YAML 1.2\n", "config.yaml:2:1", errYAMLVersion},
	} {
		_, err := load(t, tt.yaml, nil)
		if p := problems(t, err); len(p) != 1 || !strings.HasSuffix(p[0].Where, tt.where) || p[0].Message != tt.msg {
			t.Errorf("%q: %v", tt.yaml, err)
		}
	}
}

func TestRepeatedDirective(t *testing.T) {
	s := newFileText([]byte("# x\n%YAML 1.1\n\n%TAG ! x\n%YAML 1.1\nk: v\n%YAML 1.1\n...\n%YAML 1.1\n%YAML 1.1\n"))
	for line, want := range map[int]bool{1: false, 2: false, 3: true, 5: true, 6: true, 7: false, 9: false, 10: true} {
		if got := s.repeatedDirective(line); got != want {
			t.Errorf("line %d: %v, want %v", line, got, want)
		}
	}
}

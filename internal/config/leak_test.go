package config

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// leakBody follows the start of every value in TestYAMLNeverEchoesValues. It is not
// a secret: it marks the text that no output may repeat.
const leakBody = "leakmarker-leakmarker-leakmarker-"

// leakWindows are every 6-byte part of leakBody. A message that repeats 6 bytes of
// the value in a row contains one of them.
func leakWindows() []string {
	const unit = "leakmarker-"
	out := make([]string, 0, len(unit))
	for i := range len(unit) {
		out = append(out, (unit + unit)[i:i+6])
	}
	return out
}

// leakStarts are sequences that YAML reads specially at the start of a value, as
// indicators, escapes, line breaks or invalid text. Every single byte is tried too.
var leakStarts = []string{
	"!", "!!", "!<", "!<tag:", "!<tag:x> ", "!<!> ", "! ", "!x!", "!e!", "!!null ", "!!null", "!!str ",
	"!!binary ", "!!int ", "!!map ", "!!seq ", "!!bool ", "!!float ", "!!timestamp ", "!!merge ",
	"&", "& ", "&a ", "&a *a ", "*", "* ", "*a ", "<<: *", "|", "|-", "|+", "|2", ">", ">-", ">+",
	"%", "%TAG ", "%YAML ", "@", "`", "\"", "'", "\"\\q", "\"\\x4", "\"\\u12", "\"\\U1234", "\"\\",
	"{", "[", "{a: ", "[a, ", "{? ", "- ", "-", "? ", "?", ": ", ":", "#", " #", "---", "--- ", "...",
	"\t", "\t#", " ", "\xef\xbb\xbf", "\xc2\x85", "\xe2\x80\xa8", "\xe2\x80\xa9", "\xc0\xaf",
	"\xed\xa0\x80", "\xef\xbf\xbe", "\xf4\x90\x80\x80", "\xc2\x80", "\x00", "\x1b[", "\r\n", "\n ",
	"a: ", "a, ", "a #", "a\t#", "\"a\" ", "'a' ", "\"a\\", "'a''",
}

// leakSuffixes follow the body, to end a quote, a bracket or a tag, or to add
// more syntax after it.
var leakSuffixes = []string{"", " x", "\"", "'", ">", "]", "}", "\\", ": x", " # c", ",", "\t"}

// leakKeys are the keys tried: every secret, a misspelled secret, which is an
// unknown key, and a key that is not secret. The tests of novalues_test.go give
// every key of the schema a smaller set of values.
func leakKeys() []string {
	keys := []string{"admin.pasword", "server.name"}
	for _, f := range fields {
		if f.secret {
			keys = append(keys, f.key)
		}
	}
	keys = append(keys, "zone_certificates.profiles.custom.eab_hmac_key")
	return keys
}

// hasLineBreak reports whether s holds a character that YAML reads as a line break.
func hasLineBreak(s string) bool {
	return strings.ContainsAny(s, "\n\r\u0085\u2028\u2029")
}

// leakInput is one file of TestYAMLNeverEchoesValues.
type leakInput struct {
	key, start, suffix string
	layout             int
}

func (in leakInput) yaml() string {
	text := yamlFor(in.key, in.start+leakBody+in.suffix)
	depth := strings.Count(in.key, ".")
	switch in.layout {
	case 1: // another section follows
		text += "log:\n  level: info\n"
	case 2: // a sibling key follows
		text += strings.Repeat("  ", depth) + "zz_after: 1\n"
	}
	return text
}

func (in leakInput) String() string {
	return in.key + " " + strconv.Quote(in.start+leakBody+in.suffix) + " layout " + strconv.Itoa(in.layout)
}

// leakLayoutSuffixes are the suffixes also tried in the layouts where more lines
// follow the value; the others are tried only with the value on the last line.
var leakLayoutSuffixes = map[string]bool{"": true, " x": true, ": x": true}

// leakInputs lists the files of TestYAMLNeverEchoesValues for one key.
func leakInputs(key string) []leakInput {
	starts := make([]string, 0, 256+len(leakStarts))
	for b := range 256 {
		starts = append(starts, string([]byte{byte(b)}))
	}
	starts = append(starts, leakStarts...)
	var out []leakInput
	for _, start := range starts {
		for _, suffix := range leakSuffixes {
			// After a line break, "body: x" is a key of its own, and key names are
			// shown on purpose.
			if suffix == ": x" && hasLineBreak(start) {
				continue
			}
			layouts := 1
			if leakLayoutSuffixes[suffix] {
				layouts = 3
			}
			for layout := range layouts {
				out = append(out, leakInput{key: key, start: start, suffix: suffix, layout: layout})
			}
		}
	}
	return out
}

// TestYAMLNeverEchoesValues writes, for every key of leakKeys, a value made of a
// start (each of the 256 bytes and each of leakStarts), leakBody and a suffix, in up
// to three layouts, and loads it: YAML reads many of those starts as syntax, so the
// file is often invalid, and the value may land in another key or in a key name. No
// 6-byte part of leakBody may appear in the error, in any field of its problems, in
// the warnings, in the sources of the entries, nor in the shown value of a secret
// (markerLeaks). Messages of the YAML reader are never repeated, so the test does not
// depend on the text of a version of the library (tasks 016 and 021).
func TestYAMLNeverEchoesValues(t *testing.T) {
	keys := leakKeys()
	if len(keys) != 9 {
		t.Fatalf("keys = %v, want the 7 secrets and 2 others", keys)
	}
	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "config.yaml")
			opts := env{}.options(path)
			inputs := leakInputs(key)
			if len(inputs) < 5000 {
				t.Fatalf("only %d files for %s", len(inputs), key)
			}
			for _, in := range inputs {
				if err := os.WriteFile(path, []byte(in.yaml()), 0o600); err != nil {
					t.Fatal(err)
				}
				c, err := Load(opts)
				for _, leak := range markerLeaks(c, err) {
					t.Errorf("%v: %s repeats the value", in, leak)
				}
			}
		})
	}
}

// The examples of the review of task 011: each was shown in the message.
func TestReviewedLeaks(t *testing.T) {
	for _, tt := range []struct{ yaml, where, key, msg, hidden string }{
		{"admin:\n  username: root\n  password: !Tr0ub4dor&3-horse\n", "config.yaml:3:13", "admin.password",
			"has a YAML tag that does not match", "Tr0ub4dor"},
		{"sync:\n  group_secret: !k9Zq0123456789abcdefghijklmnopqrstuv\n", "config.yaml:2:17", "sync.group_secret",
			"quote the value if it starts with \"!\"", "k9Zq0123"},
		{"backup:\n  s3:\n    secret_key: !wJalrXUtnFEMIexample\n", "config.yaml:3:17", "backup.s3.secret_key",
			"does not match", "wJalr"},
		{"admin:\n  password: !!Tr0ub4dor3horse\n", "config.yaml:2:13", "admin.password", "does not match", "Tr0ub4dor"},
		{"admin:\n  password: !<tag:Tr0ub4dor3horse> x\n", "config.yaml:2:13", "admin.password", "does not match", "Tr0ub4dor"},
		{"dns: !Tr0ub4dor3horse\n  rate_limit: 5\n", "config.yaml:1:6", "dns", "does not match", "Tr0ub4dor"},
		{"admin:\n  password: *Tr0ub4dor3-horse-battery\n", "config.yaml:2:13", "", "anchors and aliases are not supported",
			"Tr0ub4dor"},
		{"backup:\n  key: *c2VjcmV0c2VjcmV0c2VjcmV0\n", "config.yaml:2:8", "", "quote a value that starts with * or &", "c2VjcmV0"},
		{"admin:\n  pasword: *Tr0ub4dor3-horse-battery\n", "config.yaml:2:12", "", "invalid YAML", "Tr0ub4dor"},
		{"zone_certificates:\n  profiles:\n    custom:\n      directory: https://acme.example.net/dir\n      eab_kid: k1\n      eab_hmac_key: !Tr0ub4dor3-horse\n", "config.yaml:6:21", "zone_certificates.profiles.custom.eab_hmac_key",
			"has a YAML tag that does not match", "Tr0ub4dor"},
	} {
		_, err := load(t, tt.yaml, nil)
		wantProblem(t, err, tt.where, tt.key, tt.msg)
		if strings.Contains(err.Error(), tt.hidden) {
			t.Errorf("%q: the error shows the value: %v", tt.yaml, err)
		}
	}
}

func TestSyntaxProblems(t *testing.T) {
	for _, tt := range []struct{ yaml, where, msg string }{
		{"a:\n  p: \"x\n", "config.yaml:2:6", "invalid YAML syntax: the quote that opens here is never closed"},
		{"a:\n  p: 'x\nb: 1\n", "config.yaml:2:6", "invalid YAML syntax: the quote that opens here is never closed"},
		{"a: \"x\\q\"\n", "config.yaml:1:6", "invalid YAML syntax; check quotes"},
		{"a:\n\tb: 1\n", "config.yaml:2:1", "invalid YAML syntax: a tab is used for indentation"},
		{"a:\n  b: 1\n \tc: 2\n", "config.yaml:3:2", "invalid YAML syntax: a tab is used for indentation"},
		{"a:\n  \tb: 1\n", "config.yaml:2:3", "invalid YAML syntax: a tab is used for indentation"},
		{"a:\n  - x\n\t- y\n", "config.yaml:3:1", "invalid YAML syntax: a tab is used for indentation"},
		{"a:\n  p: @x\n", "config.yaml:2:6", "invalid YAML syntax"},
		{"a:\n  p: {x\n", "config.yaml:3:1", "invalid YAML structure"},
		{"a:\n  p: !x!y 1\n", "config.yaml:2:6", "invalid YAML structure"},
		{"a:\n  p: *x\n", "config.yaml:2:6", "anchors and aliases are not supported"},
		{"a: 1\nb:\n  c: x\x01y\n", "config.yaml:3:7", "not UTF-8 text, or holds a character that YAML does not allow"},
		{"a: 1\nb: \xffx\n", "config.yaml:2:4", "not UTF-8 text"},
		{"a: é\nb: \xef\xbf\xbe\n", "config.yaml:2:4", "a character that YAML does not allow"},
		{"a: 1\n---\nb: 2\n", "config.yaml", "invalid YAML: the file holds more than one document"},
	} {
		_, err := load(t, tt.yaml, nil)
		wantProblem(t, err, tt.where, "", tt.msg)
	}

	// Errors that the reader does not produce today still get a text of their own.
	const libraryText = "Tr0ub4dor3-horse"
	for _, tt := range []struct {
		err        error
		where, msg string
	}{
		{errors.New(libraryText), "c.yaml", "invalid YAML"},
		{yaml.NewLoadError(yaml.ResolverStage, libraryText, yaml.Mark{Line: 3, Column: 4}, nil), "c.yaml:3:4", "invalid YAML"},
		{yaml.NewLoadError(yaml.ConstructorStage, libraryText, yaml.Mark{}, nil), "c.yaml", "invalid YAML"},
		{yaml.NewLoadError(yaml.ReaderStage, libraryText, yaml.Mark{}, nil), "c.yaml", "not UTF-8 text"},
	} {
		where, msg := syntaxProblem("c.yaml", newFileText([]byte("a: 1\n")), tt.err)
		if where != tt.where || !strings.Contains(msg, tt.msg) || strings.Contains(msg, libraryText) {
			t.Errorf("syntaxProblem(%v) = %q, %q; want %q, %q", tt.err, where, msg, tt.where, tt.msg)
		}
	}

	for text, want := range map[string][2]int{
		"a: 1\n":              {0, 0},
		"\xef\xbb\xbfa: \x7f": {1, 5},
		"a\r\nb\x00":          {2, 2},
		"a: 1\n\tb: \xc2\x80": {2, 5},
		"\u0085\ue000\U0001F600\ufffd\n\xed\xa0\x80": {3, 1},
		"a\rb\u2028c\u2029d: \x01":                   {4, 4},
	} {
		if line, col := badCharacter(newFileText([]byte(text))); line != want[0] || col != want[1] {
			t.Errorf("badCharacter(%q) = %d, %d; want %d, %d", text, line, col, want[0], want[1])
		}
	}
}

// An explicit !!null tag with a value would discard the value (task 016, item 5).
func TestNullTagWithValue(t *testing.T) {
	for _, tt := range []struct{ yaml, where, key string }{
		{"sync:\n  group_secret: !!null 0123456789abcdef0123456789abcdef\n", "config.yaml:2:17", "sync.group_secret"},
		{"dns:\n  listen: !!null \":53\"\n", "config.yaml:2:11", "dns.listen"},
		{"dns:\n  listen: !!null ~\n", "config.yaml:2:11", "dns.listen"},
		{"dns: !!null x\n", "config.yaml:1:6", "dns"},
		{"!!null x\n", "config.yaml:1:1", ""},
	} {
		_, err := load(t, tt.yaml, nil)
		wantProblem(t, err, tt.where, tt.key, "the YAML tag !!null, which discards it")
		if strings.Contains(err.Error(), "0123456789") {
			t.Errorf("%q: the error shows the value: %v", tt.yaml, err)
		}
	}
	for _, text := range []string{
		"dns:\n  listen: !!null\n", "dns:\n  listen: !!null ''\n", "dns:\n  listen: null\n", "dns:\n  listen: ~\n",
		"dns: !!null\n", "!!null\n", "--- !!null\n",
	} {
		c, err := load(t, text, nil)
		if err != nil {
			t.Errorf("%q: %v", text, err)
		} else if strings.HasPrefix(text, "dns:\n") && c.DNS.Listen != "" {
			t.Errorf("%q: listen = %q", text, c.DNS.Listen)
		}
	}
}

// The URL keys refuse a query and a fragment, which may hold a token and would be
// shown with the configuration (task 016, item 3; D-0053).
func TestURLQueryIsRefused(t *testing.T) {
	const token = "TOKSECRET"
	for _, key := range []string{"backup.s3.endpoint", "https.acme.directory"} {
		f := fieldFor(t, key)
		for _, u := range []string{
			"https://s3.example.net/?X-Amz-Signature=" + token + "&token=" + token,
			"https://acme.example.net/directory?" + token,
			"https://acme.example.net/directory#" + token,
			"https://acme.example.net/?",
			"https://acme.example.net#",
			"http://acme.example.net:8080/dir/?a=b@" + token,
		} {
			e := env{f.env: u}
			if key == "backup.s3.endpoint" {
				e = maps.Clone(s3Base)
				e[f.env] = u
			}
			_, err := load(t, "", e)
			wantProblem(t, err, f.env, key, "must not contain a query or a fragment")
			if strings.Contains(err.Error(), token) {
				t.Errorf("%s=%q: the error shows the query: %v", key, u, err)
			}
		}
	}
	c := mustLoad(t, "", env{"UDNS_HTTPS_ACME_DIRECTORY": "https://acme.example.net/directory"})
	if got := shown(t, c, "https.acme.directory"); got != "https://acme.example.net/directory" {
		t.Errorf("directory = %q", got)
	}
}

// A message about an invalid URL or address shows at most the scheme and the host,
// never the path, the query nor the fragment (task 016, item 4; D-0053).
func TestURLErrorsShowOnlySchemeAndHost(t *testing.T) {
	const token = "TOKSECRET"
	for _, key := range urlKeys {
		f := fieldFor(t, key)
		for _, u := range []string{
			"https://s3.example.net:xx/?token=abc@" + token,
			"https://s3.example.net:xx/" + token,
			"https://s3.example.net:xx/p?" + token,
			"https://s3.example.net:xx#" + token,
			"https://s3.example.net/%zz" + token,
			"tls://logs.example.net:65536/" + token,
			"ns1.example.net:53/" + token,
			"ns1.example.net:53?" + token,
			"ns1.example.net:53/a@" + token + ":53",
		} {
			e := env{f.env: u}
			if strings.HasPrefix(key, "backup.s3.") {
				e = maps.Clone(s3Base)
				e[f.env] = u
			}
			_, err := load(t, "", e)
			if err == nil {
				t.Errorf("%s=%q accepted", key, u)
				continue
			}
			if strings.Contains(err.Error(), token) {
				t.Errorf("%s=%q: the error shows more than the host: %v", key, u, err)
			}
		}
	}
}

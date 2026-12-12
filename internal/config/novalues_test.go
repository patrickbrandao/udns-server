package config

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The tests of this file check the rule of D-0053 (task 021): a message of the
// configuration, error or warning, never repeats a value read from the file or from a
// variable, of any key, nor the name of an unknown key of the file. The value is the
// marker leakBody, or holds it; no 6-byte part of the marker may appear in Error(),
// in any text field of a Problem (Where, Key and Message), in a warning, in the source
// of an entry, nor in the shown value of a secret. The value of a key that is not
// secret, in a valid configuration, is shown by Entries on purpose, and is not
// checked.

// markerWindows are the parts of leakBody looked for; see leakWindows.
var markerWindows = leakWindows()

// markerLeaks returns the places of a Load result that repeat part of the marker.
func markerLeaks(c *Config, err error) []string {
	var out []string
	look := func(what, text string) {
		for _, w := range markerWindows {
			if strings.Contains(text, w) {
				out = append(out, what+" "+strconv.Quote(text))
				return
			}
		}
	}
	if err != nil {
		look("Error()", err.Error())
		var cerr *Error
		if !errors.As(err, &cerr) {
			return append(out, "an error that is not an *Error")
		}
		for _, p := range cerr.Problems {
			look("Problem.Where", p.Where)
			look("Problem.Key", p.Key)
			look("Problem.Message", p.Message)
		}
		return out
	}
	for _, w := range c.Warnings() {
		look("a warning", w)
	}
	for _, e := range c.Entries() {
		look("the source of "+e.Key, e.Source)
		if e.Secret {
			look("the value of "+e.Key, e.Value)
		}
	}
	return out
}

// markerCase is one input of the tests of this file: a configuration file and the
// variables.
type markerCase struct {
	name string
	yaml string
	env  env
}

// checkMarkerCases loads every case, with its file at path, and reports every leak.
func checkMarkerCases(t *testing.T, path string, cases []markerCase) {
	t.Helper()
	written := ""
	for i, mc := range cases {
		if i == 0 || mc.yaml != written {
			if err := os.WriteFile(path, []byte(mc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			written = mc.yaml
		}
		e := mc.env
		if e == nil {
			e = env{}
		}
		c, err := Load(e.options(path))
		for _, leak := range markerLeaks(c, err) {
			t.Errorf("%s: %s repeats the value", mc.name, leak)
		}
	}
}

// markerValues are values that hold the marker: alone, too long for every limit,
// with spaces or control characters, after or before a valid start for each type,
// in a list, and in each position of a URL and of an address, with and without "@".
func markerValues() []string {
	const m = leakBody
	return []string{
		m, strings.Repeat(m, 9), "root " + m, m + "\t", "x\x01" + m, "\x00" + m, m + "\x7f", "é" + m,
		"1" + m, m + "1", "30m" + m, "1h" + m + "s", "-" + m, "true" + m, "1GB" + m, "03:" + m,
		"192.0.2.1/" + m, m + "/24", m + "@example.net", "admin@" + m, "a/../" + m, "/" + m,
		"file," + m, m + "," + m, "192.0.2.1:53," + m, "ns1.example.net:2054," + m + ",ns2.example.net:2054",
		m + "://host.example.net/", "https://" + m, "https://" + m + "/", "https://user:" + m,
		"https://user:" + m + "@host.example.net/", "https://" + m + "@host.example.net/",
		"https://" + m + ":x@host.example.net/", "https://host.example.net:" + m, "https://host.example.net/" + m,
		"https://host.example.net/?" + m, "https://host.example.net/#" + m, "https://host.example.net/p?q=" + m + "#f",
		"https://u%3A" + m + "%40host.example.net/", "https://host.example.net:x/" + m + "@y", "ftp://" + m,
		m + ":443", "host.example.net:" + m, "[" + m + "]:53", "[2001:db8::1%" + m + "]:53",
		m + "@host.example.net:53", "user:" + m + "@host.example.net:53", ":" + m, m + ":",
		"tls://" + m, "tls://" + m + ":6514", "udp://user:" + m + "@host.example.net:514",
		"tcp://host.example.net:" + m, m + "://host.example.net:514", "tls://host.example.net:6514/" + m,
	}
}

// yamlScalar writes s as a YAML double-quoted scalar. The escapes of strconv.Quote
// are all escapes of YAML double-quoted scalars too.
func yamlScalar(s string) string {
	return strconv.QuoteToASCII(s)
}

// yamlSection writes the mappings that hold the keys of section, and returns the
// indentation of its keys.
func yamlSection(section string) (head, indent string) {
	if section == "" {
		return "", ""
	}
	for i, part := range strings.Split(section, ".") {
		head += strings.Repeat("  ", i) + part + ":\n"
		indent = strings.Repeat("  ", i+1)
	}
	return head, indent
}

// splitKey returns the section and the name of a dotted key.
func splitKey(key string) (section, name string) {
	if i := strings.LastIndexByte(key, '.'); i >= 0 {
		return key[:i], key[i+1:]
	}
	return "", key
}

// TestMessagesNeverRepeatValues gives each value of markerValues to every key of the
// schema, and to the _file form of every secret, in the file and in a variable. The
// keys come from the schema itself, so a key added later is tested too.
func TestMessagesNeverRepeatValues(t *testing.T) {
	values := markerValues()
	for i := range fields {
		f := &fields[i]
		t.Run(f.key, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "config.yaml")
			var cases []markerCase
			forms := []struct{ key, env string }{{f.key, f.env}}
			if f.secret {
				forms = append(forms, struct{ key, env string }{f.key + fileSuffix, f.env + envFileSuffix})
			}
			for _, form := range forms {
				for _, v := range values {
					q := strconv.Quote(v)
					cases = append(cases,
						markerCase{name: form.key + " = " + q + " in the file", yaml: yamlFor(form.key, yamlScalar(v))},
						markerCase{name: form.env + " = " + q, env: env{form.env: v}})
					if f.list && form.key == f.key {
						section, name := splitKey(f.key)
						head, ind := yamlSection(section)
						cases = append(cases, markerCase{
							name: f.key + " list with " + q,
							yaml: head + ind + name + ":\n" + ind + "  - \"192.0.2.1:53\"\n" + ind + "  - " + yamlScalar(v) + "\n",
						})
					}
				}
			}
			checkMarkerCases(t, path, cases)
		})
	}
}

// markerKeyNames are names of unknown keys that hold the marker, as a secret typed
// in place of a key, or glued to one.
func markerKeyNames() []string {
	const m = leakBody
	return []string{
		m, "password=" + m, "\"password: " + m + "\"", "'" + m + "'", m + ".x", "x." + m, "password_" + m,
		"\"" + m + "\\n\"", "\"" + m + "\\tx\"", "password " + m,
	}
}

// TestMessagesNeverRepeatUnknownKeys writes each name of markerKeyNames as a key at
// the top level and in each section, with a value, without one, with a list or a
// mapping as value, twice, with a tag and as an explicit key.
func TestMessagesNeverRepeatUnknownKeys(t *testing.T) {
	sections := append([]string{""}, slices.Sorted(maps.Keys(sectionIndex))...)
	var cases []markerCase
	for _, section := range sections {
		head, ind := yamlSection(section)
		for _, name := range markerKeyNames() {
			for _, body := range []string{
				ind + name + ": x\n",
				ind + name + ":\n",
				ind + name + ": [a, b]\n",
				ind + name + ":\n" + ind + "  a: 1\n",
				ind + name + ": 1\n" + ind + name + ": 2\n",
				ind + "!!str " + name + ": x\n",
				ind + "? " + name + "\n" + ind + ": x\n",
				ind + name + "_file: /run/secrets/x\n",
			} {
				cases = append(cases, markerCase{name: strconv.Quote(head + body), yaml: head + body})
			}
		}
	}
	cases = append(cases,
		markerCase{name: "a file with only the marker as a key", yaml: leakBody + ":\n"},
		markerCase{name: "a file with only the marker", yaml: leakBody + "\n"},
		markerCase{name: "an unknown variable", env: env{"UDNS_BOGUS": leakBody}},
	)
	checkMarkerCases(t, filepath.Join(t.TempDir(), "config.yaml"), cases)
}

// TestMessagesNeverRepeatSwallowedLines gives every key of the schema a value that,
// by a quote left open, a value on several lines or a block scalar, swallows the
// lines below it, where the marker sits as the value of another key.
func TestMessagesNeverRepeatSwallowedLines(t *testing.T) {
	const m = leakBody
	var cases []markerCase
	for i := range fields {
		section, name := splitKey(fields[i].key)
		head, ind := yamlSection(section)
		deeper := ind + "  "
		for _, body := range []string{
			name + ": \"x\n" + ind + "password: " + m + "\"\n",
			name + ": 'x\n" + ind + "password: " + m + "'\n",
			name + ": \"x\n" + ind + "password: " + m + "\n",
			name + ": \"root\n" + ind + "password: " + m + "\"\n" + ind + "zz: 1\n",
			name + ":\n" + deeper + "root\n" + deeper + m + "\n",
			name + ": info\n" + deeper + m + "\n",
			name + ": x\n" + deeper + "password: " + m + "\n",
			name + ": |\n" + deeper + "root\n" + deeper + "password: " + m + "\n",
			name + ": |-\n" + deeper + "root\n" + deeper + "password: " + m + "\n",
			name + ": |+\n" + deeper + m + "\n\n",
			name + ": >\n" + deeper + "root\n" + deeper + "password: " + m + "\n",
			name + ": >-\n" + deeper + m + "\n",
			name + ": \"ns1\nadmin:\n  password: " + m + "\nlog:\n  level: info\"\n",
			name + ": [x,\n" + deeper + m + "]\n",
			name + ": {x: \n" + deeper + m + "}\n",
		} {
			text := head + ind + body
			cases = append(cases, markerCase{name: strconv.Quote(text), yaml: text})
		}
	}
	checkMarkerCases(t, filepath.Join(t.TempDir(), "config.yaml"), cases)
}

// validSecrets are valid values of each secret, to load a secret file that the value
// checks accept.
var validSecrets = map[string]string{
	"sync.group_secret":          testSecret,
	"sync.group_secret_previous": testSecretPrev,
	"admin.password":             testPassword,
	"backup.key":                 testBackupKey,
	"backup.s3.access_key":       "test-access-key",
	"backup.s3.secret_key":       "test-secret-key",
}

// validWith returns the variables that make a configuration with the secret valid,
// without the variable of the secret itself.
func validWith(key string) env {
	e := env{}
	switch key {
	case "sync.group_secret_previous":
		e["UDNS_SYNC_GROUP_SECRET"] = testSecret
	case "admin.password":
		e["UDNS_ADMIN_USERNAME"] = "root"
		e["UDNS_SYNC_NEW_GROUP"] = "true"
	case "backup.s3.access_key", "backup.s3.secret_key":
		e = maps.Clone(s3Base)
		delete(e, fieldByKey(key).env)
	}
	return e
}

func fieldByKey(key string) *field {
	return keyIndex[key]
}

// TestMessagesNeverRepeatSecretFilePaths names, in the _file form of every secret,
// in the file and in a variable, a path that holds the marker: missing, a folder, a
// loop of links, a file without permission, empty, with several lines, with a NUL,
// too large, and a valid file that other users can read, which gives a warning.
func TestMessagesNeverRepeatSecretFilePaths(t *testing.T) {
	dir := t.TempDir()
	mdir := filepath.Join(dir, leakBody)
	if err := os.Mkdir(mdir, 0o700); err != nil {
		t.Fatal(err)
	}
	loop := filepath.Join(mdir, "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	locked := writeFile(t, mdir, "locked", testSecret+"\n", 0o000)
	paths := []string{
		filepath.Join(mdir, "missing"), leakBody, leakBody + "/missing", mdir, loop,
		writeFile(t, mdir, "empty", "", 0o600),
		writeFile(t, mdir, "lines", "a\nb\n", 0o600),
		writeFile(t, mdir, "nul", "a\x00b\n", 0o600),
		writeFile(t, mdir, "large", strings.Repeat("a", maxSecretSize+1), 0o600),
		filepath.Join(mdir, "empty", "below"),
	}
	if f, err := os.Open(locked); err == nil { // the superuser reads it anyway
		_ = f.Close()
	} else {
		paths = append(paths, locked)
	}
	var cases []markerCase
	for i := range fields {
		f := &fields[i]
		if !f.secret {
			continue
		}
		readable := writeFile(t, mdir, "readable-"+f.env, validSecrets[f.key]+"\n", 0o644)
		for _, p := range append(paths, readable) {
			cases = append(cases,
				markerCase{name: f.key + "_file: " + p, yaml: yamlFor(f.key+fileSuffix, yamlScalar(p)), env: validWith(f.key)})
			e := validWith(f.key)
			e[f.env+envFileSuffix] = p
			cases = append(cases, markerCase{name: f.env + envFileSuffix + "=" + p, env: e})
		}
	}
	// The configuration file sits in dir, so that the relative paths resolve in it.
	checkMarkerCases(t, filepath.Join(dir, "config.yaml"), cases)

	// The valid file gives a warning about its mode, which names the key or the
	// variable instead of the path.
	readable := filepath.Join(mdir, "readable-UDNS_ADMIN_PASSWORD")
	e := validWith("admin.password")
	e["UDNS_ADMIN_PASSWORD_FILE"] = readable
	c := mustLoad(t, "", e)
	if !hasWarning(c, "UDNS_ADMIN_PASSWORD_FILE") || !hasWarning(c, "mode 0644") {
		t.Errorf("warnings = %q", c.Warnings())
	}
}

// The inputs of the review of task 016 (task 021): each one showed the marker in a
// message. Each must now give a message with the known key, the position and the
// reason.
func TestReviewedValueLeaks(t *testing.T) {
	const m = leakBody
	for _, tt := range []struct {
		yaml       string
		env        env
		where, key string
		msg        string
	}{
		// 1. a value that is not secret swallows the line of the secret
		{yaml: "admin:\n  username: \"root\n  password: " + m + "\"\n", where: "config.yaml:2:3", key: "admin.username",
			msg: "invalid user name: it contains spaces or control characters"},
		{yaml: "admin:\n  username:\n    root\n    " + m + "\n", where: "config.yaml:2:3", key: "admin.username",
			msg: "the value spans more than one line"},
		{yaml: "log:\n  level: info\n    " + m + "\n", where: "config.yaml:2:3", key: "log.level",
			msg: "unknown log level; use debug, info, warn or error"},
		{yaml: "admin:\n  username: |\n    root\n    password: " + m + "\n", where: "config.yaml:2:3", key: "admin.username",
			msg: "invalid user name"},
		{yaml: "server:\n  name: \"ns1\nadmin:\n  password: " + m + "\nlog:\n  level: info\"\n", where: "config.yaml:2:3",
			key: "server.name", msg: "invalid server name; use a host name"},
		// 2. the name of an unknown key
		{yaml: "admin:\n  username: root\n  password:\n  " + m + ":\n", where: "config.yaml:4:3", key: "admin",
			msg: "unknown key in this section"},
		{yaml: "admin:\n  password=" + m + ": x\n", where: "config.yaml:2:3", key: "admin", msg: "unknown key in this section"},
		{yaml: "admin:\n  \"password: " + m + "\": x\n", where: "config.yaml:2:3", key: "admin", msg: "unknown key in this section"},
		{yaml: m + ":\n", where: "config.yaml:1:1", msg: "unknown key at the top level"},
		// 3. URLs and addresses
		{env: env{"UDNS_HTTPS_ACME_DIRECTORY": "https://user:" + m}, where: "UDNS_HTTPS_ACME_DIRECTORY",
			key: "https.acme.directory", msg: "invalid URL"},
		{env: env{"UDNS_HTTPS_ACME_DIRECTORY": m + ":443"}, where: "UDNS_HTTPS_ACME_DIRECTORY", key: "https.acme.directory",
			msg: "invalid URL"},
		{env: env{"UDNS_HTTPS_ACME_DIRECTORY": "https://u%3A" + m + "%40host/"}, where: "UDNS_HTTPS_ACME_DIRECTORY",
			key: "https.acme.directory", msg: "invalid URL"},
		{env: env{"UDNS_DNS_LISTEN": m + ":53"}, where: "UDNS_DNS_LISTEN", key: "dns.listen", msg: "invalid address"},
		{env: env{"UDNS_SYNC_PEERS": "ns1.example.net:2054," + m + ":2054", "UDNS_SYNC_GROUP_SECRET": testSecret},
			where: "UDNS_SYNC_PEERS", key: "sync.peers", msg: "item 2: invalid address"},
		// 4. a secret typed in place of the path of a _file form
		{yaml: "admin:\n  username: root\n  password_file: " + m + "\n", where: "config.yaml:3:3", key: "admin.password",
			msg: "the secret file named by admin.password_file does not exist"},
		{env: env{"UDNS_ADMIN_PASSWORD_FILE": m, "UDNS_ADMIN_USERNAME": "root"}, where: "UDNS_ADMIN_PASSWORD_FILE",
			key: "admin.password", msg: "the secret file named by UDNS_ADMIN_PASSWORD_FILE does not exist"},
	} {
		c, err := load(t, tt.yaml, tt.env)
		for _, leak := range markerLeaks(c, err) {
			t.Errorf("%q %v: %s repeats the value", tt.yaml, tt.env, leak)
		}
		if err == nil {
			t.Errorf("%q %v: accepted", tt.yaml, tt.env)
			continue
		}
		found := false
		for _, p := range problems(t, err) {
			if strings.HasSuffix(p.Where, tt.where) && p.Key == tt.key && strings.Contains(p.Message, tt.msg) {
				found = true
			}
		}
		if !found {
			t.Errorf("%q %v: no problem at %q for %q with %q in:\n%v", tt.yaml, tt.env, tt.where, tt.key, tt.msg, err)
		}
	}
}

func TestMessageHelpers(t *testing.T) {
	ie := &itemError{index: 2, err: errInvalidNetwork}
	if !errors.Is(ie, errInvalidNetwork) || !strings.HasPrefix(ie.Error(), "item 3: invalid network") {
		t.Errorf("itemError = %q", ie.Error())
	}
	for err, want := range map[error]string{
		os.ErrNotExist:             "does not exist",
		os.ErrPermission:           "cannot be read: permission denied",
		errors.New("/" + leakBody): "cannot be read",
	} {
		if got := fileError(err); got != want {
			t.Errorf("fileError(%v) = %q, want %q", err, got, want)
		}
	}
	l := &loader{cfg: &Config{sources: map[string]string{"metrics.listen": "default"}}}
	if got := l.sourceOf("metrics.listen"); got != "the default" {
		t.Errorf("sourceOf = %q", got)
	}
}

// A value that swallows the lines below it gets a hint; one on a single line, with
// comments and blank lines after it, does not.
func TestMultilineHint(t *testing.T) {
	const hint = "the value spans more than one line"
	_, err := load(t, "log:\n  level: \"info\n    x\"\n", nil)
	wantProblem(t, err, "config.yaml:2:3", "log.level", hint)
	_, err = load(t, "log:\n  level: loud\n  # comment\n\nhttp:\n  listen: \":80\"\n", nil)
	wantProblem(t, err, "config.yaml:2:3", "log.level", "unknown log level")
	if strings.Contains(err.Error(), hint) {
		t.Errorf("hint on a single line: %v", err)
	}
	_, err = load(t, "dns:\n  rate_limit_exempt:\n    - 192.0.2.0/24\n    - x\n", nil)
	wantProblem(t, err, "config.yaml:4:7", "dns.rate_limit_exempt", "item 2: invalid network")
	if strings.Contains(err.Error(), hint) {
		t.Errorf("hint on a sequence: %v", err)
	}
}

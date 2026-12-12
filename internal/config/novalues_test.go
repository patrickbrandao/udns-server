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
// checked, except by TestValidSwallowsAlwaysFail: since task 027 no value can swallow
// the lines below it and leave the configuration valid. No text of the result may
// hold a control character or a line break either (unsafeLeaks).

// markerWindows are the parts of leakBody looked for; see leakWindows.
var markerWindows = leakWindows()

// markerLeaks returns the places of a Load result that repeat part of the marker,
// and the texts that hold a control character or a line break (unsafeLeaks).
func markerLeaks(c *Config, err error) []string {
	out := unsafeLeaks(c, err)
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
		// 1. a value that is not secret swallows the line of the secret; since task 027 the
		// value is refused for spanning more than one line, at the position where it starts
		{yaml: "admin:\n  username: \"root\n  password: " + m + "\"\n", where: "config.yaml:2:13", key: "admin.username",
			msg: "the value spans more than one line"},
		{yaml: "admin:\n  username:\n    root\n    " + m + "\n", where: "config.yaml:3:5", key: "admin.username",
			msg: "the value spans more than one line"},
		{yaml: "log:\n  level: info\n    " + m + "\n", where: "config.yaml:2:10", key: "log.level",
			msg: "the value spans more than one line"},
		{yaml: "admin:\n  username: |\n    root\n    password: " + m + "\n", where: "config.yaml:2:13", key: "admin.username",
			msg: "the value spans more than one line"},
		{yaml: "server:\n  name: \"ns1\nadmin:\n  password: " + m + "\nlog:\n  level: info\"\n", where: "config.yaml:2:9",
			key: "server.name", msg: "the value spans more than one line"},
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

// TestValidSwallowsAlwaysFail gives every key of the schema, and the _file form of
// every secret, a value that swallows the lines below it while the file stays valid
// YAML: a quote closed lines below, a plain value that goes on below, blocks, a tag,
// an escaped line break and the line breaks that YAML reads besides LF. The marker sits
// in the swallowed lines. Before task 027 a path or a prefix took it as its value, and
// the keys below vanished. Now the result is always an error, without the marker, and
// no key vanishes without one (task 027). So with a value, valid or holding the
// marker, written on the line below its key, or an item below its "-": before task
// 030, data_dir took "password:" and the marker as its value.
func TestValidSwallowsAlwaysFail(t *testing.T) {
	const m = leakBody
	start := map[string]string{}
	for _, kc := range keyCases {
		start[kc.key] = kc.envVal
	}
	var cases []markerCase
	for i := range fields {
		f := &fields[i]
		names := []string{f.key}
		if f.secret {
			names = append(names, f.key+fileSuffix)
		}
		for _, key := range names {
			section, name := splitKey(key)
			head, ind := yamlSection(section)
			deeper := ind + "  "
			v := start[f.key]
			if key != f.key {
				v = "/run/secrets/x"
			}
			swallowed := "admin:\n  username: root\n  password: " + m
			bodies := []string{
				"\"" + v + "\n" + swallowed + "\"\n",
				"'" + v + "\n" + swallowed + "'\n",
				"\"" + v + "\n# password: " + m + "\"\n",
				"\"" + v + "\n\n" + deeper + m + "\"\n",
				v + "\n" + deeper + m + "\n",
				"|\n" + deeper + v + "\n" + deeper + m + "\n",
				"|-\n" + deeper + v + m + "\n",
				">\n" + deeper + v + "\n" + deeper + m + "\n",
				"!!str \"" + v + "\n" + swallowed + "\"\n",
				"!!str\n" + deeper + v + m + "\n",
				"\"" + v + "\\\n" + deeper + m + "\"\n",
				"\"" + v + "\u2028" + m + "\"\n",
				"'" + v + "\r" + m + "'\n",
				"\"" + v + "\u0085" + m + "\"\n",
			}
			if f.list && key == f.key {
				bodies = append(bodies,
					"\n"+deeper+"- \""+v+"\n"+deeper+"  "+m+"\"\n",
					"[\""+v+"\n"+deeper+m+"\"]\n")
			}
			for _, body := range bodies {
				text := head + ind + name + ": " + body
				cases = append(cases, markerCase{name: strconv.Quote(text), yaml: text})
			}
			// The value, or the item of a list, written on the line below its key or its
			// "-", with and without a blank or a comment after them (task 030).
			for _, after := range []string{":", ": ", ":\t", ": # c", ":  #"} {
				for _, val := range []string{v, m, "password:" + m, "\"" + m + "\"", "'" + m + "'", "!!str " + m} {
					text := head + ind + name + after + "\n" + deeper + val + "\n"
					cases = append(cases, markerCase{name: strconv.Quote(text), yaml: text})
					if f.list && key == f.key {
						dash := strings.Replace(after, ":", "-", 1)
						text = head + ind + name + ":\n" + deeper + dash + "\n" + deeper + "  " + val + "\n"
						cases = append(cases, markerCase{name: strconv.Quote(text), yaml: text})
					}
				}
			}
		}
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	for _, mc := range cases {
		if err := os.WriteFile(path, []byte(mc.yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(env{}.options(path))
		for _, leak := range markerLeaks(c, err) {
			t.Errorf("%s: %s repeats the value", mc.name, leak)
		}
		if err != nil {
			continue
		}
		for _, e := range c.Entries() {
			for _, w := range markerWindows {
				if strings.Contains(e.Value, w) {
					t.Errorf("%s: %s shows %q", mc.name, e.Key, e.Value)
					break
				}
			}
		}
		t.Errorf("%s: accepted", mc.name)
	}
}

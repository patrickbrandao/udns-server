package config

import (
	"bufio"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The tests of this file check the rule of D-0053 on values of more than one line
// (task 027): in the file, a scalar value that takes more than one line is refused, in
// every key; the value of a key that is not secret holds no control character; and
// the name of an unknown UDNS_* variable is shown only when it has only uppercase
// letters, digits and "_". They use only Load, so that they also run against the code
// before the task.

// problemAt fails unless err has a problem whose Where ends with where, whose Key is
// key and whose Message contains msg.
func problemAt(t *testing.T, err error, where, key, msg string) {
	t.Helper()
	if err == nil {
		t.Fatalf("Load succeeded, want a problem at %q for %q with %q", where, key, msg)
	}
	for _, p := range problems(t, err) {
		if (p.Where == where || strings.HasSuffix(p.Where, "/"+where)) && p.Key == key && strings.Contains(p.Message, msg) {
			return
		}
	}
	t.Fatalf("no problem at %q for %q with %q in:\n%v", where, key, msg, err)
}

// unsafeLeaks returns the texts of a Load result that hold a control character, a line
// break, an invisible character or invalid UTF-8: the fields of every problem, the
// warnings, and the value and the source of every entry. Error() joins the problems with line breaks on purpose,
// and is not checked.
func unsafeLeaks(c *Config, err error) []string {
	var out []string
	look := func(what, text string) {
		for _, r := range text {
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == 0x2028 || r == 0x2029 || r == 0xfffd ||
				slices.Contains(invisibleRunes, r) {
				out = append(out, what+" "+strconv.Quote(text))
				return
			}
		}
	}
	var cerr *Error
	if errors.As(err, &cerr) {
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
		look("the value of "+e.Key, e.Value)
		look("the source of "+e.Key, e.Source)
	}
	return out
}

// TestReviewedMultilineValues holds the inputs of the review of task 021: each one was
// a valid configuration, or showed a forged line, before task 027.
func TestReviewedMultilineValues(t *testing.T) {
	const m = leakBody
	swallowed := "admin:\n  username: root\n  password: " + m + "\""
	for _, tt := range []struct {
		yaml, where, key string
		env              env
	}{
		// 1. a quote left open in a path swallows the administrator, password included
		{yaml: "data_dir: \"/srv/udns/d\n" + swallowed + "\n", where: "config.yaml:1:11", key: "data_dir"},
		{yaml: "log:\n  file:\n    dir: \"/var/log/d\n" + swallowed + "\n", where: "config.yaml:3:10", key: "log.file.dir"},
		{yaml: "https:\n  key_file: /etc/tls/key.pem\n  cert_file: \"/etc/tls/c\n" + swallowed + "\n",
			where: "config.yaml:3:14", key: "https.cert_file"},
		{yaml: "https:\n  cert_file: /etc/tls/cert.pem\n  key_file: \"/etc/tls/k\n" + swallowed + "\n",
			where: "config.yaml:3:13", key: "https.key_file"},
		{yaml: "backup:\n  s3:\n    prefix: \"backups/p\n" + swallowed + "\n", where: "config.yaml:3:13", key: "backup.s3.prefix",
			env: s3Base},
		{yaml: "data_dir: '/srv/udns/d\nadmin:\n  username: root\n  password: " + m + "'\n", where: "config.yaml:1:11",
			key: "data_dir"},
		// 2. a block scalar forges a line in the output of "config check"
		{yaml: "https:\n  cert_file: |\n    /etc/a\n    admin.password  FORGED  file x:1:1\n  key_file: /k\n",
			where: "config.yaml:2:14", key: "https.cert_file"},
	} {
		c, err := load(t, tt.yaml, maps.Clone(tt.env))
		for _, leak := range append(markerLeaks(c, err), unsafeLeaks(c, err)...) {
			t.Errorf("%q: %s", tt.yaml, leak)
		}
		if err == nil {
			for _, e := range c.Entries() {
				if strings.Contains(e.Value, "FORGED") || strings.Contains(e.Value, "leakmarker") {
					t.Errorf("%q: accepted, and %s shows %q", tt.yaml, e.Key, e.Value)
				}
			}
			t.Errorf("%q: accepted", tt.yaml)
			continue
		}
		problemAt(t, err, tt.where, tt.key, "the value spans more than one line of the file")
		if strings.Contains(err.Error(), "FORGED") {
			t.Errorf("%q: the error shows the value: %v", tt.yaml, err)
		}
	}

	// 3. the name of an unknown variable forges a line and drives the terminal
	forged := "UDNS_X\n  /etc/udns/server/config.yaml:1:1: admin.password: forged line\x1b[31m"
	c, err := load(t, "", env{forged: "1"})
	for _, leak := range unsafeLeaks(c, err) {
		t.Errorf("forged variable name: %s", leak)
	}
	if err == nil {
		t.Fatal("forged variable name: accepted")
	}
	if strings.Contains(err.Error(), "forged") || strings.Contains(err.Error(), "\x1b") {
		t.Errorf("the error shows the name of the variable: %q", err.Error())
	}
	problemAt(t, err, "", "", "a variable whose name starts with UDNS_ has characters other than uppercase letters")
}

// The usability findings of the review of task 021.
func TestSyntaxAndOrderMessages(t *testing.T) {
	// A tab in the indentation is named.
	_, err := load(t, "dns:\n\tlisten: \":53\"\n", nil)
	problemAt(t, err, "config.yaml:2:1", "", "a tab is used for indentation")

	// A quote left open until the end of the file is reported where it opens.
	_, err = load(t, "dns:\n  listen: \":53\nlog:\n  level: info\n", nil)
	problemAt(t, err, "config.yaml:2:11", "", "the quote that opens here is never closed")

	// The message does not repeat the name of the section, which is the key.
	_, err = load(t, "dns: 53\n", nil)
	if p := problems(t, err); len(p) != 1 || p[0].Key != "dns" || p[0].Message != "must be a mapping of keys" {
		t.Errorf("section as a value: %v", err)
	}

	// Problems come in the order of the file, then the others.
	_, err = load(t, "log:\n  level: loud\nserver:\n  name: bad_name!\ndns:\n  rate_limit: x\n",
		env{"UDNS_HTTP_LISTEN": "nohost", "UDNS_BOGUS": "1"})
	var got []string
	for _, p := range problems(t, err) {
		got = append(got, p.Key+"@"+p.Where[strings.LastIndexByte(p.Where, '/')+1:])
	}
	want := []string{"log.level@config.yaml:2:3", "server.name@config.yaml:4:3", "dns.rate_limit@config.yaml:6:3",
		"@UDNS_BOGUS", "http.listen@UDNS_HTTP_LISTEN"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("order = %q, want %q", got, want)
	}

	// Past the limit, the problems kept are the first ones in the file, even when a
	// problem of an earlier line is found last.
	var b strings.Builder
	b.WriteString("log:\n  level: loud\n")
	for i := range maxProblems + 5 {
		b.WriteString("unknown" + strconv.Itoa(i) + ": 1\n")
	}
	_, err = load(t, b.String(), nil)
	cerr := problemsError(t, err)
	if len(cerr.Problems) != maxProblems || cerr.Omitted != 6 || cerr.Problems[0].Key != "log.level" ||
		!strings.HasSuffix(cerr.Problems[maxProblems-1].Where, "config.yaml:"+strconv.Itoa(maxProblems+1)+":1") {
		t.Errorf("problems kept: %d, omitted %d, first %v, last %v", len(cerr.Problems), cerr.Omitted,
			cerr.Problems[0], cerr.Problems[len(cerr.Problems)-1])
	}
}

// A value of the file that spans more than one line is refused in every form: quotes,
// plain lines, blocks, a tag on the line above, and every line break that YAML reads.
// The problem gives where the value starts.
func TestMultilineValuesRefused(t *testing.T) {
	for _, tt := range []struct{ yaml, where string }{
		{"log:\n  level: \"info\n    x\"\n", "config.yaml:2:10"},
		{"log:\n  level: \"in\\\n    fo\"\n", "config.yaml:2:10"},
		{"log:\n  level: 'info\n\n    '\n", "config.yaml:2:10"},
		{"log:\n  level: info\n    debug\n", "config.yaml:2:10"},
		{"log:\n  level:\n    info\n    debug\n", "config.yaml:3:5"},
		{"log:\n  level: |\n    info\n", "config.yaml:2:10"},
		{"log:\n  level: >-\n    info\n", "config.yaml:2:10"},
		{"log:\n  level: |\n", "config.yaml:2:10"},
		{"log:\n  level: !!str\n    info\n", "config.yaml:2:10"},
		{"log:\n  level: !!str # comment\n    \"info\"\n", "config.yaml:2:10"},
		{"log:\n  level: \"in\rfo\"\n", "config.yaml:2:10"},
		{"log:\n  level: \"in\r\n    fo\"\n", "config.yaml:2:10"},
		{"log:\n  level: \"in\u0085fo\"\n", "config.yaml:2:10"},
		{"log:\n  level: \"in\u2028fo\"\n", "config.yaml:2:10"},
		{"log:\n  level: 'in\u2029fo'\n", "config.yaml:2:10"},
		{"\ufefflog:\n  level: \"é\n    x\"\n", "config.yaml:2:10"},
		{"dns:\n  rate_limit_exempt:\n    - 192.0.2.0/24\n    - \"10.0.0.1\n      /8\"\n", "config.yaml:4:7"},
		{"dns:\n  rate_limit_exempt: [192.0.2.0/24, 10.0.0.1\n    /8]\n", "config.yaml:2:37"},
		{"admin:\n  password_file: \"/run/secrets/a\n    b\"\n", "config.yaml:2:18"},
		{"admin:\n  password: \"correct horse\n    battery staple\"\n", "config.yaml:2:13"},
	} {
		key := "log.level"
		switch {
		case strings.Contains(tt.yaml, "rate_limit_exempt"):
			key = "dns.rate_limit_exempt"
		case strings.Contains(tt.yaml, "password_file"):
			key = "admin.password_file"
		case strings.Contains(tt.yaml, "password"):
			key = "admin.password"
		}
		_, err := load(t, tt.yaml, nil)
		problemAt(t, err, tt.where, key, "the value spans more than one line of the file")
	}
}

// Values of one line stay valid: with comments and blank lines after them, with CR LF
// line ends, as YAML sequences and flow sequences of several lines, with a tag, and
// in quotes that hold escapes of other characters.
func TestOneLineValuesAccepted(t *testing.T) {
	for _, text := range []string{
		"log:\n  level: debug\n  # comment\n\n    # indented comment\nhttp:\n  listen: \":80\"\n",
		"log:\r\n  level: debug\r\n  file:\r\n    dir: \"/var/log/udns\"\r\n",
		"log:\r  level: 'debug'\r",
		"log:\n  level: !!str debug\n",
		"log:\n  level: \"de\\x62ug\"\n",
		"log:\n  level: 'debug'\n  file:\n    dir: 'it''s'\n",
		"log:\n  level: debug # a comment\n",
		"dns:\n  rate_limit_exempt:\n    - 192.0.2.0/24\n    - \"10.0.0.1\"\n    - '10.0.0.2'\n",
		"dns:\n  rate_limit_exempt: [192.0.2.0/24,\n    10.0.0.1,\n    10.0.0.2]\n",
		"log:\n  level: debug\n  file:\n    dir: /srv/é/logs\n",
		"\ufefflog:\n  level: debug\n",
	} {
		c, err := load(t, text, nil)
		if err != nil {
			t.Errorf("%q: %v", text, err)
			continue
		}
		if !strings.Contains(text, "rate_limit_exempt") && c.Log.Level != LevelDebug {
			t.Errorf("%q: level = %q", text, c.Log.Level)
		}
	}
	c := mustLoad(t, "log:\n  file:\n    dir: 'it''s'\n", nil)
	if c.Log.File.Dir != "/var/lib/udns/server/it's" {
		t.Errorf("dir = %q", c.Log.File.Dir)
	}
	c = mustLoad(t, "sync:\n  group_secret: \""+testSecret+"\"\n  peers:\n    - ns1.example.net:2054\n    - ns2.example.net:2054\n", nil)
	if len(c.Sync.Peers) != 2 {
		t.Errorf("peers = %q", c.Sync.Peers)
	}
}

// The example of deploy/examples gives the same configuration with CR LF line ends.
func TestExampleConfigWithCRLF(t *testing.T) {
	example := filepath.Join("..", "..", "deploy", "examples", "config.yaml")
	lf, err := Load(env{}.options(example))
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(example)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var b strings.Builder
	for sc := bufio.NewScanner(f); sc.Scan(); {
		b.WriteString(sc.Text() + "\r\n")
	}
	crlf := mustLoad(t, b.String(), nil)
	for i, e := range lf.Entries() {
		if g := crlf.Entries()[i]; g.Value != e.Value {
			t.Errorf("%s = %q with CR LF, %q with LF", e.Key, g.Value, e.Value)
		}
	}
	if len(lf.Warnings()) != len(crlf.Warnings()) {
		t.Errorf("warnings: %q with LF, %q with CR LF", lf.Warnings(), crlf.Warnings())
	}
}

// The value of a key that is not secret, from the file or from a variable, holds no
// control character, line break, direction mark nor invalid UTF-8. Secrets keep
// every character, and are never shown.
func TestControlCharactersRefused(t *testing.T) {
	const msg = "the value holds a control character"
	for _, v := range []string{
		"/srv/a\x1b[31m", "/srv/a\tb", "/srv/a\nb", "/srv/a\rb", "/srv/\x00", "/srv/\x7f", "/srv/\u0085",
		"/srv/\u009b31m", "/srv/\u2028", "/srv/\u2029", "/srv/\u202e", "/srv/\u2066", "/srv/\xff",
	} {
		_, err := load(t, "", env{"UDNS_DATA_DIR": v})
		problemAt(t, err, "UDNS_DATA_DIR", "data_dir", msg)
		if !strings.Contains(v, "\xff") {
			_, err = load(t, "data_dir: "+strconv.QuoteToASCII(v)+"\n", nil)
			problemAt(t, err, "config.yaml:1:1", "data_dir", msg)
		}
	}
	_, err := load(t, "", env{"UDNS_LOG_SERVICE": "file,\tstdout"})
	problemAt(t, err, "UDNS_LOG_SERVICE", "log.service", msg)
	_, err = load(t, "dns:\n  rate_limit_exempt:\n    - 192.0.2.0/24\n    - \"10.0.0.1\\t\"\n", nil)
	problemAt(t, err, "config.yaml:4:7", "dns.rate_limit_exempt", msg)

	// Secrets are left as they are.
	password := "correct\thorse\x1bbattery"
	c := mustLoad(t, "", env{"UDNS_ADMIN_USERNAME": "root", "UDNS_ADMIN_PASSWORD": password, "UDNS_SYNC_NEW_GROUP": "true"})
	if c.Admin.Password.Reveal() != password {
		t.Errorf("password from a variable = %q", c.Admin.Password.Reveal())
	}
	c = mustLoad(t, "admin:\n  username: root\n  password: "+strconv.Quote(password)+"\nsync:\n  new_group: true\n", nil)
	if c.Admin.Password.Reveal() != password {
		t.Errorf("password from the file = %q", c.Admin.Password.Reveal())
	}
}

// The name of an unknown variable is shown only when it has only uppercase letters,
// digits and "_"; the others are counted in a single problem.
func TestUnknownVariableNames(t *testing.T) {
	_, err := load(t, "", env{"UDNS_BOGUS_1": "1", "UDNS_lower": "1", "UDNS_A-B": "1", "UDNS_\u00c9": "1"})
	problemAt(t, err, "UDNS_BOGUS_1", "", "unknown variable")
	problemAt(t, err, "", "", "3 variables whose names start with UDNS_ have characters other than uppercase letters")
	if s := err.Error(); strings.Contains(s, "lower") || strings.Contains(s, "A-B") || strings.Contains(s, "\u00c9") {
		t.Errorf("the error shows an invalid name: %v", err)
	}
	if n := len(problems(t, err)); n != 2 {
		t.Errorf("problems = %d, want 2: %v", n, err)
	}
}

// The value of a key starts on the line of the key, and an item of a YAML sequence on
// the line of its "-" (D-0053, task 030). The inputs of the review of task 027 were
// valid configurations: data_dir took the text of the line below, a secret among it.
// Mappings and sequences still start on the line below their key.
func TestValuesBelowTheirKeyRefused(t *testing.T) {
	const m = leakBody
	const below = "the value starts on a line below its key, which no key accepts: write the value on the same line as the key"
	const belowDash = "the list item starts on a line below its \"-\", which no key accepts: write the item on the same line as its \"-\""
	for _, tt := range []struct{ yaml, where, key, msg string }{
		{"data_dir:\n  password:" + m + "\n", "config.yaml:2:3", "data_dir", below},
		{"data_dir:\n  password: " + m + "\n", "config.yaml:1:1", "data_dir", "expected a single value"},
		{"data_dir: # c\n  /srv/x\n", "config.yaml:2:3", "data_dir", below},
		{"data_dir:  \n  /srv/" + m + "\n", "config.yaml:2:3", "data_dir", below},
		{"data_dir:\n\n  \"/srv/" + m + "\"\n", "config.yaml:3:3", "data_dir", below},
		{"data_dir:\n  !!str /srv/x\n", "config.yaml:2:3", "data_dir", below},
		{"log:\n  level:\n    debug\n", "config.yaml:3:5", "log.level", below},
		{"admin:\n  password:\n    " + m + "\n", "config.yaml:3:5", "admin.password", below},
		{"? data_dir\n: /srv/x\n", "config.yaml:2:3", "data_dir", below},
		{"dns: {listen:\n  \":53\"}\n", "config.yaml:2:3", "dns.listen", below},
		{"sync:\n  group_secret: " + testSecret + "\n  peers:\n    - ns1.example.net:2054\n    -\n      ns2.example.net:2054\n",
			"config.yaml:6:7", "sync.peers", belowDash},
		{"sync:\n  group_secret: " + testSecret + "\n  peers:\n    -  # c\n      " + m + "\n",
			"config.yaml:5:7", "sync.peers", belowDash},
	} {
		c, err := load(t, tt.yaml, nil)
		for _, leak := range markerLeaks(c, err) {
			t.Errorf("%q: %s", tt.yaml, leak)
		}
		if err == nil {
			t.Errorf("%q: accepted, data_dir = %q", tt.yaml, c.DataDir)
			continue
		}
		problemAt(t, err, tt.where, tt.key, tt.msg)
		if strings.Contains(err.Error(), "/srv/x") {
			t.Errorf("%q: the error shows the value: %v", tt.yaml, err)
		}
	}

	for _, text := range []string{
		"dns:\n  listen: \":53\"\n",
		"dns:\n\n  # comment\n  listen: \":53\"\n",
		"dns:\n  rate_limit_exempt:\n  - 192.0.2.0/24\n  -   10.0.0.0/8 # comment\n",
		"dns:\n  rate_limit_exempt:\n    [192.0.2.0/24,\n     10.0.0.0/8]\n",
		"dns:\n  rate_limit_exempt: [\n    192.0.2.0/24,\n    10.0.0.0/8,\n  ]\n",
		"dns:\n  rate_limit_exempt:\n    - !!str 192.0.2.0/24\n",
		"dns: {listen: \":53\",\n  rate_limit: 5}\n",
		"dns:\n  rate_limit_exempt:\n",
	} {
		if _, err := load(t, text, nil); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
	for _, text := range []string{"dns:\n  rate_limit_exempt:\n    -\n", "data_dir:\nlog:\n  level: !!str\n"} {
		// Empty values are refused by some keys, but not for where they start.
		if _, err := load(t, text, nil); err != nil && (strings.Contains(err.Error(), "starts on a line below") ||
			strings.Contains(err.Error(), "spans more than one line")) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// The configurations of deploy/ stay valid, with no warning but the one about
// backups, which need a key given by the operator.
func TestDeployConfigsValid(t *testing.T) {
	for path, profile := range map[string]Profile{
		filepath.Join("..", "..", "deploy", "examples", "config.yaml"): ProfileHost,
		filepath.Join("..", "..", "deploy", "dev", "config.yaml"):      ProfileContainer,
	} {
		o := env{}.options(path)
		o.Profile = profile
		c, err := Load(o)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if w := c.Warnings(); len(w) != 1 || !strings.HasPrefix(w[0], "backup.key is not set") {
			t.Errorf("%s: warnings %q", path, c.Warnings())
		}
	}
}

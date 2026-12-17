package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// credentialMarks are parts of the fake credentials below; none may appear in a
// message.
var credentialMarks = []string{"AKIDUSER", "URLPASS", "PWDPART"}

// credentialURLs hold fake credentials, in URLs and addresses that parse and in
// ones that do not.
var credentialURLs = []string{
	"https://AKIDUSER:URLPASSSECRET@s3.example.net",
	"https://AKIDUSER:URLPASSSECRET@s3.example.net:xx",
	"https://AKIDUSER:URLPASSSECRET@s3.example.net/%zz",
	"https://AKIDUSER:URLPASSSECRET@s3.example.net/\x01",
	"ftp://u:URLPASSSECRET@acme.example.net",
	"http://AKIDUSER@acme.example.net/directory",
	"https://AKIDUSER:URLPASS/PWDPART@s3.example.net",
	"https://AKIDUSER:URLPASS?PWDPART#x@s3.example.net",
	"https://AKIDUSER:URLPASS@PWDPART@s3.example.net:xx",
	"https://s3.example.net:xx/?X-Amz-Credential=URLPASSSECRET",
	"tls://AKIDUSER:URLPASSSECRET@logs.example.net:6514",
	"udp://AKIDUSER:URLPASSSECRET@:514",
	"AKIDUSER:URLPASSSECRET@ns1.example.net:53",
	"AKIDUSER:URLPASSSECRET@[2001:db8::1]:53",
	"AKIDUSER:URL://PASSSECRET@ns1.example.net:53",
	"[AKIDUSER:URLPASSSECRET@ns1.example.net]:53",
}

// urlKeys are every key that holds a URL or an address.
var urlKeys = []string{
	"https.acme.directory", "backup.s3.endpoint", "log.syslog.address",
	"dns.listen", "http.listen", "https.listen", "sync.listen", "metrics.listen",
	"sync.advertise", "sync.peers",
}

func assertNoCredentials(t *testing.T, what, text string) {
	t.Helper()
	for _, m := range credentialMarks {
		if strings.Contains(text, m) {
			t.Errorf("%s shows the credential %q:\n%s", what, m, text)
		}
	}
}

func TestErrorsNeverShowURLCredentials(t *testing.T) {
	for _, key := range urlKeys {
		f := fieldFor(t, key)
		for _, u := range credentialURLs {
			name := key + " " + strconv.Quote(u)
			e := env{f.env: u}
			if strings.HasPrefix(key, "backup.s3.") {
				e = maps.Clone(s3Base)
				e[f.env] = u
			}
			if key == "sync.peers" {
				e["UDNS_SYNC_GROUP_SECRET"] = testSecret
			}
			_, err := load(t, "", e)
			if err == nil {
				t.Errorf("%s: accepted as a variable", name)
				continue
			}
			assertNoCredentials(t, name+" as a variable", err.Error())

			delete(e, f.env)
			_, err = load(t, yamlFor(key, strconv.Quote(u)), e)
			if err == nil {
				t.Errorf("%s: accepted in the file", name)
				continue
			}
			assertNoCredentials(t, name+" in the file", err.Error())
		}
	}
}

func TestURLWithCredentialsIsRefused(t *testing.T) {
	acme := urlWithPassword("AKIDUSER", "URLPASSSECRET", "acme.example.net", "/dir")
	_, err := load(t, "", env{"UDNS_HTTPS_ACME_DIRECTORY": acme})
	wantProblem(t, err, "UDNS_HTTPS_ACME_DIRECTORY", "https.acme.directory", "must not contain a user name or password")

	e := maps.Clone(s3Base)
	e["UDNS_BACKUP_S3_ENDPOINT"] = "https://AKIDUSER@s3.example.net"
	_, err = load(t, "", e)
	wantProblem(t, err, "UDNS_BACKUP_S3_ENDPOINT", "backup.s3.endpoint", "use backup.s3.access_key and backup.s3.secret_key")
}

func TestClipCutsLongTexts(t *testing.T) {
	if got := clip("abc", 3); got != "abc" {
		t.Errorf("clip = %q", got)
	}
	if got := clip("abcd", 3); got != "abc... (4 bytes in all)" {
		t.Errorf("clip = %q", got)
	}
	long := "a" + strings.Repeat("é", 200) // 401 bytes; byte 100 is inside a character
	if got := clip(long, 100); got != long[:99]+"... (401 bytes in all)" {
		t.Errorf("clip cut a character: %q", got)
	}
}

// loadWithoutOpening runs Load and fails the test if Load opens a file that is not a
// regular file: the type is checked before the open, so that a named pipe or a device
// never blocks the open or the read. The open of such a file is refused here instead
// of done, so that the test cannot block either; nothing is timed (task 030).
func loadWithoutOpening(t *testing.T, o Options) error {
	t.Helper()
	orig := openFile
	defer func() { openFile = orig }()
	opened := 0
	openFile = func(name string) (*os.File, error) {
		if info, err := os.Stat(name); err == nil && !info.Mode().IsRegular() {
			opened++
			return nil, fs.ErrPermission
		}
		return orig(name)
	}
	_, err := Load(o)
	if opened > 0 {
		t.Errorf("Load opened %d files that are not regular files", opened)
	}
	return err
}

func TestSpecialFilesAreRefused(t *testing.T) {
	dir := t.TempDir()
	err := loadWithoutOpening(t, env{"UDNS_BACKUP_KEY_FILE": dir}.options(writeFile(t, dir, "c.yaml", "", 0o600)))
	wantProblem(t, err, "UDNS_BACKUP_KEY_FILE", "backup.key", "not a regular file: it is a directory")

	err = loadWithoutOpening(t, env{}.options(dir))
	wantProblem(t, err, dir, "", "the configuration file is not a regular file: it is a directory")

	if _, err := os.Stat(os.DevNull); err == nil {
		err = loadWithoutOpening(t, env{}.options(os.DevNull))
		wantProblem(t, err, os.DevNull, "", "not a regular file: it is a device")
		err = loadWithoutOpening(t, env{"UDNS_SYNC_GROUP_SECRET_FILE": os.DevNull}.options(writeFile(t, dir, "d.yaml", "", 0o600)))
		wantProblem(t, err, "UDNS_SYNC_GROUP_SECRET_FILE", "sync.group_secret", "it is a device")
	}

	for mode, want := range map[fs.FileMode]string{
		fs.ModeDir:                        "a directory",
		fs.ModeNamedPipe:                  "a named pipe (FIFO)",
		fs.ModeSocket:                     "a socket",
		fs.ModeDevice:                     "a device",
		fs.ModeDevice | fs.ModeCharDevice: "a device",
		fs.ModeIrregular:                  "a special file",
	} {
		if got := fileKind(mode); got != want {
			t.Errorf("fileKind(%v) = %q, want %q", mode, got, want)
		}
	}
	if got := (&notRegularError{kind: "a socket"}).Error(); got != "not a regular file: it is a socket" {
		t.Errorf("Error = %q", got)
	}
}

func TestFileReplacedWhileOpening(t *testing.T) {
	dir := t.TempDir()
	cfg := writeFile(t, dir, "config.yaml", "", 0o600)
	other := writeFile(t, dir, "other.yaml", "", 0o600)
	orig := openFile
	t.Cleanup(func() { openFile = orig })
	openFile = func(string) (*os.File, error) { return orig(other) }
	_, err := Load(env{}.options(cfg))
	wantProblem(t, err, cfg, "", "a file replaced while it was being opened")

	openFile = func(string) (*os.File, error) { return nil, fs.ErrPermission }
	_, err = Load(env{}.options(cfg))
	wantProblem(t, err, cfg, "", "cannot read the configuration file: permission denied")
}

func TestSecretFileGroupPermissionWarns(t *testing.T) {
	dir := t.TempDir()
	for _, mode := range []os.FileMode{0o640, 0o660, 0o620, 0o604} {
		p := writeFile(t, dir, "secret", testSecret, mode)
		c := mustLoad(t, "", env{"UDNS_SYNC_GROUP_SECRET_FILE": p})
		if !hasWarning(c, "can be accessed by other users") {
			t.Errorf("mode %04o: warnings = %v", mode, c.Warnings())
		}
	}
	p := writeFile(t, dir, "secret", testSecret, 0o400)
	if c := mustLoad(t, "", env{"UDNS_SYNC_GROUP_SECRET_FILE": p}); hasWarning(c, "can be accessed") {
		t.Errorf("mode 0400: warnings = %v", c.Warnings())
	}
}

func TestDottedKeysAreUnknown(t *testing.T) {
	_, err := load(t, "dns.listen: \":1053\"\n", nil)
	wantProblem(t, err, "config.yaml:1:1", "dns.listen", "unknown key")

	_, err = load(t, "dns:\n  listen: \":53\"\ndns.listen: \":1053\"\n", nil)
	wantProblem(t, err, "config.yaml:3:1", "dns.listen", "unknown key")
	if strings.Contains(err.Error(), "defined twice") {
		t.Errorf("false message about a secret defined twice: %v", err)
	}

	_, err = load(t, "dns:\n  rate.limit: 5\n", nil)
	wantProblem(t, err, "config.yaml:2:3", "dns", "unknown key in this section; write sections as nested mappings")

	_, err = load(t, "sync.group_secret: "+testSecret+"\nsync:\n  group_secret: "+testSecretPrev+"\n", nil)
	wantProblem(t, err, "config.yaml:1:1", "sync.group_secret", "unknown key")
	if strings.Contains(err.Error(), "defined twice") || strings.Contains(err.Error(), testSecret) {
		t.Errorf("unexpected message: %v", err)
	}
}

// A file with many problems gives at most maxProblems of them, and the error stays
// short. Each problem of the file gives the path of the file, as "config check" shows
// it, so the size is measured without the paths: the file is in a folder with a long
// name, and the test does not depend on the temporary folder of the machine (task
// 030).
func TestProblemsAreLimited(t *testing.T) {
	var b strings.Builder
	for i := 0; b.Len() < maxConfigSize-100; i++ {
		fmt.Fprintf(&b, "unknown_key_%07d: 1\n", i)
	}
	text := b.String()
	n := strings.Count(text, "\n")
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 200))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := writeFile(t, dir, "config.yaml", text, 0o600)
	_, err := Load(env{}.options(path))
	cerr := problemsError(t, err)
	if len(cerr.Problems) != maxProblems || cerr.Omitted != n-maxProblems {
		t.Errorf("problems = %d, omitted = %d; want %d and %d", len(cerr.Problems), cerr.Omitted, maxProblems, n-maxProblems)
	}
	for _, p := range cerr.Problems {
		if !strings.HasPrefix(p.Where, path+":") {
			t.Fatalf("problem without the path of the file: %v", p)
		}
	}
	msg := err.Error()
	if strings.Count(msg, path+":") != maxProblems {
		t.Errorf("the error gives the path %d times, want %d", strings.Count(msg, path+":"), maxProblems)
	}
	short := strings.ReplaceAll(msg, path, "")
	if len(short) > 10000 || !strings.HasSuffix(msg, fmt.Sprintf("... and %d more problems, not shown", n-maxProblems)) {
		t.Errorf("error has %d bytes without the paths and ends with %q", len(short), msg[max(0, len(msg)-80):])
	}
}

func TestEchoedValuesAreCut(t *testing.T) {
	long := strings.Repeat("x", 900<<10)
	for _, e := range []env{
		{"UDNS_SERVER_NAME": long},
		{"UDNS_LOG_LEVEL": long},
		{"UDNS_BACKUP_S3_ENDPOINT": "https://" + long},
		{"UDNS_DNS_LISTEN": long + ":53"},
		{"UDNS_" + strings.ToUpper(long): "1"},
		{"UDNS_SYNC_GROUP_SECRET_FILE": "/" + long},
	} {
		_, err := load(t, "", e)
		if err == nil {
			t.Fatal("a long value was accepted")
		}
		if len(err.Error()) > 2*maxField {
			t.Errorf("error has %d bytes", len(err.Error()))
		}
	}

	_, err := load(t, "server:\n  name: "+long+"\n"+long+": 1\n", nil)
	if err == nil || len(err.Error()) > 4*maxField {
		t.Errorf("error = %d bytes", len(err.Error()))
	}

	c := &Config{}
	l := &loader{cfg: c}
	l.warn("%s", long)
	if len(c.Warnings()[0]) > maxField+40 {
		t.Errorf("warning has %d bytes", len(c.Warnings()[0]))
	}
}

func TestErrorTextWithOmitted(t *testing.T) {
	one := &Error{Problems: []Problem{{Message: "first"}}, Omitted: 1}
	if got := one.Error(); got != "invalid configuration:\n  first\n  ... and 1 more problem, not shown" {
		t.Errorf("one = %q", got)
	}
	many := &Error{Problems: []Problem{{Message: "first"}}, Omitted: 7}
	if got := many.Error(); !strings.HasSuffix(got, "... and 7 more problems, not shown") {
		t.Errorf("many = %q", got)
	}
}

// holder keeps a Config in an unexported field, where fmt cannot call the methods
// of Secret.
type holder struct {
	cfg Config
	ptr *Config
	s   Secret
}

func TestSecretInUnexportedField(t *testing.T) {
	c := mustLoad(t, "", allSecrets)
	h := holder{cfg: *c, ptr: c, s: c.Admin.Password}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		assertNoSecret(t, verb, fmt.Sprintf(verb, h))
		assertNoSecret(t, verb+" of pointer", fmt.Sprintf(verb, &h))
		assertNoSecret(t, verb+" of anonymous struct", fmt.Sprintf(verb, struct{ cfg Config }{*c}))
	}

	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("config", "holder", h, "ptr", &h, "cfg", *c)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("config", "holder", h, "ptr", &h, "cfg", *c)
	assertNoSecret(t, "slog", buf.String())

	j, err := json.Marshal(struct{ C Config }{*c})
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecret(t, "JSON", string(j))

	// Copies share the value and stay equal.
	d := *c
	if !d.Sync.GroupSecret.Equal(c.Sync.GroupSecret) || d.Sync.GroupSecret.Reveal() != testSecret {
		t.Error("a copied Config lost its secret")
	}
	if NewSecret("").IsSet() {
		t.Error("NewSecret of an empty value is set")
	}
}

func TestEmptyVariablesAreNotSet(t *testing.T) {
	c := mustLoad(t, "sync:\n  group_secret: "+testSecret+"\ndns:\n  rate_limit: 9\n",
		env{"UDNS_SYNC_GROUP_SECRET": "", "UDNS_DNS_RATE_LIMIT": "", "UDNS_TRUSTED_PROXIES": ""})
	if c.Sync.GroupSecret.Reveal() != testSecret {
		t.Error("an empty variable cleared the secret of the file")
	}
	if c.DNS.RateLimit != 9 || !strings.HasPrefix(source(t, c, "dns.rate_limit"), "file ") {
		t.Errorf("rate_limit = %d from %s", c.DNS.RateLimit, source(t, c, "dns.rate_limit"))
	}
	if source(t, c, "http.trusted_proxies") != "default" {
		t.Errorf("http.trusted_proxies from %s", source(t, c, "http.trusted_proxies"))
	}
	if c := mustLoad(t, "", env{"UDNS_SYNC_GROUP_SECRET": ""}); c.Sync.GroupSecret.IsSet() ||
		source(t, c, "sync.group_secret") != "default" {
		t.Errorf("an empty UDNS_SYNC_GROUP_SECRET is set, from %s", source(t, c, "sync.group_secret"))
	}

	p := writeFile(t, t.TempDir(), "secret", testSecret, 0o600)
	c = mustLoad(t, "", env{"UDNS_SYNC_GROUP_SECRET": "", "UDNS_SYNC_GROUP_SECRET_FILE": p})
	if c.Sync.GroupSecret.Reveal() != testSecret {
		t.Error("an empty value hid the _FILE form")
	}
	c = mustLoad(t, "", env{"UDNS_SYNC_GROUP_SECRET": testSecret, "UDNS_SYNC_GROUP_SECRET_FILE": ""})
	if c.Sync.GroupSecret.Reveal() != testSecret {
		t.Error("an empty _FILE form hid the value")
	}
}

func TestYAMLTags(t *testing.T) {
	ok := []string{
		"dns:\n  rate_limit: !!int 5\n",
		"dns:\n  rate_limit: !!str 5\n",
		"dns:\n  listen: !!str \":53\"\n",
		"dns:\n  listen: !!null\n",
		"dns:\n  rate_limit_exempt: !!seq [!!str 10.0.0.0/8]\n",
		"dns: !!map\n  rate_limit: 5\n",
		"sync:\n  new_group: !!bool true\n",
		"!!str dns:\n  rate_limit: 5\n",
		"dns:\n  rate_limit: !<tag:yaml.org,2002:int> 5\n",
	}
	for _, text := range ok {
		if _, err := load(t, text, nil); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}

	bad := []struct{ yaml, where, key string }{
		{"dns:\n  rate_limit: !!binary NQ==\n", "config.yaml:2:15", "dns.rate_limit"},
		{"dns:\n  rate_limit: !!float 5\n", "config.yaml:2:15", "dns.rate_limit"},
		{"server:\n  name: !!int 5\n", "config.yaml:2:9", "server.name"},
		{"sync:\n  new_group: !!int 1\n", "config.yaml:2:14", "sync.new_group"},
		{"dns:\n  listen: !custom \":53\"\n", "config.yaml:2:11", "dns.listen"},
		{"dns:\n  rate_limit_exempt: [!!int 10]\n", "config.yaml:2:23", "dns.rate_limit_exempt"},
		{"dns:\n  rate_limit_exempt: !!set {10.0.0.1: null}\n", "config.yaml:2:3", "dns.rate_limit_exempt"},
		{"dns:\n  rate_limit_exempt: !custom [10.0.0.1]\n", "config.yaml:2:22", "dns.rate_limit_exempt"},
		{"dns: !custom\n  rate_limit: 5\n", "config.yaml:1:6", "dns"},
		{"sync:\n  group_secret: !!binary " + testSecret + "\n", "config.yaml:2:17", "sync.group_secret"},
		{"sync:\n  group_secret_file: !!int 5\n", "config.yaml:2:22", "sync.group_secret_file"},
		{"backup:\n  local:\n    keep: !!timestamp 2001-01-01\n", "config.yaml:3:11", "backup.local.keep"},
	}
	for _, tt := range bad {
		_, err := load(t, tt.yaml, nil)
		if err == nil {
			t.Errorf("%q accepted", tt.yaml)
			continue
		}
		if !strings.Contains(err.Error(), "does not match the type of the key") && !strings.Contains(err.Error(), "expected a single value") {
			t.Errorf("%q: %v", tt.yaml, err)
			continue
		}
		wantProblem(t, err, tt.where, tt.key, "")
		if strings.Contains(err.Error(), testSecret) {
			t.Errorf("the error shows the secret: %v", err)
		}
	}

	_, err := load(t, "!!int 5: 1\n", nil)
	wantProblem(t, err, "config.yaml:1:1", "", "keys must be plain names")
}

func TestSecretFileContent(t *testing.T) {
	dir := t.TempDir()
	for content, msg := range map[string]string{
		testSecret[:20] + "\x00" + testSecret[20:]: "contains a NUL character",
		testSecret + "\n" + testSecret + "\n":      "has more than one line",
		testSecret + "\n\n":                        "has more than one line",
		testSecret + "\r":                          "has more than one line",
		"\n" + testSecret:                          "has more than one line",
		"\r\n":                                     "is empty",
	} {
		p := writeFile(t, dir, "secret", content, 0o600)
		_, err := load(t, "", env{"UDNS_SYNC_GROUP_SECRET_FILE": p})
		wantProblem(t, err, "UDNS_SYNC_GROUP_SECRET_FILE", "sync.group_secret", msg)
		if strings.Contains(err.Error(), testSecret[:20]) {
			t.Errorf("the error shows the secret: %v", err)
		}
	}
	for _, content := range []string{testSecret, testSecret + "\n", testSecret + "\r\n"} {
		p := writeFile(t, dir, "secret", content, 0o600)
		if c := mustLoad(t, "", env{"UDNS_SYNC_GROUP_SECRET_FILE": p}); c.Sync.GroupSecret.Reveal() != testSecret {
			t.Errorf("%q: secret = %q", content, c.Sync.GroupSecret.Reveal())
		}
	}
}

// A long list of peers is checked in linear time: the repeated addresses are found
// with one lookup per item, counted by the index, not by comparing every pair (task
// 027). TestLoadIsLinear runs such lists through Load.
func TestLongPeerListIsLinear(t *testing.T) {
	const n = 200000
	items := make([]string, 0, n)
	for i := range n {
		items = append(items, "ns"+strconv.Itoa(i)+".example.net:2054")
	}
	out, index, err := checkRemotes(items)
	if err != nil || len(out) != n {
		t.Fatalf("checkRemotes: %v, %d peers", err, len(out))
	}
	if index.lookups != n || len(index.first) != n {
		t.Errorf("%d peers took %d lookups in an index of %d, want %d", n, index.lookups, len(index.first), n)
	}
	_, index, err = checkRemotes(append(items, items[n/2]))
	if err == nil || err.Error() != "item 200001: the address repeats item 100001" || index.lookups != n+1 {
		t.Errorf("duplicate at the end: %v, %d lookups", err, index.lookups)
	}
	_, index, err = checkRemotes([]string{items[0], items[0], items[1]})
	if err == nil || err.Error() != "item 2: the address repeats item 1" || index.lookups != 2 {
		t.Errorf("duplicate at the start: %v, %d lookups", err, index.lookups)
	}

	// The field uses the same check.
	c := &Config{}
	if err := fieldFor(t, "sync.peers").setList(c, items[:3]); err != nil || len(c.Sync.Peers) != 3 {
		t.Errorf("setList: %v, %q", err, c.Sync.Peers)
	}
}

// problemsError returns the *Error of a Load error, or fails the test.
func problemsError(t *testing.T, err error) *Error {
	t.Helper()
	var cerr *Error
	if !errors.As(err, &cerr) {
		t.Fatalf("error = %v, want *Error", err)
	}
	return cerr
}

// An empty listening address turns the service off, from a variable as from the
// file: it is the only way to turn a service off in a container configured only by
// variables (specs/016, D-0053).
func TestEmptyListenVariableTurnsServiceOff(t *testing.T) {
	for _, key := range []string{"dns.listen", "dot.listen", "http.listen", "https.listen", "sync.listen", "metrics.listen"} {
		f := fieldFor(t, key)
		c := mustLoad(t, yamlFor(key, `"127.0.0.1:5300"`), env{f.env: ""})
		if got := shown(t, c, key); got != "" || source(t, c, key) != "env "+f.env {
			t.Errorf("%s=\"\": %s = %q from %s, want off", f.env, key, got, source(t, c, key))
		}
	}
	c := mustLoad(t, "", env{"UDNS_DNS_LISTEN": ""})
	if c.DNS.Listen != "" {
		t.Errorf("UDNS_DNS_LISTEN=\"\" left the DNS service on %q", c.DNS.Listen)
	}
}

// loadSteps runs Load on text, as the configuration file, and returns its error and
// the steps of the scans of the text of the file.
func loadSteps(t *testing.T, text string, e env) (steps int, err error) {
	t.Helper()
	path := writeFile(t, t.TempDir(), "config.yaml", text, 0o600)
	l := newLoader(e.options(path))
	_, err = l.load()
	if l.src == nil {
		t.Fatal("the file was not read")
	}
	return l.src.steps, err
}

// maxStepsPerByte bounds the work of the scans of the text of the file: each byte is
// read once to split the lines, and at most a few times more as part of the value
// that holds it. A scan that goes back to the start of a line, or on to its end, for
// each value of the line, as before task 030, takes as many steps as the length of the
// line for each value.
const maxStepsPerByte = 4

// The work of Load on the text of the file grows with the size of the file, not with
// its square: in each form of a list (text with commas, a YAML sequence, a flow
// sequence on one line and on several), with a line of characters that are not ASCII,
// and in a file of 1 MiB with many keys or lines. The work is counted, not timed. With
// a flow sequence on one line, the code of task 027 took 95 s for 262 KB (task 030).
func TestLoadIsLinear(t *testing.T) {
	list := func(first, sep, last string) string {
		return listOf(first, sep, last, 256<<10)
	}
	repeat := func(unit string, n int) string {
		return strings.Repeat(unit, n/len(unit))
	}
	for _, tt := range []struct {
		name, text string
		valid      bool
	}{
		{"text with commas", list(" ", ", ", "\n"), true},
		{"quoted text with commas", list(" \"", ",", "\"\n"), true},
		{"YAML sequence", list("\n    - ", "\n    - ", "\n"), true},
		{"flow sequence on one line", list(" [", ", ", "]\n"), true},
		{"flow sequence on one line, quoted", list(" [\"", "\", \"", "\"]\n"), true},
		{"flow sequence on several lines", list(" [", ",\n    ", "]\n"), true},
		{"flow sequence on one line, not ASCII", list(" [", ", ", "] # é\n"), true},
		{"flow sequence with tags", strings.ReplaceAll(list(" [", ", ", "]\n"), "ns", "!!str ns"), true},
		{"YAML sequence, 1 MiB", listOf("\n    - ", "\n    - ", "\n", maxConfigSize-30), true},
		{"many unknown keys, 1 MiB", repeat("unknown_key: 1\n", maxConfigSize-1), false},
		{"many keys defined twice, 1 MiB", repeat("data_dir: /srv/udns\n", maxConfigSize-1), false},
		{"many lines of comments, not ASCII, 1 MiB", "log:\n  level: debug\n" + repeat("# é\n", maxConfigSize-30), true},
		{"many items below their dash, 1 MiB", "dns:\n  rate_limit_exempt:\n" + repeat("    -\n      192.0.2.1\n", maxConfigSize-50), false},
	} {
		steps, err := loadSteps(t, tt.text, nil)
		if (err == nil) != tt.valid {
			t.Errorf("%s: valid = %v: %v", tt.name, err == nil, err)
		}
		if steps > maxStepsPerByte*len(tt.text) {
			t.Errorf("%s: %d steps for %d bytes, more than %d per byte", tt.name, steps, len(tt.text), maxStepsPerByte)
		}
	}
}

// listOf writes a configuration with a list of distinct peers of about size bytes,
// written as first, then the items separated by sep, then last.
func listOf(first, sep, last string, size int) string {
	var b strings.Builder
	b.WriteString("sync:\n  group_secret: " + testSecret + "\n  peers:" + first)
	for i := 0; b.Len() < size-len(last)-len(sep)-30; i++ {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString("ns" + strconv.Itoa(i) + ".example.net:2054")
	}
	return b.String() + last
}

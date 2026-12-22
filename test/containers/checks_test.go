package containers

// The checks of TestContainers, as functions of the data that Docker returns, so that the
// tests in checks_unit_test.go prove that each one catches its defect without Docker.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// --- .env --------------------------------------------------------------------------------------

func readDotenv(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return parseDotenv(string(data))
}

// parseDotenv reads KEY=value lines; blank lines and comments are skipped.
func parseDotenv(s string) map[string]string {
	env := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		env[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return env
}

var secretPattern = regexp.MustCompile(`(?i)secret|password|passwd|key|token|credential`)

// secretName reports whether a variable name looks like a secret (specs/003: *SECRET*,
// *PASSWORD* and *KEY*, and also tokens and credentials).
func secretName(name string) bool {
	return secretPattern.MatchString(name)
}

var requiredPattern = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*):\?[^}]+\}$`)

// requiredRef returns VAR when v is exactly ${VAR:?message}.
func requiredRef(v string) (string, bool) {
	m := requiredPattern.FindStringSubmatch(v)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// limits are the limits of every container.
type limits struct {
	cpus       string // as written in .env, such as "1"
	nanoCPUs   int64
	memory     int64 // bytes
	pids       int64
	nofileSoft int64
	nofileHard int64
}

// specLimits are the limits of every container in specs/003 ("Em contêiner"): 1 CPU, 256 MB
// without swap, 256 processes, 4096 (soft) and 8192 (hard) open files. They are written here,
// not read from .env or the Compose files, which are what the test checks (task 039).
var specLimits = limits{cpus: "1", nanoCPUs: 1e9, memory: 256 << 20, pids: 256, nofileSoft: 4096, nofileHard: 8192}

// specHealthcheck is the health check of specs/003, `udns-server healthcheck`, as Docker
// stores it: run without a shell (the image has none).
var specHealthcheck = []string{"CMD", "/usr/local/bin/udns-server", "healthcheck"}

// healthTiming holds when Docker runs the health check and when it gives up.
type healthTiming struct {
	interval      time.Duration
	timeout       time.Duration
	startPeriod   time.Duration
	startInterval time.Duration
	retries       int
}

// specHealthTiming is the timing of the health check, as the Dockerfile has it today
// (task 049): every 10 seconds, at most 5 seconds each, every second during the first 10
// seconds, unhealthy after 3 failures. specs/003 names only the command; these values are
// written here, not read from the Dockerfile, the Compose files or the image, which are what
// the test checks: --interval=8760h or --retries=1000000 would leave a dead server healthy.
// A change to them must change this value too.
var specHealthTiming = healthTiming{interval: 10 * time.Second, timeout: 5 * time.Second,
	startPeriod: 10 * time.Second, startInterval: time.Second, retries: 3}

func (h healthTiming) String() string {
	return fmt.Sprintf("interval %s, timeout %s, start period %s, start interval %s, retries %d", h.interval, h.timeout,
		h.startPeriod, h.startInterval, h.retries)
}

// healthcheck is the health check of an image or a container, as docker inspect reports it
// (durations in nanoseconds).
type healthcheck struct {
	Test          []string      `json:"Test"`
	Interval      time.Duration `json:"Interval"`
	Timeout       time.Duration `json:"Timeout"`
	StartPeriod   time.Duration `json:"StartPeriod"`
	StartInterval time.Duration `json:"StartInterval"`
	Retries       int           `json:"Retries"`
}

// healthcheckProblems checks the command and the timing of a health check of docker inspect.
func healthcheckProblems(what string, h *healthcheck) []string {
	if h == nil {
		return healthProblems(what, nil)
	}
	p := healthProblems(what, h.Test)
	got := healthTiming{interval: h.Interval, timeout: h.Timeout, startPeriod: h.StartPeriod,
		startInterval: h.StartInterval, retries: h.Retries}
	if got != specHealthTiming {
		p = append(p, fmt.Sprintf("%s health check timing: %s; want %s", what, got, specHealthTiming))
	}
	return p
}

// envLimitProblems compares the limits of .env with specLimits: the versioned .env must hold
// the values of specs/003.
func envLimitProblems(env map[string]string) []string {
	l, err := limitsFrom(env)
	if err != nil {
		return []string{err.Error()}
	}
	want := specLimits
	var p []string
	check := func(name string, got, wantV int64, gotText, wantText string) {
		if got != wantV {
			p = append(p, fmt.Sprintf("%s = %s, want %s (specs/003)", name, gotText, wantText))
		}
	}
	check("DEV_CPUS", l.nanoCPUs, want.nanoCPUs, env["DEV_CPUS"], want.cpus)
	check("DEV_MEM_LIMIT", l.memory, want.memory, env["DEV_MEM_LIMIT"], "256m")
	check("DEV_PIDS_LIMIT", l.pids, want.pids, env["DEV_PIDS_LIMIT"], strconv.FormatInt(want.pids, 10))
	check("DEV_NOFILE_SOFT", l.nofileSoft, want.nofileSoft, env["DEV_NOFILE_SOFT"], strconv.FormatInt(want.nofileSoft, 10))
	check("DEV_NOFILE_HARD", l.nofileHard, want.nofileHard, env["DEV_NOFILE_HARD"], strconv.FormatInt(want.nofileHard, 10))
	return p
}

// healthProblems compares a health check, as Docker or Compose report it, with
// specHealthcheck.
func healthProblems(what string, test []string) []string {
	if len(test) != len(specHealthcheck) {
		return []string{fmt.Sprintf("%s health check = %q, want %q (specs/003)", what, test, specHealthcheck)}
	}
	for i := range test {
		if test[i] != specHealthcheck[i] {
			return []string{fmt.Sprintf("%s health check = %q, want %q (specs/003)", what, test, specHealthcheck)}
		}
	}
	return nil
}

func limitsFrom(env map[string]string) (limits, error) {
	var l limits
	var err error
	l.cpus = env["DEV_CPUS"]
	cpus, err := strconv.ParseFloat(l.cpus, 64)
	if err != nil || cpus <= 0 {
		return l, fmt.Errorf("DEV_CPUS = %q is not a positive number", l.cpus)
	}
	l.nanoCPUs = int64(cpus * 1e9)
	if l.memory, err = parseBytes(env["DEV_MEM_LIMIT"]); err != nil {
		return l, fmt.Errorf("DEV_MEM_LIMIT: %w", err)
	}
	for _, f := range []struct {
		name string
		dst  *int64
	}{{"DEV_PIDS_LIMIT", &l.pids}, {"DEV_NOFILE_SOFT", &l.nofileSoft}, {"DEV_NOFILE_HARD", &l.nofileHard}} {
		n, err := strconv.ParseInt(env[f.name], 10, 64)
		if err != nil || n <= 0 {
			return l, fmt.Errorf("%s = %q is not a positive integer", f.name, env[f.name])
		}
		*f.dst = n
	}
	return l, nil
}

// parseBytes reads a size as Docker does: a number with an optional unit b, k, m or g
// (powers of 1024), optionally followed by "b".
func parseBytes(s string) (int64, error) {
	v := strings.ToLower(strings.TrimSpace(s))
	v = strings.TrimSuffix(v, "b")
	mult := int64(1)
	if v != "" {
		switch v[len(v)-1] {
		case 'k':
			mult = 1 << 10
		case 'm':
			mult = 1 << 20
		case 'g':
			mult = 1 << 30
		}
		if mult > 1 {
			v = v[:len(v)-1]
		}
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q is not a size", s)
	}
	return n * mult, nil
}

// --- Dockerfile -------------------------------------------------------------------------------

var digestPattern = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// dockerfilePins returns the base images of a Dockerfile that are not pinned by digest:
// every FROM and COPY --from must name a stage, scratch, or an image with @sha256:.
func dockerfilePins(dockerfile string) []string {
	args := map[string]string{}
	stages := map[string]bool{}
	var problems []string
	froms := 0
	resolve := func(ref string) string {
		return os.Expand(ref, func(k string) string { return args[k] })
	}
	check := func(what, ref string) {
		img := resolve(ref)
		switch {
		case img == "scratch" || stages[strings.ToLower(img)]:
		case img == "":
			problems = append(problems, fmt.Sprintf("%s %s has no value", what, ref))
		case !digestPattern.MatchString(img):
			problems = append(problems, fmt.Sprintf("%s %s is not pinned by digest (@sha256:...)", what, img))
		}
	}
	for _, line := range strings.Split(dockerfile, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch strings.ToUpper(f[0]) {
		case "ARG":
			if k, v, ok := strings.Cut(f[1], "="); ok {
				if _, seen := args[k]; !seen {
					args[k] = v
				}
			}
		case "FROM":
			froms++
			rest := f[1:]
			for len(rest) > 0 && strings.HasPrefix(rest[0], "--") {
				rest = rest[1:]
			}
			if len(rest) == 0 {
				problems = append(problems, "FROM without an image: "+line)
				continue
			}
			check("FROM", rest[0])
			if len(rest) >= 3 && strings.EqualFold(rest[1], "AS") {
				stages[strings.ToLower(rest[2])] = true
			}
		case "COPY":
			for _, opt := range f[1:] {
				if from, ok := strings.CutPrefix(opt, "--from="); ok {
					check("COPY --from", from)
				}
			}
		}
	}
	if froms == 0 {
		problems = append(problems, "no FROM line")
	}
	return problems
}

// instruction is one instruction of a Dockerfile, with its continuation lines joined.
type instruction struct {
	cmd  string   // upper case, such as FROM
	args []string // the words after it
	text string   // everything after the command
}

// instructions splits a Dockerfile into instructions: comments and blank lines are skipped,
// and a line ending with a backslash continues on the next one.
func instructions(dockerfile string) []instruction {
	var out []instruction
	var cur strings.Builder
	flush := func() {
		f := strings.Fields(cur.String())
		cur.Reset()
		if len(f) == 0 {
			return
		}
		cmd := strings.ToUpper(f[0])
		text := strings.TrimSpace(strings.Join(f[1:], " "))
		out = append(out, instruction{cmd: cmd, args: f[1:], text: text})
	}
	for _, line := range strings.Split(dockerfile, "\n") {
		trimmed := strings.TrimSpace(line)
		if cur.Len() == 0 && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if cont, ok := strings.CutSuffix(trimmed, "\\"); ok {
			cur.WriteString(cont + " ")
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continue // a comment between continuation lines
		}
		cur.WriteString(trimmed)
		flush()
	}
	flush()
	return out
}

// stage is one stage of a Dockerfile.
type stage struct {
	name  string // lower case; empty when the stage has no name
	base  string // the image or stage of its FROM
	instr []instruction
}

func stages(dockerfile string) []stage {
	var out []stage
	for _, in := range instructions(dockerfile) {
		if in.cmd == "FROM" {
			rest := in.args
			for len(rest) > 0 && strings.HasPrefix(rest[0], "--") {
				rest = rest[1:]
			}
			st := stage{}
			if len(rest) > 0 {
				st.base = strings.ToLower(rest[0])
			}
			if len(rest) >= 3 && strings.EqualFold(rest[1], "AS") {
				st.name = strings.ToLower(rest[2])
			}
			out = append(out, st)
			continue
		}
		if len(out) > 0 {
			out[len(out)-1].instr = append(out[len(out)-1].instr, in)
		}
	}
	return out
}

// testStage is the stage test of the Dockerfile, instruction by instruction, as it is today
// (task 049): go vet and the tests of every package, as an unprivileged user, with nothing that
// selects, shortens, lists or skips tests (-run, -short, -list, -skip, a package list such as
// ./cmd/...) and nothing that hides their exit code (|| true, ;, echo). It is written here, not
// read from the Dockerfile, which is what the test checks: a change to the stage must change
// this list too, in a commit that the review of test/ sees.
var testStage = []string{
	"FROM source AS test",
	"USER 10001:10001",
	"RUN --mount=type=cache,id=udns-server-gocache,target=/tmp/gocache,uid=10001,gid=10001 go vet ./... && go test -count=1 -timeout=30m ./...",
}

// sourceCopies are the instructions of the stage source that bring in the code the stage test
// tests.
var sourceCopies = []string{"COPY cmd/ cmd/", "COPY internal/ internal/", "COPY web/ web/"}

// goSettings are words that must not appear in any instruction of the Dockerfile: GOFLAGS (in
// an ENV or ARG of the stages before test, -run=^$ or -skip=. would make go test ./... run
// nothing and still pass), GOENV and go env -w (which can set GOFLAGS through a file).
var goSettings = regexp.MustCompile(`\bGOFLAGS\b|\bGOENV\b|\bgo\s+env\s+-w\b`)

// binaryDir is the folder of the binary in the image.
var binaryDir = path.Dir("/" + binaryPath)

// testStageProblems checks that the tests of every package run in the stage test, exactly as
// testStage says, and that the binary of the image comes from a stage built on top of it with
// no file added after the tests (specs/003: no tests, no image).
func testStageProblems(dockerfile string) []string {
	all := stages(dockerfile)
	if len(all) == 0 {
		return []string{"the Dockerfile has no stage"}
	}
	var p []string
	byName := map[string]stage{}
	for i, st := range all {
		byName[strconv.Itoa(i)] = st // COPY --from=<index>
		if st.name == "" {
			continue
		}
		if _, dup := byName[st.name]; dup {
			p = append(p, fmt.Sprintf("the Dockerfile has two stages named %s", st.name))
		}
		byName[st.name] = st
	}
	for _, in := range instructions(dockerfile) {
		if m := goSettings.FindString(in.text); m != "" {
			p = append(p, fmt.Sprintf("%s %s: %s is not allowed in the Dockerfile; it could make go test run no test in "+
				"the stage test (GOFLAGS=-run=^$)", in.cmd, in.text, m))
		}
	}
	test, ok := byName["test"]
	if !ok {
		return append(p, "the Dockerfile has no stage named test")
	}
	got := []string{"FROM " + test.base + " AS test"}
	for _, in := range test.instr {
		got = append(got, in.cmd+" "+in.text)
	}
	if strings.Join(got, "\n") != strings.Join(testStage, "\n") {
		p = append(p, fmt.Sprintf("the stage test is\n\t%s\nwant exactly\n\t%s\n(go vet and go test on every package, "+
			"with nothing that selects, skips or masks tests). If the change is deliberate, change testStage in "+
			"test/containers/checks_test.go in the same commit, for the review to see", strings.Join(got, "\n\t"),
			strings.Join(testStage, "\n\t")))
	}
	if source, ok := byName["source"]; ok {
		have := map[string]bool{}
		for _, in := range source.instr {
			have[in.cmd+" "+in.text] = true
		}
		for _, c := range sourceCopies {
			if !have[c] {
				p = append(p, fmt.Sprintf("the stage source lacks %q: the stage test would not test that code", c))
			}
		}
	}

	// The instructions of the last stage that may write the binary: a COPY or ADD to its path,
	// to its folder or to a folder above it, with the destination resolved against WORKDIR.
	final := all[len(all)-1]
	workdir := "/"
	type writer struct {
		in   instruction
		dest string // resolved
	}
	var writers []writer
	atBinary := func(d string) bool { return d == "/"+binaryPath || d == binaryDir }
	copied := false
	for _, in := range final.instr {
		switch in.cmd {
		case "WORKDIR":
			workdir = resolveDir(workdir, in.text)
		case "COPY", "ADD":
			dest := copyDest(in)
			if strings.Contains(dest, "$") {
				p = append(p, fmt.Sprintf("%s %s: the last stage of the Dockerfile copies to %s, which the test cannot "+
					"resolve; write the destination without variables", in.cmd, in.text, dest))
				continue
			}
			d := resolveDir(workdir, dest)
			if d == "/" || under("/"+binaryPath, []string{d}) {
				writers = append(writers, writer{in, d})
				copied = copied || atBinary(d)
			}
		}
	}
	if !copied {
		return append(p, "the last stage of the Dockerfile copies no /"+binaryPath+" from another stage")
	}
	for i, w := range writers {
		in := w.in
		last := i == len(writers)-1
		if !atBinary(w.dest) && !last {
			continue // a folder above, such as the root files of the stage rootfs, overwritten after
		}
		if !atBinary(w.dest) {
			p = append(p, fmt.Sprintf("%s %s: the last instruction of the last stage that writes to a folder above "+
				"/%s may replace the binary; copy the binary last, to %s", in.cmd, in.text, binaryPath, "/"+binaryPath))
			continue
		}
		from := copyFrom(in)
		if in.cmd != "COPY" || from == "" {
			p = append(p, fmt.Sprintf("%s %s: /%s must be copied with COPY --from=<a stage built on top of the stage test>",
				in.cmd, in.text, binaryPath))
			continue
		}
		p = append(p, fromTestProblems(byName, from)...)
	}
	return p
}

// fromTestProblems checks that the stage from which the binary is copied is built on top of
// the stage test, with no COPY or ADD between them: code added after the tests would reach
// the binary untested.
func fromTestProblems(byName map[string]stage, from string) []string {
	var p []string
	chain := []string{from}
	for name, seen := from, map[string]bool{}; !seen[name]; {
		seen[name] = true
		st, ok := byName[name]
		if !ok {
			break
		}
		if name == "test" {
			return p
		}
		for _, in := range st.instr {
			if in.cmd == "COPY" || in.cmd == "ADD" {
				p = append(p, fmt.Sprintf("the stage %s, between the stage test and the binary, has %s %s: files added "+
					"after the tests would reach the binary untested", name, in.cmd, in.text))
			}
		}
		name = st.base
		chain = append(chain, name)
	}
	return append(p, fmt.Sprintf("the binary of the image comes from the stage %s (FROM chain %s), which is not built "+
		"on top of the stage test: the image could be built without running the tests", from, strings.Join(chain, " <- ")))
}

// copyArgs returns the options and the paths of a COPY or ADD, in shell or JSON form.
func copyArgs(in instruction) (opts, paths []string) {
	rest := in.args
	for len(rest) > 0 && strings.HasPrefix(rest[0], "--") {
		opts = append(opts, rest[0])
		rest = rest[1:]
	}
	joined := strings.Join(rest, " ")
	if strings.HasPrefix(joined, "[") {
		var list []string
		if json.Unmarshal([]byte(joined), &list) == nil {
			return opts, list
		}
	}
	return opts, rest
}

// copyDest returns the destination of a COPY or ADD, as written.
func copyDest(in instruction) string {
	_, paths := copyArgs(in)
	if len(paths) == 0 {
		return ""
	}
	return paths[len(paths)-1]
}

// copyFrom returns the stage of COPY --from, in lower case, or "".
func copyFrom(in instruction) string {
	opts, _ := copyArgs(in)
	from := ""
	for _, o := range opts {
		if v, ok := strings.CutPrefix(o, "--from="); ok {
			from = strings.ToLower(v)
		}
	}
	return from
}

// resolveDir resolves a path of WORKDIR, COPY or ADD against the working folder.
func resolveDir(workdir, p string) string {
	if p == "" {
		return workdir
	}
	if !strings.HasPrefix(p, "/") {
		p = workdir + "/" + p
	}
	return path.Clean(p)
}

// dockerfileHealthProblems checks the HEALTHCHECK of the last stage of a Dockerfile:
// exactly one, in exec form, running `udns-server healthcheck`.
func dockerfileHealthProblems(dockerfile string) []string {
	all := stages(dockerfile)
	if len(all) == 0 {
		return []string{"the Dockerfile has no stage"}
	}
	var found []instruction
	for _, in := range all[len(all)-1].instr {
		if in.cmd == "HEALTHCHECK" {
			found = append(found, in)
		}
	}
	if len(found) != 1 {
		return []string{fmt.Sprintf("the last stage of the Dockerfile has %d HEALTHCHECK instructions, want one (specs/003)", len(found))}
	}
	args := found[0].args
	var opts []string
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		opts = append(opts, args[0])
		args = args[1:]
	}
	if len(args) == 0 || !strings.EqualFold(args[0], "CMD") {
		return []string{fmt.Sprintf("HEALTHCHECK %s: want CMD [\"/usr/local/bin/udns-server\", \"healthcheck\"] (specs/003)", found[0].text)}
	}
	var cmd []string
	if err := json.Unmarshal([]byte(strings.Join(args[1:], " ")), &cmd); err != nil {
		return []string{fmt.Sprintf("HEALTHCHECK %s: the command is not in exec form (a JSON list); the image has no shell", found[0].text)}
	}
	p := healthProblems("Dockerfile", append([]string{"CMD"}, cmd...))
	return append(p, healthOptionProblems(opts)...)
}

// healthOptionProblems checks the options of HEALTHCHECK against specHealthTiming: each of the
// five set once, to its value.
func healthOptionProblems(opts []string) []string {
	var got healthTiming
	seen := map[string]bool{}
	var p []string
	for _, o := range opts {
		name, value, _ := strings.Cut(strings.TrimPrefix(o, "--"), "=")
		if seen[name] {
			p = append(p, fmt.Sprintf("HEALTHCHECK sets --%s twice", name))
		}
		seen[name] = true
		var d time.Duration
		var err error
		switch name {
		case "interval":
			d, err = time.ParseDuration(value)
			got.interval = d
		case "timeout":
			d, err = time.ParseDuration(value)
			got.timeout = d
		case "start-period":
			d, err = time.ParseDuration(value)
			got.startPeriod = d
		case "start-interval":
			d, err = time.ParseDuration(value)
			got.startInterval = d
		case "retries":
			got.retries, err = strconv.Atoi(value)
		default:
			p = append(p, fmt.Sprintf("HEALTHCHECK has the unknown option %s", o))
		}
		if err != nil {
			p = append(p, fmt.Sprintf("HEALTHCHECK %s: %v", o, err))
		}
	}
	if got != specHealthTiming {
		p = append(p, fmt.Sprintf("Dockerfile health check timing: %s; want %s (--interval, --timeout, --start-period, "+
			"--start-interval and --retries). If the change is deliberate, change specHealthTiming in "+
			"test/containers/checks_test.go in the same commit", got, specHealthTiming))
	}
	return p
}

// --- Dockerfile: what Docker reads, and the fixed form -----------------------------------------

// dockerInstr is one instruction of a Dockerfile, as Docker reads it: its physical lines as
// written, without the blank lines and comments that Docker skips inside a continuation (which
// scanDockerfile refuses).
type dockerInstr struct {
	line  int      // number of its first line in the file
	lines []string // its lines, each as written
}

func (d dockerInstr) text() string { return strings.Join(d.lines, "\n") }

// keyword returns the instruction word, in upper case, such as RUN.
func (d dockerInstr) keyword() string {
	first, _, _ := strings.Cut(strings.TrimLeft(d.lines[0], " "), " ")
	return strings.ToUpper(first)
}

// logical returns the instruction as one line, with the continuations joined as Docker joins
// them: the final backslash and the spaces after it removed, nothing added.
func (d dockerInstr) logical() string {
	var b strings.Builder
	for _, l := range d.lines {
		if continues(l) {
			l = strings.TrimSuffix(strings.TrimRight(l, " "), "\\")
		}
		b.WriteString(l)
	}
	return b.String()
}

// continues reports whether a line of an instruction continues on the next one: it ends with a
// backslash, optionally followed by spaces (Docker also takes tabs, which scanDockerfile refuses).
func continues(line string) bool {
	return strings.HasSuffix(strings.TrimRight(line, " "), "\\")
}

// directivePattern matches a comment that has the shape of a parser directive of Docker, such as
// # escape=` or # syntax=docker/dockerfile:1, or of one that a later Docker may add. Only the ones
// at the top of the file count (scanDockerfile). After the #, Docker skips every space of Unicode
// (unicode.IsSpace), such as U+00A0; before the =, only the ones of ASCII (task 059, seen with
// BuildKit 0.35.1).
var directivePattern = regexp.MustCompile(`^#[\s\v\x{85}\p{Z}]*[A-Za-z][A-Za-z0-9_-]*\s*=`)

// twoReadings ends the messages of scanDockerfile.
const twoReadings = "Docker and this test could read it in two ways; write it another way (task 055)"

// scanDockerfile splits a Dockerfile into its instructions, as Docker does, and refuses, anywhere
// in the file, what Docker and the readers of this test could read differently (task 055):
// parser directives, which change the escape character or the frontend, where Docker reads them
// (task 057): the first lines of the file, after a line #! if there is one, up to the first line that
// has not the shape of a directive, so that # VERSION=dev is a plain comment further down; SHELL and ONBUILD, which
// change what a later RUN does; heredocs; a continuation followed by a blank line or by a comment,
// which Docker skips and this test would not; a backslash at the end of a line with no space
// before it, as Docker joins the next line with no space (ENV GO\ and FLAGS=-run=^$ is GOFLAGS);
// quotes and backslashes in the paths of COPY and ADD (and so their JSON form); tabs, carriage
// returns and other control characters; and characters outside ASCII outside comments. Whatever
// passes here, every reader of this test splits as Docker does.
func scanDockerfile(dockerfile string) ([]dockerInstr, []string) {
	var out []dockerInstr
	var p []string
	cont := false
	top := true // no line yet that ends the directives of Docker
	for i, raw := range strings.Split(dockerfile, "\n") {
		n := i + 1
		p = append(p, lineCharProblems(n, raw)...)
		left := strings.TrimLeft(raw, " ")
		blank, comment := left == "", strings.HasPrefix(left, "#")
		directive := comment && directivePattern.MatchString(left)
		if top && directive {
			p = append(p, fmt.Sprintf("line %d, %q, looks like a parser directive, which changes how Docker reads the "+
				"whole file (# escape=, # syntax=, # check=); no comment at the top of the file may have that shape. If it "+
				"is a plain comment, start it with another word (# The default is VERSION=dev) or put it below a line of "+
				"plain text. %s", n, raw, twoReadings))
		}
		top = top && (directive || (n == 1 && strings.HasPrefix(left, "#!")))
		if !comment && strings.IndexFunc(raw, func(r rune) bool { return r > '~' }) >= 0 {
			p = append(p, fmt.Sprintf("line %d has a character outside ASCII outside a comment, such as a space that "+
				"Docker and Go split differently. %s", n, twoReadings))
		}
		if cont {
			last := out[len(out)-1]
			prev := last.line + len(last.lines) - 1
			switch {
			case blank:
				p = append(p, fmt.Sprintf("line %d continues on line %d, which is blank: Docker skips the blank line and "+
					"joins the line after it to the instruction, which this test would end there. %s", prev, n, twoReadings))
				continue
			case comment:
				p = append(p, fmt.Sprintf("line %d continues on line %d, which is a comment: Docker skips it inside the "+
					"instruction. %s", prev, n, twoReadings))
				continue
			}
			out[len(out)-1].lines = append(out[len(out)-1].lines, raw)
		} else {
			if blank || comment {
				continue
			}
			out = append(out, dockerInstr{line: n, lines: []string{raw}})
		}
		cont = continues(raw)
		if cont && !strings.HasSuffix(strings.TrimRight(raw, " "), " \\") {
			p = append(p, fmt.Sprintf("line %d ends with \\ without a space before it: Docker joins the next line to it "+
				"with no space (ENV GO\\ and FLAGS=-run=^$ on the next line is ENV GOFLAGS=-run=^$). %s", n, twoReadings))
		}
	}
	for _, in := range out {
		switch kw := in.keyword(); kw {
		case "SHELL", "ONBUILD":
			p = append(p, fmt.Sprintf("line %d: %s is not allowed in the Dockerfile: it changes what a later RUN does, in "+
				"this stage or in a stage built on top of it (SHELL [\"/bin/true\"] would make the RUN of the stage test do "+
				"nothing). %s", in.line, kw, twoReadings))
		case "COPY", "ADD":
			_, args, _ := strings.Cut(strings.TrimLeft(in.logical(), " "), " ")
			if strings.ContainsAny(args, "\"'\\") {
				p = append(p, fmt.Sprintf("line %d: %s %s has quotes or backslashes in the paths of COPY/ADD (also the "+
					"JSON form): Docker reads \"/usr/local/bin/udns-server\" and udns-serve\\r as paths this test does not "+
					"see; write the paths bare. %s", in.line, kw, strings.TrimSpace(args), twoReadings))
			}
		}
		for j, l := range in.lines {
			if strings.Contains(l, "<<") {
				p = append(p, fmt.Sprintf("line %d: a heredoc (<<) is not allowed in the Dockerfile: Docker reads the lines "+
					"after it as part of the instruction. %s", in.line+j, twoReadings))
			}
		}
	}
	return out, p
}

// lineCharProblems refuses tabs, carriage returns and other control characters in a line.
func lineCharProblems(n int, line string) []string {
	var p []string
	tab, ctrl := false, false
	for _, c := range []byte(line) {
		switch {
		case c == '\t' && !tab:
			tab = true
			p = append(p, fmt.Sprintf("line %d has a tab: Docker and this test split on it differently; use spaces. %s",
				n, twoReadings))
		case c != '\t' && (c < 0x20 || c == 0x7f) && !ctrl:
			ctrl = true
			p = append(p, fmt.Sprintf("line %d has the control character %q (a carriage return of a Windows line end, "+
				"for one). %s", n, string(c), twoReadings))
		}
	}
	return p
}

// wantFile is the file of wantDockerfile.
const wantFile = "test/containers/dockerfile_want_test.go"

// dockerfileFormProblems compares the instructions of a Dockerfile, as scanDockerfile splits them,
// with those of wantDockerfile, text by text (D-0053): the only difference allowed is in the
// comments and blank lines between instructions. It reports each instruction added, removed or
// changed, with its line, and tells to update wantDockerfile in the same commit.
func dockerfileFormProblems(dockerfile string) []string {
	got, _ := scanDockerfile(dockerfile)
	want, _ := scanDockerfile(wantDockerfile)
	diff := instrDiff("wantDockerfile", want, got)
	if len(diff) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("the instructions of the Dockerfile differ from wantDockerfile in %s:\n\t%s\n"+
		"If the change is deliberate, update wantDockerfile in the same commit, so that the review of the commit sees it "+
		"(D-0053); the checks of the stage test, of the binary, of the base images and of the health check still apply",
		wantFile, strings.Join(diff, "\n\t"))}
}

// instrDiff lists the differences between two lists of instructions, or of patterns of
// .dockerignore, of which want is the content of the constant name: a longest common subsequence of
// their texts, then each one of want that is missing, each of got that is extra and, when one
// replaces the other at the same place, the change.
func instrDiff(name string, want, got []dockerInstr) []string {
	// lcs[i][j]: length of the longest common subsequence of want[i:] and got[j:].
	lcs := make([][]int, len(want)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(got)+1)
	}
	for i := len(want) - 1; i >= 0; i-- {
		for j := len(got) - 1; j >= 0; j-- {
			if want[i].text() == got[j].text() {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []string
	var removed, added []dockerInstr
	where := func(j int) string {
		if j < len(got) {
			return fmt.Sprintf("before line %d", got[j].line)
		}
		return "at the end"
	}
	flush := func(j int) {
		for k := 0; k < len(removed) || k < len(added); k++ {
			switch {
			case k < len(removed) && k < len(added):
				out = append(out, fmt.Sprintf("line %d: found %q, want %q", added[k].line, added[k].text(), removed[k].text()))
			case k < len(added):
				out = append(out, fmt.Sprintf("line %d: found %q, which %s does not have", added[k].line, added[k].text(),
					name))
			default:
				out = append(out, fmt.Sprintf("missing %q (%s has it %s)", removed[k].text(), name, where(j)))
			}
		}
		removed, added = nil, nil
	}
	i, j := 0, 0
	for i < len(want) || j < len(got) {
		switch {
		case i < len(want) && j < len(got) && want[i].text() == got[j].text():
			flush(j)
			i++
			j++
		case j < len(got) && (i == len(want) || lcs[i][j+1] >= lcs[i+1][j]):
			added = append(added, got[j])
			j++
		default:
			removed = append(removed, want[i])
			i++
		}
	}
	flush(j)
	return out
}

// --- .dockerignore: the fixed form, and the other files that Docker would read -------------------

// wantIgnoreFile is the file of wantDockerignore.
const wantIgnoreFile = "test/containers/dockerignore_want_test.go"

// ignorePatterns returns the lines of a .dockerignore that Docker reads as patterns, each as
// written. Docker skips blank lines and the lines whose first character is #, and only those: an
// indented # starts a pattern.
func ignorePatterns(dockerignore string) []dockerInstr {
	var out []dockerInstr
	for i, l := range strings.Split(dockerignore, "\n") {
		if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "#") {
			out = append(out, dockerInstr{line: i + 1, lines: []string{l}})
		}
	}
	return out
}

// maxIgnoreDiff is the number of differences that dockerignoreFormProblems shows: a file with the
// line ends of Windows differs in every pattern.
const maxIgnoreDiff = 20

// dockerignoreFormProblems compares the patterns of a .dockerignore with those of want, the content
// of wantDockerignore, text by text and in order (task 057), as dockerfileFormProblems does: the
// only difference allowed is in the comments and blank lines. want is a parameter so that the tests
// of this function use a text of their own, which no change to .dockerignore reaches (task 059).
func dockerignoreFormProblems(want, dockerignore string) []string {
	diff := instrDiff("wantDockerignore", ignorePatterns(want), ignorePatterns(dockerignore))
	if len(diff) == 0 {
		return nil
	}
	if more := len(diff) - maxIgnoreDiff; more > 0 {
		diff = append(diff[:maxIgnoreDiff:maxIgnoreDiff], fmt.Sprintf("and %d more", more))
	}
	return []string{fmt.Sprintf("the patterns differ from wantDockerignore in %s:\n\t%s\n"+
		"If the change is deliberate, update wantDockerignore in the same commit, so that the review of the commit sees it. "+
		"No pattern may leave out a Go test file (**/*_test.go, for one): the stage test of the image would not run it and "+
		"would still pass", wantIgnoreFile, strings.Join(diff, "\n\t"))}
}

// dockerignoreProblems runs every static check of the content of .dockerignore: the fixed form
// first, then the checks of the speed block, which stay.
func dockerignoreProblems(dockerignore string) []string {
	problems := dockerignoreFormProblems(wantDockerignore, dockerignore)
	block, p := speedBlockProblems(dockerignore)
	problems = append(problems, p...)
	if block != nil {
		problems = append(problems, speedSetProblems(block)...)
	}
	return problems
}

// ignoreRule is a pattern of a .dockerignore, ready to match paths.
type ignoreRule struct {
	parts     []*namePattern // the pattern, split at each /
	exception bool           // the pattern starts with !
}

// namePattern is the part of a pattern that matches one name of a path, or ** for any number of them.
// It keeps its answers: the same few names are tried in every folder (task 066).
type namePattern struct {
	text  string
	known map[string]bool
}

func (n *namePattern) match(name string) bool {
	ok, found := n.known[name]
	if !found {
		ok, _ = path.Match(n.text, name) // plainName leaves out every pattern with an error
		n.known[name] = ok
	}
	return ok
}

// plainName is what a part of a pattern may have for path.Match to read it as Docker does, which
// turns it into a regular expression: no backslash (\w is a class there), no {, |, } or ^ (it does not
// escape them), and between brackets only letters, digits, _, . and ranges of letters or digits:
// [[:alpha:]] is another class there, and [^a] and [.-0] match a / as well.
var plainName = regexp.MustCompile(`^([^\\[{|}^]|\[([0-9A-Za-z]-[0-9A-Za-z]|[0-9A-Za-z_.])+\])*$`)

// ignoreRules reads the patterns of a .dockerignore. What Docker reads in its own way is refused, also
// where it might mean the same: a ** next to other text in a name (a**b), and what plainName leaves out.
func ignoreRules(dockerignore string) ([]ignoreRule, error) {
	var rules []ignoreRule
	names := map[string]*namePattern{}
	for _, in := range ignorePatterns(dockerignore) {
		p, exception := strings.CutPrefix(strings.TrimSpace(in.text()), "!")
		p = strings.TrimPrefix(path.Clean(strings.TrimSpace(p)), "/")
		rule := ignoreRule{exception: exception}
		for _, part := range strings.Split(p, "/") {
			if !plainName.MatchString(part) || (part != "**" && strings.Contains(part, "**")) {
				return nil, fmt.Errorf("pattern %q of .dockerignore: this test may not read %q as Docker does. Write it without "+
					"\\, {, |, } and ^, with ** only as a whole name, and with only letters, digits, _, . and ranges such as "+
					"a-z between brackets", in.text(), part)
			}
			if names[part] == nil {
				names[part] = &namePattern{part, map[string]bool{}}
			}
			rule.parts = append(rule.parts, names[part])
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// matchParts reports whether a pattern matches a whole path, both split at each /: ** stands for any
// number of names, also none when more of the pattern follows it.
func matchParts(pattern []*namePattern, names []string) bool {
	if last := pattern[len(pattern)-1]; last.text != "**" && !last.match(names[len(names)-1]) {
		return false // most patterns end here, without a try for each folder
	}
	for i, part := range pattern {
		if part.text == "**" {
			if i == len(pattern)-1 {
				return len(names) > 0
			}
			for j := range names {
				if matchParts(pattern[i+1:], names[j:]) {
					return true
				}
			}
			return false
		}
		if len(names) == 0 || !part.match(names[0]) {
			return false
		}
		names = names[1:]
	}
	return len(names) == 0
}

// ignoreWalk tells which files Docker leaves out of the build context, as the package patternmatcher
// of Moby (v0.6.1) does. The last pattern that matches the file or a folder above it wins; Docker
// walks the folders from the root, and a pattern that would change nothing in a folder is not tried
// there, so it does not count for the files in it.
type ignoreWalk struct {
	rules []ignoreRule
	seen  map[string]ignoreResult // by path, so that each folder is read once (task 066)
}

// ignoreResult is what the patterns say about a file or a folder.
type ignoreResult struct {
	matched []bool // by rule: it matched this path or a folder above it
	out     bool
}

func newIgnoreWalk(dockerignore string) (*ignoreWalk, error) {
	rules, err := ignoreRules(dockerignore)
	return &ignoreWalk{rules, map[string]ignoreResult{}}, err
}

func (w *ignoreWalk) visit(file string) ignoreResult {
	if r, ok := w.seen[file]; ok {
		return r
	}
	res := ignoreResult{matched: make([]bool, len(w.rules))}
	if dir := path.Dir(file); dir != "." {
		copy(res.matched, w.visit(dir).matched)
	}
	names := strings.Split(file, "/")
	for r, rule := range w.rules {
		if !res.matched[r] && rule.exception == res.out {
			res.matched[r] = matchParts(rule.parts, names)
		}
		if res.matched[r] {
			res.out = !rule.exception
		}
	}
	w.seen[file] = res
	return res
}

// leftOut reports whether Docker leaves a file out of the build context.
func (w *ignoreWalk) leftOut(file string) bool { return w.visit(file).out }

// protectedFamily is a kind of file that must never reach the build context.
type protectedFamily struct {
	name  string
	files []string
}

// protectedSources are examples of the files that .dockerignore leaves out of cmd/, internal/ and
// web/, by family (specs/003, "Arquivos fora do Git"; task 063). They are not a copy of its list: a
// new pattern needs no example here, and removing one name of a family that keeps the others may
// pass. A name with a / is checked as it is; any other one also as a folder with a code file in it.
// The copy with a suffix of a family is one that no other family covers: *.bak leaves server.key.bak
// out without the pattern *.key.* (task 066).
var protectedSources = []protectedFamily{
	{"local configuration", []string{".env", ".env.local", "prod.env"}},
	{"secrets and credentials", []string{"secrets/prod.txt", "secrets.yaml", "credentials.json", "api.token", "api.token.old",
		".netrc"}},
	{"private keys", []string{"server.key", "server.key.old", "server.pem", "server.pem.1", "server.p12", "vault.kdbx",
		"Kexample.com.+013+12345.private", "id_rsa", "id_rsa.old", "id_ed25519"}},
	{"certificates", []string{"server.crt", "server.crt.old"}},
	{"databases", []string{"udns.db", "udns.db-wal", "udns.db.old", "udns.sqlite", "udns.sqlite3", "country.mmdb"}},
	{"dumps and backups", []string{"udns.dump", "udns.dump.old", "udns.sql.gz", "udns.bak", "backup.tar.gz", "backup.json.enc"}},
	{"logs", []string{"service.log", "service.log.1", "logs/service.txt"}},
	{"Git", []string{".git"}},
}

// protectedPaths are tried as they are written: the .env.local files that the project uses, and
// examples of what the allowlist keeps out in the root of the repository; for the local data and
// tmp/, it is the only protection. The .env of the root is not here, because it is versioned and
// holds no secret.
var protectedPaths = []protectedFamily{
	{"local configuration", []string{".env.local", "web/.env.local", "deploy/dev/.env.local"}},
	{"private keys", []string{"master.key"}},
	{"local data", []string{"data/config.yaml", "volumes/udns1/config.yaml", "backups/config.yaml"}},
	{"Git", []string{".git/config"}},
	{"local material", []string{"tmp/notes.md"}},
}

// protectedFolders are the folders where the files of protectedSources are tried: each folder let in,
// with and without the exceptions for code files, and one in it that does not exist. The first ones
// find an exception for one level only (!cmd/*, task 066). The exception of a test file, with its full
// path, names none of the files tried: test files are in testdata/.
var protectedFolders = []string{"cmd/", "internal/", "web/", "web/src/",
	"cmd/leak-check/", "internal/leak-check/", "web/leak-check/", "web/src/leak-check/"}

// protectedProblems reports the families of files that the patterns of a .dockerignore no longer
// leave out (task 063), with the name of each file that would reach the build context, whatever the
// reason: a pattern removed, its folder line removed, or an exception too wide.
func protectedProblems(dockerignore string) ([]string, error) {
	walk, err := newIgnoreWalk(dockerignore)
	if err != nil {
		return nil, err
	}
	var p []string
	check := func(family, name string, files []string) {
		var in []string
		for _, f := range files {
			if !walk.leftOut(f) {
				in = append(in, f)
			}
		}
		if len(in) > 0 {
			p = append(p, fmt.Sprintf("%s: the patterns no longer leave %s out of the build context: %s would get in (%d of "+
				"the %d paths tried). Put back the pattern that left it out, also as a folder (<pattern>/**), or make the "+
				"exception that lets it in narrower", family, name, in[0], len(in), len(files)))
		}
	}
	for _, f := range protectedPaths {
		for _, n := range f.files {
			check(f.name, n, []string{n})
		}
	}
	for _, f := range protectedSources {
		for _, n := range f.files {
			names := []string{n}
			if f.name != "Git" { // Git itself reads only .git
				names = append(names, strings.ToUpper(n))
			}
			var files []string
			for _, d := range protectedFolders {
				for _, n := range names {
					files = append(files, d+n)
					if !strings.Contains(n, "/") {
						files = append(files, d+n+"/bait.go")
					}
				}
			}
			check(f.name, n, files)
		}
	}
	return p, nil
}

// ignoreFileProblems checks which files with exclusions the root of the repository, the context of
// every build, has (task 057): a regular file .dockerignore and no other. BuildKit reads
// <Dockerfile>.dockerignore, next to the Dockerfile, instead of .dockerignore, and excludes nothing
// when .dockerignore is a link to a file outside the context. The names are compared in any case:
// a file system may ignore it.
func ignoreFileProblems(entries []os.DirEntry) []string {
	var p []string
	for _, e := range entries {
		switch name := e.Name(); {
		case name == ".dockerignore":
			if !e.Type().IsRegular() {
				p = append(p, ".dockerignore is not a regular file: Docker does not follow a link out of the build context, "+
					"and would let every file in")
			}
		case strings.HasSuffix(strings.ToLower(name), ".dockerignore"):
			p = append(p, fmt.Sprintf("%s is in the root of the repository: Docker reads <Dockerfile>.dockerignore instead of "+
				".dockerignore, whose patterns would no longer count. Delete it, and write the patterns in .dockerignore and "+
				"in wantDockerignore (%s)", name, wantIgnoreFile))
		}
	}
	return p
}

// repositoryProblems runs, on the files of the folder root, every static check of the Dockerfile
// and of .dockerignore that make check runs (TestRepositoryFiles).
func repositoryProblems(root string) ([]string, error) {
	dockerfile, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		return nil, err
	}
	dockerignore, err := os.ReadFile(filepath.Join(root, ".dockerignore"))
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	problems := prefixed("Dockerfile: ", dockerfileProblems(string(dockerfile)))
	problems = append(problems, prefixed(".dockerignore: ", dockerignoreProblems(string(dockerignore)))...)
	return append(problems, ignoreFileProblems(entries)...), nil
}

// --- Test files and the output of the stage test ------------------------------------------------

// testFiles returns the Go test files of cmd/, internal/ and web/ in a list of paths.
func testFiles(files []string) []string {
	var out []string
	for _, f := range files {
		if inSourceFolders(f) && strings.HasSuffix(f, "_test.go") {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// testFileProblems reports the test files that a listing lacks (task 055): .dockerignore with
// **/*_test.go would leave the stage test with nothing to test, and go test ./... would still pass.
func testFileProblems(where string, want []string, listing map[string]bool) []string {
	var missing []string
	for _, f := range want {
		if !listing[f] {
			missing = append(missing, f)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	shown := missing
	if len(shown) > 5 {
		shown = shown[:5]
	}
	return []string{fmt.Sprintf("%s lacks %d of the %d Go test files that Git lists in cmd/, internal/ and web/ (%s): the "+
		"stage test would not run them, and go test ./... would still pass. Let them in again in .dockerignore (no line "+
		"such as **/*_test.go) and in the COPY lines of the stage source", where, len(missing), len(want),
		strings.Join(shown, ", "))}
}

// buildLine is the text of a line of `docker buildx build --progress plain`: #<step> <seconds> <text>.
var buildLine = regexp.MustCompile(`^#[0-9]+ [0-9]+\.[0-9]+ (.*)$`)

// testOutputProblems reads the result lines of go test in the output of a build of the stage test
// (task 055): each package that has tests (packages, from go list) must have its line ok, without
// [no tests to run], and none may be [no test files]. It returns the packages with ok.
func testOutputProblems(output string, packages []string) ([]string, []string) {
	status := map[string]string{} // package -> the rest of its result line
	for _, line := range strings.Split(output, "\n") {
		m := buildLine.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		f := strings.Fields(m[1])
		if len(f) >= 2 && (f[0] == "ok" || f[0] == "?" || f[0] == "FAIL") {
			status[f[1]] = strings.Join(f, " ")
		}
	}
	if len(packages) == 0 {
		return nil, []string{"go list found no package with tests in cmd/, internal/ and web/"}
	}
	var ok, p []string
	for _, pkg := range packages {
		s, found := status[pkg]
		switch {
		case !found:
			p = append(p, fmt.Sprintf("the stage test printed no result for %s, which has tests: go test ./... did not test "+
				"it (cached, skipped or not run)", pkg))
		case strings.Contains(s, "[no test files]"):
			p = append(p, fmt.Sprintf("the stage test printed %q for %s, which has tests: they did not reach the stage", s, pkg))
		case strings.Contains(s, "[no tests to run]"):
			p = append(p, fmt.Sprintf("the stage test printed %q for %s: its tests compiled and none ran (GOFLAGS=-run=^$, "+
				"for one)", s, pkg))
		case !strings.HasPrefix(s, "ok "):
			p = append(p, fmt.Sprintf("the stage test printed %q for %s", s, pkg))
		default:
			ok = append(ok, pkg)
		}
	}
	return ok, p
}

// speedSetProblems compares the lines of the speed block of .dockerignore, in any order, with the
// names that the baits plant (speedBaitFolders), and says what to change.
func speedSetProblems(block []string) []string {
	want := map[string]bool{}
	for _, f := range speedBaitFolders {
		want["**/"+f] = true
	}
	got := map[string]bool{}
	for _, l := range block {
		got[l] = true
	}
	var p []string
	for _, l := range sortedKeys(want) {
		if !got[l] {
			p = append(p, fmt.Sprintf("the speed block of .dockerignore lacks %s, which speedBaitFolders plants: add it "+
				"back (with its folder line %s/** near the end), or take its name out of speedBaitFolders in "+
				"test/containers/checks_test.go in the same commit", l, l))
		}
	}
	for _, l := range sortedKeys(got) {
		if !want[l] {
			p = append(p, fmt.Sprintf("the speed block of .dockerignore has %s, which speedBaitFolders does not plant: add "+
				"its name to speedBaitFolders in test/containers/checks_test.go in the same commit, so that the baits prove "+
				"it, or take it out of the speed block", l))
		}
	}
	return p
}

// --- Compose ----------------------------------------------------------------------------------

func decodeServices(s string) (map[string]map[string]any, error) {
	var cfg struct {
		Services map[string]map[string]any `json:"services"`
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("docker compose config: %w", err)
	}
	return cfg.Services, nil
}

// str returns a JSON scalar as text: numbers as written, strings as they are.
func str(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

func strList(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = str(e)
		}
		return out
	}
	return nil
}

func hasAll(opts string, want ...string) bool {
	set := map[string]bool{}
	for _, o := range strings.Split(opts, ",") {
		set[strings.TrimSpace(o)] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

// composeProblems checks one service of `docker compose config --format json`.
func composeProblems(svc map[string]any, l limits) []string {
	var p []string
	eq := func(key, want string) {
		if got := str(svc[key]); got != want {
			p = append(p, fmt.Sprintf("%s = %q, want %q", key, got, want))
		}
	}
	if cpus, err := strconv.ParseFloat(str(svc["cpus"]), 64); err != nil || int64(cpus*1e9) != l.nanoCPUs {
		p = append(p, fmt.Sprintf("cpus = %q, want %s (DEV_CPUS)", str(svc["cpus"]), l.cpus))
	}
	eq("mem_limit", strconv.FormatInt(l.memory, 10))
	eq("memswap_limit", strconv.FormatInt(l.memory, 10))
	eq("pids_limit", strconv.FormatInt(l.pids, 10))
	nofile, _ := svc["ulimits"].(map[string]any)
	nf, _ := nofile["nofile"].(map[string]any)
	if str(nf["soft"]) != strconv.FormatInt(l.nofileSoft, 10) || str(nf["hard"]) != strconv.FormatInt(l.nofileHard, 10) {
		p = append(p, fmt.Sprintf("ulimits.nofile = %v, want soft %d and hard %d", nofile["nofile"], l.nofileSoft, l.nofileHard))
	}
	eq("read_only", "true")
	eq("user", serviceUser)
	eq("ipc", "none")
	if drop := strList(svc["cap_drop"]); len(drop) != 1 || drop[0] != "ALL" {
		p = append(p, fmt.Sprintf("cap_drop = %v, want [ALL]", drop))
	}
	if add := strList(svc["cap_add"]); len(add) > 0 {
		p = append(p, fmt.Sprintf("cap_add = %v, want none", add))
	}
	if str(svc["privileged"]) == "true" {
		p = append(p, "privileged is set")
	}
	for _, key := range []string{"network_mode", "pid", "userns_mode"} {
		if str(svc[key]) == "host" {
			p = append(p, key+" is host")
		}
	}
	if !contains(strList(svc["security_opt"]), "no-new-privileges:true") {
		p = append(p, fmt.Sprintf("security_opt = %v, want no-new-privileges:true", strList(svc["security_opt"])))
	}
	tmpfs := map[string]string{}
	for _, e := range strList(svc["tmpfs"]) {
		dir, opts, _ := strings.Cut(e, ":")
		tmpfs[dir] = opts
	}
	for _, dir := range []string{"/run", "/tmp"} {
		if opts, ok := tmpfs[dir]; !ok || !hasAll(opts, "noexec", "nosuid", "nodev") {
			p = append(p, fmt.Sprintf("tmpfs %s = %q, want noexec,nosuid,nodev", dir, opts))
		}
	}
	// A health check in Compose replaces the one of the image.
	if hc, ok := svc["healthcheck"].(map[string]any); ok {
		if str(hc["disable"]) == "true" {
			p = append(p, "healthcheck is disabled; want the health check of specs/003")
		} else {
			if _, set := hc["test"]; set {
				p = append(p, healthProblems("Compose", strList(hc["test"]))...)
			}
			p = append(p, composeHealthTimingProblems(hc)...)
		}
	}
	logging, _ := svc["logging"].(map[string]any)
	opts, _ := logging["options"].(map[string]any)
	if str(logging["driver"]) != logDriver || str(opts["max-size"]) != logMaxSize || str(opts["max-file"]) != logMaxFile {
		p = append(p, fmt.Sprintf("logging = %v, want driver %s with max-size %s and max-file %s", svc["logging"],
			logDriver, logMaxSize, logMaxFile))
	}
	ports, _ := svc["ports"].([]any)
	for _, e := range ports {
		port, _ := e.(map[string]any)
		hostIP, published := str(port["host_ip"]), str(port["published"])
		if hostIP != bindAddress {
			p = append(p, fmt.Sprintf("port %s/%s is published on %q, want %s", str(port["target"]),
				str(port["protocol"]), hostIP, bindAddress))
		}
		if !above1024(published) {
			p = append(p, fmt.Sprintf("port %s/%s is published on host port %q, want above 1024",
				str(port["target"]), str(port["protocol"]), published))
		}
	}
	return p
}

// composeHealthTimingProblems checks the timing of a health check of Compose: what it sets
// replaces the value of the image, and what it leaves out comes from the image.
func composeHealthTimingProblems(hc map[string]any) []string {
	var p []string
	for _, f := range []struct {
		key  string
		want time.Duration
	}{{"interval", specHealthTiming.interval}, {"timeout", specHealthTiming.timeout},
		{"start_period", specHealthTiming.startPeriod}, {"start_interval", specHealthTiming.startInterval}} {
		v, set := hc[f.key]
		if !set {
			continue
		}
		if d, err := time.ParseDuration(str(v)); err != nil || d != f.want {
			p = append(p, fmt.Sprintf("Compose healthcheck %s = %q, want %s", f.key, str(v), f.want))
		}
	}
	if v, set := hc["retries"]; set && str(v) != strconv.Itoa(specHealthTiming.retries) {
		p = append(p, fmt.Sprintf("Compose healthcheck retries = %q, want %d", str(v), specHealthTiming.retries))
	}
	return p
}

// above1024 reports whether a published port, or every port of a range "a-b", is above 1024.
func above1024(published string) bool {
	lo, hi, isRange := strings.Cut(published, "-")
	if !isRange {
		hi = lo
	}
	a, err1 := strconv.Atoi(lo)
	b, err2 := strconv.Atoi(hi)
	return err1 == nil && err2 == nil && a > 1024 && b >= a
}

func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

// --- Build context --------------------------------------------------------------------------------

// copyTree copies the regular files of a list, relative to src, into dst.
func copyTree(src, dst string, files []string) error {
	for _, f := range files {
		if f == "" {
			continue
		}
		info, err := os.Lstat(filepath.Join(src, f))
		if err != nil || !info.Mode().IsRegular() {
			continue // deleted from the working tree, or not a regular file
		}
		data, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dst, f)), 0o755); err != nil {
			return err
		}
		//nolint:gosec // G703: paths listed by git ls-files, written into a temporary copy
		if err := os.WriteFile(filepath.Join(dst, f), data, info.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}

// baitDirs are the folders of the build context that the Dockerfile copies from, and the
// folders of which only some files may reach the context (docs/, deploy/).
var baitDirs = []string{"cmd", "internal", "internal/config", "web", "web/src",
	"docs", "docs/sub", "deploy", "deploy/dev", "deploy/examples"}

// contextOutside are the only files of the build context outside cmd/, internal/ and web/
// (.dockerignore), and the only ones the source stage of the Dockerfile copies from outside
// them: written here, not read from .dockerignore, which is what the test checks.
var contextOutside = []string{"deploy/dev/config.yaml", "deploy/examples/config.yaml", "docs/logging.md", "go.mod", "go.sum"}

// inSourceFolders reports whether a path of the build context is in cmd/, internal/ or web/.
func inSourceFolders(p string) bool {
	return strings.HasPrefix(p, "cmd/") || strings.HasPrefix(p, "internal/") || strings.HasPrefix(p, "web/")
}

// outsideProblems compares the files of a listing outside cmd/, internal/ and web/ with
// contextOutside.
func outsideProblems(where string, files []string) []string {
	var p []string
	got := map[string]bool{}
	for _, f := range files {
		if !inSourceFolders(f) {
			got[f] = true
		}
	}
	want := map[string]bool{}
	for _, f := range contextOutside {
		want[f] = true
		if !got[f] {
			p = append(p, fmt.Sprintf("%s lacks %s. If the file was removed or moved on purpose, update contextOutside in "+
				"test/containers/checks_test.go (and the source stage of the Dockerfile); otherwise let it in again by its "+
				"full path in .dockerignore", where, f))
		}
	}
	for _, f := range sortedKeys(got) {
		if !want[f] {
			p = append(p, fmt.Sprintf("%s reached %s; outside cmd/, internal/ and web/ only %s may. If a test needs it, "+
				"let it in by its full path in .dockerignore, copy it in the source stage of the Dockerfile and add it to "+
				"contextOutside in test/containers/checks_test.go; otherwise keep it out with .dockerignore", f, where,
				strings.Join(contextOutside, ", ")))
		}
	}
	return p
}

// baitNames are the files planted in each folder of baitDirs. The first groups come from
// tasks 022, 026 and 032 (names in any case, copies with a suffix) and must be ignored by
// Git (mustBeIgnored).
var baitNames = []string{
	".env.local", "bait.key", "bait.pem", "bait.db", "logs/bait.log",
	".grill/bait", ".netrc", "id_rsa", "id_ed25519", "bait.crt", "credentials.json", "htpasswd", "bait.kdbx",
	"bait.token", ".npmrc",
	"upper.KEY", "Upper.Pem", "id_rsa.old", "bait.key.old", "bait.pem.1", "bait.crt.old", "bait.token.old",
	// Other files of .gitignore.
	".env.production", "bait.p12", "bait.pfx", "bait.jks", "secrets/bait", "bait.db-wal", "bait.mmdb",
	"bait.dump", "bait.sql.gz", "bait.bak", "bait.log", "bait.prof", "bait.test", "bait.out", "coverage.bait",
	"go.work", ".DS_Store", ".idea/bait", "CLAUDE.local.md", "node_modules/bait",
	// Files that Git versions: in docs/ and deploy/, they must stay out of the build context.
	"x.md", "x.yaml",
}

// mustIgnore is the number of leading entries of baitNames that Git must ignore.
const mustIgnore = 22

// plantBaits writes each bait into each folder of baitDirs of dir, except where a file of
// the copy already exists (such as the versioned web/.npmrc), and returns their paths.
func plantBaits(t *testing.T, dir, marker string) []string {
	t.Helper()
	var paths []string
	for _, d := range baitDirs {
		for _, n := range baitNames {
			rel := d + "/" + n
			full := filepath.Join(dir, rel)
			if _, err := os.Lstat(full); err == nil {
				continue
			}
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte("udns-bait "+marker+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			paths = append(paths, rel)
		}
	}
	return paths
}

// mustBeIgnored returns the planted paths whose names are among the first mustIgnore baits.
func mustBeIgnored(paths []string) []string {
	want := map[string]bool{}
	for _, n := range baitNames[:mustIgnore] {
		want[n] = true
	}
	var out []string
	for _, p := range paths {
		for _, d := range baitDirs {
			if n, ok := strings.CutPrefix(p, d+"/"); ok && want[n] {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// speedBaitBases are the folders of the build context where the speed baits are planted:
// those let in by .dockerignore, with and without the exceptions for code files.
var speedBaitBases = []string{"cmd", "internal", "web", "web/src"}

// speedBaitFolders are the names of the speed block of .dockerignore, written here, not read
// from it: in each base, a folder with each of them is planted. TestBaits holds the names that must
// be here.
var speedBaitFolders = []string{"node_modules", ".cache", ".git"}

// speedBaitFixed are folders of output that stay out by their path only (web/dist, web/coverage);
// a name added to the speed block without its folder line lets their files in (task 049).
var speedBaitFixed = []string{"web/dist", "web/coverage"}

// speedBaitNames are the files planted in each speed folder: names that an exception of
// .dockerignore lets back in (id_rsa.pub, code files, a code file named like a key), also
// deeper in the folder.
var speedBaitNames = []string{"id_rsa.pub", "bait.go", "x.key.go", "bait.ts", "pkg/bait.go", "pkg/id_ed25519.pub",
	"pkg/sub/x.pem.go"}

// plantSpeedBaits writes the speed baits into dir and returns their paths. None of them may
// reach the build context, whatever Git does with it (Git never looks into a .git folder).
func plantSpeedBaits(t *testing.T, dir, marker string) []string {
	t.Helper()
	var folders []string
	for _, b := range speedBaitBases {
		for _, f := range speedBaitFolders {
			folders = append(folders, b+"/"+f)
		}
	}
	folders = append(folders, speedBaitFixed...)
	var paths []string
	for _, f := range folders {
		for _, n := range speedBaitNames {
			rel := f + "/" + n
			full := filepath.Join(dir, rel)
			if _, err := os.Lstat(full); err == nil {
				continue
			}
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte("udns-bait "+marker+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			paths = append(paths, rel)
		}
	}
	return paths
}

// speedMarker starts the comment of the speed block of .dockerignore.
const speedMarker = "# Speed only"

// speedBlockProblems checks the speed block of .dockerignore (task 049): the paragraph right
// after the allowlist, which starts with speedMarker. Its lines exclude large folders early, so
// that loading the build context is fast; a later exception with a wildcard
// (!cmd/**/[0-9A-Za-z]*.go) would let files of such a folder back in, and only a folder line
// <name>/** after the last exception with a wildcard keeps them out (the exceptions for test
// files, at the very end, name one file each). So every line of the block needs one, and the
// allowlist paragraph holds only * and exceptions. It returns the lines of the block.
func speedBlockProblems(dockerignore string) ([]string, []string) {
	type line struct {
		text    string
		comment bool
	}
	var paragraphs [][]line
	var cur []line
	lastException := -1
	var patterns []string // every pattern line, in order
	for _, raw := range strings.Split(dockerignore, "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			if len(cur) > 0 {
				paragraphs = append(paragraphs, cur)
				cur = nil
			}
			continue
		}
		comment := strings.HasPrefix(l, "#")
		cur = append(cur, line{l, comment})
		if !comment {
			if strings.HasPrefix(l, "!") && strings.ContainsAny(l, "*?[") {
				lastException = len(patterns)
			}
			patterns = append(patterns, l)
		}
	}
	if len(cur) > 0 {
		paragraphs = append(paragraphs, cur)
	}
	pats := func(par []line) []string {
		var out []string
		for _, l := range par {
			if !l.comment {
				out = append(out, l.text)
			}
		}
		return out
	}
	allow := -1
	for i, par := range paragraphs {
		if contains(pats(par), "*") {
			allow = i
			break
		}
	}
	if allow < 0 {
		return nil, []string{"no line * (the allowlist) found"}
	}
	var p []string
	for j, l := range pats(paragraphs[allow]) {
		if (j == 0) != (l == "*") || (j > 0 && !strings.HasPrefix(l, "!")) {
			p = append(p, fmt.Sprintf("the allowlist paragraph has %q; it must hold * first and then exceptions only", l))
		}
	}
	speed := -1
	for i := allow + 1; i < len(paragraphs); i++ {
		if len(pats(paragraphs[i])) > 0 {
			speed = i
			break
		}
	}
	if speed < 0 || !strings.HasPrefix(paragraphs[speed][0].text, speedMarker) {
		return nil, append(p, fmt.Sprintf("the paragraph after the allowlist must be the speed block, whose comment starts "+
			"with %q; if it was removed or moved on purpose, change speedBlockProblems in test/containers/checks_test.go",
			speedMarker))
	}
	block := pats(paragraphs[speed])
	after := map[string]bool{}
	for _, l := range patterns[lastException+1:] {
		after[l] = true
	}
	for _, l := range block {
		switch {
		case strings.HasPrefix(l, "!"):
			p = append(p, fmt.Sprintf("the speed block has the exception %q; it holds exclusions only", l))
		case !after[l+"/**"]:
			example := l + "/pkg/bait.go"
			if name, ok := strings.CutPrefix(l, "**/"); ok {
				example = "cmd/x/" + name + "/pkg/bait.go"
			}
			p = append(p, fmt.Sprintf("the speed block has %s, but no line %s/** comes after the last exception with a "+
				"wildcard, which would let files of such a folder back in (%s). Add %s/** to the block of folders "+
				"near the end, or take %s out of the speed block", l, l, example, l, l))
		}
	}
	return block, p
}

// --- Image ----------------------------------------------------------------------------------------

type tarEntry struct {
	name     string
	mode     int64
	uid, gid int
	dir      bool
	regular  bool
	size     int64
}

func readTar(r io.Reader) ([]tarEntry, error) {
	var entries []tarEntry
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return entries, nil
		}
		if err != nil {
			return nil, err
		}
		entries = append(entries, tarEntry{
			name: strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/"), mode: h.Mode & 0o7777,
			uid: h.Uid, gid: h.Gid, dir: h.Typeflag == tar.TypeDir, regular: h.Typeflag == tar.TypeReg, size: h.Size,
		})
	}
}

// tarFile returns the content of the first regular file of a tar stream (docker cp).
func tarFile(r io.Reader) (string, error) {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err != nil {
			return "", fmt.Errorf("no file in the archive: %w", err)
		}
		if h.Typeflag == tar.TypeReg {
			var b bytes.Buffer
			if _, err := io.Copy(&b, tr); err != nil { //nolint:gosec // G110: a log file of the test container
				return "", err
			}
			return b.String(), nil
		}
	}
}

const binaryPath = "usr/local/bin/udns-server"

var shells = map[string]bool{"sh": true, "bash": true, "ash": true, "dash": true, "zsh": true, "busybox": true}

// dockerCreated are the entries that Docker adds to every container, which `docker export`
// lists although the image does not have them.
var dockerCreated = map[string]bool{
	".dockerenv": true, "etc/hostname": true, "etc/hosts": true, "etc/resolv.conf": true, "etc/mtab": true,
	"dev": true, "proc": true, "sys": true,
}

func isDockerCreated(name string) bool {
	return dockerCreated[name] || strings.HasPrefix(name, "dev/") || strings.HasPrefix(name, "proc/") ||
		strings.HasPrefix(name, "sys/")
}

// imageProblems checks the files of `docker export`: no shell, the binary is the only
// executable, owned by root and not writable, and /data belongs to the service user.
func imageProblems(entries []tarEntry) []string {
	var p []string
	foundBinary, foundData := false, false
	for _, e := range entries {
		if isDockerCreated(e.name) && (e.size == 0 || e.dir) {
			continue
		}
		if shells[filepath.Base(e.name)] {
			p = append(p, "the image has a shell: /"+e.name)
		}
		switch {
		case e.name == binaryPath:
			foundBinary = true
			if e.mode != 0o555 || e.uid != 0 || e.gid != 0 {
				p = append(p, fmt.Sprintf("/%s is %04o owned by %d:%d, want 0555 owned by 0:0", e.name, e.mode, e.uid, e.gid))
			}
		case e.name == "data":
			foundData = true
			if e.uid != 10001 || e.mode&0o002 != 0 {
				p = append(p, fmt.Sprintf("/data is %04o owned by %d:%d, want the service user and not writable by others",
					e.mode, e.uid, e.gid))
			}
		case e.regular && e.mode&0o111 != 0:
			p = append(p, fmt.Sprintf("/%s is executable (%04o); the binary must be the only program", e.name, e.mode))
		}
		if (e.dir || e.regular) && (e.name == "etc" || strings.HasPrefix(e.name, "etc/")) && e.mode&0o022 != 0 {
			p = append(p, fmt.Sprintf("/%s is writable by group or others (%04o)", e.name, e.mode))
		}
	}
	if !foundBinary {
		p = append(p, "/"+binaryPath+" is missing")
	}
	if !foundData {
		p = append(p, "/data is missing")
	}
	return p
}

// --- Running containers -------------------------------------------------------------------------

// inspectProblems checks the HostConfig of a running container.
func inspectProblems(c container, l limits) []string {
	var p []string
	h := c.HostConfig
	if h.NanoCPUs != l.nanoCPUs {
		p = append(p, fmt.Sprintf("NanoCpus = %d, want %d", h.NanoCPUs, l.nanoCPUs))
	}
	if h.Memory != l.memory || h.MemorySwap != l.memory {
		p = append(p, fmt.Sprintf("Memory = %d and MemorySwap = %d, want both %d (no swap)", h.Memory, h.MemorySwap, l.memory))
	}
	if h.PidsLimit == nil || *h.PidsLimit != l.pids {
		p = append(p, fmt.Sprintf("PidsLimit = %v, want %d", h.PidsLimit, l.pids))
	}
	nofile := false
	for _, u := range h.Ulimits {
		if u.Name == "nofile" {
			nofile = u.Soft == l.nofileSoft && u.Hard == l.nofileHard
		}
	}
	if !nofile {
		p = append(p, fmt.Sprintf("Ulimits = %v, want nofile %d/%d", h.Ulimits, l.nofileSoft, l.nofileHard))
	}
	if !h.ReadonlyRootfs {
		p = append(p, "ReadonlyRootfs is false")
	}
	if c.Config.User != serviceUser {
		p = append(p, fmt.Sprintf("Config.User = %q, want %q", c.Config.User, serviceUser))
	}
	if len(h.CapDrop) != 1 || h.CapDrop[0] != "ALL" || len(h.CapAdd) > 0 || h.Privileged {
		p = append(p, fmt.Sprintf("CapDrop = %v, CapAdd = %v, Privileged = %v; want [ALL], none, false",
			h.CapDrop, h.CapAdd, h.Privileged))
	}
	if !contains(h.SecurityOpt, "no-new-privileges:true") {
		p = append(p, fmt.Sprintf("SecurityOpt = %v, want no-new-privileges:true", h.SecurityOpt))
	}
	for _, dir := range []string{"/run", "/tmp"} {
		if opts, ok := h.Tmpfs[dir]; !ok || !hasAll(opts, "noexec", "nosuid", "nodev") {
			p = append(p, fmt.Sprintf("Tmpfs %s = %q, want noexec,nosuid,nodev", dir, opts))
		}
	}
	if h.IpcMode != "none" {
		p = append(p, fmt.Sprintf("IpcMode = %q, want none", h.IpcMode))
	}
	if h.PidMode == "host" || h.NetworkMode == "host" {
		p = append(p, "PidMode or NetworkMode is host")
	}
	if h.LogConfig.Type != logDriver || h.LogConfig.Config["max-size"] != logMaxSize || h.LogConfig.Config["max-file"] != logMaxFile {
		p = append(p, fmt.Sprintf("LogConfig = %+v, want %s with max-size %s and max-file %s", h.LogConfig,
			logDriver, logMaxSize, logMaxFile))
	}
	if c.State.Health == nil || c.State.Health.Status != "healthy" {
		p = append(p, "State.Health.Status is not healthy")
	}
	p = append(p, healthcheckProblems("container", c.Config.Healthcheck)...)
	for port, binds := range c.NetworkSettings.Ports {
		for _, b := range binds {
			if b.HostIP != bindAddress || !above1024(b.HostPort) {
				p = append(p, fmt.Sprintf("port %s is published on %s:%s, want %s above 1024", port, b.HostIP,
					b.HostPort, bindAddress))
			}
		}
	}
	return p
}

func publishedPorts(c container) string {
	var out []string
	for _, port := range sortedKeys(c.NetworkSettings.Ports) {
		for _, b := range c.NetworkSettings.Ports[port] {
			out = append(out, fmt.Sprintf("%s:%s->%s", b.HostIP, b.HostPort, port))
		}
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, " ")
}

// --- Probe ----------------------------------------------------------------------------------------

// record is one line of the output of test/containers/probe.
type record struct {
	Check  string `json:"check"`
	Path   string `json:"path"`
	OK     bool   `json:"ok"`
	Value  string `json:"value"`
	Detail string `json:"detail"`
}

func decodeRecords(s string) ([]record, error) {
	var recs []record
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var r record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, fmt.Errorf("probe output %q: %w", sc.Text(), err)
		}
		recs = append(recs, r)
	}
	if len(recs) == 0 {
		return nil, errors.New("the probe printed nothing")
	}
	return recs, sc.Err()
}

// find returns the last record with the given check and path (the last mount of "/" is
// the one in effect), or an empty record.
func find(recs []record, check, path string) record {
	var found record
	for _, r := range recs {
		if r.Check == check && r.Path == path {
			found = r
		}
	}
	return found
}

const noCaps = "0000000000000000"

// processProblems checks the identity, capabilities, root mount and open file limits of a
// process (read from /proc/<pid>/limits).
func processProblems(recs []record, l limits) []string {
	var p []string
	want := map[string]string{
		"Uid": "10001 10001 10001 10001", "Gid": "10001 10001 10001 10001",
		"CapInh": noCaps, "CapPrm": noCaps, "CapEff": noCaps, "CapBnd": noCaps, "CapAmb": noCaps,
		"NoNewPrivs": "1",
	}
	for _, k := range sortedKeys(want) {
		if r := find(recs, "status", k); !r.OK || r.Value != want[k] {
			p = append(p, fmt.Sprintf("%s = %q, want %q", k, r.Value, want[k]))
		}
	}
	root := find(recs, "mount", "/")
	opts, _, _ := strings.Cut(root.Detail, " ")
	if !root.OK || !hasAll(opts, "ro") {
		p = append(p, fmt.Sprintf("the root is mounted %q, want ro", opts))
	}
	p = append(p, nofileProblems(find(recs, "limit", "nofile"), l)...)
	return p
}

// nofileProblems checks the open files limit of a process, from /proc/<pid>/limits: the hard
// limit is the one of specs/003, and the soft limit is either the one of specs/003 or the
// hard limit minus one. The Go runtime raises the soft limit of every Go program to that at
// start (syscall/rlimit.go) and restores it for the programs it starts, so for the server,
// and for the probe, the hard limit is the one in force.
func nofileProblems(r record, l limits) []string {
	var soft, hard int64
	if _, err := fmt.Sscanf(r.Value, "%d %d", &soft, &hard); !r.OK || err != nil || hard != l.nofileHard ||
		(soft != l.nofileSoft && soft != l.nofileHard-1) {
		return []string{fmt.Sprintf("open files (Max open files of /proc/<pid>/limits) = %q %s, want hard %d and soft %d "+
			"(or %d, as the Go runtime raises it)", r.Value, r.Detail, l.nofileHard, l.nofileSoft, l.nofileHard-1)}
	}
	return nil
}

// writableDirs are the only places where the service user may write (specs/003).
var writableDirs = []string{"/data", "/run", "/tmp"}

// readOnlyInWritable are paths inside writableDirs that must still be read-only.
var readOnlyInWritable = []string{"/data/config.yaml"}

func under(path string, dirs []string) bool {
	for _, d := range dirs {
		if path == d || strings.HasPrefix(path, d+"/") {
			return true
		}
	}
	return false
}

// notTested is the constant of the same name of the probe, another program (TestNotTested).
const notTested = "not tested"

// probeProblems checks the output of `probe scan` run as a service.
func probeProblems(recs []record, peers []string, l limits, cgroup2 bool) []string {
	p := processProblems(recs, l)
	id := find(recs, "identity", "")
	groups, ok := strings.CutPrefix(id.Value, "uid=10001 gid=10001 groups=")
	for _, g := range strings.Split(groups, ",") {
		ok = ok && (g == "" || g == "10001")
	}
	if !ok {
		p = append(p, fmt.Sprintf("identity %q, want uid and gid 10001 and no other group", id.Value))
	}

	// Writing: only in /data, /run and /tmp; the three must work.
	writes := 0
	for _, r := range recs {
		switch r.Check {
		case "write":
			writes++
			if r.OK && (!under(r.Path, writableDirs) || contains(readOnlyInWritable, r.Path)) {
				p = append(p, fmt.Sprintf("%s is writable (%s); writes go only to /data, /run and /tmp", r.Path, r.Detail))
			}
		case "walk":
			p = append(p, "the walk of the file system did not finish: "+r.Detail)
		}
	}
	if writes == 0 {
		p = append(p, "the probe tried no write")
	}
	for _, d := range writableDirs {
		if r := find(recs, "write", d); !r.OK {
			p = append(p, fmt.Sprintf("%s is not writable: %s", d, r.Detail))
		}
	}
	for _, d := range []string{"/dev/shm", "/dev/mqueue"} {
		if r := find(recs, "write", d); r.OK {
			p = append(p, d+" is writable")
		}
	}
	if r := find(recs, "write", "/data/config.yaml"); r.Check == "" {
		p = append(p, "the probe did not try /data/config.yaml")
	}
	// A probe built without its checks of Linux says "not tested", which proves nothing.
	if r := find(recs, "mqueue", ""); r.OK || r.Check == "" {
		p = append(p, fmt.Sprintf("a POSIX message queue could be created (%s)", r.Detail))
	} else if strings.HasPrefix(r.Detail, notTested) {
		p = append(p, "the probe did not try to create a POSIX message queue")
	}
	for _, call := range []string{"shmget", "msgget", "semget"} {
		if r := find(recs, "sysv", call); r.OK || r.Check == "" {
			p = append(p, fmt.Sprintf("System V IPC: %s could create an object (%s)", call, r.Detail))
		}
	}

	// Execution: never in /run and /tmp (noexec), never outside the writable folders.
	for _, d := range []string{"/run", "/tmp"} {
		r := find(recs, "exec", d)
		if r.Check == "" || r.OK || !strings.Contains(r.Detail, "permission denied") {
			p = append(p, fmt.Sprintf("execution in %s: ok=%v %q, want permission denied (noexec)", d, r.OK, r.Detail))
		}
	}
	for _, r := range recs {
		if r.Check == "exec" && r.OK && !under(r.Path, []string{"/data"}) {
			p = append(p, fmt.Sprintf("a program written to %s could run", r.Path))
		}
	}

	// Files of /etc and the binary: owned by root, not writable by others.
	for _, path := range []string{"/etc", "/etc/ssl", "/etc/ssl/certs", "/etc/ssl/certs/ca-certificates.crt",
		"/usr/local/bin/udns-server"} {
		r := find(recs, "mode", path)
		mode, owner, _ := strings.Cut(r.Value, " ")
		m, err := strconv.ParseUint(mode, 8, 32)
		if !r.OK || err != nil || !strings.HasPrefix(owner, "0:0 ") || m&0o022 != 0 {
			p = append(p, fmt.Sprintf("%s is %q, want owned by 0:0 and not writable by group or others", path, r.Value))
		}
	}
	if r := find(recs, "mode", "/usr/local/bin/udns-server"); r.Value != "0555 0:0 file" {
		p = append(p, fmt.Sprintf("the binary is %q, want 0555 0:0 file", r.Value))
	}

	// Reading, certificates and names of the group.
	for _, path := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/resolv.conf", "/etc/hosts"} {
		if r := find(recs, "read", path); !r.OK {
			p = append(p, fmt.Sprintf("%s cannot be read: %s", path, r.Detail))
		}
	}
	if r := find(recs, "certs", "/etc/ssl/certs/ca-certificates.crt"); !r.OK {
		p = append(p, fmt.Sprintf("CA certificates: %q %s", r.Value, r.Detail))
	}
	if r := find(recs, "certpool", "/etc/ssl/certs/ca-certificates.crt"); !r.OK {
		p = append(p, "x509.SystemCertPool: "+r.Detail)
	}
	for _, n := range peers {
		if r := find(recs, "resolve", n); !r.OK {
			p = append(p, fmt.Sprintf("%s does not resolve: %s", n, r.Detail))
		}
	}

	// Limits seen by the process, in cgroup v2.
	if cgroup2 {
		want := map[string]string{
			"memory.max":      strconv.FormatInt(l.memory, 10),
			"memory.swap.max": "0",
			"pids.max":        strconv.FormatInt(l.pids, 10),
		}
		for _, k := range sortedKeys(want) {
			if r := find(recs, "cgroup", k); !r.OK || r.Value != want[k] {
				p = append(p, fmt.Sprintf("cgroup %s = %q (%s), want %s", k, r.Value, r.Detail, want[k]))
			}
		}
		r := find(recs, "cgroup", "cpu.max")
		var quota, period int64
		if _, err := fmt.Sscanf(r.Value, "%d %d", &quota, &period); err != nil || period <= 0 ||
			quota*1e9/period != l.nanoCPUs {
			p = append(p, fmt.Sprintf("cgroup cpu.max = %q, want %s CPU", r.Value, l.cpus))
		}
	}
	return p
}

// summarize prints the main findings of the probe, one per line.
func summarize(recs []record, cgroup2 bool) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, "    "+format+"\n", args...) }
	line("identity: %s", find(recs, "identity", "").Value)
	line("status: Uid %s, CapEff %s, CapBnd %s, NoNewPrivs %s", find(recs, "status", "Uid").Value,
		find(recs, "status", "CapEff").Value, find(recs, "status", "CapBnd").Value, find(recs, "status", "NoNewPrivs").Value)
	root := find(recs, "mount", "/")
	line("root: %s %s", root.Value, root.Detail)
	line("limits: open files %s, processes %s (soft hard, /proc/self/limits)", find(recs, "limit", "nofile").Value,
		find(recs, "limit", "nproc").Value)
	for _, path := range []string{"/etc", "/etc/ssl/certs/ca-certificates.crt", "/usr/local/bin/udns-server", "/data"} {
		line("mode %s: %s", path, find(recs, "mode", path).Value)
	}
	line("CA certificates: %s; %s", find(recs, "certs", "/etc/ssl/certs/ca-certificates.crt").Value,
		find(recs, "certpool", "/etc/ssl/certs/ca-certificates.crt").Value)
	for _, r := range recs {
		switch r.Check {
		case "read":
			line("read %s: ok=%v %s%s", r.Path, r.OK, r.Value, r.Detail)
		case "resolve":
			line("resolve %s: ok=%v %s%s", r.Path, r.OK, r.Value, r.Detail)
		case "cgroup":
			if cgroup2 {
				line("cgroup %s: %s", r.Path, r.Value)
			}
		case "exec":
			line("exec in %s: ok=%v %s", r.Path, r.OK, r.Detail)
		case "mqueue":
			line("message queue: ok=%v %s", r.OK, r.Detail)
		case "sysv":
			line("System V IPC %s: ok=%v %s", r.Path, r.OK, r.Detail)
		}
	}
	if !cgroup2 {
		line("cgroup: the Docker engine does not use cgroup v2; the limits are proven by docker inspect only")
	}
	var allowed []string
	denied := 0
	for _, r := range recs {
		if r.Check == "write" {
			if r.OK {
				allowed = append(allowed, r.Path)
			} else {
				denied++
			}
		}
	}
	line("write allowed in %d places: %s", len(allowed), strings.Join(allowed, " "))
	line("write denied in %d places", denied)
	for _, path := range []string{"/", "/etc", "/dev/shm", "/dev/mqueue", "/data/config.yaml", "/usr/local/bin/udns-server"} {
		if r := find(recs, "write", path); r.Check != "" {
			line("write %s: ok=%v %s", path, r.OK, r.Detail)
		} else {
			line("write %s: not found", path)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// startedLine returns the first JSON log line with msg "started" and config
// "/data/config.yaml": the server read the configuration and started.
func startedLine(logs string) (string, bool) {
	for _, line := range strings.Split(logs, "\n") {
		var rec struct {
			Msg    string `json:"msg"`
			Config string `json:"config"`
		}
		if json.Unmarshal([]byte(line), &rec) == nil && rec.Msg == "started" && rec.Config == "/data/config.yaml" {
			return line, true
		}
	}
	return "", false
}

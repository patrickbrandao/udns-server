// Command testreport reads the output of `go test -json` and prints it as `go test` prints
// it without -v: the result line of each package, and the whole output of each test and
// each package that failed. Then it compares the tests that were skipped with the list of
// known skips, scripts/test-skips.txt (task 039): a skip that the list does not allow for
// this run, or an entry for this run that did not skip, fails. So does a package with test files
// that passed without running a single test (task 049): a TestMain that exits 0 without calling
// m.Run, or a package whose tests are all filtered out, checks nothing either. It is used by the step
// [test] of `make check` (scripts/check-tests.sh), on the output of the run on this machine
// and of the run in the Linux container, so the tests run once.
//
// Usage:
//
//	testreport -run <run> -skips <file> -module <module path> [-package <package>] [-slow <time>] [-root] <go-test.json
//
// <run> names the run: the GOOS of this machine (darwin, linux) for the local run, or
// container for the Linux container. -root says that the tests ran as root. -package says that
// only that package ran, relative to the module: the entries of the others are not expected to
// skip. -slow names each package that took longer than that time, and changes no exit code.
//
// Exit code: 0 when every skip is allowed, every entry required by this run skipped and every
// package with test files ran a test; 3 when a skip or an entry is wrong; 4 when only a package
// ran no test; 1 when the input or the list cannot be read; 2 on a usage error.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	exitOK       = 0
	exitError    = 1
	exitUsage    = 2
	exitBadSkips = 3
	exitNoTests  = 4
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("testreport", flag.ContinueOnError)
	fs.SetOutput(errOut)
	runName := fs.String("run", "", "name of the run: darwin or linux (this machine) or container")
	skipsPath := fs.String("skips", "", "list of known skips")
	module := fs.String("module", "", "module path, removed from the package names")
	root := fs.Bool("root", false, "the tests ran as root")
	only := fs.String("package", "", "the only package of the run, relative to the module")
	slow := fs.Duration("slow", 0, "name the packages that took longer than this; 0 names none")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *runName == "" || *skipsPath == "" || *module == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(errOut, "usage: testreport -run <run> -skips <file> -module <module path> "+
			"[-package <package>] [-slow <time>] [-root] <go-test.json")
		return exitUsage
	}
	if !validRun(*runName) || *runName == "root" {
		_, _ = fmt.Fprintf(errOut, "testreport: unknown run %q; want one of %s (root is not a run)\n", *runName,
			strings.Join(runNames, ", "))
		return exitUsage
	}
	data, err := os.ReadFile(*skipsPath)
	if err != nil {
		_, _ = fmt.Fprintf(errOut, "testreport: %v\n", err)
		return exitError
	}
	known, err := parseSkips(string(data))
	if err != nil {
		_, _ = fmt.Fprintf(errOut, "testreport: %s: %v\n", *skipsPath, err)
		return exitError
	}
	if *only != "" {
		known = ofPackage(known, *only)
	}
	r := newReport(out, *module)
	readErr := r.read(in)
	if readErr != nil {
		_, _ = fmt.Fprintf(errOut, "testreport: %v\n", readErr)
		return exitError
	}
	unknown, stale := compare(r.skips, known, *runName, *root)
	r.summary(*skipsPath, *runName, unknown, stale)
	r.warnSlow(*runName, *slow)
	if len(unknown) > 0 || len(stale) > 0 {
		return exitBadSkips
	}
	if len(r.empty) > 0 {
		return exitNoTests
	}
	return exitOK
}

// --- Known skips ------------------------------------------------------------------------------

// runNames are the values of the first field of a line of the list.
var runNames = []string{"darwin", "linux", "container", "root"}

func validRun(s string) bool {
	for _, n := range runNames {
		if s == n {
			return true
		}
	}
	return false
}

// entry is one line of the list: the runs where the test skips, the package (relative to the
// module, "." for its root), the test and why it skips.
type entry struct {
	runs   []string
	pkg    string
	test   string
	reason string
	line   int
}

// parseSkips reads the list: "<runs> <package> <test> <reason>" per line, where <runs> is
// one or more of runNames, separated by commas. Blank lines and lines starting with # are
// skipped. Every entry needs a reason; a test listed twice is an error.
func parseSkips(s string) ([]entry, error) {
	var entries []entry
	seen := map[string]int{}
	for i, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			return nil, fmt.Errorf("line %d: want <runs> <package> <test> <reason>, got %q", i+1, line)
		}
		e := entry{runs: strings.Split(f[0], ","), pkg: f[1], test: f[2], reason: strings.Join(f[3:], " "), line: i + 1}
		for _, r := range e.runs {
			if !validRun(r) {
				return nil, fmt.Errorf("line %d: unknown run %q; want %s", i+1, r, strings.Join(runNames, ", "))
			}
		}
		if e.pkg != "." && (strings.HasPrefix(e.pkg, "/") || strings.HasPrefix(e.pkg, ".") || strings.Contains(e.pkg, "..")) {
			return nil, fmt.Errorf("line %d: package %q must be relative to the module (internal/log, or . for its root)", i+1, e.pkg)
		}
		key := e.pkg + " " + e.test
		if prev, ok := seen[key]; ok {
			return nil, fmt.Errorf("line %d: %s %s is already listed on line %d", i+1, e.pkg, e.test, prev)
		}
		seen[key] = i + 1
		entries = append(entries, e)
	}
	return entries, nil
}

func (e entry) has(run string) bool {
	for _, r := range e.runs {
		if r == run {
			return true
		}
	}
	return false
}

// ofPackage returns the entries of one package.
func ofPackage(known []entry, pkg string) []entry {
	var kept []entry
	for _, e := range known {
		if e.pkg == pkg {
			kept = append(kept, e)
		}
	}
	return kept
}

// skip is a test that skipped in this run.
type skip struct {
	pkg, test, reason string
}

// compare returns the skips that no entry allows for this run, and the entries that this
// run requires (they name it) but whose test did not skip. An entry for root allows a skip
// when the tests ran as root and is never required.
func compare(skips []skip, known []entry, runName string, root bool) (unknown []skip, stale []entry) {
	matched := map[int]bool{}
	for _, s := range skips {
		ok := false
		for i, e := range known {
			if e.pkg == s.pkg && e.test == s.test && (e.has(runName) || (root && e.has("root"))) {
				ok = true
				matched[i] = true
			}
		}
		if !ok {
			unknown = append(unknown, s)
		}
	}
	for i, e := range known {
		if e.has(runName) && !matched[i] {
			stale = append(stale, e)
		}
	}
	return unknown, stale
}

// --- go test -json ---------------------------------------------------------------------------

// event is one line of `go test -json` (go doc test2json). build-output events carry the
// compiler output, with ImportPath instead of Package.
type event struct {
	Action     string  `json:"Action"`
	Package    string  `json:"Package"`
	ImportPath string  `json:"ImportPath"`
	Test       string  `json:"Test"`
	Output     string  `json:"Output"`
	Elapsed    float64 `json:"Elapsed"` // seconds
}

type pkgState struct {
	failed []string             // output of the tests that failed, printed with the package
	lines  []string             // output of the package, outside its tests
	tests  map[string]*[]string // output of each test that has not ended
	order  []string             // tests in the order they started, to flush them in order
	ran    int                  // tests (and subtests, examples, fuzz seeds) that started
}

// timing is how long the tests of a package took.
type timing struct {
	pkg  string
	took time.Duration
}

type report struct {
	out      io.Writer
	module   string
	pkgs     map[string]*pkgState
	skips    []skip
	times    []timing // packages that ended
	empty    []string // packages with test files that passed without running a test
	passed   int
	failed   int
	badLines int
}

func newReport(out io.Writer, module string) *report {
	return &report{out: out, module: module, pkgs: map[string]*pkgState{}}
}

// read prints the output as it reads it and collects the skipped tests. A line that does not
// start with "{" is printed as it is (an error of the go command); a line that starts with
// "{" and is not an event is printed and makes read fail at the end, since a skip in it would
// go unseen.
func (r *report) read(in io.Reader) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "{") {
			r.print(line + "\n")
			continue
		}
		var e event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			r.print(line + "\n")
			r.badLines++
			continue
		}
		r.event(e)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	// Packages that never ended (the run was interrupted): everything they printed.
	for _, name := range sortedKeys(r.pkgs) {
		r.flushPackage(name, true)
	}
	if r.badLines > 0 {
		return fmt.Errorf("%d lines of the go test output are not JSON events (printed above)", r.badLines)
	}
	return nil
}

func (r *report) print(s string) {
	_, _ = io.WriteString(r.out, s)
}

func (r *report) pkg(name string) *pkgState {
	p, ok := r.pkgs[name]
	if !ok {
		p = &pkgState{tests: map[string]*[]string{}}
		r.pkgs[name] = p
	}
	return p
}

func (p *pkgState) test(name string) *[]string {
	t, ok := p.tests[name]
	if !ok {
		t = &[]string{}
		p.tests[name] = t
		p.order = append(p.order, name)
	}
	return t
}

func (p *pkgState) end(name string) {
	delete(p.tests, name)
}

func (r *report) event(e event) {
	switch e.Action {
	case "build-output":
		r.print(e.Output)
		return
	case "build-fail", "start":
		return
	}
	p := r.pkg(e.Package)
	if e.Test != "" {
		t := p.test(e.Test)
		switch e.Action {
		case "run":
			p.ran++
		case "output":
			*t = append(*t, e.Output)
		case "pass":
			p.end(e.Test)
		case "skip":
			r.skips = append(r.skips, skip{pkg: r.relative(e.Package), test: e.Test, reason: skipReason(*t)})
			p.end(e.Test)
		case "fail":
			for _, l := range *t {
				if !marker(l) {
					p.failed = append(p.failed, l)
				}
			}
			p.end(e.Test)
		}
		return
	}
	if e.Action == "pass" || e.Action == "fail" {
		r.times = append(r.times, timing{pkg: r.relative(e.Package), took: time.Duration(e.Elapsed * float64(time.Second))})
	}
	switch e.Action {
	case "output":
		p.lines = append(p.lines, e.Output)
	case "pass":
		r.passed++
		// "ok" is printed only for a package whose test binary ran, that is, one with test
		// files; a package without them prints "?" or, with -coverprofile, only its coverage.
		if p.ran == 0 && hasOK(p.lines) {
			r.empty = append(r.empty, r.relative(e.Package))
		}
		r.printLines(p.failed)
		r.printResult(p)
		delete(r.pkgs, e.Package)
	case "skip":
		// A package without test files.
		r.printLines(p.failed)
		r.printResult(p)
		delete(r.pkgs, e.Package)
	case "fail":
		r.failed++
		r.flushPackage(e.Package, false)
	}
}

// hasOK reports whether the output of a package has its "ok" result line.
func hasOK(lines []string) bool {
	for _, l := range lines {
		if strings.HasPrefix(l, "ok ") || strings.HasPrefix(l, "ok\t") {
			return true
		}
	}
	return false
}

// printResult prints the result line of a package that passed ("ok ...", or "? ... [no
// test files]"), or its last line when it has neither.
func (r *report) printResult(p *pkgState) {
	last := ""
	for _, l := range p.lines {
		if strings.HasPrefix(l, "ok ") || strings.HasPrefix(l, "ok\t") || strings.HasPrefix(l, "?") {
			r.print(l)
			return
		}
		if strings.TrimSpace(l) != "" && !marker(l) {
			last = l
		}
	}
	if last != "" {
		r.print(last)
	}
}

// flushPackage prints the output of the tests of a package that did not end, then the
// output of the package, and forgets it.
func (r *report) flushPackage(name string, interrupted bool) {
	p := r.pkgs[name]
	if p == nil {
		return
	}
	r.printLines(p.failed)
	for _, t := range p.order {
		if lines, ok := p.tests[t]; ok {
			r.printLines(*lines)
		}
	}
	r.printLines(p.lines)
	if interrupted {
		r.print(fmt.Sprintf("testreport: the output of %s ended before its result\n", name))
	}
	delete(r.pkgs, name)
}

// printLines prints the lines of a test or a package without the markers that only -v
// prints.
func (r *report) printLines(lines []string) {
	for _, l := range lines {
		if !marker(l) {
			r.print(l)
		}
	}
}

// marker reports whether a line is one of those that go test prints only with -v.
func marker(l string) bool {
	for _, m := range []string{"=== RUN", "=== PAUSE", "=== CONT", "=== NAME"} {
		if strings.HasPrefix(l, m) {
			return true
		}
	}
	return false
}

// skipReason returns what a skipped test printed, without the markers and its result line.
func skipReason(lines []string) string {
	var parts []string
	for _, l := range lines {
		s := strings.TrimSpace(l)
		if s == "" || marker(l) || strings.HasPrefix(s, "--- SKIP") {
			continue
		}
		parts = append(parts, s)
	}
	reason := strings.Join(parts, " | ")
	if len(reason) > 200 {
		reason = reason[:200] + "..."
	}
	if reason == "" {
		reason = "(no message)"
	}
	return reason
}

func (r *report) relative(pkg string) string {
	if pkg == r.module {
		return "."
	}
	if rel, ok := strings.CutPrefix(pkg, r.module+"/"); ok {
		return rel
	}
	return pkg
}

// summary prints the skipped tests and the verdict on them.
func (r *report) summary(skipsPath, runName string, unknown []skip, stale []entry) {
	r.print(fmt.Sprintf("\ntestreport: %d packages passed and %d failed on the run %s; %d tests skipped\n",
		r.passed, r.failed, runName, len(r.skips)))
	bad := map[string]bool{}
	for _, s := range unknown {
		bad[s.pkg+" "+s.test] = true
	}
	for _, s := range r.skips {
		mark := "known  "
		if bad[s.pkg+" "+s.test] {
			mark = "UNKNOWN"
		}
		r.print(fmt.Sprintf("  %s %s %s: %s\n", mark, s.pkg, s.test, s.reason))
	}
	if len(unknown) > 0 {
		r.print(fmt.Sprintf("testreport: %d tests skipped on the run %s without an entry for it in %s. A skipped test "+
			"checks nothing: make it run, or, when it cannot run here, add a line \"%s <package> <test> <reason>\" "+
			"to the list\n", len(unknown), runName, skipsPath, runName))
	}
	if len(r.empty) > 0 {
		r.print(fmt.Sprintf("testreport: these packages have test files but passed on the run %s without running a "+
			"single test, so they checked nothing (a TestMain that exits without calling m.Run, or tests that are all "+
			"filtered out); make their tests run:\n", runName))
		for _, p := range r.empty {
			r.print(fmt.Sprintf("  NO TESTS %s\n", p))
		}
	}
	if len(stale) > 0 {
		r.print(fmt.Sprintf("testreport: these entries of %s name the run %s, but the test did not skip there "+
			"(it ran, or is gone); remove the run from the entry, or the entry:\n", skipsPath, runName))
		for _, e := range stale {
			r.print(fmt.Sprintf("  line %d: %s %s %s\n", e.line, strings.Join(e.runs, ","), e.pkg, e.test))
		}
	}
}

// warnSlow names the packages whose tests took longer than limit, the slowest first (task 107).
func (r *report) warnSlow(runName string, limit time.Duration) {
	if limit <= 0 {
		return
	}
	times := append([]timing(nil), r.times...)
	sort.SliceStable(times, func(i, j int) bool { return times[i].took > times[j].took })
	for _, t := range times {
		if t.took <= limit {
			return
		}
		r.print(fmt.Sprintf("testreport: warning: the tests of %s took %s on the run %s, more than %s; nothing fails for "+
			"it. If they take as long with nothing else running, they grew: make them cheaper\n",
			t.pkg, t.took.Round(time.Second/10), runName, limit))
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

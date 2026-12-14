package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const module = "example.com/m"

// stream builds `go test -json` lines from (action, package, test, output) tuples.
func stream(t *testing.T, events ...[4]string) string {
	t.Helper()
	var b strings.Builder
	for _, e := range events {
		pkg := e[1]
		if pkg != "" && pkg != module {
			pkg = module + "/" + pkg
		}
		ev := event{Action: e[0], Package: pkg, Test: e[2], Output: e[3]}
		if e[0] == "build-output" {
			ev = event{Action: e[0], ImportPath: pkg, Output: e[3]}
		}
		data, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	return b.String()
}

// sample is the output of a run with a passing package, a package with a skipped and a
// failed test, a package without tests and a build failure.
func sample(t *testing.T) string {
	t.Helper()
	return stream(t,
		[4]string{"start", "a", "", ""},
		[4]string{"run", "a", "TestOK", ""},
		[4]string{"output", "a", "TestOK", "=== RUN   TestOK\n"},
		[4]string{"output", "a", "TestOK", "    a_test.go:9: noise of a passing test\n"},
		[4]string{"output", "a", "TestOK", "--- PASS: TestOK (0.00s)\n"},
		[4]string{"pass", "a", "TestOK", ""},
		[4]string{"output", "a", "", "PASS\n"},
		[4]string{"output", "a", "", "coverage: 91.0% of statements\n"},
		[4]string{"output", "a", "", "ok  \texample.com/m/a\t0.1s\tcoverage: 91.0% of statements\n"},
		[4]string{"pass", "a", "", ""},
		[4]string{"run", "b", "TestSkip", ""},
		[4]string{"output", "b", "TestSkip", "=== RUN   TestSkip\n"},
		[4]string{"output", "b", "TestSkip", "    b_test.go:5: no /dev/full on this system\n"},
		[4]string{"output", "b", "TestSkip", "--- SKIP: TestSkip (0.00s)\n"},
		[4]string{"skip", "b", "TestSkip", ""},
		[4]string{"run", "b", "TestBad", ""},
		[4]string{"output", "b", "TestBad", "=== RUN   TestBad\n"},
		[4]string{"output", "b", "TestBad", "=== PAUSE TestBad\n"},
		[4]string{"output", "b", "TestBad", "    b_test.go:7: deliberate failure\n"},
		[4]string{"output", "b", "TestBad", "--- FAIL: TestBad (0.00s)\n"},
		[4]string{"fail", "b", "TestBad", ""},
		[4]string{"output", "b", "", "FAIL\n"},
		[4]string{"output", "b", "", "FAIL\texample.com/m/b\t0.2s\n"},
		[4]string{"fail", "b", "", ""},
		[4]string{"output", "c", "", "?   \texample.com/m/c\t[no test files]\n"},
		[4]string{"skip", "c", "", ""},
		[4]string{"build-output", "d", "", "# example.com/m/d\n"},
		[4]string{"build-output", "d", "", "d/d.go:3:9: undefined: x\n"},
		[4]string{"build-fail", "d", "", ""},
		[4]string{"output", "d", "", "FAIL\texample.com/m/d [build failed]\n"},
		[4]string{"fail", "d", "", ""},
	)
}

func TestReportOutput(t *testing.T) {
	var out bytes.Buffer
	r := newReport(&out, module)
	if err := r.read(strings.NewReader("go: warning from the go command\n" + sample(t))); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"go: warning from the go command\n",
		"ok  \texample.com/m/a\t0.1s\tcoverage: 91.0% of statements\n",
		"    b_test.go:7: deliberate failure\n--- FAIL: TestBad (0.00s)\n",
		"FAIL\texample.com/m/b\t0.2s\n",
		"?   \texample.com/m/c\t[no test files]\n",
		"d/d.go:3:9: undefined: x\n",
		"FAIL\texample.com/m/d [build failed]\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"noise of a passing test", "=== RUN", "=== PAUSE", "no /dev/full", "PASS\n"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("output has %q:\n%s", unwanted, got)
		}
	}
	if len(r.skips) != 1 || r.skips[0] != (skip{pkg: "b", test: "TestSkip", reason: "b_test.go:5: no /dev/full on this system"}) {
		t.Errorf("skips = %+v", r.skips)
	}
	if r.passed != 1 || r.failed != 2 {
		t.Errorf("passed %d, failed %d; want 1 and 2", r.passed, r.failed)
	}
}

func TestReportInterrupted(t *testing.T) {
	in := stream(t,
		[4]string{"run", "x", "TestHang", ""},
		[4]string{"output", "x", "TestHang", "    x_test.go:3: still running\n"},
		[4]string{"output", "x", "", "panic: test timed out after 1s\n"},
	)
	var out bytes.Buffer
	r := newReport(&out, module)
	if err := r.read(strings.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"still running", "panic: test timed out", "ended before its result"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestReportBadLine(t *testing.T) {
	var out bytes.Buffer
	r := newReport(&out, module)
	err := r.read(strings.NewReader(`{"Action":"skip","Test":` + "\n"))
	if err == nil || !strings.Contains(err.Error(), "not JSON events") {
		t.Errorf("read = %v, want an error about lines that are not events", err)
	}
	if !strings.Contains(out.String(), `{"Action":"skip"`) {
		t.Errorf("the bad line was not printed: %q", out.String())
	}
}

func TestReportPackageResults(t *testing.T) {
	// A package that passed without an "ok" line prints its last line; a failing package
	// flushes the tests that never ended.
	in := stream(t,
		[4]string{"output", ".", "", "\texample.com/m\t\tcoverage: 0.0% of statements\n"},
		[4]string{"pass", ".", "", ""},
		[4]string{"run", "e", "TestA", ""},
		[4]string{"output", "e", "TestA", "    e_test.go:1: partial\n"},
		[4]string{"output", "e", "", "FAIL\texample.com/m/e\t0.1s\n"},
		[4]string{"fail", "e", "", ""},
	)
	in = strings.ReplaceAll(in, `"Package":"example.com/m/."`, `"Package":"example.com/m"`)
	var out bytes.Buffer
	r := newReport(&out, module)
	if err := r.read(strings.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"coverage: 0.0% of statements", "partial", "FAIL\texample.com/m/e"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if r.relative(module) != "." || r.relative("other.org/x") != "other.org/x" {
		t.Errorf("relative: %q %q", r.relative(module), r.relative("other.org/x"))
	}
}

func TestSkipReason(t *testing.T) {
	if got := skipReason([]string{"=== RUN   TestX\n", "--- SKIP: TestX (0.00s)\n"}); got != "(no message)" {
		t.Errorf("skipReason without message = %q", got)
	}
	long := skipReason([]string{strings.Repeat("x", 300) + "\n"})
	if len(long) != 203 || !strings.HasSuffix(long, "...") {
		t.Errorf("long reason = %d bytes", len(long))
	}
}

func TestParseSkips(t *testing.T) {
	list := "# comment\n\ndarwin,linux internal/log TestFileDiskFull needs a full tmpfs\ncontainer . TestRoot runs in a container\n"
	entries, err := parseSkips(list)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].test != "TestFileDiskFull" || entries[0].reason != "needs a full tmpfs" ||
		!entries[0].has("linux") || entries[0].has("container") || entries[1].pkg != "." || entries[1].line != 4 {
		t.Errorf("parseSkips = %+v", entries)
	}
	for name, bad := range map[string]string{
		"no reason":       "darwin internal/log TestX\n",
		"unknown run":     "windows internal/log TestX reason\n",
		"absolute path":   "darwin /internal/log TestX reason\n",
		"relative path":   "darwin ./internal/log TestX reason\n",
		"parent path":     "darwin internal/../x TestX reason\n",
		"listed twice":    "darwin internal/log TestX reason\nlinux internal/log TestX other\n",
		"empty run in it": "darwin, internal/log TestX reason\n",
	} {
		if _, err := parseSkips(bad); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestCompare(t *testing.T) {
	known, err := parseSkips("darwin a TestDarwin r\ncontainer a TestContainer r\nroot a TestRoot r\ndarwin,container a TestBoth r\n")
	if err != nil {
		t.Fatal(err)
	}
	skips := []skip{{pkg: "a", test: "TestDarwin"}, {pkg: "a", test: "TestBoth"}}
	if u, s := compare(skips, known, "darwin", false); len(u) != 0 || len(s) != 0 {
		t.Errorf("darwin: unknown %v, stale %v", u, s)
	}
	// TestDarwin is not allowed in the container, and TestContainer did not skip there.
	u, s := compare(skips, known, "container", false)
	if len(u) != 1 || u[0].test != "TestDarwin" || len(s) != 1 || s[0].test != "TestContainer" {
		t.Errorf("container: unknown %v, stale %v", u, s)
	}
	// A root entry allows the skip as root only, and is never required.
	rootSkip := append(append([]skip(nil), skips...), skip{pkg: "a", test: "TestRoot"})
	if u, _ := compare(rootSkip, known, "darwin", false); len(u) != 1 {
		t.Errorf("root skip without root: unknown %v", u)
	}
	if u, s := compare(rootSkip, known, "darwin", true); len(u) != 0 || len(s) != 0 {
		t.Errorf("root skip as root: unknown %v, stale %v", u, s)
	}
	// Same test name in another package.
	if u, _ := compare([]skip{{pkg: "b", test: "TestDarwin"}}, known, "darwin", false); len(u) != 1 {
		t.Errorf("other package: unknown %v", u)
	}
}

func writeSkips(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "skips.txt")
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRun(t *testing.T) {
	good := writeSkips(t, "darwin b TestSkip no /dev/full\n")
	var out, errOut bytes.Buffer
	args := []string{"-run", "darwin", "-skips", good, "-module", module}
	if code := run(args, strings.NewReader(sample(t)), &out, &errOut); code != exitOK {
		t.Fatalf("run = %d: %s\n%s", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "known   b TestSkip") || !strings.Contains(out.String(), "1 tests skipped") {
		t.Errorf("summary:\n%s", out.String())
	}

	out.Reset()
	args = []string{"-run", "container", "-skips", good, "-module", module}
	if code := run(args, strings.NewReader(sample(t)), &out, &errOut); code != exitBadSkips {
		t.Errorf("unknown skip: run = %d, want %d", code, exitBadSkips)
	}
	if !strings.Contains(out.String(), "UNKNOWN b TestSkip") || !strings.Contains(out.String(), `"container <package> <test> <reason>"`) {
		t.Errorf("unknown skip summary:\n%s", out.String())
	}

	out.Reset()
	stale := writeSkips(t, "darwin b TestSkip r\ndarwin a TestOK r\n")
	args = []string{"-run", "darwin", "-skips", stale, "-module", module}
	if code := run(args, strings.NewReader(sample(t)), &out, &errOut); code != exitBadSkips {
		t.Errorf("stale entry: run = %d, want %d", code, exitBadSkips)
	}
	if !strings.Contains(out.String(), "line 2: darwin a TestOK") {
		t.Errorf("stale summary:\n%s", out.String())
	}
}

func TestRunErrors(t *testing.T) {
	good := writeSkips(t, "")
	for name, c := range map[string]struct {
		args []string
		in   string
		code int
	}{
		"no flags":     {nil, "", exitUsage},
		"bad flag":     {[]string{"-bogus"}, "", exitUsage},
		"extra arg":    {[]string{"-run", "darwin", "-skips", good, "-module", module, "x"}, "", exitUsage},
		"unknown run":  {[]string{"-run", "windows", "-skips", good, "-module", module}, "", exitUsage},
		"root run":     {[]string{"-run", "root", "-skips", good, "-module", module}, "", exitUsage},
		"missing list": {[]string{"-run", "darwin", "-skips", filepath.Join(t.TempDir(), "x"), "-module", module}, "", exitError},
		"bad list":     {[]string{"-run", "darwin", "-skips", writeSkips(t, "darwin a T\n"), "-module", module}, "", exitError},
		"bad input":    {[]string{"-run", "darwin", "-skips", good, "-module", module}, "{broken\n", exitError},
	} {
		var out, errOut bytes.Buffer
		if code := run(c.args, strings.NewReader(c.in), &out, &errOut); code != c.code {
			t.Errorf("%s: run = %d, want %d (%s)", name, code, c.code, errOut.String())
		}
	}
}

func TestReportFailedTestWithItsPackage(t *testing.T) {
	// go test -json interleaves the events of packages: the output of a failed test is
	// printed with the result of its package, not between the lines of another one.
	in := stream(t,
		[4]string{"run", "f", "TestBad", ""},
		[4]string{"output", "f", "TestBad", "    f_test.go:2: broken\n"},
		[4]string{"output", "f", "TestBad", "--- FAIL: TestBad (0.00s)\n"},
		[4]string{"fail", "f", "TestBad", ""},
		[4]string{"output", "g", "", "ok  \texample.com/m/g\t0.1s\n"},
		[4]string{"pass", "g", "", ""},
		[4]string{"output", "f", "", "FAIL\texample.com/m/f\t0.1s\n"},
		[4]string{"fail", "f", "", ""},
	)
	var out bytes.Buffer
	if err := newReport(&out, module).read(strings.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	want := "ok  \texample.com/m/g\t0.1s\n    f_test.go:2: broken\n--- FAIL: TestBad (0.00s)\nFAIL\texample.com/m/f\t0.1s\n"
	if out.String() != want {
		t.Errorf("output:\n%q\nwant:\n%q", out.String(), want)
	}
}

func TestReportPackageWithoutTestsRun(t *testing.T) {
	// The defect of the review of task 039: a TestMain that exits 0 without calling m.Run.
	// go test prints "ok" for the package and no test starts. A package without test files
	// (with or without -coverprofile) is not one of them.
	in := stream(t,
		[4]string{"start", "h", "", ""},
		[4]string{"output", "h", "", "ok  \texample.com/m/h\t0.1s\n"},
		[4]string{"pass", "h", "", ""},
		[4]string{"output", "i", "", "ok  \texample.com/m/i\t0.1s\tcoverage: 0.0% of statements [no tests to run]\n"},
		[4]string{"pass", "i", "", ""},
		[4]string{"output", "c", "", "?   \texample.com/m/c\t[no test files]\n"},
		[4]string{"skip", "c", "", ""},
		[4]string{"output", "j", "", "\texample.com/m/j\t\tcoverage: 0.0% of statements\n"},
		[4]string{"pass", "j", "", ""},
	)
	good := writeSkips(t, "darwin b TestSkip no /dev/full\n")
	var out, errOut bytes.Buffer
	args := []string{"-run", "darwin", "-skips", good, "-module", module}
	if code := run(args, strings.NewReader(sample(t)), &out, &errOut); code != exitOK {
		t.Fatalf("sample: run = %d, want %d\n%s", code, exitOK, out.String())
	}
	out.Reset()
	args = []string{"-run", "darwin", "-skips", writeSkips(t, ""), "-module", module}
	if code := run(args, strings.NewReader(in), &out, &errOut); code != exitNoTests {
		t.Errorf("run = %d, want %d\n%s", code, exitNoTests, out.String())
	}
	for _, want := range []string{"NO TESTS h\n", "NO TESTS i\n", "without running a single test"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("summary lacks %q:\n%s", want, out.String())
		}
	}
	for _, unwanted := range []string{"NO TESTS c", "NO TESTS j"} {
		if strings.Contains(out.String(), unwanted) {
			t.Errorf("summary has %q:\n%s", unwanted, out.String())
		}
	}
	// A wrong skip is reported first, with its own exit code.
	out.Reset()
	args = []string{"-run", "container", "-skips", writeSkips(t, ""), "-module", module}
	if code := run(args, strings.NewReader(sample(t)+in), &out, &errOut); code != exitBadSkips {
		t.Errorf("unknown skip and a package without tests: run = %d, want %d", code, exitBadSkips)
	}
}

func TestRunOnePackage(t *testing.T) {
	// The entry of the package a did not skip, but only b ran. The one of b has to skip.
	list := writeSkips(t, "darwin a TestDarwin r\ndarwin b TestSkip r\n")
	var out, errOut bytes.Buffer
	args := []string{"-run", "darwin", "-skips", list, "-module", module, "-package", "b"}
	if code := run(args, strings.NewReader(sample(t)), &out, &errOut); code != exitOK {
		t.Errorf("run = %d, want %d\n%s", code, exitOK, out.String())
	}
	args[len(args)-1] = "a"
	if code := run(args, strings.NewReader(sample(t)), &out, &errOut); code != exitBadSkips {
		t.Errorf("another package: run = %d, want %d\n%s", code, exitBadSkips, out.String())
	}
}

func TestRunSlowPackages(t *testing.T) {
	in := `{"Action":"run","Package":"example.com/m/a","Test":"TestA"}
{"Action":"pass","Package":"example.com/m/a","Test":"TestA","Elapsed":900}
{"Action":"pass","Package":"example.com/m/a","Elapsed":300}
{"Action":"run","Package":"example.com/m/b","Test":"TestB"}
{"Action":"pass","Package":"example.com/m/b","Elapsed":300.12}
{"Action":"run","Package":"example.com/m/c","Test":"TestC"}
{"Action":"fail","Package":"example.com/m/c","Elapsed":1200}
`
	for limit, want := range map[string][]string{"": nil, "5m": {"c took 20m0s", "b took 5m0.1s"}, "1h": nil} {
		args := []string{"-run", "darwin", "-skips", writeSkips(t, ""), "-module", module}
		if limit != "" {
			args = append(args, "-slow", limit)
		}
		var out, errOut bytes.Buffer
		if code := run(args, strings.NewReader(in), &out, &errOut); code != exitOK {
			t.Errorf("-slow %q: run = %d, want %d: %s", limit, code, exitOK, errOut.String())
		}
		text := out.String()
		if n := strings.Count(text, "testreport: warning: "); n != len(want) {
			t.Errorf("-slow %q: %d warnings, want %d:\n%s", limit, n, len(want), text)
		}
		for _, w := range want { // in this order
			_, rest, ok := strings.Cut(text, "the tests of "+w+" on the run darwin, more than 5m0s")
			if !ok {
				t.Errorf("-slow %q: the output lacks %q, or has it too early:\n%s", limit, w, out.String())
			}
			text = rest
		}
	}
}

package main

// This file checks the allowed dependencies between packages (specs/001) and the
// allowed external libraries (D-0024) for every Go package in the module.
//
// Two views are checked, and each one catches what the other cannot see:
//
//   - the files: every Go file of the module is parsed, whatever its build tags, and
//     every package of the module that those files import is parsed too, even inside
//     folders that the walk skips (testdata/, _x/, .x/, node_modules/) or behind a
//     symbolic link;
//   - the build graph: the packages that the go command really builds for Linux amd64
//     and arm64, tests included (deps_graph_test.go), and the module graph.
//
// What counts as the standard library comes from the Go toolchain itself (go list std),
// and the module requirements come from go.mod as read by the toolchain (go mod edit
// -json). A path is never taken as standard library because of its shape: a module
// without a dot in its path, brought in by a replace directive, a workspace or a nested
// module, would otherwise pass as standard library.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// layered lists the internal packages whose internal imports are restricted, and the
// internal packages each one may import (specs/001). Subpackages belong to their parent.
var layered = map[string][]string{
	"internal/dns":    {},
	"internal/dnssec": {"internal/dns"},
	"internal/store":  {"internal/dns", "internal/dnssec"},
}

// stdlibOnly lists the packages that may use only the standard library outside the
// module: the DNS protocol is written here with only the standard library (D-0024).
var stdlibOnly = []string{"internal/dns"}

// dnssecAllowedExternal lists the external packages authorized specifically for
// internal/dnssec (D-0059: Ed448 primitives only).
var dnssecAllowedExternal = []string{"github.com/cloudflare/circl/sign/ed448"}

// certAllowedCircl lists the github.com/cloudflare/circl packages authorized
// specifically for internal/cert (D-0074, specs/025 §1: PQC SLH-DSA, ML-DSA
// expandedKey interop, ML-KEM, X-Wing, Ed448 and X448).
var certAllowedCircl = []string{
	"github.com/cloudflare/circl/sign/slhdsa",
	"github.com/cloudflare/circl/sign/ed448",
	"github.com/cloudflare/circl/sign/mldsa",
	"github.com/cloudflare/circl/dh/x448",
	"github.com/cloudflare/circl/kem/mlkem",
	"github.com/cloudflare/circl/kem/xwing",
}

// databaseOwner is the only package that accesses the database (specs/001, "Dados").
const databaseOwner = "internal/store"

// databaseChecker is the only exception (specs/001, D-0053): a program for the tests only
// (make crash), which reads without the store the database that a killed process left. The
// exception is of this exact package, and no package outside testFolder may import it.
const databaseChecker = "test/crash"

// testFolder has the programs of the tests. The product never imports anything of it.
const testFolder = "test"

// databaseImports are the import paths that give direct access to the database.
var databaseImports = []string{"database/sql", "modernc.org/sqlite"}

// forbiddenImports are DNS libraries, rejected by D-0024. They are rejected as import
// paths anywhere in the build graph and as module paths anywhere in the module graph.
var forbiddenImports = []string{
	"github.com/miekg/dns",
	"codeberg.org/miekg/dns",
	"golang.org/x/net/dns",
}

// allowedExternal lists the modules of the external libraries authorized by D-0024. A
// module is authorized only by its exact path, and its packages are the import paths
// inside it. The MMDB reader is added here by the task that chooses it; any other
// library needs a decision by the user.
var allowedExternal = []string{
	"modernc.org/sqlite",
	"golang.org/x/crypto",
	"go.yaml.in/yaml/v4",          // YAML reader, chosen in task 003
	"github.com/cloudflare/circl", // Ed448 in internal/dnssec (D-0059) and PQC/Ed448/X448 in internal/cert (D-0074)
	"github.com/quic-go/quic-go",  // QUIC / HTTP/3 transport layer only (D-0061)
}

// nativeExts are the files, besides Go files, that the go command compiles or links into
// a package: assembly, cgo sources and prebuilt objects (.syso). They are not allowed in
// the module: they reach symbols of any package without an import, and a .syso file is
// code built outside the repository.
var nativeExts = []string{
	".s", ".S", ".sx", ".syso", ".c", ".cc", ".cpp", ".cxx", ".m", ".h", ".hh", ".hpp", ".hxx",
	".f", ".F", ".for", ".f90", ".swig", ".swigcxx",
}

// linknameDirective gives a package access to a symbol of another package without an
// import, which hides the dependency from both views of this check.
const linknameDirective = "//go:linkname"

// hasPathPrefix reports whether path is prefix or is inside it.
func hasPathPrefix(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func hasAnyPrefix(path string, prefixes []string) bool {
	for _, p := range prefixes {
		if hasPathPrefix(path, p) {
			return true
		}
	}
	return false
}

// authorizedModule reports whether a module path is an authorized library (D-0024).
func authorizedModule(path string) bool {
	return slices.Contains(allowedExternal, path)
}

// runGo runs a go command, built with literal arguments by the caller, in dir and
// returns its standard output.
func runGo(cmd *exec.Cmd, dir string) ([]byte, error) {
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %s", strings.Join(cmd.Args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// stdlib returns the import paths of the standard library, as listed by the Go
// toolchain that runs the tests. The list is read once per test binary.
var stdlib = sync.OnceValues(func() (map[string]bool, error) {
	out, err := runGo(exec.CommandContext(context.Background(), "go", "list", "std"), ".")
	if err != nil {
		return nil, err
	}
	std := map[string]bool{}
	for _, line := range strings.Fields(string(out)) {
		std[line] = true
	}
	if !std["fmt"] || !std["crypto/sha256"] {
		return nil, fmt.Errorf("go list std returned %d packages, without fmt or crypto/sha256", len(std))
	}
	return std, nil
})

func stdlibSet(t *testing.T) map[string]bool {
	t.Helper()
	std, err := stdlib()
	if err != nil {
		t.Fatal(err)
	}
	return std
}

// component returns the internal component of a module-relative package path, such as
// "internal/dns" for "internal/dns/rdata", or "" for packages outside internal/.
func component(rel string) string {
	parts := strings.SplitN(rel, "/", 3)
	if len(parts) < 2 || parts[0] != "internal" {
		return ""
	}
	return parts[0] + "/" + parts[1]
}

// checkImports returns one message per forbidden import. std is the set of standard
// library packages, and pkgs maps the import path of each package of the module to the
// paths it imports.
func checkImports(module string, std map[string]bool, pkgs map[string][]string) []string {
	var problems []string
	report := func(pkg, imp, why string) {
		problems = append(problems, fmt.Sprintf("%s imports %s: %s", pkg, imp, why))
	}

	for pkg, imports := range pkgs {
		rel := strings.TrimPrefix(strings.TrimPrefix(pkg, module), "/")
		comp := component(rel)
		allowedInternal, isLayered := layered[comp]

		for _, imp := range imports {
			switch {
			case imp == "C":
				report(pkg, imp, "cgo is not allowed, binaries are built with CGO_ENABLED=0 (specs/001)")
			case hasAnyPrefix(imp, forbiddenImports):
				report(pkg, imp, "DNS libraries are not allowed (D-0024)")
			case hasAnyPrefix(imp, databaseImports) && !hasPathPrefix(rel, databaseOwner) && rel != databaseChecker:
				report(pkg, imp, "only "+databaseOwner+" accesses the database (specs/001)")
			case hasPathPrefix(imp, module+"/"+testFolder) && !hasPathPrefix(rel, testFolder):
				report(pkg, imp, "only packages of "+testFolder+"/ import the ones of "+testFolder+"/ (specs/001)")
			case hasPathPrefix(imp, module):
				impComp := component(strings.TrimPrefix(strings.TrimPrefix(imp, module), "/"))
				if isLayered && impComp != comp && !hasAnyPrefix(impComp, allowedInternal) {
					report(pkg, imp, fmt.Sprintf("%s may import only %v (specs/001)", comp, allowedInternal))
				}
			case std[imp]:
			case hasAnyPrefix(comp, stdlibOnly):
				report(pkg, imp, comp+" uses only the standard library (D-0024)")
			case comp == "internal/dnssec":
				if !hasAnyPrefix(imp, dnssecAllowedExternal) {
					report(pkg, imp, comp+" uses only the standard library and github.com/cloudflare/circl/sign/ed448 (D-0024, D-0059)")
				}
			case comp == "internal/cert" && hasPathPrefix(imp, "github.com/cloudflare/circl"):
				if !hasAnyPrefix(imp, certAllowedCircl) {
					report(pkg, imp, "internal/cert may import only authorized PQC/Ed448/X448 packages from github.com/cloudflare/circl (D-0024, D-0074)")
				}
			case hasPathPrefix(imp, "github.com/cloudflare/circl"):
				report(pkg, imp, "github.com/cloudflare/circl is authorized only in internal/dnssec (D-0059) and internal/cert (D-0074)")
			case !hasAnyPrefix(imp, allowedExternal):
				report(pkg, imp, "external library not authorized by D-0024")
			}
		}
	}

	sort.Strings(problems)
	return problems
}

// goMod is the part of go.mod that the check reads, in the format of go mod edit -json.
type goMod struct {
	Module struct {
		Path string
	}
	Require []struct {
		Path     string
		Version  string
		Indirect bool
	}
	Replace []struct {
		Old struct{ Path, Version string }
		New struct{ Path, Version string }
	}
	Tool []struct {
		Path string
	}
}

// readGoMod reads the go.mod of dir through the Go toolchain.
func readGoMod(ctx context.Context, dir string) (goMod, error) {
	var mod goMod
	out, err := runGo(exec.CommandContext(ctx, "go", "mod", "edit", "-json", "go.mod"), dir)
	if err != nil {
		return mod, err
	}
	if err := json.Unmarshal(out, &mod); err != nil {
		return mod, fmt.Errorf("go mod edit -json: %w", err)
	}
	return mod, nil
}

// checkGoMod returns one message per forbidden requirement. A replace directive can
// bring any code under any module path, so none is accepted; a module path whose first
// element has no dot can only be resolved by a replace or a workspace; a DNS library is
// rejected even as an indirect requirement; a direct requirement must be an authorized
// library (D-0024); and an indirect requirement must be required, directly or not, by
// an authorized library. reach is the set of module paths required by the authorized
// libraries, read from the module graph (deps_graph_test.go); it is nil when the graph
// could not be read, and the indirect requirements are then not judged, since the failure
// to read the graph is already a problem. A tool directive is not
// accepted: tools are pinned in the Makefile, and a tool brings modules that the build
// graph of ./... does not show.
func checkGoMod(mod goMod, reach map[string]bool) []string {
	var problems []string
	for _, r := range mod.Replace {
		problems = append(problems, fmt.Sprintf("go.mod replaces %s with %s: replace directives are not allowed (D-0024)",
			r.Old.Path, r.New.Path))
	}
	for _, r := range mod.Require {
		first, _, _ := strings.Cut(r.Path, "/")
		switch {
		case !strings.Contains(first, "."):
			problems = append(problems, fmt.Sprintf("go.mod requires %s: a module path without a dot is not a "+
				"published library (D-0024)", r.Path))
		case hasAnyPrefix(r.Path, forbiddenImports):
			problems = append(problems, fmt.Sprintf("go.mod requires %s: DNS libraries are not allowed (D-0024)", r.Path))
		case authorizedModule(r.Path):
		case !r.Indirect:
			problems = append(problems, fmt.Sprintf("go.mod requires %s: external library not authorized by D-0024",
				r.Path))
		case reach == nil:
		case !reach[r.Path]:
			problems = append(problems, fmt.Sprintf("go.mod requires %s as indirect: no authorized library requires "+
				"it (D-0024)", r.Path))
		}
	}
	for _, tool := range mod.Tool {
		problems = append(problems, fmt.Sprintf("go.mod declares tool %s: tool directives are not allowed, tools are "+
			"pinned in the Makefile and their modules escape this check (D-0024)", tool.Path))
	}
	sort.Strings(problems)
	return problems
}

// moduleRoot returns the directory of go.mod and the module path.
func moduleRoot(t *testing.T) (dir, module string) {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		module, err = readModulePath(filepath.Join(dir, "go.mod"))
		if err == nil {
			return dir, module
		}
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func readModulePath(goModPath string) (string, error) {
	f, err := os.Open(goModPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(s.Text()), "module "); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`), nil
		}
	}
	if err := s.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%s: no module directive", goModPath)
}

// skipDir reports whether the walk ignores a folder: hidden folders and those starting
// with "_", testdata/, vendor/, node_modules/ and tmp/ at the root. The Go toolchain
// ignores the same folders in ./..., except tmp/ and node_modules/, which hold local
// material and npm packages. A package inside a skipped folder is still parsed when a
// file of the module imports it (walk.follow).
func skipDir(root, path, name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" ||
		name == "vendor" || name == "node_modules" || (name == "tmp" && filepath.Dir(path) == root)
}

// walk holds what the walk over the files of the module finds.
type walk struct {
	root, module string
	fset         *token.FileSet

	// pkgs maps the import path of each package of the module to the paths it imports.
	pkgs map[string][]string
	// nested lists the go.mod and go.work files found below the root.
	nested []string
	// linkname lists the module-relative files with a //go:linkname directive.
	linkname []string
	// native maps the module-relative folder of each package to its files with an
	// extension of nativeExts.
	native map[string][]string
	// tried holds the import paths that follow already looked for.
	tried map[string]bool
}

// loadImports parses the imports of every Go file of the module, tests included, then
// the packages of the module that those files import from skipped folders or through
// symbolic links. The packages of a nested module are not part of this module and are
// not parsed.
func loadImports(root, module string) (*walk, error) {
	// WalkDir gives clean paths below the root, which skipDir compares with it.
	root = filepath.Clean(root)
	w := &walk{
		root: root, module: module, fset: token.NewFileSet(),
		pkgs: map[string][]string{}, native: map[string][]string{}, tried: map[string]bool{},
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !d.IsDir() {
			return w.file(path, filepath.ToSlash(filepath.Dir(rel)))
		}
		if path == root {
			return nil
		}
		if skipDir(root, path, d.Name()) {
			return filepath.SkipDir
		}
		for _, name := range []string{"go.mod", "go.work"} {
			if _, err := os.Stat(filepath.Join(path, name)); err == nil {
				w.nested = append(w.nested, rel+"/"+name)
			}
		}
		if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := w.follow(); err != nil {
		return nil, err
	}
	sort.Strings(w.nested)
	sort.Strings(w.linkname)
	return w, nil
}

// pkgPath returns the import path of a module-relative folder.
func (w *walk) pkgPath(dir string) string {
	if dir == "." || dir == "" {
		return w.module
	}
	return w.module + "/" + dir
}

// file records one file of the module-relative folder dir: the imports and directives
// of a Go file, or the name of a native file.
func (w *walk) file(path, dir string) error {
	rel := strings.TrimPrefix(dir+"/"+filepath.Base(path), "./")
	if slices.Contains(nativeExts, filepath.Ext(path)) {
		w.native[dir] = append(w.native[dir], rel)
		return nil
	}
	if !strings.HasSuffix(path, ".go") {
		return nil
	}
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	file, err := parser.ParseFile(w.fset, path, src, parser.ImportsOnly)
	if err != nil {
		return err
	}
	pkg := w.pkgPath(dir)
	for _, spec := range file.Imports {
		imp, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		w.pkgs[pkg] = append(w.pkgs[pkg], imp)
	}
	if _, ok := w.pkgs[pkg]; !ok {
		w.pkgs[pkg] = nil
	}
	for line := range bytes.Lines(src) {
		if bytes.HasPrefix(bytes.TrimSpace(line), []byte(linknameDirective)) {
			w.linkname = append(w.linkname, rel)
			break
		}
	}
	return nil
}

// follow parses the packages of the module that parsed files import and that the walk
// did not reach, until none is left. The folder is read through symbolic links. An
// import without a folder is left to the build graph, where the go command reports it.
func (w *walk) follow() error {
	for {
		var missing []string
		for _, imports := range w.pkgs {
			for _, imp := range imports {
				if _, ok := w.pkgs[imp]; !ok && !w.tried[imp] && hasPathPrefix(imp, w.module) {
					missing = append(missing, imp)
					w.tried[imp] = true
				}
			}
		}
		if len(missing) == 0 {
			return nil
		}
		sort.Strings(missing)
		for _, imp := range missing {
			dir := strings.TrimPrefix(strings.TrimPrefix(imp, w.module), "/")
			if dir == "" {
				dir = "."
			}
			entries, err := os.ReadDir(filepath.Join(w.root, filepath.FromSlash(dir)))
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				continue
			}
			if err != nil {
				return err
			}
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				if err := w.file(filepath.Join(w.root, filepath.FromSlash(dir), e.Name()), dir); err != nil {
					return err
				}
			}
		}
	}
}

// problems returns the native files of the Go packages and the //go:linkname directives.
func (w *walk) problems() []string {
	var problems []string
	for dir, files := range w.native {
		if _, ok := w.pkgs[w.pkgPath(dir)]; !ok {
			continue // not a Go package: the go command does not build these files
		}
		for _, f := range files {
			problems = append(problems, f+": assembly, cgo sources and prebuilt objects are not allowed in the "+
				"module, they reach other packages without an import (specs/001, D-0024)")
		}
	}
	for _, f := range w.linkname {
		problems = append(problems, f+": //go:linkname is not allowed in the module, it reaches other packages "+
			"without an import (specs/001)")
	}
	sort.Strings(problems)
	return problems
}

// moduleReport is the result of checkModule.
type moduleReport struct {
	problems []string
	// walked maps each package found in the files to its imports.
	walked map[string][]string
	// built maps each platform to the packages of the module in its build graph.
	built map[string]map[string][]string
}

// checkModule runs every check on the module rooted at root. Failures of the go
// commands that read the build and module graphs are problems: without the graph, the
// module cannot be cleared.
func checkModule(ctx context.Context, root string, std map[string]bool) (moduleReport, error) {
	var r moduleReport
	mod, err := readGoMod(ctx, root)
	if err != nil {
		return r, err
	}
	w, err := loadImports(root, mod.Module.Path)
	if err != nil {
		return r, err
	}
	r.walked = w.pkgs

	reach, graphProblems := checkModuleGraph(ctx, root, mod.Module.Path)
	r.problems = append(r.problems, graphProblems...)
	r.problems = append(r.problems, checkGoMod(mod, reach)...)
	if _, err := os.Stat(filepath.Join(root, "go.work")); err == nil {
		r.problems = append(r.problems, "go.work: workspaces are not allowed, they bring modules from outside go.mod (D-0024)")
	}
	r.problems = append(r.problems, workspaceProblems(ctx, root)...)
	if _, err := os.Stat(filepath.Join(root, "vendor")); err == nil {
		r.problems = append(r.problems, "vendor: vendored packages are not allowed, the go command builds them "+
			"instead of the module cache, out of reach of the module checks (D-0024)")
	}
	for _, n := range w.nested {
		r.problems = append(r.problems, n+": nested modules and workspaces are not allowed, their packages escape "+
			"this check (D-0024)")
	}
	r.problems = append(r.problems, w.problems()...)
	fromFiles := checkImports(mod.Module.Path, std, w.pkgs)
	r.problems = append(r.problems, fromFiles...)

	built, buildProblems := checkBuildGraphs(ctx, root, mod.Module.Path, std, reach)
	r.built = built
	for _, p := range buildProblems {
		if !slices.Contains(fromFiles, p.message) {
			r.problems = append(r.problems, p.String())
		}
	}
	return r, nil
}

func TestPackageDependencies(t *testing.T) {
	root, module := moduleRoot(t)
	r, err := checkModule(t.Context(), root, stdlibSet(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.walked[module+"/cmd/udns-server"]; !ok {
		t.Fatalf("cmd/udns-server not found among %d packages: the walk is broken", len(r.walked))
	}
	for _, platform := range platforms {
		pkgs, ok := r.built[platform]
		if !ok {
			continue // the failure of go list is among the problems
		}
		if _, ok := pkgs[module+"/cmd/udns-server"]; !ok {
			t.Errorf("cmd/udns-server not found in the build graph of %s: the graph check is broken", platform)
		}
	}
	if len(r.built) == 0 && len(r.problems) == 0 {
		t.Error("no build graph and no problem: the graph check is broken")
	}
	for _, p := range r.problems {
		t.Error(p)
	}
}

func TestStdlib(t *testing.T) {
	std := stdlibSet(t)
	for _, p := range []string{"fmt", "crypto/hmac", "encoding/binary", "net/netip", "testing"} {
		if !std[p] {
			t.Errorf("%s is not in the standard library list", p)
		}
	}
	for _, p := range []string{"dnslib", "dns", "yaml", "golang.org/x/crypto/argon2", "C"} {
		if std[p] {
			t.Errorf("%s is in the standard library list", p)
		}
	}
}

func TestCheckImports(t *testing.T) {
	const m = "example.com/udns"
	std := stdlibSet(t)
	tests := []struct {
		name    string
		pkg     string
		imports []string
		wantErr string
	}{
		{name: "dns uses stdlib", pkg: m + "/internal/dns", imports: []string{"crypto/hmac", "encoding/binary"}},
		{name: "dns subpackage imports dns", pkg: m + "/internal/dns/rdata", imports: []string{m + "/internal/dns"}},
		{name: "dns imports store", pkg: m + "/internal/dns", imports: []string{m + "/internal/store"}, wantErr: "internal/dns may import only []"},
		{name: "dns imports external", pkg: m + "/internal/dns", imports: []string{"golang.org/x/crypto/ed25519"}, wantErr: "only the standard library"},
		{name: "dns imports module without dot", pkg: m + "/internal/dns", imports: []string{"dnslib"}, wantErr: "only the standard library"},
		{name: "dnssec imports module without dot", pkg: m + "/internal/dnssec", imports: []string{"dnslib/rr"}, wantErr: "only the standard library"},
		{name: "dnssec imports ed448 from circl", pkg: m + "/internal/dnssec", imports: []string{"github.com/cloudflare/circl/sign/ed448"}},
		{name: "dnssec imports other circl package", pkg: m + "/internal/dnssec", imports: []string{"github.com/cloudflare/circl/kem"}, wantErr: "only the standard library and github.com/cloudflare/circl/sign/ed448"},
		{name: "cert imports authorized circl PQC", pkg: m + "/internal/cert", imports: []string{"github.com/cloudflare/circl/sign/slhdsa", "github.com/cloudflare/circl/kem/xwing"}},
		{name: "cert imports unauthorized circl package", pkg: m + "/internal/cert", imports: []string{"github.com/cloudflare/circl/pke/kyber"}, wantErr: "authorized PQC/Ed448/X448 packages from github.com/cloudflare/circl"},
		{name: "api imports circl", pkg: m + "/internal/api", imports: []string{"github.com/cloudflare/circl/sign/ed448"}, wantErr: "authorized only in internal/dnssec"},
		{name: "api imports module without dot", pkg: m + "/internal/api", imports: []string{"dnslib"}, wantErr: "not authorized by D-0024"},
		{name: "dnssec imports dns", pkg: m + "/internal/dnssec", imports: []string{m + "/internal/dns"}},
		{name: "dnssec imports dns subpackage", pkg: m + "/internal/dnssec", imports: []string{m + "/internal/dns/rdata"}},
		{name: "dnssec imports server", pkg: m + "/internal/dnssec", imports: []string{m + "/internal/server"}, wantErr: "internal/dnssec may import only"},
		{name: "store imports dns and dnssec", pkg: m + "/internal/store", imports: []string{m + "/internal/dns", m + "/internal/dnssec"}},
		{name: "store imports sync", pkg: m + "/internal/store", imports: []string{m + "/internal/sync"}, wantErr: "internal/store may import only"},
		{name: "store uses sqlite", pkg: m + "/internal/store/sqlite", imports: []string{"database/sql", "modernc.org/sqlite"}},
		{name: "api uses database", pkg: m + "/internal/api", imports: []string{"database/sql"}, wantErr: "only internal/store accesses the database"},
		{name: "crash test uses the database", pkg: m + "/test/crash", imports: []string{"database/sql", "modernc.org/sqlite"}},
		{name: "another test uses the database", pkg: m + "/test/compare", imports: []string{"database/sql"}, wantErr: "only internal/store accesses the database"},
		{name: "package inside the crash test uses the database", pkg: m + "/test/crash/sub", imports: []string{"modernc.org/sqlite"}, wantErr: "only internal/store accesses the database"},
		{name: "api imports the crash test", pkg: m + "/internal/api", imports: []string{m + "/test/crash"}, wantErr: "only packages of test/ import"},
		{name: "dns imports a test package", pkg: m + "/internal/dns", imports: []string{m + "/test/compare/sub"}, wantErr: "only packages of test/ import"},
		{name: "cmd imports a test package", pkg: m + "/cmd/udns-server", imports: []string{m + "/test/crash/sub"}, wantErr: "only packages of test/ import"},
		{name: "web imports a test package", pkg: m + "/web", imports: []string{m + "/test/crash"}, wantErr: "only packages of test/ import"},
		{name: "test package imports another one", pkg: m + "/test/containers", imports: []string{m + "/test/containers/probe"}},
		{name: "api imports store", pkg: m + "/internal/api", imports: []string{m + "/internal/store", m + "/internal/auth"}},
		{name: "cmd imports everything", pkg: m + "/cmd/udns-server", imports: []string{m + "/internal/server", m + "/internal/api"}},
		{name: "miekg dns", pkg: m + "/internal/server", imports: []string{"github.com/miekg/dns"}, wantErr: "DNS libraries are not allowed"},
		{name: "dnsmessage", pkg: m + "/cmd/udns-server", imports: []string{"golang.org/x/net/dns/dnsmessage"}, wantErr: "DNS libraries are not allowed"},
		{name: "authorized crypto", pkg: m + "/internal/auth", imports: []string{"golang.org/x/crypto/argon2"}},
		{name: "authorized yaml", pkg: m + "/internal/config", imports: []string{"go.yaml.in/yaml/v4"}},
		{name: "unauthorized library", pkg: m + "/internal/api", imports: []string{"github.com/gin-gonic/gin"}, wantErr: "not authorized by D-0024"},
		{name: "cgo", pkg: m + "/internal/metrics", imports: []string{"C"}, wantErr: "cgo is not allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			problems := checkImports(m, std, map[string][]string{tt.pkg: tt.imports})
			if tt.wantErr == "" {
				if len(problems) > 0 {
					t.Errorf("unexpected problems: %v", problems)
				}
				return
			}
			if len(problems) != 1 || !strings.Contains(problems[0], tt.wantErr) {
				t.Errorf("problems = %v, want one containing %q", problems, tt.wantErr)
			}
		})
	}
}

func TestCheckGoMod(t *testing.T) {
	parse := func(t *testing.T, s string) goMod {
		t.Helper()
		var mod goMod
		if err := json.Unmarshal([]byte(s), &mod); err != nil {
			t.Fatal(err)
		}
		return mod
	}
	reach := map[string]bool{"golang.org/x/sys": true}
	tests := []struct {
		name    string
		json    string
		wantErr []string
	}{
		{name: "no requirements", json: `{"Module":{"Path":"example.com/udns"}}`},
		{name: "authorized", json: `{"Require":[{"Path":"go.yaml.in/yaml/v4","Version":"v4.0.0"},
			{"Path":"golang.org/x/crypto","Version":"v0.40.0"}]}`},
		{name: "authorized marked indirect", json: `{"Require":[{"Path":"golang.org/x/crypto","Version":"v0.40.0","Indirect":true}]}`},
		{name: "indirect required by an authorized library", json: `{"Require":[{"Path":"golang.org/x/sys","Version":"v0.30.0","Indirect":true}]}`},
		{name: "indirect required by no authorized library", json: `{"Require":[{"Path":"golang.org/x/text","Version":"v0.30.0","Indirect":true}]}`,
			wantErr: []string{"requires golang.org/x/text as indirect: no authorized library requires it"}},
		{name: "unauthorized direct", json: `{"Require":[{"Path":"github.com/gin-gonic/gin","Version":"v1.0.0"}]}`,
			wantErr: []string{"github.com/gin-gonic/gin: external library not authorized"}},
		{name: "module inside an authorized one", json: `{"Require":[{"Path":"go.yaml.in/yaml/v4/dns","Version":"v4.0.0"}]}`,
			wantErr: []string{"go.yaml.in/yaml/v4/dns: external library not authorized"}},
		{name: "indirect DNS library", json: `{"Require":[{"Path":"github.com/miekg/dns","Version":"v1.1.62","Indirect":true}]}`,
			wantErr: []string{"requires github.com/miekg/dns: DNS libraries are not allowed"}},
		{name: "direct DNS library", json: `{"Require":[{"Path":"codeberg.org/miekg/dns","Version":"v0.1.0"}]}`,
			wantErr: []string{"requires codeberg.org/miekg/dns: DNS libraries are not allowed"}},
		{name: "replace to a folder", json: `{"Replace":[{"Old":{"Path":"go.yaml.in/yaml/v4"},"New":{"Path":"./yaml"}}]}`,
			wantErr: []string{"replaces go.yaml.in/yaml/v4 with ./yaml"}},
		{name: "module without dot", json: `{"Require":[{"Path":"dnslib","Version":"v0.0.0"}],
			"Replace":[{"Old":{"Path":"dnslib"},"New":{"Path":"./third_party/dnslib"}}]}`,
			wantErr: []string{"requires dnslib: a module path without a dot", "replaces dnslib with ./third_party/dnslib"}},
		{name: "indirect module without dot", json: `{"Require":[{"Path":"dnslib","Version":"v0.0.0","Indirect":true}]}`,
			wantErr: []string{"requires dnslib: a module path without a dot"}},
		{name: "tool", json: `{"Tool":[{"Path":"golang.org/x/tools/cmd/stringer"}]}`,
			wantErr: []string{"declares tool golang.org/x/tools/cmd/stringer"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			problems := checkGoMod(parse(t, tt.json), reach)
			if len(problems) != len(tt.wantErr) {
				t.Fatalf("problems = %v, want %d", problems, len(tt.wantErr))
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(strings.Join(problems, "\n"), want) {
					t.Errorf("problems = %v, want one containing %q", problems, want)
				}
			}
		})
	}

	// Without the module graph (reach nil), an indirect requirement is not judged, and
	// the other rules still apply.
	problems := checkGoMod(parse(t, `{"Require":[{"Path":"golang.org/x/text","Version":"v0.30.0","Indirect":true},
		{"Path":"github.com/gin-gonic/gin","Version":"v1.0.0"},
		{"Path":"github.com/miekg/dns","Version":"v1.1.62","Indirect":true}]}`), nil)
	if len(problems) != 2 || !strings.Contains(problems[0], "gin-gonic/gin: external library not authorized") ||
		!strings.Contains(problems[1], "miekg/dns: DNS libraries are not allowed") {
		t.Errorf("problems without the module graph = %q", problems)
	}
}

// writeFiles creates the files of a test module under root.
func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoadImports(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":                          "module example.com/udns\n\ngo 1.22\n",
		"internal/dns/msg.go":             "package dns\n\nimport \"encoding/binary\"\n\nvar _ = binary.BigEndian\n",
		"internal/dns/msg_test.go":        "package dns_test\n\nimport \"testing\"\n\nfunc TestX(*testing.T) {}\n",
		"internal/dns/doc.go":             "// Package dns.\npackage dns\n",
		"internal/dns/testdata/bad.go":    "package bad\n\nimport \"github.com/miekg/dns\"\n",
		"internal/dns/testdata/zone.c":    "not built\n",
		"tmp/old/x.go":                    "package x\n\nimport \"github.com/miekg/dns\"\n",
		"tmp/old/go.mod":                  "module example.com/old\n",
		".hidden/x.go":                    "package x\n\nimport \"github.com/miekg/dns\"\n",
		"web/node_modules/flatted/go.mod": "module github.com/WebReflection/flatted\n",
		"web/node_modules/flatted/x.go":   "package flatted\n\nimport \"dnslib\"\n",
		"other/go.mod":                    "module example.com/other\n",
		"other/x.go":                      "package x\n\nimport \"github.com/miekg/dns\"\n",
		"scripts/tool.c":                  "not in a Go package\n",
		"README.md":                       "not go\n",
	})

	module, err := readModulePath(filepath.Join(root, "go.mod"))
	if err != nil || module != "example.com/udns" {
		t.Fatalf("readModulePath = %q, %v", module, err)
	}
	w, err := loadImports(root, module)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.pkgs) != 1 {
		t.Fatalf("packages = %v, want only internal/dns", w.pkgs)
	}
	got := strings.Join(w.pkgs["example.com/udns/internal/dns"], ",")
	if !strings.Contains(got, "encoding/binary") || !strings.Contains(got, "testing") {
		t.Errorf("imports = %q", got)
	}
	if strings.Join(w.nested, ",") != "other/go.mod" {
		t.Errorf("nested = %v, want only other/go.mod", w.nested)
	}
	if p := w.problems(); len(p) != 0 {
		t.Errorf("problems = %q, want none: native files outside Go packages are not built", p)
	}

	// The same folder by other names: TMPDIR may end in a slash, or have two together.
	parent, name := filepath.Split(root)
	for _, other := range []string{root + "/", parent + "/" + name, parent + "./" + name, root + "/../" + name} {
		again, err := loadImports(other, module)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(again.pkgs, w.pkgs) || !slices.Equal(again.nested, w.nested) {
			t.Errorf("root %s: packages = %v, nested = %v, want %v and %v", other, again.pkgs, again.nested, w.pkgs, w.nested)
		}
	}

	if _, err := readModulePath(filepath.Join(root, "README.md")); err == nil {
		t.Error("readModulePath accepted a file without a module directive")
	}
}

// TestLoadImportsFollow covers packages of the module that the walk skips but a file
// imports: they are parsed, through symbolic links too, whatever their build tags.
func TestLoadImportsFollow(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	writeFiles(t, outside, map[string]string{"lib.go": "package hid\n\nimport \"database/sql\"\n"})
	writeFiles(t, root, map[string]string{
		"go.mod": "module example.com/udns\n\ngo 1.22\n",
		"internal/dns/x.go": "//go:build ignore\n\npackage dns\n\nimport (\n\t_ \"example.com/udns/internal/dns/testdata/lib\"\n" +
			"\t_ \"example.com/udns/internal/dns/missing\"\n\t_ \"example.com/udns/README.md\"\n)\n",
		"internal/dns/testdata/lib/lib.go": "package lib\n\nimport _ \"example.com/udns/internal/dns/testdata/lib/deep\"\n",
		"internal/dns/testdata/lib/deep/deep.go": "package deep\n\nimport _ \"github.com/miekg/dns\"\n\n" +
			"//go:linkname f example.com/udns/internal/store.f\nfunc f()\n",
		"internal/dns/testdata/lib/deep/deep_amd64.s": "TEXT ·g(SB),0,$0\n",
		"internal/api/x.go":                           "package api\n\nimport _ \"example.com/udns/internal/api/hid\"\n",
		"README.md":                                   "not go\n",
	})
	if err := os.Symlink(outside, filepath.Join(root, "internal", "api", "hid")); err != nil {
		t.Fatal(err)
	}

	w, err := loadImports(root, "example.com/udns")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(append(checkImports("example.com/udns", stdlibSet(t), w.pkgs), w.problems()...), "\n")
	for _, want := range []string{
		"example.com/udns/internal/api/hid imports database/sql: only internal/store accesses the database",
		"example.com/udns/internal/dns/testdata/lib/deep imports github.com/miekg/dns: DNS libraries are not allowed",
		"internal/dns/testdata/lib/deep/deep_amd64.s: assembly, cgo sources and prebuilt objects are not allowed",
		"internal/dns/testdata/lib/deep/deep.go: //go:linkname is not allowed",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("problems = %q, want one containing %q", all, want)
		}
	}
}

// TestCheckModuleUndottedReplace reproduces the review of task 001: a library with a
// module path without a dot, brought in by replace from a nested folder, imported by
// internal/dns. Each way in must be reported.
func TestCheckModuleUndottedReplace(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod": "module example.com/udns\n\ngo 1.22\n\nrequire dnslib v0.0.0\n\n" +
			"replace dnslib => ./third_party/dnslib\n",
		"third_party/dnslib/go.mod": "module dnslib\n\ngo 1.22\n",
		"third_party/dnslib/lib.go": "package dnslib\n\nconst A = 1\n",
		"internal/dns/msg.go":       "package dns\n\nimport \"dnslib\"\n\nconst A = dnslib.A\n",
	})

	r, err := checkModule(reproContext(t), root, stdlibSet(t))
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(r.problems, "\n")
	for _, want := range []string{
		"go.mod replaces dnslib with ./third_party/dnslib",
		"go.mod requires dnslib: a module path without a dot",
		"third_party/dnslib/go.mod: nested modules",
		"example.com/udns/internal/dns imports dnslib: internal/dns uses only the standard library",
		"dnslib belongs to module dnslib, replaced by ./third_party/dnslib",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("problems = %q, want one containing %q", r.problems, want)
		}
	}
}

// TestCheckModuleWorkspace covers the same library brought in by a workspace, without
// replace.
func TestCheckModuleWorkspace(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":                    "module example.com/udns\n\ngo 1.22\n",
		"go.work":                   "go 1.22\n\nuse (\n\t.\n\t./third_party/dnslib\n)\n",
		"third_party/dnslib/go.mod": "module dnslib\n\ngo 1.22\n",
		"third_party/dnslib/lib.go": "package dnslib\n\nconst A = 1\n",
		"internal/api/api.go":       "package api\n\nimport \"dnslib\"\n\nconst A = dnslib.A\n",
	})

	r, err := checkModule(reproContext(t), root, stdlibSet(t))
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(r.problems, "\n")
	for _, want := range []string{
		"go.work: workspaces are not allowed",
		"third_party/dnslib/go.mod: nested modules",
		"internal/api imports dnslib: external library not authorized",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("problems = %q, want one containing %q", r.problems, want)
		}
	}
}

func TestCheckModuleClean(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":                   "module example.com/udns\n\ngo 1.22\n",
		"internal/dns/msg.go":      "package dns\n\nimport \"encoding/binary\"\n\nvar _ = binary.BigEndian\n",
		"internal/dns/msg_test.go": "package dns_test\n\nimport (\n\t\"testing\"\n\n\t\"example.com/udns/internal/dns\"\n)\n\nfunc TestX(*testing.T) { _ = dns.X }\n",
		"internal/dns/x.go":        "package dns\n\nconst X = 1\n",
	})
	r, err := checkModule(reproContext(t), root, stdlibSet(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.problems) != 0 || len(r.walked) != 1 {
		t.Errorf("problems = %q, packages = %v", r.problems, r.walked)
	}
	for _, platform := range platforms {
		if len(r.built[platform]) != 1 {
			t.Errorf("build graph of %s = %v, want only internal/dns", platform, r.built[platform])
		}
	}

	if _, err := checkModule(reproContext(t), t.TempDir(), stdlibSet(t)); err == nil {
		t.Error("checkModule accepted a folder without go.mod")
	}
}

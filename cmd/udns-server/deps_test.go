package main

// This file checks the allowed dependencies between packages (specs/001) and the
// allowed external libraries (D-0024) for every Go package in the module.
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
	"sort"
	"strconv"
	"strings"
	"sync"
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
// module: the DNS protocol and DNSSEC are written here, with the standard library
// cryptography (D-0024).
var stdlibOnly = []string{"internal/dns", "internal/dnssec"}

// databaseOwner is the only package that accesses the database (specs/001, "Dados").
const databaseOwner = "internal/store"

// databaseImports are the import paths that give direct access to the database.
var databaseImports = []string{"database/sql", "modernc.org/sqlite"}

// forbiddenImports are DNS libraries, rejected by D-0024.
var forbiddenImports = []string{
	"github.com/miekg/dns",
	"codeberg.org/miekg/dns",
	"golang.org/x/net/dns",
}

// allowedExternal lists the external libraries authorized by D-0024. The MMDB reader
// is added here by the task that chooses it; any other library needs a decision by
// the user.
var allowedExternal = []string{
	"modernc.org/sqlite",
	"golang.org/x/crypto",
	"go.yaml.in/yaml/v4", // YAML reader, chosen in task 003
}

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
			case hasAnyPrefix(imp, databaseImports) && !hasPathPrefix(rel, databaseOwner):
				report(pkg, imp, "only "+databaseOwner+" accesses the database (specs/001)")
			case hasPathPrefix(imp, module):
				impComp := component(strings.TrimPrefix(strings.TrimPrefix(imp, module), "/"))
				if isLayered && impComp != comp && !hasAnyPrefix(impComp, allowedInternal) {
					report(pkg, imp, fmt.Sprintf("%s may import only %v (specs/001)", comp, allowedInternal))
				}
			case std[imp]:
			case hasAnyPrefix(comp, stdlibOnly):
				report(pkg, imp, comp+" uses only the standard library (D-0024)")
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
// bring any code under any module path, so none is accepted; a direct requirement must
// be an authorized library (D-0024); and a module path whose first element has no dot
// can only be resolved by a replace or a workspace.
func checkGoMod(mod goMod) []string {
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
		case !r.Indirect && !hasAnyPrefix(r.Path, allowedExternal):
			problems = append(problems, fmt.Sprintf("go.mod requires %s: external library not authorized by D-0024",
				r.Path))
		}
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
// ignores the same folders, except tmp/ and node_modules/, which hold local material
// and npm packages (web/node_modules is also excluded from the module by go.mod).
func skipDir(root, path, name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" ||
		name == "vendor" || name == "node_modules" || (name == "tmp" && filepath.Dir(path) == root)
}

// loadImports parses the imports of every Go file of the module, tests included, and
// returns the module-relative folders of the nested modules it finds. The packages of a
// nested module are not part of this module and are not parsed.
func loadImports(root, module string) (pkgs map[string][]string, nested []string, err error) {
	pkgs = map[string][]string{}
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if path == root {
				return nil
			}
			if skipDir(root, path, d.Name()) {
				return filepath.SkipDir
			}
			for _, name := range []string{"go.mod", "go.work"} {
				if _, err := os.Stat(filepath.Join(path, name)); err == nil {
					nested = append(nested, rel+"/"+name)
				}
			}
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		pkg := module
		if dir := filepath.ToSlash(filepath.Dir(rel)); dir != "." {
			pkg += "/" + dir
		}
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			pkgs[pkg] = append(pkgs[pkg], imp)
		}
		if _, ok := pkgs[pkg]; !ok {
			pkgs[pkg] = nil
		}
		return nil
	})
	sort.Strings(nested)
	return pkgs, nested, err
}

// checkModule runs every check on the module rooted at root and returns the problems
// and the packages found.
func checkModule(ctx context.Context, root string, std map[string]bool) (problems []string, pkgs map[string][]string, err error) {
	mod, err := readGoMod(ctx, root)
	if err != nil {
		return nil, nil, err
	}
	pkgs, nested, err := loadImports(root, mod.Module.Path)
	if err != nil {
		return nil, nil, err
	}
	problems = append(problems, checkGoMod(mod)...)
	if _, err := os.Stat(filepath.Join(root, "go.work")); err == nil {
		problems = append(problems, "go.work: workspaces are not allowed, they bring modules from outside go.mod (D-0024)")
	}
	for _, n := range nested {
		problems = append(problems, n+": nested modules and workspaces are not allowed, their packages escape "+
			"this check (D-0024)")
	}
	problems = append(problems, checkImports(mod.Module.Path, std, pkgs)...)
	return problems, pkgs, nil
}

func TestPackageDependencies(t *testing.T) {
	root, module := moduleRoot(t)
	problems, pkgs, err := checkModule(t.Context(), root, stdlibSet(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pkgs[module+"/cmd/udns-server"]; !ok {
		t.Fatalf("cmd/udns-server not found among %d packages: the walk is broken", len(pkgs))
	}
	for _, p := range problems {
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
		{name: "api imports module without dot", pkg: m + "/internal/api", imports: []string{"dnslib"}, wantErr: "not authorized by D-0024"},
		{name: "dnssec imports dns", pkg: m + "/internal/dnssec", imports: []string{m + "/internal/dns"}},
		{name: "dnssec imports dns subpackage", pkg: m + "/internal/dnssec", imports: []string{m + "/internal/dns/rdata"}},
		{name: "dnssec imports server", pkg: m + "/internal/dnssec", imports: []string{m + "/internal/server"}, wantErr: "internal/dnssec may import only"},
		{name: "store imports dns and dnssec", pkg: m + "/internal/store", imports: []string{m + "/internal/dns", m + "/internal/dnssec"}},
		{name: "store imports sync", pkg: m + "/internal/store", imports: []string{m + "/internal/sync"}, wantErr: "internal/store may import only"},
		{name: "store uses sqlite", pkg: m + "/internal/store/sqlite", imports: []string{"database/sql", "modernc.org/sqlite"}},
		{name: "api uses database", pkg: m + "/internal/api", imports: []string{"database/sql"}, wantErr: "only internal/store accesses the database"},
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
	tests := []struct {
		name    string
		json    string
		wantErr []string
	}{
		{name: "no requirements", json: `{"Module":{"Path":"example.com/udns"}}`},
		{name: "authorized", json: `{"Require":[{"Path":"go.yaml.in/yaml/v4","Version":"v4.0.0"},
			{"Path":"golang.org/x/crypto","Version":"v0.40.0"}]}`},
		{name: "indirect dependency", json: `{"Require":[{"Path":"golang.org/x/sys","Version":"v0.30.0","Indirect":true}]}`},
		{name: "unauthorized direct", json: `{"Require":[{"Path":"github.com/gin-gonic/gin","Version":"v1.0.0"}]}`,
			wantErr: []string{"github.com/gin-gonic/gin: external library not authorized"}},
		{name: "replace to a folder", json: `{"Replace":[{"Old":{"Path":"go.yaml.in/yaml/v4"},"New":{"Path":"./yaml"}}]}`,
			wantErr: []string{"replaces go.yaml.in/yaml/v4 with ./yaml"}},
		{name: "module without dot", json: `{"Require":[{"Path":"dnslib","Version":"v0.0.0"}],
			"Replace":[{"Old":{"Path":"dnslib"},"New":{"Path":"./third_party/dnslib"}}]}`,
			wantErr: []string{"requires dnslib: a module path without a dot", "replaces dnslib with ./third_party/dnslib"}},
		{name: "indirect module without dot", json: `{"Require":[{"Path":"dnslib","Version":"v0.0.0","Indirect":true}]}`,
			wantErr: []string{"requires dnslib: a module path without a dot"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			problems := checkGoMod(parse(t, tt.json))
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
		"tmp/old/x.go":                    "package x\n\nimport \"github.com/miekg/dns\"\n",
		"tmp/old/go.mod":                  "module example.com/old\n",
		".hidden/x.go":                    "package x\n\nimport \"github.com/miekg/dns\"\n",
		"web/node_modules/flatted/go.mod": "module github.com/WebReflection/flatted\n",
		"web/node_modules/flatted/x.go":   "package flatted\n\nimport \"dnslib\"\n",
		"other/go.mod":                    "module example.com/other\n",
		"other/x.go":                      "package x\n\nimport \"github.com/miekg/dns\"\n",
		"README.md":                       "not go\n",
	})

	module, err := readModulePath(filepath.Join(root, "go.mod"))
	if err != nil || module != "example.com/udns" {
		t.Fatalf("readModulePath = %q, %v", module, err)
	}
	pkgs, nested, err := loadImports(root, module)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("packages = %v, want only internal/dns", pkgs)
	}
	got := strings.Join(pkgs["example.com/udns/internal/dns"], ",")
	if !strings.Contains(got, "encoding/binary") || !strings.Contains(got, "testing") {
		t.Errorf("imports = %q", got)
	}
	if strings.Join(nested, ",") != "other/go.mod" {
		t.Errorf("nested = %v, want only other/go.mod", nested)
	}

	if _, err := readModulePath(filepath.Join(root, "README.md")); err == nil {
		t.Error("readModulePath accepted a file without a module directive")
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

	problems, _, err := checkModule(t.Context(), root, stdlibSet(t))
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(problems, "\n")
	for _, want := range []string{
		"go.mod replaces dnslib with ./third_party/dnslib",
		"go.mod requires dnslib: a module path without a dot",
		"third_party/dnslib/go.mod: nested modules",
		"example.com/udns/internal/dns imports dnslib: internal/dns uses only the standard library",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("problems = %q, want one containing %q", problems, want)
		}
	}
	if len(problems) != 4 {
		t.Errorf("got %d problems, want 4: %q", len(problems), problems)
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

	problems, _, err := checkModule(t.Context(), root, stdlibSet(t))
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(problems, "\n")
	for _, want := range []string{
		"go.work: workspaces are not allowed",
		"third_party/dnslib/go.mod: nested modules",
		"internal/api imports dnslib: external library not authorized",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("problems = %q, want one containing %q", problems, want)
		}
	}
}

func TestCheckModuleClean(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":              "module example.com/udns\n\ngo 1.22\n",
		"internal/dns/msg.go": "package dns\n\nimport \"encoding/binary\"\n\nvar _ = binary.BigEndian\n",
	})
	problems, pkgs, err := checkModule(t.Context(), root, stdlibSet(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 0 || len(pkgs) != 1 {
		t.Errorf("problems = %q, packages = %v", problems, pkgs)
	}

	if _, _, err := checkModule(t.Context(), t.TempDir(), stdlibSet(t)); err == nil {
		t.Error("checkModule accepted a folder without go.mod")
	}
}

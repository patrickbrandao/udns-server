package main

// This file checks the allowed dependencies between packages (specs/001) and the
// allowed external libraries (D-0024) for every Go package in the module.

import (
	"bufio"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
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

// isStdlib reports whether an import path belongs to the standard library.
func isStdlib(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return !strings.Contains(first, ".")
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

// checkImports returns one message per forbidden import. pkgs maps the import path of
// each package of the module to the paths it imports.
func checkImports(module string, pkgs map[string][]string) []string {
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
			case isStdlib(imp):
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

func readModulePath(goMod string) (string, error) {
	f, err := os.Open(goMod)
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
	return "", fmt.Errorf("%s: no module directive", goMod)
}

// loadImports parses the imports of every Go file of the module, tests included.
// Hidden folders, tmp/, testdata/, vendor/, node_modules/ and nested modules are skipped.
func loadImports(root, module string) (map[string][]string, error) {
	pkgs := map[string][]string{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			name := d.Name()
			if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" ||
				name == "vendor" || name == "node_modules" || (name == "tmp" && filepath.Dir(path) == root) {
				return filepath.SkipDir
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
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		pkg := module
		if rel != "." {
			pkg += "/" + filepath.ToSlash(rel)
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
	return pkgs, err
}

func TestPackageDependencies(t *testing.T) {
	root, module := moduleRoot(t)
	pkgs, err := loadImports(root, module)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pkgs[module+"/cmd/udns-server"]; !ok {
		t.Fatalf("cmd/udns-server not found among %d packages: the walk is broken", len(pkgs))
	}
	for _, p := range checkImports(module, pkgs) {
		t.Error(p)
	}
}

func TestCheckImports(t *testing.T) {
	const m = "example.com/udns"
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
		{name: "unauthorized library", pkg: m + "/internal/api", imports: []string{"github.com/gin-gonic/gin"}, wantErr: "not authorized by D-0024"},
		{name: "cgo", pkg: m + "/internal/metrics", imports: []string{"C"}, wantErr: "cgo is not allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			problems := checkImports(m, map[string][]string{tt.pkg: tt.imports})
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

func TestLoadImports(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"go.mod":                       "module example.com/udns\n\ngo 1.27\n",
		"internal/dns/msg.go":          "package dns\n\nimport \"encoding/binary\"\n\nvar _ = binary.BigEndian\n",
		"internal/dns/msg_test.go":     "package dns_test\n\nimport \"testing\"\n\nfunc TestX(*testing.T) {}\n",
		"internal/dns/doc.go":          "// Package dns.\npackage dns\n",
		"internal/dns/testdata/bad.go": "package bad\n\nimport \"github.com/miekg/dns\"\n",
		"tmp/old/x.go":                 "package x\n\nimport \"github.com/miekg/dns\"\n",
		".hidden/x.go":                 "package x\n\nimport \"github.com/miekg/dns\"\n",
		"other/go.mod":                 "module example.com/other\n",
		"other/x.go":                   "package x\n\nimport \"github.com/miekg/dns\"\n",
		"README.md":                    "not go\n",
	}
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	module, err := readModulePath(filepath.Join(root, "go.mod"))
	if err != nil || module != "example.com/udns" {
		t.Fatalf("readModulePath = %q, %v", module, err)
	}
	pkgs, err := loadImports(root, module)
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

	if _, err := readModulePath(filepath.Join(root, "README.md")); err == nil {
		t.Error("readModulePath accepted a file without a module directive")
	}
}

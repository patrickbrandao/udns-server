package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// goPackage is what go list says of a package: the files are the ones that are compiled for the platform.
type goPackage struct {
	ImportPath string
	Dir        string
	Goroot     bool
	Module     *struct {
		Path, Version, Dir string
		Main               bool
		Replace            *struct{ Path, Version string }
	}
	GoFiles, CgoFiles, CFiles, CXXFiles, MFiles, HFiles, FFiles, SFiles, SwigFiles, SwigCXXFiles []string
	SysoFiles, EmbedFiles                                                                        []string
}

// listPackages gives every package that is linked in the binary for the platform, the ones of the Go
// standard library included.
func listPackages(root, product string, p platform) ([]goPackage, error) {
	cmd := exec.Command("go", "list", "-deps", "-json", product) //nolint:gosec,noctx // Fixed arguments; it ends by itself.
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+p.os, "GOARCH="+p.arch)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list for %s: %w\n%s", p, err, stderr.String())
	}
	var packages []goPackage
	for d := json.NewDecoder(bytes.NewReader(out)); ; {
		var pkg goPackage
		err := d.Decode(&pkg)
		if errors.Is(err, io.EOF) {
			return packages, nil
		}
		if err != nil {
			return nil, fmt.Errorf("go list for %s: %w", p, err)
		}
		packages = append(packages, pkg)
	}
}

// sources are the files that are compiled.
func (p goPackage) sources() []string {
	return slices.Concat(p.GoFiles, p.CgoFiles, p.CFiles, p.CXXFiles, p.MFiles, p.HFiles, p.FFiles, p.SFiles, p.SwigFiles, p.SwigCXXFiles)
}

// licenseName is the name of a file with a license or a notice. The extensions are the ones of source
// code, pictures and data: LICENSE.go is a program.
var (
	licenseName  = regexp.MustCompile(`(?i)licen[sc]e|copying|copyright|notice|patents|third[-_. ]?party`)
	notALicense  = regexp.MustCompile(`(?i)\.(go|s|c|h|js|mjs|cjs|ts|tsx|jsx|css|map|json|ya?ml|toml|sh|py|png|svg|gif|jpe?g)$`)
	licensesDirs = regexp.MustCompile(`(?i)^licen[sc]es$`)
)

// licenseFiles gives the names of the files with a license in a folder, and in a folder licenses/ of it.
func licenseFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		switch {
		case e.IsDir() && licensesDirs.MatchString(e.Name()):
			inside, err := os.ReadDir(filepath.Join(dir, e.Name()))
			if err != nil {
				return nil, err
			}
			for _, f := range inside {
				if !f.IsDir() {
					names = append(names, e.Name()+"/"+f.Name())
				}
			}
		case !e.IsDir() && licenseName.MatchString(e.Name()) && !notALicense.MatchString(e.Name()):
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// addGo collects the modules and the Go standard library.
func (c *collector) addGo(packages []goPackage) {
	for _, p := range packages {
		c.linked(p.ImportPath)
	}
	for _, p := range packages {
		switch {
		case p.Goroot || p.Module == nil:
			c.addStandard(p)
		case p.Module.Main:
			c.addOwn(p)
		default:
			m := p.Module
			name, version := m.Path, m.Version
			if m.Replace != nil {
				version = strings.TrimSpace(version + " (replaced by " + path.Base(m.Replace.Path) + " " + m.Replace.Version + ")")
			}
			c.addPackage(c.component(name, version, "Go module"), p, m.Dir)
		}
	}
}

// addStandard collects a package of the Go standard library. Below src/vendor there are modules of their own.
func (c *collector) addStandard(p goPackage) {
	part := c.component("Go", runtime.Version(), "standard library and runtime")
	// Not the field Root of go list, which has the folder of the module for a package that is there too.
	src, ok := strings.CutSuffix(p.Dir, string(filepath.Separator)+filepath.FromSlash(p.ImportPath))
	if !ok {
		c.problem("%s: the folder of %s is %s, and not one of the Go standard library", part.name, p.ImportPath, p.Dir)
		return
	}
	goroot := filepath.Dir(src)
	c.addFiles(part, goroot, "")
	if _, ok := part.files["LICENSE"]; !ok && part.omitted["LICENSE"] == "" && filepath.Base(goroot) == "libexec" {
		// Homebrew and similar distributions place GOROOT under libexec/ and move LICENSE one level up.
		if text, err := readFile(filepath.Join(filepath.Dir(goroot), "LICENSE")); err == nil {
			c.addText(part, "LICENSE", string(text))
		}
	}
	if rest, ok := strings.CutPrefix(p.ImportPath, "vendor/"); ok {
		if elements := strings.SplitN(rest, "/", 4); len(elements) >= 3 {
			module := strings.Join(elements[:3], "/")
			vendored := filepath.Join(src, "vendor", filepath.FromSlash(module))
			c.addPackage(c.component(module+" (in the Go standard library)", runtime.Version(), "Go module"), p, vendored)
			return
		}
	}
	c.addPackage(part, p, src)
}

// addPackage collects the licenses of the folder of a package and of the ones above it, up to top, and the
// notices of its files.
func (c *collector) addPackage(part *component, p goPackage, top string) {
	for dir := p.Dir; ; dir = filepath.Dir(dir) {
		rel, err := filepath.Rel(top, dir)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			break
		}
		c.addFiles(part, dir, rel)
		if rel == "." {
			break
		}
	}
	for _, name := range p.SysoFiles {
		c.problem("%s: %s is compiled code, whose notices cannot be read", part.name, p.ImportPath+"/"+name)
	}
	for _, name := range p.sources() {
		file := filepath.Join(p.Dir, name)
		rel, err := filepath.Rel(top, file)
		if err != nil {
			rel = p.ImportPath + "/" + name
		}
		c.addSource(part, file, filepath.ToSlash(rel))
	}
}

// addOwn looks at a package of this project: its code has no notice of other people, and what it embeds is
// either ours or has its license beside it.
func (c *collector) addOwn(p goPackage) {
	for _, name := range p.sources() {
		file := filepath.Join(p.Dir, name)
		c.addOwnSource(file, c.relative(file))
	}
	for _, name := range p.EmbedFiles {
		rel := c.relative(filepath.Join(p.Dir, name))
		if strings.HasPrefix(rel, "web/dist/") || strings.HasPrefix(rel, "cmd/udns-server/licenses/") {
			continue // addWeb looks at the first one, and the other is what this program writes.
		}
		c.addData(rel)
	}
}

// addData collects a file that is not code: ours, or with its license beside it.
func (c *collector) addData(rel string) {
	license := strings.TrimSuffix(rel, path.Ext(rel)) + ".LICENSE.txt"
	text, err := readFile(filepath.Join(c.root, filepath.FromSlash(license)))
	switch {
	case err == nil:
		c.addText(c.component(rel, "", "data in this repository"), path.Base(license), string(text))
	case !c.rules.isOurs(rel):
		c.problem("%s: it enters the binary, and nothing says where it comes from: put its license in %s or, when this project made it, its name in ours", rel, license)
	}
}

func (c *collector) relative(file string) string {
	root, err := filepath.Abs(c.root)
	if err == nil {
		// The go command gives the folder without links.
		if resolved, err := filepath.EvalSymlinks(root); err == nil {
			if rel, err := filepath.Rel(resolved, file); err == nil && !strings.HasPrefix(rel, "..") {
				return filepath.ToSlash(rel)
			}
		}
		if rel, err := filepath.Rel(root, file); err == nil {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(file)
}

// onlyDeclares says whether a Go file has only types, constants and variables without a name: nothing of it
// is compiled into code or data of the binary.
func onlyDeclares(name string, source []byte) bool {
	if !strings.HasSuffix(name, ".go") {
		return false
	}
	f, err := parser.ParseFile(token.NewFileSet(), name, source, parser.SkipObjectResolution)
	if err != nil {
		return false
	}
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok {
			return false
		}
		if g.Tok != token.VAR {
			continue
		}
		for _, s := range g.Specs {
			if v, ok := s.(*ast.ValueSpec); !ok || slices.ContainsFunc(v.Names, func(n *ast.Ident) bool { return n.Name != "_" }) {
				return false
			}
		}
	}
	return true
}

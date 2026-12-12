package main

// This file checks the build graph and the module graph, as the go command resolves them
// (deps_test.go has the rules). The walk over the files sees every file whatever its
// build tags; the graph sees what the go command really builds for the release
// platforms, wherever the code comes from: skipped folders, symbolic links, folders
// excluded by an ignore directive, vendor/ or replaced modules.
//
// The go commands run with GOPROXY=off: the check never uses the network, only the
// module cache that building the tests already filled.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// platforms are the release platforms of the binaries (D-0027), built with CGO_ENABLED=0.
var platforms = []string{"linux/amd64", "linux/arm64"}

// goEnv returns the environment of the go commands of this check for a platform in the
// form GOOS/GOARCH, or for the host when platform is "". PWD is set to dir so that the
// folders reported by the go command start with dir as given. The check of the real
// repository runs with the GOFLAGS of whoever runs it; a reproduction (reproContext)
// fixes its own.
func goEnv(ctx context.Context, dir, platform string) []string {
	env := append(os.Environ(), "GOPROXY=off", "CGO_ENABLED=0", "PWD="+dir)
	if goos, goarch, ok := strings.Cut(platform, "/"); ok {
		env = append(env, "GOOS="+goos, "GOARCH="+goarch)
	}
	if flags, ok := ctx.Value(goFlagsKey{}).(string); ok {
		env = append(env, "GOFLAGS="+flags) // the last value of a repeated variable wins
	}
	return env
}

// goFlagsKey is the context key of the GOFLAGS fixed by a reproduction.
type goFlagsKey struct{}

// reproGoFlags is the GOFLAGS of the reproductions. A set variable replaces the GOFLAGS
// of the environment and of the go env file; -mod= keeps the default module mode, which
// the reproductions rely on, such as the vendor mode of a module with vendor/modules.txt.
const reproGoFlags = "-mod="

// reproContext returns the context of a check that runs on a module made by a test,
// in a temporary folder. Its go commands ignore the GOFLAGS of whoever runs the tests,
// such as -mod=mod, which would change what the reproduction proves.
func reproContext(t *testing.T) context.Context {
	t.Helper()
	return context.WithValue(t.Context(), goFlagsKey{}, reproGoFlags)
}

// runOffline runs a go command built with goEnv. A module missing from the cache is
// reported with the way to fetch it, since the check itself never downloads.
func runOffline(cmd *exec.Cmd, dir string) ([]byte, error) {
	out, err := runGo(cmd, dir)
	if err != nil && strings.Contains(err.Error(), "GOPROXY=off") {
		return nil, fmt.Errorf("%w (the check reads only the module cache: run go mod download first)", err)
	}
	return out, err
}

// listModule is the module of a package in the output of go list -json.
type listModule struct {
	Path    string
	Main    bool
	Replace *listModule
}

// listPackage is the part of go list -json that the graph check reads.
type listPackage struct {
	ImportPath string
	Name       string
	Dir        string
	Standard   bool
	Module     *listModule
	Imports    []string

	SFiles, SysoFiles, CgoFiles, CFiles, CXXFiles, MFiles, HFiles, FFiles, SwigFiles, SwigCXXFiles []string
}

// nativeFiles returns the files of the package, besides Go files, that the go command
// compiles or links.
func (p listPackage) nativeFiles() []string {
	return slices.Concat(p.SFiles, p.SysoFiles, p.CgoFiles, p.CFiles, p.CXXFiles, p.MFiles, p.HFiles, p.FFiles,
		p.SwigFiles, p.SwigCXXFiles)
}

// listBuild returns the packages of the build graph of ./... for a platform, tests
// included: the packages of the module and every package they import, directly or not.
func listBuild(ctx context.Context, root, platform string) ([]listPackage, error) {
	cmd := exec.CommandContext(ctx, "go", "list", "-deps", "-test",
		"-json=ImportPath,Name,Dir,Standard,Module,Imports,SFiles,SysoFiles,CgoFiles,CFiles,CXXFiles,MFiles,HFiles,"+
			"FFiles,SwigFiles,SwigCXXFiles",
		"./...")
	cmd.Env = goEnv(ctx, root, platform)
	out, err := runOffline(cmd, root)
	if err != nil {
		return nil, err
	}
	return decodePackages(strings.NewReader(string(out)))
}

// decodePackages reads the stream of JSON objects printed by go list -json.
func decodePackages(r io.Reader) ([]listPackage, error) {
	var pkgs []listPackage
	dec := json.NewDecoder(r)
	for {
		var p listPackage
		err := dec.Decode(&p)
		if errors.Is(err, io.EOF) {
			return pkgs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("go list -json: %w", err)
		}
		pkgs = append(pkgs, p)
	}
}

// moduleCache returns the folder of the module cache, as the go command sees it.
func moduleCache(ctx context.Context, root string) (string, error) {
	cmd := exec.CommandContext(ctx, "go", "env", "GOMODCACHE")
	cmd.Env = goEnv(ctx, root, "")
	out, err := runOffline(cmd, root)
	if err != nil {
		return "", err
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" {
		return "", errors.New("go env GOMODCACHE is empty")
	}
	return dir, nil
}

// graphPath returns the package that a path of go list -test stands for: "p [q.test]" is
// the package p built for the tests of q, "q_test [q.test]" is the external test package
// of q and belongs to q.
func graphPath(path string) string {
	base, variant, ok := strings.Cut(path, " [")
	if !ok {
		return path
	}
	forTest := strings.TrimSuffix(strings.TrimSuffix(variant, "]"), ".test")
	if base == forTest+"_test" {
		return forTest
	}
	return base
}

// owner returns the package of the module that a package of the build graph belongs to.
// The test main of q, "q.test", imports the packages built for it ("q [q.test]") and
// belongs to q.
func (p listPackage) owner() string {
	path := graphPath(p.ImportPath)
	if q, ok := strings.CutSuffix(path, ".test"); ok && p.Name == "main" {
		for _, imp := range p.Imports {
			if strings.HasSuffix(imp, " ["+path+"]") {
				return q
			}
		}
	}
	return path
}

// within reports whether dir is base or inside it. dir is compared as given, without
// resolving symbolic links; base is compared as given and resolved.
func within(dir, base string) bool {
	bases := []string{base}
	if resolved, err := filepath.EvalSymlinks(base); err == nil && resolved != base {
		bases = append(bases, resolved)
	}
	for _, b := range bases {
		rel, err := filepath.Rel(b, dir)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// checkGraph returns the problems of one build graph and the packages of the module in
// it, with their imports. Every package of the module goes through the import rules of
// specs/001 under its real import path, whatever folder it is in. Every package outside
// the module and the standard library must come from the module cache and belong to an
// authorized library or to a module that one requires (reach). reach is nil when the
// module graph could not be read: the modules outside the authorized libraries are then
// not judged, and the failure to read the graph is the problem. Every main module of the
// graph must be the module itself: another one comes from a workspace. No package may be
// a DNS library, wherever it is imported from.
func checkGraph(module, root, modCache string, std, reach map[string]bool, pkgs []listPackage) (problems []string, built map[string][]string) {
	built = map[string][]string{}
	graphStd := map[string]bool{}
	for p := range std {
		graphStd[p] = true
	}
	for _, p := range pkgs {
		if p.Standard {
			graphStd[graphPath(p.ImportPath)] = true
		}
	}

	for _, p := range pkgs {
		path := graphPath(p.ImportPath)
		if hasAnyPrefix(path, forbiddenImports) {
			problems = append(problems, path+" is in the build graph: DNS libraries are not allowed (D-0024)")
		}
		switch {
		case p.Standard:
		case p.Module == nil:
			problems = append(problems, path+" is in the build graph without a module (D-0024)")
		case p.Module.Main:
			if p.Module.Path != module {
				problems = append(problems, fmt.Sprintf("%s belongs to main module %s, not %s: workspaces are not "+
					"allowed, they bring modules from outside go.mod (D-0024)", path, p.Module.Path, module))
			}
			owner := p.owner()
			imports := built[owner]
			if imports == nil {
				imports = []string{}
			}
			for _, imp := range p.Imports {
				imports = append(imports, graphPath(imp))
			}
			built[owner] = imports
			if !within(p.Dir, root) {
				problems = append(problems, fmt.Sprintf("%s is built from %s, outside the module folder (D-0024)",
					path, p.Dir))
			}
			if files := p.nativeFiles(); len(files) > 0 {
				problems = append(problems, fmt.Sprintf("%s builds %s: assembly, cgo sources and prebuilt objects "+
					"are not allowed in the module, they reach other packages without an import (specs/001, D-0024)",
					path, strings.Join(files, ", ")))
			}
		default:
			m := p.Module
			if m.Replace != nil {
				problems = append(problems, fmt.Sprintf("%s belongs to module %s, replaced by %s: replace directives "+
					"are not allowed (D-0024)", path, m.Path, m.Replace.Path))
			}
			if !authorizedModule(m.Path) && reach != nil && !reach[m.Path] {
				problems = append(problems, fmt.Sprintf("%s belongs to module %s, which is neither an authorized "+
					"library nor required by one (D-0024)", path, m.Path))
			}
			if !within(p.Dir, modCache) {
				problems = append(problems, fmt.Sprintf("%s is built from %s, outside the module cache: vendored or "+
					"local copies escape the module checks (D-0024)", path, p.Dir))
			}
		}
	}
	for owner := range built {
		sort.Strings(built[owner])
		built[owner] = slices.Compact(built[owner])
	}
	problems = append(problems, checkImports(module, graphStd, built)...)
	return problems, built
}

// graphProblem is a problem found in the build graph of some platforms.
type graphProblem struct {
	message   string
	platforms []string
}

func (p graphProblem) String() string {
	return fmt.Sprintf("%s (build graph of %s)", p.message, strings.Join(p.platforms, ", "))
}

// checkBuildGraphs runs checkGraph for every platform and merges the problems. reach is
// nil when the module graph could not be read.
func checkBuildGraphs(ctx context.Context, root, module string, std, reach map[string]bool) (map[string]map[string][]string, []graphProblem) {
	built := map[string]map[string][]string{}
	byMessage := map[string][]string{}
	modCache, err := moduleCache(ctx, root)
	if err != nil {
		return built, []graphProblem{{message: err.Error(), platforms: platforms}}
	}
	for _, platform := range platforms {
		pkgs, err := listBuild(ctx, root, platform)
		if err != nil {
			byMessage[err.Error()] = append(byMessage[err.Error()], platform)
			continue
		}
		problems, pkgsBuilt := checkGraph(module, root, modCache, std, reach, pkgs)
		built[platform] = pkgsBuilt
		for _, p := range slices.Compact(problems) {
			byMessage[p] = append(byMessage[p], platform)
		}
	}
	merged := make([]graphProblem, 0, len(byMessage))
	for message, on := range byMessage {
		merged = append(merged, graphProblem{message: message, platforms: on})
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i].message < merged[j].message })
	return built, merged
}

// moduleGraph returns the edges of the module graph, from go mod graph: each module, in
// the form path@version (the main module without a version), and the modules it requires.
func moduleGraph(ctx context.Context, root string) (map[string][]string, error) {
	cmd := exec.CommandContext(ctx, "go", "mod", "graph")
	cmd.Env = goEnv(ctx, root, "")
	out, err := runOffline(cmd, root)
	if err != nil {
		return nil, err
	}
	return parseModuleGraph(string(out))
}

func parseModuleGraph(out string) (map[string][]string, error) {
	edges := map[string][]string{}
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("go mod graph: unexpected line %q", line)
		}
		edges[fields[0]] = append(edges[fields[0]], fields[1])
	}
	return edges, nil
}

// modulePath returns the path of a node of go mod graph.
func modulePath(node string) string {
	path, _, _ := strings.Cut(node, "@")
	return path
}

// reachable returns the paths of the modules required, directly or not, by the
// authorized libraries that the main module requires, the libraries included.
func reachable(module string, edges map[string][]string) map[string]bool {
	reach := map[string]bool{}
	seen := map[string]bool{}
	var queue []string
	for _, node := range edges[module] {
		if authorizedModule(modulePath(node)) {
			queue = append(queue, node)
		}
	}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		if seen[node] {
			continue
		}
		seen[node] = true
		reach[modulePath(node)] = true
		queue = append(queue, edges[node]...)
	}
	return reach
}

// isToolchainNode reports whether a node of go mod graph is the go version or the
// toolchain, which are not modules.
func isToolchainNode(node string) bool {
	path := modulePath(node)
	return path == "go" || path == "toolchain"
}

// workspaceProblems returns a problem when the go command uses a workspace: GOWORK set in
// the environment, or a go.work file found in a folder above the module. A go.work file
// at the root has its own problem (checkModule). GOWORK=off disables workspaces.
func workspaceProblems(ctx context.Context, root string) []string {
	cmd := exec.CommandContext(ctx, "go", "env", "GOWORK")
	cmd.Env = goEnv(ctx, root, "")
	out, err := runOffline(cmd, root)
	if err != nil {
		return []string{err.Error()}
	}
	work := strings.TrimSpace(string(out))
	if work == "" || work == "off" || samePath(work, filepath.Join(root, "go.work")) {
		return nil
	}
	return []string{"go env GOWORK is " + work + ": workspaces are not allowed, they bring modules from outside " +
		"go.mod (D-0024)"}
}

// samePath reports whether a and b name the same file, as given or with symbolic links
// resolved.
func samePath(a, b string) bool {
	if a == b {
		return true
	}
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && ra == rb
}

// checkModuleGraph reads the module graph and returns the modules required by the
// authorized libraries and one problem per DNS library anywhere in the graph. A failure
// of go mod graph is the only problem, and reach is then nil: an indirect requirement can
// be neither cleared nor accused without the graph.
func checkModuleGraph(ctx context.Context, root, module string) (reach map[string]bool, problems []string) {
	edges, err := moduleGraph(ctx, root)
	if err != nil {
		return nil, []string{err.Error()}
	}
	return reachable(module, edges), forbiddenModules(edges)
}

// forbiddenModules returns one problem per DNS library in the module graph.
func forbiddenModules(edges map[string][]string) []string {
	found := map[string]bool{}
	for from, tos := range edges {
		for _, node := range append([]string{from}, tos...) {
			if !isToolchainNode(node) && hasAnyPrefix(modulePath(node), forbiddenImports) {
				found[modulePath(node)] = true
			}
		}
	}
	var problems []string
	for path := range found {
		problems = append(problems, "module graph requires "+path+": DNS libraries are not allowed (D-0024)")
	}
	sort.Strings(problems)
	return problems
}

func TestGraphPath(t *testing.T) {
	const m = "example.com/udns"
	tests := []struct{ in, want string }{
		{m + "/internal/dns", m + "/internal/dns"},
		{m + "/internal/dns [" + m + "/internal/dns.test]", m + "/internal/dns"},
		{m + "/internal/dns_test [" + m + "/internal/dns.test]", m + "/internal/dns"},
		{m + "/internal/config [" + m + "/internal/dns.test]", m + "/internal/config"},
		{"fmt [" + m + "/internal/dns.test]", "fmt"},
	}
	for _, tt := range tests {
		if got := graphPath(tt.in); got != tt.want {
			t.Errorf("graphPath(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}

	testMain := listPackage{ImportPath: m + "/internal/dns.test", Name: "main",
		Imports: []string{m + "/internal/dns [" + m + "/internal/dns.test]", "os"}}
	if got := testMain.owner(); got != m+"/internal/dns" {
		t.Errorf("owner of the test main = %q", got)
	}
	notTestMain := listPackage{ImportPath: m + "/cmd/x.test", Name: "main", Imports: []string{"os"}}
	if got := notTestMain.owner(); got != m+"/cmd/x.test" {
		t.Errorf("owner of a command named x.test = %q", got)
	}
}

func TestWithin(t *testing.T) {
	base := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(base, link); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		dir, base string
		want      bool
	}{
		{base, base, true},
		{filepath.Join(base, "a", "b"), base, true},
		{filepath.Join(resolved, "a"), link, true},
		{filepath.Dir(base), base, false},
		{base + "x", base, false},
		{filepath.Join(link, "a"), base, false},
	}
	for _, tt := range tests {
		if got := within(tt.dir, tt.base); got != tt.want {
			t.Errorf("within(%q, %q) = %v, want %v", tt.dir, tt.base, got, tt.want)
		}
	}
}

func TestReachable(t *testing.T) {
	const m = "example.com/udns"
	edges, err := parseModuleGraph(m + " go@1.27.5\n" +
		m + " go.yaml.in/yaml/v4@v4.0.0\n" +
		m + " golang.org/x/text@v0.30.0\n" +
		m + " github.com/miekg/dns@v1.1.62\n" +
		"go.yaml.in/yaml/v4@v4.0.0 golang.org/x/sys@v0.30.0\n" +
		"golang.org/x/sys@v0.30.0 golang.org/x/term@v0.1.0\n" +
		"golang.org/x/text@v0.30.0 golang.org/x/tools@v0.1.0\n" +
		"go@1.27.5 toolchain@go1.27.5\n")
	if err != nil {
		t.Fatal(err)
	}
	reach := reachable(m, edges)
	for _, p := range []string{"go.yaml.in/yaml/v4", "golang.org/x/sys", "golang.org/x/term"} {
		if !reach[p] {
			t.Errorf("%s is not reachable from the authorized libraries", p)
		}
	}
	for _, p := range []string{"golang.org/x/text", "golang.org/x/tools", "github.com/miekg/dns", "go", "toolchain", m} {
		if reach[p] {
			t.Errorf("%s is reachable from the authorized libraries", p)
		}
	}
	if got := forbiddenModules(edges); len(got) != 1 || !strings.Contains(got[0], "requires github.com/miekg/dns") {
		t.Errorf("forbiddenModules = %q", got)
	}
	if _, err := parseModuleGraph("a b c\n"); err == nil {
		t.Error("parseModuleGraph accepted a line with three fields")
	}
}

func TestCheckGraph(t *testing.T) {
	const m = "example.com/udns"
	root := filepath.Join(string(filepath.Separator), "src", "udns")
	cache := filepath.Join(string(filepath.Separator), "cache")
	main := &listModule{Path: m, Main: true}
	yaml := &listModule{Path: "go.yaml.in/yaml/v4"}
	pkg := func(path, dir string, mod *listModule, imports ...string) listPackage {
		return listPackage{ImportPath: path, Dir: dir, Module: mod, Imports: imports}
	}
	tests := []struct {
		name    string
		pkgs    []listPackage
		wantErr []string
	}{
		{name: "clean", pkgs: []listPackage{
			{ImportPath: "fmt", Standard: true},
			{ImportPath: "vendor/golang.org/x/net/dns/dnsmessage", Standard: true},
			pkg(m+"/internal/dns", root+"/internal/dns", main, "fmt"),
			pkg(m+"/internal/dns_test ["+m+"/internal/dns.test]", root+"/internal/dns", main, m+"/internal/dns ["+m+"/internal/dns.test]"),
			{ImportPath: m + "/internal/dns.test", Name: "main", Dir: root + "/internal/dns", Module: main,
				Imports: []string{m + "/internal/dns_test [" + m + "/internal/dns.test]", "testing/internal/testdeps"}},
			pkg(m+"/internal/config", root+"/internal/config", main, "go.yaml.in/yaml/v4"),
			pkg("go.yaml.in/yaml/v4", cache+"/go.yaml.in/yaml/v4@v4.0.0", yaml, "golang.org/x/sys/cpu"),
			pkg("golang.org/x/sys/cpu", cache+"/golang.org/x/sys@v0.30.0/cpu", &listModule{Path: "golang.org/x/sys"}),
		}},
		{name: "DNS library inside an authorized one", pkgs: []listPackage{
			pkg(m+"/cmd/udns-server", root+"/cmd/udns-server", main, "go.yaml.in/yaml/v4"),
			pkg("go.yaml.in/yaml/v4", cache+"/go.yaml.in/yaml/v4@v4.0.0", yaml, "github.com/miekg/dns"),
			pkg("github.com/miekg/dns", cache+"/github.com/miekg/dns@v1.1.62", &listModule{Path: "github.com/miekg/dns"}),
		}, wantErr: []string{
			"github.com/miekg/dns is in the build graph: DNS libraries are not allowed",
			"github.com/miekg/dns belongs to module github.com/miekg/dns, which is neither",
		}},
		{name: "testdata package imports a layer above", pkgs: []listPackage{
			pkg(m+"/internal/dns/testdata/lib", root+"/internal/dns/testdata/lib", main, m+"/internal/config"),
			pkg(m+"/internal/config", root+"/internal/config", main),
		}, wantErr: []string{m + "/internal/dns/testdata/lib imports " + m + "/internal/config: internal/dns may import only []"}},
		{name: "external test imports a layer above", pkgs: []listPackage{
			pkg(m+"/internal/dns_test ["+m+"/internal/dns.test]", root+"/internal/dns", main, m+"/internal/store"),
		}, wantErr: []string{m + "/internal/dns imports " + m + "/internal/store: internal/dns may import only []"}},
		{name: "vendored package", pkgs: []listPackage{
			pkg(m+"/internal/api", root+"/internal/api", main, "go.yaml.in/yaml/v4/dns"),
			pkg("go.yaml.in/yaml/v4/dns", root+"/vendor/go.yaml.in/yaml/v4/dns", yaml),
		}, wantErr: []string{"go.yaml.in/yaml/v4/dns is built from " + root + "/vendor/go.yaml.in/yaml/v4/dns, outside the module cache"}},
		{name: "module inside an authorized path", pkgs: []listPackage{
			pkg("go.yaml.in/yaml/v4/dns", cache+"/go.yaml.in/yaml/v4/dns@v4.0.0", &listModule{Path: "go.yaml.in/yaml/v4/dns"}),
		}, wantErr: []string{"belongs to module go.yaml.in/yaml/v4/dns, which is neither"}},
		{name: "replaced module", pkgs: []listPackage{
			pkg("go.yaml.in/yaml/v4", cache+"/go.yaml.in/yaml/v4@v4.0.0", &listModule{Path: "go.yaml.in/yaml/v4",
				Replace: &listModule{Path: "example.org/fork/yaml"}}),
		}, wantErr: []string{"replaced by example.org/fork/yaml"}},
		{name: "package of the module outside its folder", pkgs: []listPackage{
			pkg(m+"/internal/api", "/elsewhere/api", main),
		}, wantErr: []string{m + "/internal/api is built from /elsewhere/api, outside the module folder"}},
		{name: "assembly and prebuilt objects", pkgs: []listPackage{
			{ImportPath: m + "/internal/dns", Dir: root + "/internal/dns", Module: main,
				SFiles: []string{"x_amd64.s"}, SysoFiles: []string{"blob.syso"}},
		}, wantErr: []string{m + "/internal/dns builds x_amd64.s, blob.syso: assembly"}},
		{name: "package without module", pkgs: []listPackage{{ImportPath: "dnslib", Dir: "/x"}},
			wantErr: []string{"dnslib is in the build graph without a module"}},
		{name: "main module of a workspace", pkgs: []listPackage{
			pkg("golang.org/x/crypto/argon2", root+"/.w/crypto/argon2", &listModule{Path: "golang.org/x/crypto", Main: true}),
		}, wantErr: []string{"golang.org/x/crypto/argon2 belongs to main module golang.org/x/crypto, not " + m}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			problems, _ := checkGraph(m, root, cache, stdlibSet(t), map[string]bool{"golang.org/x/sys": true}, tt.pkgs)
			if len(problems) != len(tt.wantErr) {
				t.Fatalf("problems = %q, want %d", problems, len(tt.wantErr))
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(strings.Join(problems, "\n"), want) {
					t.Errorf("problems = %q, want one containing %q", problems, want)
				}
			}
		})
	}

	// Without the module graph (reach nil), a module outside the authorized libraries is
	// not judged: the failure to read the graph is the problem.
	text := []listPackage{pkg("golang.org/x/text/unicode", cache+"/golang.org/x/text@v0.30.0/unicode",
		&listModule{Path: "golang.org/x/text"})}
	if problems, _ := checkGraph(m, root, cache, stdlibSet(t), nil, text); len(problems) != 0 {
		t.Errorf("problems without the module graph = %q, want none", problems)
	}
	if problems, _ := checkGraph(m, root, cache, stdlibSet(t), map[string]bool{}, text); len(problems) != 1 {
		t.Errorf("problems with an empty module graph = %q, want one", problems)
	}
}

func TestDecodePackages(t *testing.T) {
	pkgs, err := decodePackages(strings.NewReader(`{"ImportPath":"a","Module":{"Path":"m","Main":true}}
{"ImportPath":"b","Standard":true}`))
	if err != nil || len(pkgs) != 2 || !pkgs[0].Module.Main || !pkgs[1].Standard {
		t.Errorf("decodePackages = %+v, %v", pkgs, err)
	}
	if _, err := decodePackages(strings.NewReader(`{"ImportPath":`)); err == nil {
		t.Error("decodePackages accepted truncated JSON")
	}
}

// reproduction is a module built in a temporary folder by the review of task 008 (task
// 012): each one passed the check before, and each one reaches the Linux binaries.
type reproduction struct {
	name  string
	setup func(t *testing.T, root string)
	// want lists the problems that checkModule must report.
	want []string
	// wantGraph lists the problems that the build graph alone must report, without the
	// walk over the files.
	wantGraph []string
}

const reproModule = "example.com/udns"

// reproGoMod returns a go.mod for the reproductions, with extra lines.
func reproGoMod(extra string) string {
	return "module " + reproModule + "\n\ngo 1.25\n" + extra
}

func reproductions(t *testing.T) []reproduction {
	t.Helper()
	const m = reproModule
	sumYAML, err := os.ReadFile(filepath.Join("..", "..", "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	return []reproduction{
		{
			name: "A: skipped folders import a layer above",
			setup: func(t *testing.T, root string) {
				files := map[string]string{
					"go.mod":                    reproGoMod(""),
					"internal/config/config.go": "package config\n\nconst A = 1\n",
					"internal/dns/x.go":         "package dns\n\nimport (\n",
				}
				for _, dir := range []string{"testdata", "_x", ".h"} {
					files["internal/dns/"+dir+"/lib/l.go"] = "package lib\n\nimport \"" + m + "/internal/config\"\n\nconst A = config.A\n"
					files["internal/dns/x.go"] += "\t_ \"" + m + "/internal/dns/" + dir + "/lib\"\n"
				}
				files["internal/dns/x.go"] += ")\n"
				writeFiles(t, root, files)
			},
			want: []string{
				m + "/internal/dns/testdata/lib imports " + m + "/internal/config: internal/dns may import only []",
				m + "/internal/dns/_x/lib imports " + m + "/internal/config: internal/dns may import only []",
				m + "/internal/dns/.h/lib imports " + m + "/internal/config: internal/dns may import only []",
			},
			wantGraph: []string{
				m + "/internal/dns/testdata/lib imports " + m + "/internal/config",
				m + "/internal/dns/_x/lib imports " + m + "/internal/config",
				m + "/internal/dns/.h/lib imports " + m + "/internal/config",
			},
		},
		{
			name: "B: testdata package uses the database",
			setup: func(t *testing.T, root string) {
				writeFiles(t, root, map[string]string{
					"go.mod":                           reproGoMod(""),
					"internal/api/x.go":                "package api\n\nimport _ \"" + m + "/internal/api/testdata/lib\"\n",
					"internal/api/testdata/lib/lib.go": "package lib\n\nimport _ \"database/sql\"\n",
				})
			},
			want:      []string{m + "/internal/api/testdata/lib imports database/sql: only internal/store accesses the database"},
			wantGraph: []string{m + "/internal/api/testdata/lib imports database/sql: only internal/store"},
		},
		{
			name: "C: package behind a symbolic link uses the database",
			setup: func(t *testing.T, root string) {
				outside := t.TempDir()
				writeFiles(t, outside, map[string]string{"lib.go": "package hid\n\nimport _ \"database/sql\"\n"})
				writeFiles(t, root, map[string]string{
					"go.mod":            reproGoMod(""),
					"internal/api/x.go": "package api\n\nimport _ \"" + m + "/internal/api/hid\"\n",
				})
				if err := os.Symlink(outside, filepath.Join(root, "internal", "api", "hid")); err != nil {
					t.Fatal(err)
				}
			},
			want:      []string{m + "/internal/api/hid imports database/sql: only internal/store accesses the database"},
			wantGraph: []string{m + "/internal/api/hid imports database/sql: only internal/store"},
		},
		{
			name: "D: package excluded by an ignore directive uses the database",
			setup: func(t *testing.T, root string) {
				writeFiles(t, root, map[string]string{
					"go.mod":                      reproGoMod("\nignore ./web/node_modules\n"),
					"internal/api/x.go":           "package api\n\nimport _ \"" + m + "/web/node_modules/hid\"\n",
					"web/node_modules/hid/hid.go": "package hid\n\nimport _ \"database/sql\"\n",
					"web/node_modules/other/o.go": "package other\n\nimport _ \"github.com/miekg/dns\"\n",
				})
			},
			want:      []string{m + "/web/node_modules/hid imports database/sql: only internal/store accesses the database"},
			wantGraph: []string{m + "/web/node_modules/hid imports database/sql: only internal/store"},
		},
		{
			name: "E: DNS library as an indirect requirement",
			setup: func(t *testing.T, root string) {
				writeFiles(t, root, map[string]string{
					"go.mod":            reproGoMod("\nrequire github.com/miekg/dns v1.1.62 // indirect\n"),
					"internal/api/x.go": "package api\n",
				})
			},
			want: []string{"go.mod requires github.com/miekg/dns: DNS libraries are not allowed (D-0024)"},
		},
		{
			name: "F: vendored package inside the path of an authorized library",
			setup: func(t *testing.T, root string) {
				writeFiles(t, root, map[string]string{
					"go.mod": reproGoMod("\nrequire go.yaml.in/yaml/v4 v4.0.0\n"),
					"go.sum": string(sumYAML),
					"vendor/modules.txt": "# go.yaml.in/yaml/v4 v4.0.0\n## explicit; go 1.18\ngo.yaml.in/yaml/v4\n" +
						"go.yaml.in/yaml/v4/dns\n",
					"vendor/go.yaml.in/yaml/v4/dns/lib.go": "package dns\n\nconst A = 1\n",
					"internal/api/x.go":                    "package api\n\nimport \"go.yaml.in/yaml/v4/dns\"\n\nconst A = dns.A\n",
				})
			},
			want:      []string{"vendor: vendored packages are not allowed"},
			wantGraph: []string{"go.yaml.in/yaml/v4/dns is built from " + "VENDOR" + ", outside the module cache"},
		},
	}
}

// TestCheckModuleReproductions runs each reproduction through the whole check, then
// through the build graph alone, so that each view is proven on its own.
func TestCheckModuleReproductions(t *testing.T) {
	std := stdlibSet(t)
	for _, tt := range reproductions(t) {
		t.Run(tt.name, func(t *testing.T) { runReproduction(t, tt, std) })
	}
}

// TestReproductionsIgnoreGOFLAGS reproduces the review of task 017: the GOFLAGS of
// whoever runs the tests, such as -mod=mod, does not change what a reproduction proves.
func TestReproductionsIgnoreGOFLAGS(t *testing.T) {
	std := stdlibSet(t)
	var vendored reproduction
	for _, tt := range reproductions(t) {
		if strings.HasPrefix(tt.name, "F:") {
			vendored = tt
		}
	}
	for _, flags := range []string{"-mod=mod", "-mod=readonly"} {
		t.Run(flags, func(t *testing.T) {
			t.Setenv("GOFLAGS", flags)
			runReproduction(t, vendored, std)
			checkGOWORK(t, std)
		})
	}
}

// runReproduction runs a reproduction through the whole check, then through the build
// graph alone.
func runReproduction(t *testing.T, tt reproduction, std map[string]bool) {
	t.Helper()
	root := t.TempDir()
	tt.setup(t, root)

	r, err := checkModule(reproContext(t), root, std)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(r.problems, "\n")
	for _, want := range tt.want {
		if !strings.Contains(all, want) {
			t.Errorf("problems = %q, want one containing %q", r.problems, want)
		}
	}

	if len(tt.wantGraph) == 0 {
		return
	}
	_, graph := checkBuildGraphs(reproContext(t), root, reproModule, std, map[string]bool{})
	var msgs []string
	for _, p := range graph {
		if !slices.Equal(p.platforms, platforms) {
			t.Errorf("%q found only on %v", p.message, p.platforms)
		}
		msgs = append(msgs, p.message)
	}
	all = strings.Join(msgs, "\n")
	for _, want := range tt.wantGraph {
		want = strings.ReplaceAll(want, "VENDOR", filepath.Join(root, "vendor", "go.yaml.in", "yaml", "v4", "dns"))
		if !strings.Contains(all, want) {
			t.Errorf("build graph problems = %q, want one containing %q", msgs, want)
		}
	}
}

// TestCheckModuleBypasses covers the ways around the import graph evaluated in task 012:
// //go:linkname, assembly, prebuilt objects and tool directives.
func TestCheckModuleBypasses(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":                 reproGoMod("\ntool example.com/udns/cmd/gen\n"),
		"cmd/gen/main.go":        "package main\n\nfunc main() {}\n",
		"internal/dns/x.go":      "package dns\n\nimport _ \"unsafe\"\n\n//go:linkname f example.com/udns/internal/store.f\nfunc f()\n",
		"internal/dns/x_amd64.s": "#include \"textflag.h\"\n\nTEXT ·g(SB),NOSPLIT,$0\n\tRET\n",
		"internal/dns/blob.syso": "not an object\n",
		"internal/store/s.go":    "package store\n\nfunc f() {}\n",
	})
	r, err := checkModule(reproContext(t), root, stdlibSet(t))
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(r.problems, "\n")
	for _, want := range []string{
		"go.mod declares tool example.com/udns/cmd/gen: tool directives are not allowed",
		"internal/dns/x.go: //go:linkname is not allowed",
		"internal/dns/x_amd64.s: assembly, cgo sources and prebuilt objects are not allowed",
		"internal/dns/blob.syso: assembly, cgo sources and prebuilt objects are not allowed",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("problems = %q, want one containing %q", r.problems, want)
		}
	}
}

func TestCheckModuleGraphFailure(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":            reproGoMod(""),
		"internal/api/x.go": "package api\n\nimport _ \"" + reproModule + "/internal/missing\"\n",
	})
	r, err := checkModule(reproContext(t), root, stdlibSet(t))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r.problems, "\n"), "go list -deps -test") {
		t.Errorf("problems = %q, want the failure of go list", r.problems)
	}

	// A module missing from the cache is not downloaded.
	root = t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":            reproGoMod("\nrequire example.com/notcached v1.0.0\n"),
		"internal/api/x.go": "package api\n\nimport _ \"example.com/notcached\"\n",
	})
	r, err = checkModule(reproContext(t), root, stdlibSet(t))
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(r.problems, "\n")
	for _, want := range []string{
		"go mod graph: exit status 1",
		"run go mod download first",
		"go.mod requires example.com/notcached: external library not authorized",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("problems = %q, want one containing %q", r.problems, want)
		}
	}
}

// TestCheckModuleGOWORK reproduces the review of task 012: a workspace activated by the
// GOWORK variable, outside the root of the module and inside a hidden folder that the
// walk skips, with a local module that takes the path of an authorized library.
func TestCheckModuleGOWORK(t *testing.T) {
	checkGOWORK(t, stdlibSet(t))
}

// checkGOWORK runs the reproduction of TestCheckModuleGOWORK.
func checkGOWORK(t *testing.T, std map[string]bool) {
	t.Helper()
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":                     reproGoMod(""),
		"internal/auth/x.go":         "package auth\n\nimport \"golang.org/x/crypto/argon2\"\n\nconst A = argon2.A\n",
		".w/go.work":                 "go 1.25\n\nuse (\n\t..\n\t./crypto\n)\n",
		".w/crypto/go.mod":           "module golang.org/x/crypto\n\ngo 1.25\n",
		".w/crypto/argon2/argon2.go": "package argon2\n\nconst A = 1\n",
	})
	work := filepath.Join(root, ".w", "go.work")
	t.Setenv("GOWORK", work)

	r, err := checkModule(reproContext(t), root, std)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(r.problems, "\n")
	for _, want := range []string{
		"go env GOWORK is " + work + ": workspaces are not allowed",
		"golang.org/x/crypto/argon2 belongs to main module golang.org/x/crypto, not " + reproModule,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("problems = %q, want one containing %q", r.problems, want)
		}
	}
}

// TestCheckModuleUnreadGraph reproduces the review of task 012: when go mod graph fails,
// here because indirect requirements are missing from the module cache, they can be
// neither cleared nor accused, and only the failure is reported. The build graph itself
// is read: the modules missing from the cache provide no package.
func TestCheckModuleUnreadGraph(t *testing.T) {
	sumYAML, err := os.ReadFile(filepath.Join("..", "..", "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod": reproGoMod("\nrequire go.yaml.in/yaml/v4 v4.0.0\n\nrequire (\n\tgolang.org/x/sys v0.999.0 // indirect\n" +
			"\tgolang.org/x/text v0.999.0 // indirect\n)\n"),
		"go.sum":               string(sumYAML),
		"internal/config/x.go": "package config\n\nimport _ \"go.yaml.in/yaml/v4\"\n",
	})
	r, err := checkModule(reproContext(t), root, stdlibSet(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.problems) != 1 || !strings.Contains(r.problems[0], "go mod graph: exit status 1") {
		t.Errorf("problems = %q, want only the failure of go mod graph", r.problems)
	}
	for _, platform := range platforms {
		if _, ok := r.built[platform]; !ok {
			t.Errorf("no build graph of %s: the reproduction must read it", platform)
		}
	}
}

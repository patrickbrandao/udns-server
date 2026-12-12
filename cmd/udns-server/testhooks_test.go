package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// hookAssignments returns where the files of the server, the ones of this package that
// are not tests, set a hook of the tests. It reads every file, whatever its build
// constraint, so that a file of another platform is seen too.
func hookAssignments(t *testing.T, hooks []string) []string {
	t.Helper()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		t.Fatal("no file of the server found to look for the hooks of the tests")
	}
	return findHookSets(fset, files, hooks)
}

// recvKind tells whether an expression is a system, by what the files declare.
type recvKind int

const (
	kindOther   recvKind = iota // declared with another type
	kindSystem                  // a system, a *system or a type that embeds one
	kindUnknown                 // not resolved by the declarations the test reads
)

// merge joins two declarations of a name: one that may be a system wins.
func (k recvKind) merge(o recvKind) recvKind {
	switch {
	case k == o:
		return k
	case k == kindSystem || o == kindSystem:
		return kindSystem
	}
	return kindUnknown
}

// hookFinder resolves, without type checking, which values are a system. The package
// is not type checked because files of different platforms declare the same names.
type hookFinder struct {
	fset    *token.FileSet
	hooks   []string
	systems map[string]bool     // system and the struct types that embed it
	fields  map[string]recvKind // struct fields of the package, by name
	globals map[string]recvKind // variables of the package
	found   []string
}

// findHookSets returns where the files set a hook of system: by assignment, through its
// address, or in a system literal. A selector whose receiver is not resolved counts,
// with a message that says the comparison is by name.
func findHookSets(fset *token.FileSet, files []*ast.File, hooks []string) []string {
	h := &hookFinder{fset: fset, hooks: hooks, systems: map[string]bool{"system": true},
		fields: map[string]recvKind{}, globals: map[string]recvKind{}}
	for changed := true; changed; {
		changed = false
		for _, f := range files {
			ast.Inspect(f, func(n ast.Node) bool {
				ts, ok := n.(*ast.TypeSpec)
				if !ok || h.systems[ts.Name.Name] {
					return true
				}
				if st, ok := ts.Type.(*ast.StructType); ok {
					for _, fd := range st.Fields.List {
						if len(fd.Names) == 0 && h.typeKind(fd.Type) == kindSystem {
							h.systems[ts.Name.Name], changed = true, true
						}
					}
				}
				return true
			})
		}
	}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			if st, ok := n.(*ast.StructType); ok {
				for _, fd := range st.Fields.List {
					for _, name := range fd.Names {
						h.fields[name.Name] = h.declare(h.fields, name.Name, h.typeKind(fd.Type))
					}
					if id, ok := ast.Unparen(starless(fd.Type)).(*ast.Ident); ok && len(fd.Names) == 0 {
						h.fields[id.Name] = h.declare(h.fields, id.Name, h.typeKind(fd.Type))
					}
				}
			}
			return true
		})
	}
	for _, f := range files {
		imports := map[string]recvKind{}
		for _, im := range f.Imports {
			path, err := strconv.Unquote(im.Path.Value)
			name := path[strings.LastIndex(path, "/")+1:]
			if im.Name != nil {
				name = im.Name.Name
			}
			if err == nil || im.Name != nil {
				imports[name] = kindOther
			}
		}
		for _, d := range f.Decls {
			if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				for _, spec := range gd.Specs {
					h.valueSpec(h.globals, imports, spec)
				}
			}
		}
		for _, d := range f.Decls {
			scope := map[string]recvKind{}
			h.collect(d, scope, imports)
			h.check(d, scope, imports)
		}
	}
	return h.found
}

// starless returns the type a pointer type points to, or the type itself.
func starless(e ast.Expr) ast.Expr {
	if st, ok := e.(*ast.StarExpr); ok {
		return st.X
	}
	return e
}

// declare records a declaration of name, joined to the ones already seen.
func (h *hookFinder) declare(scope map[string]recvKind, name string, k recvKind) recvKind {
	if old, ok := scope[name]; ok {
		return old.merge(k)
	}
	return k
}

// typeKind tells whether a type expression is a system.
func (h *hookFinder) typeKind(e ast.Expr) recvKind {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return h.typeKind(x.X)
	case *ast.StarExpr:
		return h.typeKind(x.X)
	case *ast.Ident:
		if h.systems[x.Name] {
			return kindSystem
		}
	}
	return kindOther
}

// exprKind tells whether the value of an expression is a system.
func (h *hookFinder) exprKind(e ast.Expr, scope, imports map[string]recvKind) recvKind {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return h.exprKind(x.X, scope, imports)
	case *ast.StarExpr:
		return h.exprKind(x.X, scope, imports)
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return h.exprKind(x.X, scope, imports)
		}
	case *ast.CompositeLit:
		if x.Type != nil {
			return h.typeKind(x.Type)
		}
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok {
			switch {
			case id.Name == "newSystem":
				return kindSystem
			case id.Name == "new" && len(x.Args) == 1:
				return h.typeKind(x.Args[0])
			}
		}
	case *ast.Ident:
		for _, s := range []map[string]recvKind{scope, imports, h.globals} {
			if k, ok := s[x.Name]; ok {
				return k
			}
		}
	case *ast.SelectorExpr:
		if k, ok := h.fields[x.Sel.Name]; ok {
			return k
		}
	}
	return kindUnknown
}

// valueSpec records the names of a var declaration.
func (h *hookFinder) valueSpec(scope, imports map[string]recvKind, spec ast.Spec) {
	vs, ok := spec.(*ast.ValueSpec)
	if !ok {
		return
	}
	for i, name := range vs.Names {
		k := kindUnknown
		switch {
		case vs.Type != nil:
			k = h.typeKind(vs.Type)
		case len(vs.Values) == len(vs.Names):
			k = h.exprKind(vs.Values[i], scope, imports)
		}
		scope[name.Name] = h.declare(scope, name.Name, k)
	}
}

// collect records the names that a top-level declaration declares: receiver,
// parameters, results and local variables, its function literals included. A name
// declared more than once keeps the join of its declarations.
func (h *hookFinder) collect(d ast.Decl, scope, imports map[string]recvKind) {
	fields := func(list *ast.FieldList) {
		if list == nil {
			return
		}
		for _, fd := range list.List {
			for _, name := range fd.Names {
				scope[name.Name] = h.declare(scope, name.Name, h.typeKind(fd.Type))
			}
		}
	}
	ast.Inspect(d, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			fields(x.Recv)
		case *ast.FuncType:
			fields(x.Params)
			fields(x.Results)
		case *ast.AssignStmt:
			if x.Tok != token.DEFINE {
				return true
			}
			for i, lhs := range x.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok {
					continue
				}
				k := kindUnknown
				if len(x.Lhs) == len(x.Rhs) {
					k = h.exprKind(x.Rhs[i], scope, imports)
				}
				scope[id.Name] = h.declare(scope, id.Name, k)
			}
		case *ast.RangeStmt:
			if x.Tok == token.DEFINE {
				for _, e := range []ast.Expr{x.Key, x.Value} {
					if id, ok := e.(*ast.Ident); ok {
						scope[id.Name] = h.declare(scope, id.Name, kindUnknown)
					}
				}
			}
		case *ast.DeclStmt:
			if gd, ok := x.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				for _, spec := range gd.Specs {
					h.valueSpec(scope, imports, spec)
				}
			}
		}
		return true
	})
}

// check records where a top-level declaration sets a hook of system.
func (h *hookFinder) check(d ast.Decl, scope, imports map[string]recvKind) {
	isNil := func(e ast.Expr) bool {
		id, ok := ast.Unparen(e).(*ast.Ident)
		return ok && id.Name == "nil"
	}
	// hook reports a selector of a hook whose receiver is or may be a system.
	hook := func(e ast.Expr, what string) {
		sel, ok := ast.Unparen(e).(*ast.SelectorExpr)
		if !ok || !slices.Contains(h.hooks, sel.Sel.Name) {
			return
		}
		at := h.fset.Position(sel.Pos())
		switch h.exprKind(sel.X, scope, imports) {
		case kindSystem:
			h.found = append(h.found, fmt.Sprintf("%s: the server %s %s, a hook of the tests", at, what, sel.Sel.Name))
		case kindUnknown:
			h.found = append(h.found, fmt.Sprintf("%s: the server %s %s of a value whose type the test does not "+
				"resolve, and the test compares by field name: declare the value as a system or a *system, or "+
				"give the field another name than the hooks of the tests (%s)", at, what, sel.Sel.Name,
				strings.Join(h.hooks, ", ")))
		}
	}
	ast.Inspect(d, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				if len(x.Lhs) == len(x.Rhs) && x.Tok == token.ASSIGN && isNil(x.Rhs[i]) {
					continue
				}
				hook(lhs, "sets")
			}
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				hook(x.X, "takes the address of")
			}
		case *ast.CompositeLit:
			if x.Type == nil || h.typeKind(x.Type) != kindSystem {
				return true
			}
			for _, elt := range x.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					h.found = append(h.found, fmt.Sprintf("%s: the server builds a %s literal without keys, "+
						"which sets the hooks of the tests too", h.fset.Position(elt.Pos()), ast.Unparen(x.Type)))
					break
				}
				if id, ok := kv.Key.(*ast.Ident); ok && slices.Contains(h.hooks, id.Name) && !isNil(kv.Value) {
					h.found = append(h.found, fmt.Sprintf("%s: the server sets %s, a hook of the tests, in a "+
						"system literal", h.fset.Position(kv.Pos()), id.Name))
				}
			}
		}
		return true
	})
}

// TestFindHookSets holds the review of task 053 (task 054): a hook set through its
// address passed, and a field of another type with the name of a hook failed.
func TestFindHookSets(t *testing.T) {
	const head = "package main\n\nimport \"time\"\n\n" +
		"type system struct {\n\tstdout  func()\n\tstarted func(string)\n\thupTaken func()\n}\n\n" +
		"func newSystem() *system { return &system{stdout: func() {}} }\n\n" +
		"func runSystem(*system) {}\n\nvar _ = time.Second\n\n"
	const hookf = "func() { time.Sleep(time.Millisecond) }"
	cases := []struct {
		name string
		src  string
		want []string // a part of each message, in order
	}{
		{"nothing set", "func run() { sys := newSystem(); if sys.hupTaken != nil { sys.hupTaken() }; runSystem(sys) }", nil},
		{"set after newSystem (mutation F of 053)",
			"func run() { sys := newSystem(); sys.hupTaken = " + hookf + "; runSystem(sys) }",
			[]string{"sets hupTaken, a hook"}},
		{"set in a system literal", "func other() *system { return &system{hupTaken: " + hookf + "} }",
			[]string{"sets hupTaken, a hook of the tests, in a system literal"}},
		{"set through a local pointer",
			"func run() { sys := newSystem(); p := &sys.hupTaken; *p = " + hookf + "; runSystem(sys) }",
			[]string{"takes the address of hupTaken"}},
		{"set by a helper taking *func()",
			"func arm(f *func()) { *f = " + hookf + " }\n\nfunc run() { sys := newSystem(); arm(&sys.hupTaken); runSystem(sys) }",
			[]string{"takes the address of hupTaken"}},
		{"set through a slice of pointers",
			"func run() { sys := newSystem(); for _, f := range []*func(){&sys.hupTaken} { *f = " + hookf + " }; runSystem(sys) }",
			[]string{"takes the address of hupTaken"}},
		{"set by a helper taking *system", "func arm(s *system) { s.hupTaken = " + hookf + " }",
			[]string{"sets hupTaken, a hook"}},
		{"set through a field of type *system",
			"type server struct{ sys *system }\n\nfunc (s *server) arm() { s.sys.started = func(string) {} }",
			[]string{"sets started, a hook"}},
		{"set through a type that embeds system",
			"type wrapped struct{ *system }\n\nfunc (w wrapped) arm() { w.hupTaken = " + hookf + " }",
			[]string{"sets hupTaken, a hook"}},
		{"set through the embedded system",
			"type wrapped struct{ *system }\n\nfunc (w wrapped) arm() { w.system.hupTaken = " + hookf + " }",
			[]string{"sets hupTaken, a hook"}},
		{"set through a copy of the pointer",
			"func run() { sys := newSystem(); other := sys; other.hupTaken = " + hookf + "; runSystem(sys) }",
			[]string{"sets hupTaken, a hook"}},
		{"set through a package variable", "var global = new(system)\n\nfunc arm() { global.hupTaken = " + hookf + " }",
			[]string{"sets hupTaken, a hook"}},
		{"set in a literal without keys", "var _ = system{nil, nil, nil}",
			[]string{"system literal without keys"}},
		{"set on a value not resolved",
			"func all() []*system { return nil }\n\nfunc arm() { for _, s := range all() { s.hupTaken = " + hookf + " } }",
			[]string{"compares by field name"}},
		{"field of another type with the name of a hook (finding 2 of 053)",
			"type probe struct{ started bool }\n\nfunc (p *probe) mark() { p.started = true; q := &p.started; *q = false }\n\n" +
				"var _ = (&probe{started: true}).mark", nil},
		{"variable of another type with the name of a hook",
			"type probe struct{ started bool }\n\nfunc mark() { var p probe; p.started = true; _ = p }", nil},
		{"nil in the system literal", "func other() *system { return &system{hupTaken: nil, started: (nil)} }", nil},
		{"nil assigned", "func reset(s *system) { s.hupTaken = nil }", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "case.go", head+c.src+"\n", 0)
			if err != nil {
				t.Fatal(err)
			}
			got := findHookSets(fset, []*ast.File{f}, []string{"started", "hupTaken"})
			if len(got) != len(c.want) {
				t.Fatalf("found %q, want %d messages with %q", got, len(c.want), c.want)
			}
			for i, w := range c.want {
				if !strings.Contains(got[i], w) {
					t.Errorf("message %q, want it with %q", got[i], w)
				}
			}
		})
	}
}

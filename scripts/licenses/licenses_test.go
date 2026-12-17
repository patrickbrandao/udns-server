package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func testRules() *rules {
	return &rules{
		accepted: map[string]string{
			"Apache-2.0":   "project license",
			"MIT":          "permissive",
			"BSD-3-Clause": "permissive",
			"Unicode-3.0":  "permissive",
			"ISC":          "permissive",
			"0BSD":         "permissive",
		},
	}
}

func TestReadLicenseAndFullText(t *testing.T) {
	mit := fullText("MIT")
	if mit == "" || !strings.Contains(mit, "Permission is hereby granted") {
		t.Fatalf("fullText(MIT) unexpected: %q", mit)
	}
	if got := fullText("NoSuchLicense"); got != "" {
		t.Fatalf("fullText(unknown) = %q, want empty", got)
	}

	k := readLicense("The MIT License\n\nCopyright (c) 2026 Example Author\n\n" + mit)
	if len(k.licenses) != 1 || k.licenses[0] != "MIT" || len(k.rest) != 0 {
		t.Errorf("readLicense(MIT) = %+v", k)
	}

	apacheWithAppendix := fullText("Apache-2.0") + "\n\nAPPENDIX: How to apply the Apache License to your work.\n" +
		"To apply the Apache License to your work, attach the following boilerplate notice, " +
		"with the fields enclosed by brackets \"[]\" replaced with your own identifying information. " +
		"(Don't include the brackets!) The text should be enclosed in the appropriate comment syntax " +
		"for the file format. We also recommend that a file or class name and description of purpose " +
		"be included on the same \"printed page\" as the copyright notice for easier identification " +
		"within third-party archives.\n"
	ka := readLicense(apacheWithAppendix)
	if len(ka.licenses) != 1 || ka.licenses[0] != "Apache-2.0" || len(ka.rest) != 0 {
		t.Errorf("readLicense(Apache-2.0+appendix) = %+v", ka)
	}

	extra := readLicense(mit + "\nAdditional restriction: you may not use this on Tuesdays.\n")
	if len(extra.licenses) != 1 || extra.licenses[0] != "MIT" || len(extra.rest) == 0 {
		t.Errorf("readLicense(MIT+extra) = %+v", extra)
	}

	unknown := readLicense("Some proprietary license text that nobody knows.")
	if len(unknown.licenses) != 0 || len(unknown.rest) == 0 {
		t.Errorf("readLicense(unknown) = %+v", unknown)
	}

	gpl := readLicense("This program is free software under the terms of the GNU General Public License version 3.")
	if len(gpl.licenses) != 1 || gpl.licenses[0] != "GPL" {
		t.Errorf("readLicense(GPL) = %+v", gpl)
	}

	if kEmpty := readLicense(""); len(kEmpty.licenses) != 0 || len(kEmpty.rest) != 0 {
		t.Errorf("readLicense(empty) = %+v", kEmpty)
	}
}

func TestCommentsAndReadNotice(t *testing.T) {
	src := `// See https://example.com/foo // not a url split
// Copyright 2026 Alice
// SPDX-License-Identifier: MIT AND Apache-2.0
package p

/*
 * Copyright 2026 Bob
 * Use of this source code is governed by a BSD-style
 * license that can be found in the LICENSE file.
 */
func f() {} // trailing comment
/* plain block comment with no legal text */
`
	cs := comments(src)
	if len(cs) < 4 {
		t.Fatalf("comments count = %d, got %q", len(cs), cs)
	}
	n1 := readNotice(cs[0])
	if n1 == nil {
		t.Fatal("expected notice for first comment")
	}
	if strings.Join(n1.licenses, ",") != "Apache-2.0,MIT" {
		t.Errorf("n1.licenses = %v", n1.licenses)
	}
	if len(n1.holders) != 1 || n1.holders[0] != "alice" {
		t.Errorf("n1.holders = %v", n1.holders)
	}

	n2 := readNotice(cs[1])
	if n2 == nil {
		t.Fatal("expected notice for block comment")
	}
	if len(n2.licenses) != 1 || n2.licenses[0] != "BSD-3-Clause" {
		t.Errorf("n2.licenses = %v", n2.licenses)
	}
	if len(n2.pointers) != 1 || n2.pointers[0] != "license" {
		t.Errorf("n2.pointers = %v", n2.pointers)
	}

	if readNotice(cs[3]) != nil {
		t.Errorf("expected nil notice for plain comment")
	}

	unknownNotice := readNotice("Copyright 2026 Carol\nDistributed under a custom secret license.")
	if unknownNotice == nil || len(unknownNotice.rest) == 0 {
		t.Errorf("expected unknown rest in notice: %+v", unknownNotice)
	}

	if got := identifiers("(MIT OR Apache-2.0) AND BSD-3-Clause"); strings.Join(got, ",") != "MIT,Apache-2.0,BSD-3-Clause" {
		t.Errorf("identifiers = %v", got)
	}
}

func TestCollectorAcceptsAndRefuses(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "LICENSE"), fullText("Apache-2.0"))

	// Missing license and incompatible license cases.
	c := &collector{rules: testRules(), root: root}
	c.addProject()
	if len(c.problems) != 0 {
		t.Fatalf("addProject problems: %v", c.problems)
	}

	// Component with no license file fails in finish.
	noLic := c.component("example.com/nolic", "v1.0.0", "Go module")
	noLic.declared = "MIT"

	// Component with unknown license text fails.
	unk := c.component("example.com/unknown", "v1.0.0", "Go module")
	c.addText(unk, "LICENSE", "Proprietary all rights reserved.")

	// Component with incompatible license (GPL) fails.
	gpl := c.component("example.com/gpl", "v1.0.0", "Go module")
	c.addText(gpl, "LICENSE", "This software is under the terms of the GNU General Public License v3.")

	// Component with extra text fails.
	extra := c.component("example.com/extra", "v1.0.0", "Go module")
	c.addText(extra, "LICENSE", fullText("MIT")+"\nExtra clause that needs review.\n")

	// Component that names MIT in SPDX only gets full MIT text appended in finish.
	spdxOnly := c.component("example.com/spdxonly", "v1.0.0", "Go module")
	spdxOnly.files["README-LICENSE"] = "SPDX-License-Identifier: MIT\n"
	spdxOnly.licenses["MIT"] = true

	c.finish()

	joined := strings.Join(c.problems, "\n")
	for _, want := range []string{
		"example.com/nolic v1.0.0: it has no file with a license, although its package.json says MIT",
		"example.com/unknown: the license of LICENSE is not known",
		"example.com/gpl: LICENSE is under GPL, which is not an accepted license",
		"example.com/extra: LICENSE is MIT and says something more",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems do not contain %q:\n%s", want, joined)
		}
	}
	if _, ok := spdxOnly.files["MIT, which the package names without its text"]; !ok {
		t.Errorf("expected full MIT text to be added for spdxonly, got keys %v", sortedKeys(spdxOnly.files))
	}

	// Missing project LICENSE fails.
	cEmpty := &collector{rules: testRules(), root: t.TempDir()}
	cEmpty.addProject()
	if len(cEmpty.problems) == 0 || !strings.Contains(cEmpty.problems[0], "there is no LICENSE") {
		t.Errorf("expected missing LICENSE problem, got %v", cEmpty.problems)
	}
}

func TestRulesAndHeaders(t *testing.T) {
	mit := cleanText(fullText("MIT"))
	noticeText := "Copyright 2026 Other Corp\n" + strings.TrimRight(mit, "\n")
	omittedNotice := "Copyright 2026 Man Pages\nDistributed under custom comments license."
	r := testRules()
	r.ours = []string{"used.sql", "unused.sql"}
	r.reviewed = []*review{
		{component: "pkg", file: "OMIT", omit: true, reason: "not needed"},
		{component: "pkg", file: "NOTLINKED", omit: true, notLinked: "pkg/linked", reason: "unused ext"},
		{component: "pkg", file: "UNTIL", until: "---CUT---", reason: "cut here"},
		{component: "pkg", file: "MISSING_UNTIL", until: "---GONE---", reason: "missing marker"},
		{component: "pkg", file: "REVIEWED", licenses: []string{"MIT"}, reason: "reviewed"},
		{component: "pkg", file: "decl_*.go", declares: true, reason: "only types"},
		{component: "pkg", file: inCode, sha256: sum(omittedNotice), omit: true, reason: "comment only"},
		{component: "pkg", file: inCode, sha256: sum(noticeText), licenses: []string{"MIT"}, reason: "kept notice"},
		{component: "pkg", file: "STALE", omit: true, reason: "never matched"},
	}

	c := &collector{rules: r, root: t.TempDir()}
	c.linked("pkg/linked")
	part := c.component("pkg", "v1.0.0", "Go module")
	c.addText(part, "LICENSE", "Copyright 2026 Main Owner\n\n"+mit)
	c.addText(part, "OMIT", "anything")
	c.addText(part, "NOTLINKED", "anything")
	c.addText(part, "UNTIL", mit+"\n---CUT---\nGPL stuff after cut")
	c.addText(part, "MISSING_UNTIL", mit)
	c.addText(part, "REVIEWED", "custom reviewed text")

	if !r.isOurs("used.sql") || r.isOurs("unknown.sql") {
		t.Fatal("unexpected isOurs results")
	}

	// Add headers of various kinds.
	dir := t.TempDir()
	declFile := filepath.Join(dir, "decl_linux.go")
	writeFile(t, declFile, "// Copyright 2026 GNU\n// Under the terms of the GNU General Public License\npackage p\ntype T int\nconst C = 1\nvar _ = C\n")
	c.addSource(part, declFile, "decl_linux.go")

	codeFile1 := filepath.Join(dir, "a.go")
	writeFile(t, codeFile1, "/*\n"+omittedNotice+"\n*/\n/*\n"+noticeText+"\n*/\npackage p\nfunc A() {}\n")
	c.addSource(part, codeFile1, "a.go")

	codeFile2 := filepath.Join(dir, "b.go")
	writeFile(t, codeFile2, "/*\n"+noticeText+"\n*/\n// Copyright 2026 Stranger\npackage p\nfunc B() {}\n")
	c.addSource(part, codeFile2, "b.go")

	ptrFile := filepath.Join(dir, "ptr.go")
	writeFile(t, ptrFile, "// Copyright 2026 Main Owner\n// Use of this source code is governed by a BSD-style license that can be found in the LICENSE file.\n// Copyright 2026 Main Owner\n// Use of this source code is governed by a BSD-style license that can be found in the LICENSE.missing file.\npackage p\nfunc C() {}\n")
	c.addSource(part, ptrFile, "ptr.go")

	unkHeaderFile := filepath.Join(dir, "unk.go")
	writeFile(t, unkHeaderFile, "// Copyright 2026 Main Owner\n// Released under an unknown fancy license.\npackage p\nfunc D() {}\n")
	c.addSource(part, unkHeaderFile, "unk.go")

	c.finish()

	joined := strings.Join(c.problems, "\n")
	for _, want := range []string{
		"pkg: NOTLINKED was left out because pkg/linked is not in the binary, and now it is",
		`pkg: MISSING_UNTIL has not the line "---GONE---" any more`,
		"pkg: b.go has a copyright and no license",
		"pkg: ptr.go says that its license is in a file that the package has not: license missing",
		"pkg: unk.go speaks of a license that is not known",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems missing %q:\n%s", want, joined)
		}
	}

	unused := strings.Join(r.unused(), "\n")
	if !strings.Contains(unused, "STALE") || !strings.Contains(unused, "unused.sql") {
		t.Errorf("unused() = %q", unused)
	}

	rendered := string(c.render(platform{"linux", "amd64"}))
	for _, want := range []string{
		"Licenses and notices of udns-server for linux/amd64",
		"pkg v1.0.0",
		"Left out:   OMIT: not needed",
		"pkg: notice in a.go and 1 more",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("render output missing %q:\n%s", want, rendered)
		}
	}
}

func TestOnlyDeclaresAndOwnSource(t *testing.T) {
	if onlyDeclares("foo.c", []byte("int x;")) {
		t.Error("non-.go should return false")
	}
	if onlyDeclares("bad.go", []byte("not valid go")) {
		t.Error("invalid go should return false")
	}
	if !onlyDeclares("ok.go", []byte("package p\ntype A int\nconst B = 1\nvar _ = B\n")) {
		t.Error("declarations-only file should return true")
	}
	if onlyDeclares("fn.go", []byte("package p\nfunc F() {}\n")) {
		t.Error("file with func should return false")
	}
	if onlyDeclares("var.go", []byte("package p\nvar X = 1\n")) {
		t.Error("file with named var should return false")
	}

	root := t.TempDir()
	ownClean := filepath.Join(root, "clean.go")
	writeFile(t, ownClean, "// Licenses are described beside the data file.\npackage p\n")
	ownThird := filepath.Join(root, "copied.go")
	writeFile(t, ownThird, "// Copyright 2026 Someone Else\n// SPDX-License-Identifier: MIT\npackage p\n")

	c := &collector{rules: testRules(), root: root}
	c.addOwnSource(ownClean, "clean.go")
	if len(c.problems) != 0 {
		t.Errorf("unexpected problem on clean own file: %v", c.problems)
	}
	c.addOwnSource(ownThird, "copied.go")
	if len(c.problems) != 1 || !strings.Contains(c.problems[0], "has a notice of other people") {
		t.Errorf("expected notice of other people problem, got %v", c.problems)
	}
}

func TestReadBundleAndAddWeb(t *testing.T) {
	root := t.TempDir()
	webDir := filepath.Join(root, "web")
	distDir := filepath.Join(webDir, "dist")
	pubDir := filepath.Join(webDir, "public")
	srcDir := filepath.Join(webDir, "src")

	writeFile(t, filepath.Join(distDir, "index.html"), "<html></html>")
	writeFile(t, filepath.Join(distDir, "favicon.svg"), "<svg/>")
	writeFile(t, filepath.Join(pubDir, "favicon.svg"), "<svg/>")
	writeFile(t, filepath.Join(srcDir, "main.tsx"), "// our app\nexport {};\n")
	writeFile(t, filepath.Join(webDir, "index.html"), "<html></html>")

	// Valid npm package (MIT).
	mit := fullText("MIT")
	writeFile(t, filepath.Join(webDir, "node_modules", "good-pkg", "package.json"), `{"name":"good-pkg","version":"1.2.3","license":"MIT"}`)
	writeFile(t, filepath.Join(webDir, "node_modules", "good-pkg", "LICENSE"), mit)
	writeFile(t, filepath.Join(webDir, "node_modules", "good-pkg", "index.js"), "// ok\n")

	// Scoped npm package with two versions (nested node_modules).
	writeFile(t, filepath.Join(webDir, "node_modules", "@scope", "lib", "package.json"), `{"name":"@scope/lib","version":"1.0.0","license":"ISC"}`)
	writeFile(t, filepath.Join(webDir, "node_modules", "@scope", "lib", "LICENSE"), fullText("ISC"))
	writeFile(t, filepath.Join(webDir, "node_modules", "@scope", "lib", "index.js"), "")
	writeFile(t, filepath.Join(webDir, "node_modules", "good-pkg", "node_modules", "@scope", "lib", "package.json"), `{"name":"@scope/lib","version":"2.0.0","license":"ISC"}`)
	writeFile(t, filepath.Join(webDir, "node_modules", "good-pkg", "node_modules", "@scope", "lib", "LICENSE"), fullText("ISC"))
	writeFile(t, filepath.Join(webDir, "node_modules", "good-pkg", "node_modules", "@scope", "lib", "index.js"), "")

	// Virtual tool package (vite).
	writeFile(t, filepath.Join(webDir, "node_modules", "vite", "package.json"), `{"name":"vite","version":"8.0.0","license":"MIT"}`)
	writeFile(t, filepath.Join(webDir, "node_modules", "vite", "LICENSE"), mit)

	// Package with no license field and no LICENSE file.
	writeFile(t, filepath.Join(webDir, "node_modules", "no-lic", "package.json"), `{"name":"no-lic","version":"0.1.0"}`)
	writeFile(t, filepath.Join(webDir, "node_modules", "no-lic", "index.js"), "")

	// Package with incompatible license (GPL-3.0-only).
	writeFile(t, filepath.Join(webDir, "node_modules", "gpl-pkg", "package.json"), `{"name":"gpl-pkg","version":"0.1.0","license":"GPL-3.0-only"}`)
	writeFile(t, filepath.Join(webDir, "node_modules", "gpl-pkg", "LICENSE"), "Distributed under the terms of the GNU General Public License.")
	writeFile(t, filepath.Join(webDir, "node_modules", "gpl-pkg", "index.js"), "")

	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	b := bundle{
		Files: map[string]string{
			"index.html": sum("<html></html>"),
		},
		Modules: []string{
			"index.html",
			"src/main.tsx",
			"node_modules/good-pkg/index.js",
			"node_modules/@scope/lib/index.js",
			"node_modules/good-pkg/node_modules/@scope/lib/index.js",
			"\x00vite/preload.js",
			"\x00unknown-tool/helper.js",
			"\x00../escape/x.js",
			"node_modules/no-lic/index.js",
			"node_modules/gpl-pkg/index.js",
			"../outside.js",
		},
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, bundlePath, string(raw))

	got, err := readBundle(bundlePath, root)
	if err != nil {
		t.Fatalf("readBundle failed: %v", err)
	}

	r := testRules()
	r.ours = []string{"web/public/favicon.svg"}
	c := &collector{rules: r, root: root}
	c.addWeb(got)
	c.finish()

	if c.components["good-pkg (npm)"] == nil {
		t.Error("good-pkg (npm) not collected")
	}
	if c.components["@scope/lib (npm)"] == nil || c.components["@scope/lib 2.0.0 (npm)"] == nil {
		t.Errorf("expected both versions of @scope/lib, got %v", sortedKeys(c.components))
	}
	if c.components["vite (npm)"] == nil {
		t.Error("vite (npm) virtual tool not collected")
	}

	joined := strings.Join(c.problems, "\n")
	for _, want := range []string{
		"no-lic (npm): its package.json names no license",
		"no-lic (npm) 0.1.0: it has no file with a license",
		"gpl-pkg (npm): package.json is under GPL-3.0-only, which is not an accepted license",
		`unknown-tool/helper.js`,
		`../escape/x.js`,
		`../outside.js`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems missing %q:\n%s", want, joined)
		}
	}

	// readBundle error paths.
	badJSON := filepath.Join(t.TempDir(), "bad.json")
	writeFile(t, badJSON, "{")
	if _, err := readBundle(badJSON, root); err == nil {
		t.Error("expected error for invalid JSON")
	}
	emptyJSON := filepath.Join(t.TempDir(), "empty.json")
	writeFile(t, emptyJSON, `{"files":{},"modules":[]}`)
	if _, err := readBundle(emptyJSON, root); err == nil {
		t.Error("expected error for empty bundle")
	}
	// Mismatched hash in web/dist.
	writeFile(t, filepath.Join(distDir, "index.html"), "<html>changed</html>")
	if _, err := readBundle(bundlePath, root); err == nil || !strings.Contains(err.Error(), "another build") {
		t.Errorf("expected hash mismatch error, got %v", err)
	}
	// Extra file in web/dist not in bundle nor web/public.
	writeFile(t, filepath.Join(distDir, "index.html"), "<html></html>")
	writeFile(t, filepath.Join(distDir, "stray.js"), "x")
	if _, err := readBundle(bundlePath, root); err == nil || !strings.Contains(err.Error(), "not in the build") {
		t.Errorf("expected stray file error, got %v", err)
	}
	_ = os.Remove(filepath.Join(distDir, "stray.js"))
	// Missing file in web/dist.
	_ = os.Remove(filepath.Join(distDir, "index.html"))
	if _, err := readBundle(bundlePath, root); err == nil || !strings.Contains(err.Error(), "has not every file") {
		t.Errorf("expected missing file error, got %v", err)
	}
}

func TestAddGoAndLicenseFiles(t *testing.T) {
	root := t.TempDir()
	// Create a fake module with licenses/ directory and a Go file.
	modDir := filepath.Join(t.TempDir(), "mod")
	writeFile(t, filepath.Join(modDir, "licenses", "MIT.txt"), fullText("MIT"))
	writeFile(t, filepath.Join(modDir, "sub", "a.go"), "package sub\nfunc F() {}\n")

	// Create own package with embedded data with .LICENSE.txt and without.
	ownDir := filepath.Join(root, "internal", "x")
	writeFile(t, filepath.Join(ownDir, "x.go"), "package x\n")
	writeFile(t, filepath.Join(ownDir, "data.txt"), "third party data\n")
	writeFile(t, filepath.Join(ownDir, "data.LICENSE.txt"), fullText("Unicode-3.0"))
	writeFile(t, filepath.Join(ownDir, "unknown.dat"), "mystery\n")

	c := &collector{rules: testRules(), root: root}
	pkgs := []goPackage{
		{
			ImportPath: "example.com/mod/sub",
			Dir:        filepath.Join(modDir, "sub"),
			Module: &struct {
				Path, Version, Dir string
				Main               bool
				Replace            *struct{ Path, Version string }
			}{
				Path:    "example.com/mod",
				Version: "v1.0.0",
				Dir:     modDir,
				Replace: &struct{ Path, Version string }{Path: "example.com/fork", Version: "v1.0.1"},
			},
			GoFiles:   []string{"a.go"},
			SysoFiles: []string{"blob.syso"},
		},
		{
			ImportPath: "example.com/main/internal/x",
			Dir:        ownDir,
			Module: &struct {
				Path, Version, Dir string
				Main               bool
				Replace            *struct{ Path, Version string }
			}{Path: "example.com/main", Main: true, Dir: root},
			GoFiles:    []string{"x.go"},
			EmbedFiles: []string{"data.txt", "unknown.dat"},
		},
	}
	c.addGo(pkgs)
	c.finish()

	if part := c.components["example.com/mod"]; part == nil || !strings.Contains(part.version, "replaced by fork v1.0.1") {
		t.Errorf("expected replaced module component, got %+v", part)
	}
	if part := c.components["internal/x/data.txt"]; part == nil || !part.licenses["Unicode-3.0"] {
		t.Errorf("expected embedded data with Unicode-3.0, got %+v", part)
	}
	joined := strings.Join(c.problems, "\n")
	for _, want := range []string{
		"blob.syso is compiled code, whose notices cannot be read",
		"internal/x/unknown.dat: it enters the binary, and nothing says where it comes from",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems missing %q:\n%s", want, joined)
		}
	}
}

func TestRunEndToEndAndHelpers(t *testing.T) {
	if got := firstDifference([]byte("a\nb\n"), []byte("a\nc\n")); !strings.Contains(got, `line 2 is "b" and should be "c"`) {
		t.Errorf("firstDifference = %q", got)
	}
	if got := firstDifference([]byte("a"), []byte("a\nb")); !strings.Contains(got, "the end of the file") {
		t.Errorf("firstDifference(short) = %q", got)
	}
	if got := onePerText([]problem{
		{platform{"linux", "amd64"}, "both"},
		{platform{"linux", "arm64"}, "both"},
		{platform{"linux", "amd64"}, "only amd64"},
	}); strings.Join(got, "|") != "both|linux/amd64: only amd64" {
		t.Errorf("onePerText = %v", got)
	}

	var out bytes.Buffer
	if err := run([]string{"bad"}, t.TempDir(), testRules(), &out); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Errorf("expected usage error, got %v", err)
	}

	// Build a minimal synthetic repository and stub listPackagesFn for fast, deterministic tests.
	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, "LICENSE"), fullText("Apache-2.0"))
	writeFile(t, filepath.Join(repo, "cmd", "udns-server", "main.go"), "package main\nfunc main() {}\n")
	writeFile(t, filepath.Join(repo, "web", "dist", "index.html"), "<html></html>")
	writeFile(t, filepath.Join(repo, "web", "index.html"), "<html></html>")
	writeFile(t, filepath.Join(repo, "web", "node_modules", "tiny", "package.json"), `{"name":"tiny","version":"1.0.0","license":"MIT"}`)
	writeFile(t, filepath.Join(repo, "web", "node_modules", "tiny", "LICENSE"), fullText("MIT"))
	writeFile(t, filepath.Join(repo, "web", "node_modules", "tiny", "index.js"), "")

	modDir := filepath.Join(t.TempDir(), "depmod")
	writeFile(t, filepath.Join(modDir, "LICENSE"), fullText("BSD-3-Clause"))
	writeFile(t, filepath.Join(modDir, "dep.go"), "package dep\nfunc X() {}\n")

	origList := listPackagesFn
	t.Cleanup(func() { listPackagesFn = origList })
	extraGo := false
	listPackagesFn = func(root, _ string, _ platform) ([]goPackage, error) {
		pkgs := []goPackage{
			{
				ImportPath: "example.com/mini/cmd/udns-server",
				Dir:        filepath.Join(root, "cmd", "udns-server"),
				Module: &struct {
					Path, Version, Dir string
					Main               bool
					Replace            *struct{ Path, Version string }
				}{Path: "example.com/mini", Main: true, Dir: root},
				GoFiles: []string{"main.go"},
			},
		}
		if extraGo {
			pkgs = append(pkgs, goPackage{
				ImportPath: "example.com/depmod",
				Dir:        modDir,
				Module: &struct {
					Path, Version, Dir string
					Main               bool
					Replace            *struct{ Path, Version string }
				}{Path: "example.com/depmod", Version: "v0.1.0", Dir: modDir},
				GoFiles: []string{"dep.go"},
			})
		}
		return pkgs, nil
	}

	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	b := bundle{
		Files:   map[string]string{"index.html": sum("<html></html>")},
		Modules: []string{"index.html", "node_modules/tiny/index.js"},
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, bundlePath, string(raw))

	// Check before write fails because the files do not exist yet.
	if err := run([]string{"check", bundlePath}, repo, productRulesForMini(), &out); err == nil {
		t.Fatal("expected check before write to fail")
	}
	// Write generates both platform files.
	out.Reset()
	if err := run([]string{"write", bundlePath}, repo, productRulesForMini(), &out); err != nil {
		t.Fatalf("run write failed: %v", err)
	}
	if !strings.Contains(out.String(), "linux_amd64.txt") || !strings.Contains(out.String(), "linux_arm64.txt") {
		t.Errorf("unexpected write output: %q", out.String())
	}
	// Check now passes.
	out.Reset()
	if err := run([]string{"check", bundlePath}, repo, productRulesForMini(), &out); err != nil {
		t.Fatalf("run check failed: %v", err)
	}
	// Adding a new Go and npm dependency without regenerating fails check.
	extraGo = true
	writeFile(t, filepath.Join(repo, "web", "node_modules", "added", "package.json"), `{"name":"added","version":"0.2.0","license":"ISC"}`)
	writeFile(t, filepath.Join(repo, "web", "node_modules", "added", "LICENSE"), fullText("ISC"))
	writeFile(t, filepath.Join(repo, "web", "node_modules", "added", "index.js"), "")
	b.Modules = append(b.Modules, "node_modules/added/index.js")
	raw, err = json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, bundlePath, string(raw))
	if err := run([]string{"check", bundlePath}, repo, productRulesForMini(), &out); err == nil || !strings.Contains(err.Error(), "not what enters the binary") {
		t.Fatalf("expected stale notice file error, got %v", err)
	}
	// Regenerating automatically includes both new dependencies without manual edits.
	if err := run([]string{"write", bundlePath}, repo, productRulesForMini(), &out); err != nil {
		t.Fatalf("run write after adding dep failed: %v", err)
	}
	amd64Text, err := os.ReadFile(filepath.Join(repo, "cmd", "udns-server", "licenses", "linux_amd64.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(amd64Text), "added (npm) 0.2.0") || !strings.Contains(string(amd64Text), "example.com/depmod v0.1.0") {
		t.Errorf("new dependencies did not appear automatically in generated notices")
	}

	// Verify productRules() constructs cleanly.
	pr := productRules()
	if pr.accepted["Apache-2.0"] == "" || pr.accepted["Unicode-3.0"] == "" || len(pr.reviewed) == 0 || len(pr.ours) == 0 {
		t.Errorf("productRules() incomplete")
	}
}

func TestListPackagesAndStandard(t *testing.T) {
	// Exercise listPackages against a minimal Go package (does not scan stdlib source comments).
	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, "go.mod"), "module example.com/tiny\n\ngo 1.24\n")
	writeFile(t, filepath.Join(repo, "main.go"), "package main\nfunc main() {}\n")

	pkgs, err := listPackages(repo, ".", platform{"linux", "amd64"})
	if err != nil {
		t.Fatalf("listPackages failed: %v", err)
	}
	if len(pkgs) == 0 {
		t.Fatal("listPackages returned no packages")
	}
	// Exercise addStandard on a single stdlib package without scanning every file of GOROOT.
	for _, p := range pkgs {
		if p.Goroot && p.ImportPath == "errors" {
			c := &collector{rules: productRules(), root: repo}
			c.addStandard(p)
			c.finish()
			part := c.components["Go"]
			if part == nil {
				t.Errorf("addStandard did not create Go component")
			} else if part.files["LICENSE"] == "" {
				t.Errorf("addStandard did not collect Go LICENSE, files = %v", sortedKeys(part.files))
			}
			if len(c.problems) != 0 {
				t.Errorf("addStandard on errors produced problems: %v", c.problems)
			}
			break
		}
	}
	// Exercise vendor/ path detection in addStandard with a synthetic GOROOT layout.
	fakeGoroot := t.TempDir()
	writeFile(t, filepath.Join(fakeGoroot, "LICENSE"), fullText("BSD-3-Clause"))
	vendoredPkg := filepath.Join(fakeGoroot, "src", "vendor", "golang.org", "x", "net", "dns")
	writeFile(t, filepath.Join(fakeGoroot, "src", "vendor", "golang.org", "x", "net", "LICENSE"), fullText("BSD-3-Clause"))
	writeFile(t, filepath.Join(vendoredPkg, "dns.go"), "package dns\n")
	c := &collector{rules: testRules(), root: repo}
	c.addStandard(goPackage{
		ImportPath: "vendor/golang.org/x/net/dns",
		Dir:        vendoredPkg,
		Goroot:     true,
		GoFiles:    []string{"dns.go"},
	})
	if c.components["golang.org/x/net (in the Go standard library)"] == nil {
		t.Errorf("addStandard did not collect vendored stdlib module, got %v", sortedKeys(c.components))
	}
}

func TestAddStandardLibexecLayout(t *testing.T) {
	goLicense := "Copyright 2009 The Go Authors.\n\n" + fullText("BSD-3-Clause")
	goPatents := fullText("Go-patent-grant")
	stdSource := "// Copyright 2009 The Go Authors. All rights reserved.\n" +
		"// Use of this source code is governed by a BSD-style\n" +
		"// license that can be found in the LICENSE file.\n" +
		"package errors\n\nfunc New(text string) error { return nil }\n"

	// Reference standard layout (Linux/Docker: GOROOT has both LICENSE and PATENTS).
	stdRoot := filepath.Join(t.TempDir(), "go")
	writeFile(t, filepath.Join(stdRoot, "LICENSE"), goLicense)
	writeFile(t, filepath.Join(stdRoot, "PATENTS"), goPatents)
	stdPkgDir := filepath.Join(stdRoot, "src", "errors")
	writeFile(t, filepath.Join(stdPkgDir, "errors.go"), stdSource)
	stdCollector := &collector{rules: productRulesForMini(), root: t.TempDir()}
	stdCollector.addStandard(goPackage{
		ImportPath: "errors",
		Dir:        stdPkgDir,
		Goroot:     true,
		GoFiles:    []string{"errors.go"},
	})
	stdCollector.finish()
	if len(stdCollector.problems) != 0 {
		t.Fatalf("standard layout problems: %v", stdCollector.problems)
	}
	wantRendered := stdCollector.render(platform{"linux", "amd64"})

	t.Run("homebrew_libexec_parent_license", func(t *testing.T) {
		cellar := filepath.Join(t.TempDir(), "go", "1.27.5")
		writeFile(t, filepath.Join(cellar, "LICENSE"), goLicense)
		// Unrelated license-like file in parent must NOT be collected.
		writeFile(t, filepath.Join(cellar, "COPYING"), "Distributed under the terms of the GNU General Public License.")
		writeFile(t, filepath.Join(cellar, "libexec", "PATENTS"), goPatents)
		pkgDir := filepath.Join(cellar, "libexec", "src", "errors")
		writeFile(t, filepath.Join(pkgDir, "errors.go"), stdSource)

		c := &collector{rules: productRulesForMini(), root: t.TempDir()}
		c.addStandard(goPackage{
			ImportPath: "errors",
			Dir:        pkgDir,
			Goroot:     true,
			GoFiles:    []string{"errors.go"},
		})
		// Calling addStandard for a second package must not duplicate or fail.
		pkgDir2 := filepath.Join(cellar, "libexec", "src", "io")
		writeFile(t, filepath.Join(pkgDir2, "io.go"), strings.Replace(stdSource, "package errors", "package io", 1))
		c.addStandard(goPackage{
			ImportPath: "io",
			Dir:        pkgDir2,
			Goroot:     true,
			GoFiles:    []string{"io.go"},
		})
		c.finish()

		if len(c.problems) != 0 {
			t.Fatalf("expected no problems for Homebrew libexec layout, got: %v", c.problems)
		}
		part := c.components["Go"]
		if part == nil {
			t.Fatal("Go component missing")
		}
		if got := sortedKeys(part.files); strings.Join(got, ",") != "LICENSE,PATENTS" {
			t.Errorf("collected files = %v, want [LICENSE PATENTS]", got)
		}
		if !part.licenses["BSD-3-Clause"] || !part.licenses["Go-patent-grant"] {
			t.Errorf("unexpected licenses: %v", part.licenses)
		}
		gotRendered := c.render(platform{"linux", "amd64"})
		if !bytes.Equal(gotRendered, wantRendered) {
			t.Errorf("rendered output differs from standard layout: %s", firstDifference(gotRendered, wantRendered))
		}
	})

	t.Run("non_libexec_does_not_climb_parent", func(t *testing.T) {
		parent := t.TempDir()
		writeFile(t, filepath.Join(parent, "LICENSE"), goLicense)
		goroot := filepath.Join(parent, "goroot")
		writeFile(t, filepath.Join(goroot, "PATENTS"), goPatents)
		pkgDir := filepath.Join(goroot, "src", "errors")
		writeFile(t, filepath.Join(pkgDir, "errors.go"), stdSource)

		c := &collector{rules: productRulesForMini(), root: t.TempDir()}
		c.addStandard(goPackage{
			ImportPath: "errors",
			Dir:        pkgDir,
			Goroot:     true,
			GoFiles:    []string{"errors.go"},
		})
		c.finish()

		part := c.components["Go"]
		if part == nil {
			t.Fatal("Go component missing")
		}
		if _, ok := part.files["LICENSE"]; ok {
			t.Errorf("non-libexec goroot must not climb to parent LICENSE")
		}
		joined := strings.Join(c.problems, "\n")
		if !strings.Contains(joined, "says that its license is in a file that the package has not: license") {
			t.Errorf("expected missing license problem, got: %v", c.problems)
		}
	})

	t.Run("libexec_with_own_license_prefers_libexec", func(t *testing.T) {
		parent := t.TempDir()
		// Parent has an incompatible license that would fail if read.
		writeFile(t, filepath.Join(parent, "LICENSE"), "Distributed under the terms of the GNU General Public License.")
		libexec := filepath.Join(parent, "libexec")
		writeFile(t, filepath.Join(libexec, "LICENSE"), goLicense)
		writeFile(t, filepath.Join(libexec, "PATENTS"), goPatents)
		pkgDir := filepath.Join(libexec, "src", "errors")
		writeFile(t, filepath.Join(pkgDir, "errors.go"), stdSource)

		c := &collector{rules: productRulesForMini(), root: t.TempDir()}
		c.addStandard(goPackage{
			ImportPath: "errors",
			Dir:        pkgDir,
			Goroot:     true,
			GoFiles:    []string{"errors.go"},
		})
		c.finish()

		if len(c.problems) != 0 {
			t.Fatalf("expected no problems when libexec has its own LICENSE, got: %v", c.problems)
		}
		part := c.components["Go"]
		if part == nil {
			t.Fatal("Go component missing")
		}
		if got := sortedKeys(part.files); strings.Join(got, ",") != "LICENSE,PATENTS" {
			t.Errorf("collected files = %v, want [LICENSE PATENTS]", got)
		}
		if !strings.Contains(part.files["LICENSE"], "The Go Authors") {
			t.Errorf("expected libexec LICENSE content, got %q", part.files["LICENSE"])
		}
		gotRendered := c.render(platform{"linux", "amd64"})
		if !bytes.Equal(gotRendered, wantRendered) {
			t.Errorf("rendered output differs from standard layout: %s", firstDifference(gotRendered, wantRendered))
		}
	})
}

func productRulesForMini() *rules {
	r := productRules()
	// The minimal synthetic repo does not link sqlite/react/etc., so only keep accepted licenses.
	return &rules{accepted: r.accepted}
}

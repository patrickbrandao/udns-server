package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
)

// rules says what may enter the product.
type rules struct {
	// accepted are the licenses, by their identifier of SPDX when they have one, and why.
	accepted map[string]string
	// reviewed are the files and notices that somebody read, since a program cannot tell what they say.
	reviewed []*review
	// ours are the files that the binary embeds, are not code, and were made by this project.
	ours []string

	usedOurs map[string]bool
}

// review is an entry for one file, or one notice of the source files, of one component.
type review struct {
	component string
	// file is the name of the file in the component, where * is any text but a slash, or inCode.
	file string
	// sha256 is the one of the text that was read, as cleanText leaves it: another text needs another reading.
	// The message of the problem has it. Without it, any text will do.
	sha256 string

	// What was decided. One of:
	licenses  []string // the text has these, whatever else it says
	omit      bool     // the text does not go with the binary
	notLinked string   // with omit: the package to which it applies, which must not be in the binary
	declares  bool     // the source file has only types and constants: nothing of it is in the binary
	until     string   // only what comes before this line counts

	reason string

	used bool
}

// find gives the entry for a text, or nil. With no text, the one for a source file as a whole.
func (r *rules) find(component, file, text string) *review {
	for _, rule := range r.reviewed {
		if match, err := path.Match(rule.file, file); err != nil || !match || rule.component != component || rule.declares != (text == "") {
			continue
		}
		if rule.sha256 != "" && rule.sha256 != sum(text) {
			continue
		}
		rule.used = true
		return rule
	}
	return nil
}

func (r *rules) isOurs(rel string) bool {
	if !slices.Contains(r.ours, rel) {
		return false
	}
	if r.usedOurs == nil {
		r.usedOurs = make(map[string]bool)
	}
	r.usedOurs[rel] = true
	return true
}

// unused gives the entries that nothing needs any more: an old one must not wait for a text it never saw.
func (r *rules) unused() []string {
	var out []string
	for _, rule := range r.reviewed {
		if !rule.used {
			out = append(out, fmt.Sprintf("rules.go: the entry for %s of %s has no use any more: the file is gone or has another text", rule.file, rule.component))
		}
	}
	for _, name := range r.ours {
		if !r.usedOurs[name] {
			out = append(out, fmt.Sprintf("rules.go: %s is in ours, and does not enter the binary", name))
		}
	}
	return out
}

func sum(text string) string {
	s := sha256.Sum256([]byte(text))
	return hex.EncodeToString(s[:])
}

// productRules are the ones of udns-server. A license that is not here needs a decision of the user, as a new
// dependency does (D-0024, D-0031).
func productRules() *rules {
	const permissive = "it asks only for the notice to go with the binary, which this program does"
	return &rules{
		accepted: map[string]string{
			"Apache-2.0":   "the license of this project (D-0031)",
			"MIT":          permissive,
			"ISC":          permissive,
			"0BSD":         "it asks for nothing",
			"BSD-1-Clause": permissive,
			"BSD-2-Clause": permissive,
			"BSD-3-Clause": permissive + ", and for the names of the authors not to be used to promote the product",
			"Unicode-3.0":  permissive,
			// They have no identifier in SPDX.
			"Go-patent-grant": "it only gives rights over patents, besides the ones of the license of Go",
			"SunPro":          "the notice of FDLIBM: it asks only to be kept",
			"Cephes":          "the author lets the code be used freely",
			"public domain":   "the authors gave up their rights",
		},
		reviewed: []*review{
			{
				component: "Go", file: "crypto/internal/boring/LICENSE", omit: true,
				sha256: "56210f826b8f0fbac3160dfe55c97f4019eb6cdda3963b5a0eab8a8bdb62360e",
				reason: "it is for a compiled file that only GOEXPERIMENT=boringcrypto links",
			},
			{
				component: "go.yaml.in/yaml/v4", file: "NOTICE", licenses: []string{"Apache-2.0", "MIT"},
				reason: "it says which files are under each license",
			},
			{
				component: "modernc.org/libc", file: "LICENSE-3RD-PARTY.md",
				sha256:   "f597097efe3d97021f89170746bd3a0fb9a8b6fb26b82043ed68a4e0283bee6c",
				licenses: []string{"BSD-2-Clause", "BSD-3-Clause", "MIT", "SunPro", "public domain"},
				reason:   "the notices of Go, musl, go-netdb and nixpkgs; the one of musl names the owners of its parts",
			},
			{
				// LGPL-2.1, section 5: the use of a file that only takes data structure layouts and numerical
				// parameters from a header is not restricted. The ones of GCC have the GCC Runtime Library Exception.
				component: "modernc.org/libc", file: "uuid/uuid/uuid_linux_*.go", declares: true,
				reason: "made from headers of the GNU C Library, GCC and libuuid, it has only types and constants, with no code nor data",
			},
			{
				component: "modernc.org/libc", file: "sys/types/types_linux_*.go", declares: true,
				reason: "made from headers of the GNU C Library, it has only types and constants, with no code nor data",
			},
			{
				component: "modernc.org/libc", file: inCode, omit: true,
				sha256: "15329bb2ebb0b938c429ce8be59351d79185dacbdad8443551ff6459000fb912",
				reason: "its notice is the one of the text of the comments, from the Linux man-pages, which is not in the binary",
			},
			{
				component: "modernc.org/memory", file: "LICENSE-LOGO", omit: true,
				reason: "it is for a picture of its repository",
			},
			{
				component: "modernc.org/sqlite", file: "LICENSE-SQLITE", licenses: []string{"public domain"},
				reason: "SQLite is in the public domain",
			},
			{
				component: "modernc.org/sqlite", file: "LICENSE-SQLITE_VEC", omit: true, notLinked: "modernc.org/sqlite/vec",
				reason: "it is for an extension that is not in the binary",
			},
			{
				component: "modernc.org/sqlite", file: "LICENSE-3RD-PARTY.md", omit: true,
				sha256: "f4a00ade8f4057ab0ea49097d9c459df8559fcf10ca78da0c950343fb7428d37",
				reason: "it repeats the licenses of the other modules, which are here by themselves, and has the ones of its tests",
			},
			{
				component: "react-aria (npm)", file: inCode, licenses: []string{"MIT"},
				sha256: "3a42f0d8db1feeee5260a69511b08b6ba0835aef7eeef6c34a560e8d1e367b72",
				reason: "the license of React, which is here by itself; the package does not bring the file NOTICE",
			},
			{
				component: "rolldown (npm)", file: "LICENSE", licenses: []string{"MIT"},
				sha256: "23ecfff35a5a2e80d92142f75228912c3b1abc4b5a8337a821ff4397e2f9f734",
				reason: "besides the license, it says where THIRD-PARTY-LICENSE is",
			},
			{
				component: "rolldown (npm)", file: "THIRD-PARTY-LICENSE", until: "The following MIT license applies to @emnapi/core",
				sha256: "06ca95d152cebd84d9b67ca6db331a35918fc6a4958f7fb4c6f235a86f74f8e0",
				reason: "the code that it puts in the interface comes from Rollup and esbuild; the rest is for its version in WebAssembly",
			},
			{
				component: "vite (npm)", file: "LICENSE.md", until: "# Licenses of bundled dependencies",
				reason: "only its own code enters the interface, and not the one of its dependencies",
			},
		},
		ours: []string{
			"internal/api/openapi.json",
			"internal/store/migrations/0001_server.sql",
			"internal/store/migrations/0002_items.sql",
			"internal/store/migrations/0003_dnssec_waits.sql",
			"internal/store/migrations/0004_dnssec_waits_and_shown.sql",
			"internal/store/migrations/0005_sync_state.sql",
			"internal/store/migrations/0006_operation_logs_and_retention.sql",
			"internal/store/migrations/0007_transfers_and_secondary.sql",
			"internal/store/migrations/0008_rrset_meta.sql",
			"internal/store/migrations/0009_secondary_rrsig.sql",
			"internal/store/migrations/0010_record_groups.sql",
			"web/dist-missing/index.html",
			"web/public/favicon.svg",
			"web/src/api/problem-codes.json",
		},
	}
}

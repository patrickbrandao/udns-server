package main

import (
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
)

//go:embed texts/*.txt
var textFiles embed.FS

// words is a text as its words alone, in lower case: each one is followed by a space. Only they count when a
// text is compared with a license: not punctuation, signs of comments nor the width of the lines.
type words struct {
	joined string
	starts []int // where each word starts in joined
	lines  []int // the line of each word in the original text
}

func toWords(text string) words {
	var w words
	var b strings.Builder
	for n, line := range strings.Split(text, "\n") {
		for _, field := range strings.FieldsFunc(strings.ToLower(line), func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r)
		}) {
			w.starts = append(w.starts, b.Len())
			w.lines = append(w.lines, n)
			b.WriteString(field)
			b.WriteByte(' ')
		}
	}
	w.joined = b.String()
	return w
}

// form is a text that says which license applies: the license itself, or words that name it.
type form struct {
	license string // an identifier of SPDX, or one of rules.go
	re      *regexp.Regexp
	// pointer: the words only name a license, whose text is somewhere else. file is the group of re with the
	// name of the file of the package that has it, or 0.
	pointer bool
	file    int
	size    int
}

// wild finds <<n:words>> in a text of texts/.
var wild = regexp.MustCompile(`<<(\d+):([^>]*)>>`)

// compile makes the expression of a text, where <<n:words>> is up to n words.
func compile(text string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString(`\b`)
	last := 0
	for _, m := range wild.FindAllStringSubmatchIndex(text, -1) {
		b.WriteString(regexp.QuoteMeta(toWords(text[last:m[0]]).joined))
		fmt.Fprintf(&b, `(?:\S+ ){0,%s}`, text[m[2]:m[3]])
		last = m[1]
	}
	b.WriteString(regexp.QuoteMeta(toWords(text[last:]).joined))
	return regexp.MustCompile(b.String())
}

// fullTexts are the licenses of texts/, the longest first: a BSD-3-Clause has in it the words of the others.
var fullTexts = func() []form {
	var out []form
	names, err := fs.Glob(textFiles, "texts/*.txt")
	if err != nil {
		panic(err) // The pattern is right.
	}
	for _, name := range names {
		text, err := textFiles.ReadFile(name)
		if err != nil {
			panic(err) // It is embedded.
		}
		license := strings.TrimSuffix(strings.TrimPrefix(name, "texts/"), ".txt")
		out = append(out, form{license: license, re: compile(string(text)), size: len(text)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].size > out[j].size })
	return out
}()

// fullText is the text of the license in texts/, with the usual words, or "".
func fullText(license string) string {
	b, err := textFiles.ReadFile("texts/" + license + ".txt")
	if err != nil {
		return ""
	}
	return wild.ReplaceAllString(string(b), "$2")
}

// shortForms are the notices that are not a license of texts/. The first ones are whole, in the files of
// the code to which they apply; the others name a license. They include licenses that are not
// accepted, so that the message says which one it is.
var shortForms = []form{
	{license: "SunPro", re: regexp.MustCompile(`\b(?:developed at sun(?:pro|soft) a sun microsystems inc business )?permission to use copy modify and distribute this software is freely granted provided that this notice is preserved `)},
	{license: "Cephes", re: regexp.MustCompile(`\bthe readme file at http netlib sandia gov cephes says some software in this archive may be from the book .{0,250}copyrighted by the author what you see here may be used freely but it comes with no support or guarantee `)},
	{license: "public domain", re: regexp.MustCompile(`\bthe author disclaims copyright to this source code in place of a legal notice here is a blessing may you do good and not evil may you find forgiveness for yourself and forgive others may you share freely never taking more than you give `)},
	{license: "public domain", re: regexp.MustCompile(`\bthis code is hereby placed in the public domain (?:this software is provided by the authors as is .{0,800}advised of the possibility of such damage )?`)},
	{license: "public domain", re: regexp.MustCompile(`\bthe software is in public domain you can use the software without any obligation `)},

	{license: "public domain", re: regexp.MustCompile(`\b(?:public domain (?:\S+ ){1,3}implementation based on |it is in the public domain )`)},

	{license: "BSD-3-Clause", pointer: true, file: 1, re: regexp.MustCompile(`\buse of this source code is governed by a bsd style license that can be found (?:in|src) the (license(?: \w+){0,3}) file `)},
	{license: "MIT", pointer: true, file: 1, re: regexp.MustCompile(`\bthis source code is licensed under the mit license found in the (license(?: md| txt)?) file in the root directory of this source tree `)},
	{license: "Apache-2.0", pointer: true, re: regexp.MustCompile(`\b(?:this file is )?licensed (?:to you )?under the apache license version 2 0 the license you may not use this file except in compliance with the license you may obtain a copy of the license at https? www apache org licenses license 2 0 unless required by applicable law or agreed to in writing software distributed under the license is distributed on an as is basis without warranties or (?:conditions|representations) of any kind either express or implied see the license for the specific language governing permissions and limitations under the license `)},

	{license: "LGPL", pointer: true, re: regexp.MustCompile(`\b(?:\S+ ){0,12}terms of the gnu (?:lesser|library) general public license (?:.{0,700}www gnu org licenses |.{0,80})`)},
	{license: "GPL", pointer: true, re: regexp.MustCompile(`\b(?:\S+ ){0,12}terms of the gnu (?:affero )?general public license (?:.{0,900}www gnu org licenses |.{0,80})`)},
}

// spdx is the line that names the licenses by their identifiers. It is read from the text: words has no
// sign that tells "Apache-2.0 AND MIT" apart.
var spdx = regexp.MustCompile(`SPDX-License-Identifier:[ \t]*([A-Za-z0-9.+()\- ]*[A-Za-z0-9.+)])`)

// apacheAppendix is the end that many copies of the Apache License have, which says how to use it.
var apacheAppendix = compile(`APPENDIX: How to apply the Apache License to your work. To apply the Apache License to your work, attach the
	following boilerplate notice, with the fields enclosed by brackets "[]" replaced with your own identifying information.
	(Don't include the brackets!) The text should be enclosed in the appropriate comment syntax for the file format. We also
	recommend that a file or class name and description of purpose be included on the same "printed page" as the copyright notice
	for easier identification within third-party archives.`)

// copyrightLine and titleLine are the other lines that a file with a license has.
var (
	copyrightLine = regexp.MustCompile(`^(?:portions |revisions |unicode )?copyright (?:c )?\S|^c (?:19|20)\d\d |^copyright and permission notice $|^all rights reserved $`)
	titleLine     = regexp.MustCompile(`^(?:the )?(?:(?:mit|isc|expat|unicode|apache|bsd|0bsd|zero|simplified|new|modified|revised|[0-3]|clause|licen[sc]e|core|vite|version|v3|x11|style) )+$|` +
		`^(?:\S+ ){1,4}(?:is )?(?:released|licensed|distributed|available) under the (?:mit|isc|bsd 2 clause|bsd 3 clause|apache 2 0) license $|` +
		`^https? (?:www )?(?:opensource|apache|spdx) org licen[sc]es? (?:\S+ ){1,6}$`)
)

// known is what a file with the text of a license has.
type known struct {
	licenses []string // in order, each one once
	rest     []string // the lines that are nothing known
}

// readLicense says which licenses the text has, and what else it says.
func readLicense(text string) known {
	w := toWords(text)
	var k known
	left := []byte(w.joined)
	take := func(license string, re *regexp.Regexp) {
		for _, m := range re.FindAllIndex(left, -1) {
			if license != "" {
				k.licenses = append(k.licenses, license)
			}
			blank(left, m)
		}
	}
	for _, f := range fullTexts {
		take(f.license, f.re)
	}
	take("", apacheAppendix)
	for _, f := range shortForms {
		take(f.license, f.re)
	}
	sort.Strings(k.licenses)
	k.licenses = slices.Compact(k.licenses)

	lines := strings.Split(text, "\n")
	for n, line := range leftByLine(w, left) {
		if line != "" && !copyrightLine.MatchString(line) && !titleLine.MatchString(line) {
			k.rest = append(k.rest, strings.TrimSpace(lines[n]))
		}
	}
	return k
}

// blank removes the words of m, and keeps where the others are. No form goes over a line break.
func blank(left []byte, m []int) {
	for i := m[0]; i < m[1]; i++ {
		left[i] = '\n'
	}
}

// leftByLine gives, for each line of the original text, the words that are still in left.
func leftByLine(w words, left []byte) []string {
	if len(w.lines) == 0 {
		return nil
	}
	out := make([]string, w.lines[len(w.lines)-1]+1)
	for i, start := range w.starts {
		if left[start] == '\n' {
			continue
		}
		end := len(left)
		if i+1 < len(w.starts) {
			end = w.starts[i+1]
		}
		out[w.lines[i]] += string(left[start:end])
	}
	return out
}

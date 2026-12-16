package main

import (
	"regexp"
	"slices"
	"strings"
)

// comments gives the comments of a source file, in Go, Go assembly, C, CSS, JavaScript or TypeScript,
// without their signs. Lines with // that follow each other are one comment. Strings are not told
// apart: at worst, a piece of one is read as a comment, and says nothing about a license.
func comments(source string) []string {
	var out, group []string
	end := func() {
		if len(group) > 0 {
			out = append(out, strings.Join(group, "\n"))
			group = nil
		}
	}
	block := false
	for line := range strings.Lines(source) {
		line = strings.TrimRight(line, "\r\n")
		for {
			if block {
				text, rest, closed := strings.Cut(line, "*/")
				group = append(group, blockLine(text))
				if !closed {
					break
				}
				block = false
				end()
				line = rest
			}
			open, slashes := strings.Index(line, "/*"), lineComment(line)
			if slashes >= 0 && (open < 0 || slashes < open) {
				if strings.TrimSpace(line[:slashes]) != "" {
					end()
				}
				group = append(group, strings.TrimPrefix(strings.TrimRight(line[slashes+2:], " \t"), " "))
				break
			}
			if open < 0 {
				end()
				break
			}
			end()
			block = true
			line = line[open+2:]
		}
	}
	end()
	return out
}

// lineComment is where // starts a comment, and not the rest of a URL.
func lineComment(line string) int {
	for from := 0; ; {
		i := strings.Index(line[from:], "//")
		if i < 0 {
			return -1
		}
		i += from
		if i == 0 || line[i-1] != ':' {
			return i
		}
		from = i + 2
	}
}

var leadingStars = regexp.MustCompile(`^[ \t]*\*+ ?`)

// blockLine takes out the stars that many comments have at the start of each line.
func blockLine(line string) string {
	return strings.TrimRight(leadingStars.ReplaceAllString(line, ""), " \t")
}

// legal finds the words of a notice in a comment. They are the ones that notices use, and that the
// documentation of the code seldom does.
var legal = regexp.MustCompile(`\bcopyright |\bcopyleft |\ball rights reserved |\bspdx |\bpublic domain |\bpermission is hereby |\bpermission to use |` +
	`\bredistribution |\bgeneral public licen|\bcreative commons |\bmozilla public |\bnotice file |` +
	`\b(?:mit|bsd|isc|apache|zlib|gpl|lgpl|boost|artistic|unlicense) (?:style )?licen[sc]|` +
	`\b(?:licensed|released|distributed|available|governed|covered) (?:\S+ ){0,3}(?:under|by) (?:\S+ ){0,6}licen[sc]e|\bunder the terms of |` +
	`\blicen[sc]e that can be found `)

// licenseTag is the line of a JavaScript comment that asks tools to keep it.
var licenseTag = regexp.MustCompile(`^license \S+ (?:\S+ )?$`)

// notice is what a comment says about who made the code and under which license.
type notice struct {
	licenses []string // the ones that it has or names
	pointers []string // the files of the package that it names
	whole    bool     // it has the text of a license, and does not only name one
	holders  []string // the lines with a copyright, as words
	text     string   // the paragraphs that say all that
	rest     []string // the lines that speak of a license, and are nothing known
}

// readNotice gives nil when the comment is not about a license.
func readNotice(comment string) *notice {
	w := toWords(comment)
	if !legal.MatchString(w.joined) {
		return nil
	}
	lines := strings.Split(comment, "\n")
	touched := make([]bool, len(lines))
	var n notice
	left := []byte(w.joined)
	take := func(f form) {
		for _, m := range f.re.FindAllSubmatchIndex(left, -1) {
			n.licenses = append(n.licenses, f.license)
			if f.file > 0 {
				n.pointers = append(n.pointers, strings.TrimSpace(string(left[m[2*f.file]:m[2*f.file+1]])))
			}
			n.whole = n.whole || !f.pointer
			for i, start := range w.starts {
				if start >= m[0] && start < m[1] {
					touched[w.lines[i]] = true
				}
			}
			blank(left, m)
		}
	}
	for _, f := range fullTexts {
		take(f)
	}
	for _, f := range shortForms {
		take(f)
	}
	rest := leftByLine(w, left)
	for i, words := range rest {
		if m := spdx.FindStringSubmatch(lines[i]); m != nil {
			n.licenses = append(n.licenses, identifiers(m[1])...)
			touched[i] = true
			rest[i] = ""
			continue
		}
		if copyrightLine.MatchString(words) {
			n.holders = append(n.holders, holder(words))
			touched[i] = true
			rest[i] = ""
		} else if licenseTag.MatchString(words) || titleLine.MatchString(words) {
			rest[i] = ""
		}
	}
	// The words that are left may say something about a license, over more than one line.
	for _, m := range legal.FindAllStringIndex(strings.Join(rest, ""), -1) {
		at := 0
		for i, words := range rest {
			if at <= m[0] && m[0] < at+len(words) {
				n.rest = append(n.rest, strings.TrimSpace(lines[i]))
				touched[i] = true
			}
			at += len(words)
		}
	}
	n.rest = slices.Compact(n.rest)
	n.text = paragraphs(lines, touched)
	slices.Sort(n.licenses)
	n.licenses = slices.Compact(n.licenses)
	return &n
}

// paragraphs gives the ones that have a touched line.
func paragraphs(lines []string, touched []bool) string {
	var out []string
	for start := 0; start < len(lines); {
		if strings.TrimSpace(lines[start]) == "" {
			start++
			continue
		}
		end := start
		keep := false
		for end < len(lines) && strings.TrimSpace(lines[end]) != "" {
			keep = keep || touched[end]
			end++
		}
		if keep {
			out = append(out, strings.Join(unindent(lines[start:end]), "\n"))
		}
		start = end
	}
	return strings.Join(out, "\n\n")
}

// unindent takes out the white space that every line starts with.
func unindent(lines []string) []string {
	out := make([]string, len(lines))
	common := -1
	for i, line := range lines {
		out[i] = strings.ReplaceAll(strings.TrimRight(line, " \t"), "\t", "    ")
		if indent := len(out[i]) - len(strings.TrimLeft(out[i], " ")); common < 0 || indent < common {
			common = indent
		}
	}
	for i := range out {
		out[i] = out[i][common:]
	}
	return out
}

var notAHolder = regexp.MustCompile(`^(?:portions |revisions )?copyright (?:c )?|^c |\b(?:19|20)\d\d (?:present )?|\ball rights reserved |\bby |\brights reserved `)

// holder is the name in a line with a copyright, as words.
func holder(line string) string {
	return strings.TrimSpace(notAHolder.ReplaceAllString(line, ""))
}

var operators = regexp.MustCompile(`[()]|\b(?:AND|OR|WITH)\b`)

// identifiers gives the licenses of an expression of SPDX. Each one must be accepted, also where the
// expression gives a choice: the entry of reviewed for that package says which one was chosen.
func identifiers(expression string) []string {
	return strings.Fields(operators.ReplaceAllString(expression, " "))
}

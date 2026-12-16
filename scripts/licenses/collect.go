package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// component is something that enters the binary and has a license of its own.
type component struct {
	name, version, kind string
	// declared is the license that the package.json of an npm package names.
	declared string
	files    map[string]string // the files with licenses, by their names
	notices  map[string]*found // the notices of the source files, by their words
	licenses map[string]bool
	omitted  map[string]string // what is not in the output, and why
	words    string            // the words of all the files, for the names of the owners
}

// found is a notice and the files that have it.
type found struct {
	text  string
	files []string
}

// collector gathers the components of one binary.
type collector struct {
	rules      *rules
	root       string
	components map[string]*component
	packages   map[string]bool // every Go package of the binary
	headers    []header
	problems   []string
}

// header is a notice of a source file, which is looked at when all the license files are known.
type header struct {
	part   *component
	file   string
	notice *notice
	// declares: nothing of the file becomes code or data.
	declares bool
}

func (c *collector) problem(format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	if !slices.Contains(c.problems, text) {
		c.problems = append(c.problems, text)
	}
}

func (c *collector) linked(importPath string) {
	if c.packages == nil {
		c.packages = make(map[string]bool)
	}
	c.packages[importPath] = true
}

func (c *collector) component(name, version, kind string) *component {
	if c.components == nil {
		c.components = make(map[string]*component)
	}
	part := c.components[name]
	if part == nil {
		part = &component{
			name: name, version: version, kind: kind,
			files: map[string]string{}, notices: map[string]*found{}, licenses: map[string]bool{}, omitted: map[string]string{},
		}
		c.components[name] = part
	}
	return part
}

// projectName is the component of this project itself, whose license also has to go with the binary.
const projectName = "udns-server"

func (c *collector) addProject() {
	c.addFiles(c.component(projectName, "", "this project"), c.root, "")
	if len(c.component(projectName, "", "").files) == 0 {
		c.problem("%s: there is no LICENSE in the repository", projectName)
	}
}

// addFiles collects the licenses of a folder. rel is its name in the component.
func (c *collector) addFiles(part *component, dir, rel string) {
	names, err := licenseFiles(dir)
	if err != nil {
		c.problem("%s: %v", part.name, err)
		return
	}
	for _, name := range names {
		full := filepath.ToSlash(filepath.Join(rel, name))
		if _, done := part.files[full]; done || part.omitted[full] != "" {
			continue
		}
		text, err := readFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			c.problem("%s: %v", part.name, err)
			continue
		}
		c.addText(part, full, string(text))
	}
}

// addText takes a file with a license, when it is accepted.
func (c *collector) addText(part *component, name, text string) {
	text = cleanText(text)
	rule := c.rules.find(part.name, name, text)
	if rule != nil {
		if rule.notLinked != "" && c.packages[rule.notLinked] {
			c.problem("%s: %s was left out because %s is not in the binary, and now it is", part.name, name, rule.notLinked)
			return
		}
		if rule.omit {
			part.omitted[name] = rule.reason
			return
		}
		if rule.until != "" {
			before, _, ok := strings.Cut(text, rule.until)
			if !ok {
				c.problem("%s: %s has not the line %q any more, where the part about the binary ends", part.name, name, rule.until)
				return
			}
			text = cleanText(before)
		}
	}
	part.files[name] = text
	part.words += toWords(text).joined
	if rule != nil && len(rule.licenses) > 0 {
		c.accept(part, name, rule.licenses)
		return
	}
	k := readLicense(text)
	switch {
	case len(k.licenses) == 0:
		c.problem("%s: the license of %s is not known; it starts with %q", part.name, name, firstLine(text))
	case len(k.rest) > 0:
		c.problem("%s: %s is %s and says something more, which somebody has to read: %q (sha256 %s)",
			part.name, name, strings.Join(k.licenses, " AND "), firstOf(k.rest), sum(text))
	}
	c.accept(part, name, k.licenses)
}

// accept takes the licenses that rules.go accepts.
func (c *collector) accept(part *component, where string, licenses []string) {
	for _, license := range licenses {
		if c.rules.accepted[license] == "" {
			c.problem("%s: %s is under %s, which is not an accepted license", part.name, where, license)
			continue
		}
		part.licenses[license] = true
	}
}

// addSource looks for notices in a file that is compiled.
func (c *collector) addSource(part *component, file, rel string) {
	source, err := readFile(file)
	if err != nil {
		c.problem("%s: %v", part.name, err)
		return
	}
	declares := false
	for i, n := range notices(string(source)) {
		if i == 0 {
			declares = onlyDeclares(file, source)
		}
		c.headers = append(c.headers, header{part, rel, n, declares})
	}
}

// addOwnSource refuses a notice in a file of this project: it is code that came from somewhere else.
func (c *collector) addOwnSource(file, rel string) {
	source, err := readFile(file)
	if err != nil {
		c.problem("%s: %v", projectName, err)
		return
	}
	for _, n := range notices(string(source)) {
		if len(n.holders) == 0 && len(n.licenses) == 0 {
			continue // It speaks of a license, as the comment of a list that has its own beside it.
		}
		c.problem("%s: %s has a notice of other people: %q. Code of this project has none, and code from somewhere else needs its license", projectName, rel, firstLine(n.text))
	}
}

func notices(source string) []*notice {
	var out []*notice
	for _, text := range comments(source) {
		if n := readNotice(text); n != nil {
			out = append(out, n)
		}
	}
	return out
}

// finish looks at the notices of the source files, and at what each component has in the end.
func (c *collector) finish() {
	for _, h := range c.headers {
		c.addHeader(h)
	}
	for _, name := range c.names() {
		part := c.components[name]
		if len(part.files) == 0 {
			declared := ""
			if part.declared != "" {
				declared = ", although its package.json says " + part.declared
			}
			c.problem("%s %s: it has no file with a license%s", part.name, part.version, declared)
		}
		// A license that is only named still has to go with the binary.
		for _, license := range sortedKeys(part.licenses) {
			text := fullText(license)
			if text == "" || slices.ContainsFunc(sortedKeys(part.files), func(f string) bool {
				return slices.Contains(readLicense(part.files[f]).licenses, license)
			}) || slices.ContainsFunc(sortedKeys(part.notices), func(n string) bool {
				return slices.Contains(readLicense(part.notices[n].text).licenses, license)
			}) {
				continue
			}
			part.files[license+", which the package names without its text"] = cleanText(text)
		}
	}
}

// inCode is the name, in rules.go, of a notice in a source file.
const inCode = "a notice in the code"

func (c *collector) addHeader(h header) {
	part, n := h.part, h.notice
	if rule := c.rules.find(part.name, h.file, ""); rule != nil && (!rule.declares || h.declares) {
		part.omitted[h.file] = rule.reason
		return
	}
	rule := c.rules.find(part.name, inCode, n.text)
	if rule != nil {
		if rule.omit {
			part.omitted[h.file] = rule.reason
			return
		}
		c.accept(part, h.file, rule.licenses)
	} else {
		if len(n.rest) > 0 {
			c.problem("%s: %s speaks of a license that is not known: %q (sha256 %s)", part.name, h.file, firstOf(n.rest), sum(n.text))
			return
		}
		if len(n.licenses) == 0 && !slices.ContainsFunc(n.holders, func(name string) bool { return c.owns(part, name) }) {
			c.problem("%s: %s has a copyright and no license: %q (sha256 %s)", part.name, h.file, firstLine(n.text), sum(n.text))
			return
		}
		for _, name := range n.pointers {
			if !slices.ContainsFunc(sortedKeys(part.files), func(f string) bool {
				return strings.TrimSpace(toWords(filepath.Base(f)).joined) == name
			}) {
				c.problem("%s: %s says that its license is in a file that the package has not: %s", part.name, h.file, name)
				return
			}
		}
		c.accept(part, h.file, n.licenses)
	}
	if rule == nil && !n.whole && !slices.ContainsFunc(n.holders, func(name string) bool { return !c.owns(part, name) }) {
		return // The files of the component say it already.
	}
	key := toWords(n.text).joined
	if part.notices[key] == nil {
		part.notices[key] = &found{text: n.text}
	}
	if f := part.notices[key]; !slices.Contains(f.files, h.file) {
		f.files = append(f.files, h.file)
	}
}

// owns says whether the files of the component have the name of the owner.
func (c *collector) owns(part *component, name string) bool {
	return name != "" && strings.Contains(" "+part.words, " "+name+" ")
}

// names gives the components in the order of the output: this project first, then by name.
func (c *collector) names() []string {
	names := sortedKeys(c.components)
	sort.SliceStable(names, func(i, j int) bool { return names[i] == projectName && names[j] != projectName })
	return names
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// cleanText gives a text the line ends of this repository, without white space at the end of the lines nor
// empty lines around it.
func cleanText(text string) string {
	text = strings.TrimPrefix(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), "\ufeff")
	lines := strings.Split(text, "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t\f")
	}
	return strings.Trim(strings.Join(lines, "\n"), "\n") + "\n"
}

func firstLine(text string) string {
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}

func firstOf(lines []string) string {
	if len(lines) == 1 {
		return lines[0]
	}
	return lines[0] + " [...]"
}

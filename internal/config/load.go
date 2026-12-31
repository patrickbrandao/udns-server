package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"
)

// Limits on the files read, to refuse a wrong path quickly.
const (
	maxConfigSize = 1 << 20
	maxSecretSize = 64 << 10
)

// Options says where Load finds its inputs. The zero value reads the process
// environment and the host defaults.
type Options struct {
	// Path is the value of the --config option, or "".
	Path string
	// Profile selects the host or Docker image defaults.
	Profile Profile
	// LookupEnv reads one variable; nil means os.LookupEnv.
	LookupEnv func(string) (string, bool)
	// Environ lists the variables as NAME=value; nil means os.Environ.
	Environ func() []string
	// Hostname returns the machine name, the default of server.name; nil means
	// os.Hostname.
	Hostname func() (string, error)
}

func (o Options) withDefaults() Options {
	if o.LookupEnv == nil {
		o.LookupEnv = os.LookupEnv
	}
	if o.Environ == nil {
		o.Environ = os.Environ
	}
	if o.Hostname == nil {
		o.Hostname = os.Hostname
	}
	return o
}

// ResolvePath returns the configuration file to read: the --config option, then
// UDNS_CONFIG, then the default of the profile. explicit is false for the default,
// which may be missing when the variables are enough.
func ResolvePath(o Options) (path string, explicit bool) {
	o = o.withDefaults()
	if o.Path != "" {
		return o.Path, true
	}
	if p, ok := o.LookupEnv(configEnv); ok && p != "" {
		return p, true
	}
	return o.Profile.DefaultPath(), false
}

// value is a value given for a key by the file or the environment.
type value struct {
	text  string
	items []string // set for list keys
	where string   // file:line:column or variable name
	// itemWhere holds the file:line:column of each item of a YAML sequence.
	itemWhere []string
	// secretFile is the file that holds a secret given in the _file form, and
	// fileForm the key or the variable that named it.
	secretFile string
	fileForm   string
}

// loader holds the state of one Load call.
type loader struct {
	opts Options
	cfg  *Config
	// path is the configuration file read, found or not.
	path     string
	problems []Problem
	// order holds the place of each problem in the file, to keep them in the order of
	// the file.
	order []place
	// omitted counts the problems beyond maxProblems.
	omitted int
	file    map[string]value
	env     map[string]value
	// fileHasSecret is set when the configuration file holds a secret value itself.
	fileHasSecret bool
	// src is the text of the configuration file.
	src *fileText
	// zoneCertProfiles holds parsed YAML profile data before apply/validate.
	zoneCertProfiles map[string]*rawZoneCertProfile
}

// place is where a problem was found in the configuration file: its line and
// column, or nowhere in the file (inFile false).
type place struct {
	inFile    bool
	line, col int
}

// before reports whether a problem at p is listed before one at q: problems of the
// file come first, by line and column, and the others after them.
func (p place) before(q place) bool {
	switch {
	case p.inFile != q.inFile:
		return p.inFile
	case p.line != q.line:
		return p.line < q.line
	}
	return p.col < q.col
}

// placeOf finds the line and column in a "file:line:column" place, or in the first
// of a list of them.
func (l *loader) placeOf(where string) place {
	rest, ok := strings.CutPrefix(where, l.path+":")
	if !ok || l.path == "" {
		return place{}
	}
	rest, _, _ = strings.Cut(rest, ",")
	lineText, colText, _ := strings.Cut(rest, ":")
	line, err1 := strconv.Atoi(lineText)
	col, err2 := strconv.Atoi(colText)
	if err1 != nil || err2 != nil {
		return place{}
	}
	return place{inFile: true, line: line, col: col}
}

// problem records why the configuration is refused. Problems are kept in the order
// of the file, by line and column, and the others after them in the order found.
// Past maxProblems only the first ones in that order are kept, the others are
// counted, and every text is cut, so that a wrong file cannot make the error output
// grow without bound.
func (l *loader) problem(where, key, format string, a ...any) {
	at := l.placeOf(where)
	i := sort.Search(len(l.order), func(i int) bool { return at.before(l.order[i]) })
	if i >= maxProblems {
		l.omitted++
		return
	}
	p := Problem{
		Where:   clip(where, maxField),
		Key:     clip(key, maxField),
		Message: clip(fmt.Sprintf(format, a...), maxField),
	}
	l.problems = slices.Insert(l.problems, i, p)
	l.order = slices.Insert(l.order, i, at)
	if len(l.problems) > maxProblems {
		l.problems = l.problems[:maxProblems]
		l.order = l.order[:maxProblems]
		l.omitted++
	}
}

func (l *loader) warn(format string, a ...any) {
	l.cfg.warnings = append(l.cfg.warnings, clip(fmt.Sprintf(format, a...), maxField))
}

// Load reads and validates the configuration. On failure it returns an *Error with
// every problem found.
func Load(o Options) (*Config, error) {
	return newLoader(o).load()
}

// newLoader returns the state of one Load call. Tests use it to look at the work done
// by load.
func newLoader(o Options) *loader {
	return &loader{
		opts: o.withDefaults(),
		cfg:  &Config{sources: map[string]string{}},
		file: map[string]value{},
		env:  map[string]value{},
	}
}

// load does the work of Load.
func (l *loader) load() (*Config, error) {
	path, explicit := ResolvePath(l.opts)
	l.path = path
	l.readFile(path, explicit)
	l.readEnv()
	l.apply()
	if len(l.problems) == 0 {
		l.validate()
	}
	if len(l.problems) > 0 {
		return nil, &Error{Problems: l.problems, Omitted: l.omitted}
	}
	return l.cfg, nil
}

// readFile reads the YAML file into l.file.
func (l *loader) readFile(path string, explicit bool) {
	f, info, err := openRegular(path)
	var nr *notRegularError
	switch {
	case errors.As(err, &nr):
		l.problem(path, "", "the configuration file is not a regular file: it is %s", nr.kind)
		return
	case errors.Is(err, fs.ErrNotExist) && !explicit:
		return
	case err != nil:
		l.problem(path, "", "cannot read the configuration file: %v", cause(err))
		return
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if err != nil {
		l.problem(path, "", "cannot read the configuration file: %v", err)
		return
	}
	if len(data) > maxConfigSize {
		l.problem(path, "", "the configuration file is larger than %s", formatSize(maxConfigSize))
		return
	}
	l.cfg.Path = path
	// From here on, the YAML reader and the checks of fileText read the same text.
	data, stray := dropByteOrderMark(data)
	// The YAML reader also reads UTF-16, which the checks of the text of the file below
	// do not. Its byte order marks start those of UTF-32 too, read as UTF-16 by YAML
	// (little-endian) or refused as a control character (big-endian). They are looked
	// for after the UTF-8 mark is dropped, since YAML looks at the start of the text it
	// is given.
	if wideText(data) {
		l.problem(path, "", "%s", errWideText)
		return
	}
	l.src = newFileText(data)
	if stray >= 0 {
		line, col := l.src.place(stray)
		l.problem(fmt.Sprintf("%s:%d:%d", path, line, col), "", "%s", errByteOrderMark)
		return
	}

	var doc yaml.Node
	if err := yaml.Load(data, &doc); err != nil {
		// An empty file, or one with only comments, has no document.
		var first yaml.Node
		if yaml.Unmarshal(data, &first) == nil && first.Kind == 0 {
			return
		}
		where, msg := syntaxProblem(path, l.src, err)
		l.problem(where, "", "%s", msg)
		return
	}
	// A document with only null sets nothing; walk refuses "!!null text".
	if len(doc.Content) == 0 || (doc.Content[0].Kind == yaml.ScalarNode && doc.Content[0].Tag == "!!null" &&
		!nullWithValue(doc.Content[0])) {
		return
	}
	l.walk(path, doc.Content[0], "")

	if l.fileHasSecret && info.Mode().Perm()&0o077 != 0 {
		l.warn("%s holds secrets and other users can access it (mode %04o); restrict it with chmod 600",
			path, info.Mode().Perm())
	}
}

// errWideText refuses a configuration file in UTF-16 or UTF-32.
const errWideText = "the configuration file is UTF-16 or UTF-32 text; save it as UTF-8"

// wideText reports whether data starts with the byte order mark of UTF-16 or of
// UTF-32, little-endian or big-endian.
func wideText(data []byte) bool {
	for _, bom := range [][]byte{{0xfe, 0xff}, {0xff, 0xfe}, {0x00, 0x00, 0xfe, 0xff}} {
		if bytes.HasPrefix(data, bom) {
			return true
		}
	}
	return false
}

// keyIndex maps every key accepted in the file, the _file forms of secrets
// included, to its field.
var keyIndex, sectionIndex = buildIndex()

func buildIndex() (keys map[string]*field, sections map[string]bool) {
	keys = map[string]*field{}
	sections = map[string]bool{}
	for i := range fields {
		f := &fields[i]
		keys[f.key] = f
		if f.secret {
			keys[f.key+fileSuffix] = f
		}
		parts := strings.Split(f.key, ".")
		for j := 1; j < len(parts); j++ {
			sections[strings.Join(parts[:j], ".")] = true
		}
	}
	return keys, sections
}

func position(path string, n *yaml.Node) string {
	return fmt.Sprintf("%s:%d:%d", path, n.Line, n.Column)
}

// walk reads one mapping of the file.
func (l *loader) walk(path string, n *yaml.Node, prefix string) {
	if bareTag(n) {
		// As in "--- !" or "! " before the first key: the tag of the whole document.
		// The tag of a section is refused by checkTag before its walk.
		l.problem(position(path, n), prefix, "%s", errTagMismatch)
		return
	}
	if n.Kind != yaml.MappingNode {
		if nullWithValue(n) {
			l.problem(position(path, n), prefix, "%s", errNullWithValue)
			return
		}
		// The key of the problem names the section; the message does not repeat it.
		msg := "must be a mapping of keys"
		if prefix == "" {
			msg = "the top level must be a mapping of keys"
		}
		l.problem(position(path, n), prefix, "%s", msg)
		return
	}
	seen := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode || (k.Style&yaml.TaggedStyle != 0 && k.Tag != "!!str") || bareTag(k) {
			l.problem(position(path, k), prefix, "keys must be plain names")
			continue
		}
		key := k.Value
		if prefix != "" {
			key = prefix + "." + k.Value
		}
		f, isKey := keyIndex[key]
		// The name of an unknown key is never repeated: a secret typed in place of a
		// key, or glued to one, would be shown (D-0053). The problem names the section
		// and the position instead.
		if !isKey && !sectionIndex[key] && key != "zone_certificates.profiles" {
			l.unknownKey(position(path, k), prefix, strings.Contains(k.Value, "."))
			continue
		}
		if prev, ok := seen[key]; ok {
			l.problem(position(path, k), key, "defined twice; the first is at line %d", prev.Line)
			continue
		}
		seen[key] = k

		// A dot inside a name, as in "dns.listen" at the top level, is not a key:
		// sections are written as nested mappings.
		switch {
		case strings.Contains(k.Value, "."):
			l.problem(position(path, k), key, "unknown key; write sections as nested mappings, not dotted names")
		case isKey:
			l.fileValue(path, key, f, k, v)
		case key == "zone_certificates.profiles":
			if !l.checkTag(path, key, v, "!!map", "!!null") {
				continue
			}
			if v.Kind == yaml.ScalarNode && v.Tag == "!!null" && !nullWithValue(v) {
				continue
			}
			l.walkZoneCertProfiles(path, v)
		case sectionIndex[key]:
			if !l.checkTag(path, key, v, "!!map", "!!null") {
				continue
			}
			if v.Kind == yaml.ScalarNode && v.Tag == "!!null" && !nullWithValue(v) {
				continue
			}
			l.walk(path, v, key)
		}
	}
}

// oneLine refuses a scalar n of the file that takes more than one line, or that does
// not start on the line of parent: its key, or the "-" of its item when parent is a
// block sequence (see fileText). The problem gives the position where the value
// starts.
func (l *loader) oneLine(path, key string, parent, n *yaml.Node) bool {
	switch {
	case bareTag(n):
		// As in "data_dir: ! /srv/a": the node starts at the tag, and the rule of one
		// line cannot tell where the value starts (task 035).
		l.problem(position(path, n), key, "%s", errTagMismatch)
	case l.src.spans(n):
		l.problem(position(path, n), key, "%s", errSpansLines)
	case !l.src.startsBeside(parent, n):
		msg := errBelowKey
		if parent.Kind == yaml.SequenceNode {
			msg = errBelowDash
		}
		l.problem(position(path, n), key, "%s", msg)
	default:
		return true
	}
	return false
}

// errSpansLines refuses a value that takes more than one line of the file.
const errSpansLines = "the value spans more than one line of the file, which no key accepts: check for a quote " +
	"left open or a wrong indentation, and write the value on one line, without | or >"

// errBelowKey refuses a value that starts on a line below its key.
const errBelowKey = "the value starts on a line below its key, which no key accepts: write the value on the " +
	"same line as the key, after the colon, and check the indentation of the lines below the key"

// errBelowDash refuses an item of a YAML sequence that starts on a line below its "-".
const errBelowDash = "the list item starts on a line below its \"-\", which no key accepts: write the item on " +
	"the same line as its \"-\""

// errUnsafeText refuses a value of a key that is not secret with a character that
// could forge a line of the output, drive the terminal or hide in the value.
const errUnsafeText = "the value holds a control character, a line break, an invisible character or a mark that " +
	"changes the direction of the text, or is not UTF-8 text; remove it"

// errUnsafePath refuses the path of a secret file with a character that unsafeText
// refuses, after "the path of the secret file named by X".
const errUnsafePath = "holds a control character, a line break, an invisible character or a mark that changes " +
	"the direction of the text, or is not UTF-8 text; it is not shown"

// unknownKey refuses a key of the file that is neither a key nor a section, without
// repeating its name.
func (l *loader) unknownKey(where, section string, dotted bool) {
	msg := "unknown key in this section"
	if section == "" {
		msg = "unknown key at the top level"
	}
	if dotted {
		msg += "; write sections as nested mappings, not dotted names"
	}
	l.problem(where, section, "%s; see the list of keys in the configuration documentation", msg)
}

// fileValue records the value of a key of the file.
func (l *loader) fileValue(path, key string, f *field, k, v *yaml.Node) {
	where := position(path, k)
	if v.Kind == yaml.AliasNode || v.Anchor != "" {
		l.problem(where, key, "anchors and aliases are not supported")
		return
	}
	isFileForm := key != f.key
	if prev, ok := l.file[f.key]; ok {
		l.problem(where, f.key, "the secret is defined twice, as %s and as %s; use only one (the other is at %s)",
			f.key, f.key+fileSuffix, prev.where)
		return
	}

	// A YAML sequence takes several lines; each of its items must take only one.
	val := value{where: where}
	switch {
	case f.list && !isFileForm && v.Kind == yaml.SequenceNode:
		if !l.checkTag(path, key, v, "!!seq") {
			return
		}
		val.items = []string{}
		for _, item := range v.Content {
			if item.Kind != yaml.ScalarNode || item.Anchor != "" {
				l.problem(position(path, item), key, "list items must be single values")
				return
			}
			if !l.oneLine(path, key, v, item) || !l.checkTag(path, key, item, "!!str") {
				return
			}
			val.items = append(val.items, item.Value)
			val.itemWhere = append(val.itemWhere, position(path, item))
		}
	case v.Kind == yaml.ScalarNode:
		if !l.oneLine(path, key, k, v) {
			return
		}
		allowed := []string{"!!str", "!!null"}
		if !isFileForm && f.tag != "" {
			allowed = append(allowed, f.tag)
		}
		if !l.checkTag(path, key, v, allowed...) {
			return
		}
		if nullWithValue(v) {
			l.problem(position(path, v), key, "%s", errNullWithValue)
			return
		}
		if v.Tag != "!!null" {
			val.text = v.Value
		}
		if f.list {
			val.items = splitList(val.text)
		}
	default:
		l.problem(where, key, "expected a single value, not a list or a mapping")
		return
	}

	if f.secret {
		if isFileForm {
			if val.text == "" {
				return
			}
			p := val.text
			if !filepath.IsAbs(p) {
				p = filepath.Join(filepath.Dir(path), p)
			}
			val.secretFile = p
			val.fileForm = key
		} else if val.text != "" {
			l.fileHasSecret = true
		}
	}
	l.file[f.key] = val
}

// splitList splits a comma-separated list, ignoring spaces around items and empty
// items.
func splitList(s string) []string {
	items := []string{}
	for item := range strings.SplitSeq(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}

// readEnv reads the UDNS_* variables into l.env and refuses unknown ones.
func (l *loader) readEnv() {
	known := map[string]bool{configEnv: true}
	for i := range fields {
		f := &fields[i]
		known[f.env] = true
		// An empty variable counts as not set, as in docker compose files that
		// pass on a variable of the host that may be missing, except for a listening
		// address, where an empty value turns the service off (specs/016).
		v, hasValue := l.opts.LookupEnv(f.env)
		hasValue = hasValue && (v != "" || f.emptyTurnsOff)
		if !f.secret {
			if hasValue {
				val := value{text: v, where: f.env}
				if f.list {
					val.items = splitList(v)
				}
				l.env[f.key] = val
			}
			continue
		}

		fileVar := f.env + envFileSuffix
		known[fileVar] = true
		p, hasFile := l.opts.LookupEnv(fileVar)
		hasFile = hasFile && p != ""
		switch {
		case hasValue && hasFile:
			l.problem(f.env, f.key, "the secret is defined twice, as %s and as %s; use only one", f.env, fileVar)
		case hasFile:
			l.env[f.key] = value{where: fileVar, secretFile: p, fileForm: fileVar}
		case hasValue:
			l.env[f.key] = value{text: v, where: f.env}
		}
	}

	hidden := 0
	for _, kv := range l.opts.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, "UDNS_") || known[name] {
			continue
		}
		// A name with other characters, a line break or an escape sequence among them,
		// could forge a line of the output or drive the terminal: it is only counted.
		if !plainName(name) {
			hidden++
			continue
		}
		l.problem(clip(name, maxEcho), "", "unknown variable; see the list of variables in the configuration documentation")
	}
	switch {
	case hidden == 1:
		l.problem("", "", "a variable whose name starts with UDNS_ has characters other than uppercase letters, "+
			"digits and \"_\", so its name is not shown; remove it or correct its name")
	case hidden > 1:
		l.problem("", "", "%d variables whose names start with UDNS_ have characters other than uppercase letters, "+
			"digits and \"_\", so their names are not shown; remove them or correct their names", hidden)
	}
}

// plainName reports whether a variable name has only uppercase letters, digits and
// "_".
func plainName(name string) bool {
	for i := range len(name) {
		c := name[i]
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// apply sets every field from its default, its file value and its environment
// value, in that order. A file value overridden by the environment is still checked.
func (l *loader) apply() {
	d := defaults{profile: l.opts.Profile}
	if name, err := l.opts.Hostname(); err == nil {
		d.hostname = name
	}

	for i := range fields {
		f := &fields[i]
		fileVal, inFile := l.file[f.key]
		envVal, inEnv := l.env[f.key]
		if !inFile && !inEnv {
			def := f.def(d)
			if err := l.set(f, value{text: def, items: splitList(def)}); err != nil {
				where := "default"
				if f.key == "server.name" {
					where = "default (machine name)"
				}
				l.problem(where, f.key, "%v", err)
			}
			l.cfg.sources[f.key] = "default"
		}
		if inFile {
			l.setFrom(f, fileVal, "file")
		}
		if inEnv {
			l.setFrom(f, envVal, "env")
		}
	}

	if l.cfg.Log.File.Dir != "" && !filepath.IsAbs(l.cfg.Log.File.Dir) && l.cfg.DataDir != "" {
		l.cfg.Log.File.Dir = filepath.Join(l.cfg.DataDir, l.cfg.Log.File.Dir)
	}
	l.applyZoneCertProfiles()
}

func (l *loader) setFrom(f *field, v value, source string) {
	if !f.secret {
		if where, bad := unsafeValue(v); bad {
			l.problem(where, f.key, "%s", errUnsafeText)
			return
		}
	}
	if v.secretFile != "" {
		// The path of a secret file is not a secret: it follows the rule of the values
		// that are not secret, and is never shown either (D-0053, task 043). The path as
		// given is checked: the text of the _file key, or the variable.
		given := v.text
		if given == "" {
			given = v.secretFile
		}
		if unsafeText(given) {
			l.problem(v.where, f.key, "the path of the secret file named by %s %s", v.fileForm, errUnsafePath)
			return
		}
		text, err := l.readSecretFile(v.secretFile, v.fileForm)
		if err != nil {
			l.problem(v.where, f.key, "%v", err)
			return
		}
		v.text = text
	}
	if err := l.set(f, v); err != nil {
		where := v.where
		var ie *itemError
		if errors.As(err, &ie) && ie.index < len(v.itemWhere) {
			where = v.itemWhere[ie.index]
		}
		l.problem(where, f.key, "%v", err)
		return
	}
	l.cfg.sources[f.key] = source + " " + v.where
}

// unsafeValue finds, in the value of a key that is not secret, a text that unsafeText
// refuses, and returns where it was given: the item of a YAML sequence, or the value.
func unsafeValue(v value) (where string, bad bool) {
	if unsafeText(v.text) {
		return v.where, true
	}
	// Items without a position of their own are parts of the text, checked above.
	for i, where := range v.itemWhere {
		if unsafeText(v.items[i]) {
			return where, true
		}
	}
	return "", false
}

func (l *loader) set(f *field, v value) error {
	if f.list {
		return f.setList(l.cfg, v.items)
	}
	return f.set(l.cfg, v.text)
}

// readSecretFile reads a secret from a file holding a single line; a byte order mark at
// its start and the final line break are ignored. form is the key or the variable that
// named the file. Errors and warnings name form, never the path nor the content
// (D-0053): a secret typed in place of the path would be shown, and the text of a
// system error repeats the path.
func (l *loader) readSecretFile(path, form string) (string, error) {
	file := "the secret file named by " + form
	f, info, err := openRegular(path)
	var nr *notRegularError
	switch {
	case errors.As(err, &nr):
		return "", fmt.Errorf("%s is not a regular file: it is %s", file, nr.kind)
	case err != nil:
		return "", fmt.Errorf("%s %s", file, fileError(err))
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSecretSize+1))
	if err != nil {
		return "", fmt.Errorf("%s %s", file, fileError(err))
	}
	if len(data) > maxSecretSize {
		return "", fmt.Errorf("%s is larger than %s", file, formatSize(maxSecretSize))
	}
	// A secret file follows the rule of the configuration file on byte order marks; the
	// message gives no column, which would tell where the secret holds the mark.
	data, stray := dropByteOrderMark(data)
	if stray >= 0 {
		return "", fmt.Errorf("%s %s", file, errSecretByteOrderMark)
	}
	text := string(data)
	if t, ok := strings.CutSuffix(text, "\n"); ok {
		text = strings.TrimSuffix(t, "\r")
	}
	switch {
	case text == "":
		return "", fmt.Errorf("%s is empty", file)
	case strings.ContainsAny(text, "\r\n"):
		return "", fmt.Errorf("%s has more than one line; it must hold only the secret", file)
	case strings.ContainsRune(text, 0):
		return "", fmt.Errorf("%s contains a NUL character", file)
	}
	if info.Mode().Perm()&0o077 != 0 {
		l.warn("%s can be accessed by other users (mode %04o); restrict it with chmod 600", file, info.Mode().Perm())
	}
	return text, nil
}

// errSecretByteOrderMark refuses a secret file with a U+FEFF other than a single one at
// its start, after "the secret file named by X".
const errSecretByteOrderMark = "holds a byte order mark (U+FEFF, an invisible character) other than a single one at " +
	"its very start; remove it"

// fileError says why a secret file could not be read, after "the secret file named
// by X". It never repeats the text of the error, which holds the path: only the
// kind of error, and the text of the system error number, which is fixed.
func fileError(err error) string {
	var errno syscall.Errno
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "does not exist"
	case errors.Is(err, fs.ErrPermission):
		return "cannot be read: permission denied"
	case errors.As(err, &errno):
		return "cannot be read: " + errno.Error()
	default:
		return "cannot be read"
	}
}

// checkTag refuses an explicit YAML tag, such as !!binary or !!int, other than the
// allowed ones, and the non-specific tag "!" (bareTag); a value without an explicit
// tag is always accepted here. The message never repeats the tag: an unquoted secret
// that starts with "!" is read as one.
func (l *loader) checkTag(path, key string, n *yaml.Node, allowed ...string) bool {
	if !bareTag(n) && (n.Style&yaml.TaggedStyle == 0 || slices.Contains(allowed, n.Tag)) {
		return true
	}
	l.problem(position(path, n), key, "%s", errTagMismatch)
	return false
}

// bareTag reports whether n has the non-specific tag "!", which the YAML reader does
// not mark as a tag (yaml.TaggedStyle), on a value, a list, a section, a key or the
// whole document. No node of the configuration needs it, and it is refused on all of
// them (tasks 035 and 043).
func bareTag(n *yaml.Node) bool {
	return n.Tag == "!"
}

// errTagMismatch refuses a value with an explicit YAML tag that no key accepts.
const errTagMismatch = "the value has a YAML tag that does not match the type of the key; " +
	"remove the tag, or quote the value if it starts with \"!\""

// errNullWithValue refuses a value marked with an explicit !!null tag, which YAML
// would otherwise discard.
const errNullWithValue = "the value has the YAML tag !!null, which discards it; remove the tag, " +
	"or quote the value if it starts with \"!\""

// nullWithValue reports whether n is a scalar with an explicit !!null tag and a
// value, as in "!!null text".
func nullWithValue(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.Tag == "!!null" && n.Style&yaml.TaggedStyle != 0 && n.Value != ""
}

// syntaxProblem describes an error of the YAML reader with its position and a text
// of its own. It never repeats the text of the reader, which may quote the file: an
// unquoted secret that starts with "*", for example, is read as an alias and
// named in the error.
func syntaxProblem(path string, src *fileText, err error) (where, msg string) {
	where = path
	var le *yaml.LoadError
	if !errors.As(err, &le) {
		return where, "invalid YAML"
	}
	line, col := le.Mark.Line, le.Mark.Column
	switch le.Stage {
	case yaml.ReaderStage:
		msg = "invalid YAML: the file is not UTF-8 text, or holds a character that YAML does not allow, " +
			"such as a control character"
		if line <= 0 {
			line, col = badCharacter(src)
		}
	case yaml.ScannerStage:
		msg = "invalid YAML syntax; check quotes and indentation, and quote a value that starts with " +
			"a special character, such as *, &, !, %, @, `, | or >"
		ctx := le.ContextMark
		switch tab := src.leadingTab(line); {
		case tab > 0:
			// YAML does not allow tabs in the indentation.
			col = tab
			msg = "invalid YAML syntax: a tab is used for indentation; indent with spaces only"
		case src.unclosedQuote(ctx.Line, ctx.Column):
			// The reader stops at the end of the file; the quote opened before.
			line, col = ctx.Line, ctx.Column
			msg = "invalid YAML syntax: the quote that opens here is never closed; close it on the same line"
		default:
			if _, ok := src.yamlDirective(line); !ok {
				line, col, msg = directiveCause(src, line, col, msg)
			}
		}
	case yaml.ParserStage:
		msg = "invalid YAML structure; check indentation, brackets and braces, and quote a value that " +
			"starts with a special character, such as *, &, !, [ or {"
		// The reader accepts only "%YAML 1.1", once, before the document (tasks 035, 043
		// and 047).
		if version, ok := src.yamlDirective(line); ok {
			switch {
			case version != "1.1":
				msg = errYAMLVersion
			case src.repeatedDirective(line):
				msg = errYAMLDirectiveRepeated
			default:
				msg = errYAMLDirectivePlace
			}
		} else {
			line, col, msg = directiveCause(src, line, col, msg)
		}
	case yaml.ComposerStage:
		msg = "invalid YAML: anchors and aliases are not supported; quote a value that starts with * or &"
	default:
		msg = "invalid YAML"
		if le.Stage == yaml.ConstructorStage && manyDocuments(src.data) {
			msg = "invalid YAML: the file holds more than one document"
		}
	}
	if line > 0 {
		where = fmt.Sprintf("%s:%d:%d", path, line, col)
	}
	return where, msg
}

// directiveCause tells an error of the YAML reader at line and col, on a line that is
// not a directive, that a %YAML directive before it causes, and returns where the
// directive is and why the reader refuses it. The reader accepts only "%YAML 1.1", once,
// on the first lines of the file, followed by "---" before any key (tasks 035, 043 and
// 047). It reports a directive without "---" after it, or one after the start of the
// document, on the line that follows it, such as the first key, and not on the line of
// the directive. Any other error keeps line, col and msg.
func directiveCause(src *fileText, line, col int, msg string) (int, int, string) {
	behind, ok := 0, false
	if line > 0 {
		behind, ok = src.directiveBehind(line)
	}
	if !ok {
		return line, col, msg
	}
	line, col = behind, 1
	version, _ := src.yamlDirective(line)
	seen, inDocument := src.directivesBefore(line)
	switch {
	case version != "1.1":
		msg = errYAMLVersion
	case seen && !inDocument:
		msg = errYAMLDirectiveRepeated
	case inDocument:
		msg = errYAMLDirectivePlace
	default:
		msg = errYAMLDirectiveNoStart
	}
	return line, col, msg
}

// errYAMLVersion, errYAMLDirectiveRepeated, errYAMLDirectivePlace and
// errYAMLDirectiveNoStart refuse a %YAML directive that the YAML reader does not
// accept. They never repeat the text of the directive.
const (
	errYAMLVersion = "invalid YAML: the %YAML directive names a version that is not accepted; remove the " +
		"directive, or write %YAML 1.1"
	errYAMLDirectiveRepeated = "invalid YAML: the %YAML directive is repeated; keep a single one"
	errYAMLDirectivePlace    = "invalid YAML: the %YAML directive comes after the start of the document; " +
		"write it on the first lines of the file, followed by a line with --- before any key, or remove it"
	errYAMLDirectiveNoStart = "invalid YAML: the %YAML directive must be followed by a line with ---, the " +
		"start of the document, before any key; add that line, or remove the directive"
)

// badCharacter returns the line and column of the first character of src that YAML
// does not allow, or 0, 0 when there is none. Lines are counted as YAML and fileText
// count them: CR LF, CR, LF, NEL, LS and PS all end a line (task 035).
func badCharacter(src *fileText) (line, col int) {
	data := src.data
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if (r == utf8.RuneError && size == 1) || !yamlPrintable(r) {
			// Every line break is allowed, so i is inside the text of a line.
			return src.place(i)
		}
		i += size
	}
	return 0, 0
}

// yamlPrintable reports whether YAML allows r in a file (YAML 1.2, section 5.1). A
// byte order mark is allowed too.
func yamlPrintable(r rune) bool {
	switch {
	case r == '\t' || r == '\n' || r == '\r' || r == 0x85:
		return true
	case r >= 0x20 && r <= 0x7e:
		return true
	case r >= 0xa0 && r <= 0xd7ff, r >= 0xe000 && r <= 0xfffd, r >= 0x10000 && r <= 0x10ffff:
		return true
	}
	return false
}

// manyDocuments reports whether data holds more than one YAML document.
func manyDocuments(data []byte) bool {
	var docs []yaml.Node
	return yaml.Load(data, &docs, yaml.WithAllDocuments()) == nil && len(docs) > 1
}

// notRegularError says what a path that should be a regular file is instead.
type notRegularError struct {
	kind string
}

func (e *notRegularError) Error() string {
	return "not a regular file: it is " + e.kind
}

// openFile opens a file named by the operator (--config, UDNS_CONFIG or a _file
// form): reading those paths is the purpose of this package. Tests replace it to
// simulate a file replaced while it is being opened.
//
// Because the call goes through this variable, gosec G304 (file path from a variable)
// does not see it. Reading a path given by the operator is intentional here, and
// openRegular surrounds it: the path must be a regular file before and after the
// open, the file opened must be the one checked (os.SameFile), and the callers read
// at most maxConfigSize or maxSecretSize bytes.
var openFile = os.Open // operator-given path, checked by openRegular (G304)

// openRegular opens a regular file for reading. It checks the type before opening,
// so that a named pipe or a device never blocks the open or the read, and again
// after, so that a file replaced in between is refused too. Symbolic links are
// followed, as with the secrets mounted by Docker and Kubernetes.
func openRegular(path string) (*os.File, fs.FileInfo, error) {
	before, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, &notRegularError{kind: fileKind(before.Mode())}
	}
	f, err := openFile(path)
	if err != nil {
		return nil, nil, err
	}
	after, err := f.Stat()
	if err == nil && (!after.Mode().IsRegular() || !os.SameFile(before, after)) {
		err = &notRegularError{kind: "a file replaced while it was being opened"}
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, after, nil
}

// fileKind names the type of a file that is not regular.
func fileKind(m fs.FileMode) string {
	switch {
	case m.IsDir():
		return "a directory"
	case m&fs.ModeNamedPipe != 0:
		return "a named pipe (FIFO)"
	case m&fs.ModeSocket != 0:
		return "a socket"
	case m&fs.ModeDevice != 0:
		return "a device"
	default:
		return "a special file"
	}
}

// cause returns the reason of a file error without repeating the path.
func cause(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

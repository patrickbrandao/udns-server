package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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
	// multiline is set for a value of the file that takes more than one line.
	multiline bool
	// secretFile is the file that holds a secret given in the _file form, and
	// fileForm the key or the variable that named it.
	secretFile string
	fileForm   string
}

// loader holds the state of one Load call.
type loader struct {
	opts     Options
	cfg      *Config
	problems []Problem
	// omitted counts the problems beyond maxProblems.
	omitted int
	file    map[string]value
	env     map[string]value
	// fileHasSecret is set when the configuration file holds a secret value itself.
	fileHasSecret bool
	// lines are the lines of the configuration file.
	lines []string
}

// problem records why the configuration is refused. Past maxProblems it only
// counts, and every text is cut, so that a wrong file cannot make the error output
// grow without bound.
func (l *loader) problem(where, key, format string, a ...any) {
	if len(l.problems) >= maxProblems {
		l.omitted++
		return
	}
	l.problems = append(l.problems, Problem{
		Where:   clip(where, maxField),
		Key:     clip(key, maxField),
		Message: clip(fmt.Sprintf(format, a...), maxField),
	})
}

func (l *loader) warn(format string, a ...any) {
	l.cfg.warnings = append(l.cfg.warnings, clip(fmt.Sprintf(format, a...), maxField))
}

// Load reads and validates the configuration. On failure it returns an *Error with
// every problem found.
func Load(o Options) (*Config, error) {
	o = o.withDefaults()
	l := &loader{
		opts: o,
		cfg:  &Config{sources: map[string]string{}},
		file: map[string]value{},
		env:  map[string]value{},
	}

	path, explicit := ResolvePath(o)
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
	l.lines = strings.Split(string(data), "\n")

	var doc yaml.Node
	if err := yaml.Load(data, &doc); err != nil {
		// An empty file, or one with only comments, has no document.
		var first yaml.Node
		if yaml.Unmarshal(data, &first) == nil && first.Kind == 0 {
			return
		}
		where, msg := syntaxProblem(path, data, err)
		l.problem(where, "", "%s", msg)
		return
	}
	// A document with only null sets nothing; walk refuses "!!null text".
	if len(doc.Content) == 0 || (doc.Content[0].Kind == yaml.ScalarNode && doc.Content[0].Tag == "!!null" &&
		!nullWithValue(doc.Content[0])) {
		return
	}
	l.walk(path, doc.Content[0], "", len(l.lines)+1)

	if l.fileHasSecret && info.Mode().Perm()&0o077 != 0 {
		l.warn("%s holds secrets and other users can access it (mode %04o); restrict it with chmod 600",
			path, info.Mode().Perm())
	}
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

// walk reads one mapping of the file. end is the line of what follows the mapping in
// the file.
func (l *loader) walk(path string, n *yaml.Node, prefix string, end int) {
	if n.Kind != yaml.MappingNode {
		if nullWithValue(n) {
			l.problem(position(path, n), prefix, "%s", errNullWithValue)
			return
		}
		what := prefix
		if what == "" {
			what = "the top level"
		}
		l.problem(position(path, n), prefix, "%s must be a mapping of keys", what)
		return
	}
	seen := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		next := end
		if i+2 < len(n.Content) {
			next = n.Content[i+2].Line
		}
		if k.Kind != yaml.ScalarNode || (k.Style&yaml.TaggedStyle != 0 && k.Tag != "!!str") {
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
		if !isKey && !sectionIndex[key] {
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
			l.fileValue(path, key, f, k, v, l.spansLines(v.Line, next))
		case sectionIndex[key]:
			if !l.checkTag(path, key, v, "!!map", "!!null") {
				continue
			}
			if v.Kind == yaml.ScalarNode && v.Tag == "!!null" && !nullWithValue(v) {
				continue
			}
			l.walk(path, v, key, next)
		}
	}
}

// spansLines reports whether a value that starts at line start goes on past it: a
// line before next, the line of what follows the value, holds more than a comment.
func (l *loader) spansLines(start, next int) bool {
	for line := min(next-1, len(l.lines)); line > start; line-- {
		if t := strings.TrimSpace(l.lines[line-1]); t != "" && !strings.HasPrefix(t, "#") {
			return true
		}
	}
	return false
}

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
func (l *loader) fileValue(path, key string, f *field, k, v *yaml.Node, multiline bool) {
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

	// Only a single value can swallow lines; a YAML sequence takes several lines anyway.
	val := value{where: where, multiline: multiline && v.Kind == yaml.ScalarNode}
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
			if !l.checkTag(path, key, item, "!!str") {
				return
			}
			val.items = append(val.items, item.Value)
			val.itemWhere = append(val.itemWhere, position(path, item))
		}
	case v.Kind == yaml.ScalarNode:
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

	for _, kv := range l.opts.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "UDNS_") && !known[name] {
			l.problem(clip(name, maxEcho), "", "unknown variable; see the list of variables in the configuration documentation")
		}
	}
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
}

func (l *loader) setFrom(f *field, v value, source string) {
	if v.secretFile != "" {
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
		msg := err.Error()
		// A quote left open, or a value indented below its key, makes the value
		// swallow the lines below it, which the message cannot show.
		if v.multiline {
			msg += "; the value spans more than one line of the file: check for a quote left open or a " +
				"wrong indentation"
		}
		l.problem(where, f.key, "%s", msg)
		return
	}
	l.cfg.sources[f.key] = source + " " + v.where
}

func (l *loader) set(f *field, v value) error {
	if f.list {
		return f.setList(l.cfg, v.items)
	}
	return f.set(l.cfg, v.text)
}

// readSecretFile reads a secret from a file holding a single line; the final line
// break is ignored. form is the key or the variable that named the file. Errors and
// warnings name form, never the path nor the content (D-0053): a secret typed in place
// of the path would be shown, and the text of a system error repeats the path.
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
// allowed ones; a value without an explicit tag is always accepted here. The message
// never repeats the tag: an unquoted secret that starts with "!" is read as one.
func (l *loader) checkTag(path, key string, n *yaml.Node, allowed ...string) bool {
	if n.Style&yaml.TaggedStyle == 0 || slices.Contains(allowed, n.Tag) {
		return true
	}
	l.problem(position(path, n), key, "the value has a YAML tag that does not match the type of the key; "+
		"remove the tag, or quote the value if it starts with \"!\"")
	return false
}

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
func syntaxProblem(path string, data []byte, err error) (where, msg string) {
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
			line, col = badCharacter(data)
		}
	case yaml.ScannerStage:
		msg = "invalid YAML syntax; check quotes and indentation, and quote a value that starts with " +
			"a special character, such as *, &, !, %, @, `, | or >"
	case yaml.ParserStage:
		msg = "invalid YAML structure; check indentation, brackets and braces, and quote a value that " +
			"starts with a special character, such as *, &, !, [ or {"
	case yaml.ComposerStage:
		msg = "invalid YAML: anchors and aliases are not supported; quote a value that starts with * or &"
	default:
		msg = "invalid YAML"
		if le.Stage == yaml.ConstructorStage && manyDocuments(data) {
			msg = "invalid YAML: the file holds more than one document"
		}
	}
	if line > 0 {
		where = fmt.Sprintf("%s:%d:%d", path, line, col)
	}
	return where, msg
}

// badCharacter returns the line and column of the first character that YAML does not
// allow, or 0, 0 when there is none.
func badCharacter(data []byte) (line, col int) {
	line, col = 1, 1
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if (r == utf8.RuneError && size == 1) || !yamlPrintable(r) {
			return line, col
		}
		data = data[size:]
		if r == '\n' {
			line, col = line+1, 1
		} else {
			col++
		}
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

package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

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
	// secretFile is the file that holds a secret given in the _file form.
	secretFile string
}

// loader holds the state of one Load call.
type loader struct {
	opts     Options
	cfg      *Config
	problems []Problem
	file     map[string]value
	env      map[string]value
	// fileHasSecret is set when the configuration file holds a secret value itself.
	fileHasSecret bool
}

func (l *loader) problem(where, key, format string, a ...any) {
	l.problems = append(l.problems, Problem{Where: where, Key: key, Message: fmt.Sprintf(format, a...)})
}

func (l *loader) warn(format string, a ...any) {
	l.cfg.warnings = append(l.cfg.warnings, fmt.Sprintf(format, a...))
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
		return nil, &Error{Problems: l.problems}
	}
	return l.cfg, nil
}

// readFile reads the YAML file into l.file.
func (l *loader) readFile(path string, explicit bool) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && !explicit {
			return
		}
		l.problem(path, "", "cannot read the configuration file: %v", cause(err))
		return
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		l.problem(path, "", "the configuration file is not a regular file")
		return
	}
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

	var doc yaml.Node
	if err := yaml.Load(data, &doc); err != nil {
		// An empty file, or one with only comments, has no document.
		var first yaml.Node
		if yaml.Unmarshal(data, &first) == nil && first.Kind == 0 {
			return
		}
		l.problem(path, "", "invalid YAML: %v", err)
		return
	}
	if len(doc.Content) == 0 || (doc.Content[0].Kind == yaml.ScalarNode && doc.Content[0].Tag == "!!null") {
		return
	}
	l.walk(path, doc.Content[0], "")

	if l.fileHasSecret && info.Mode().Perm()&0o007 != 0 {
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

// walk reads one mapping of the file.
func (l *loader) walk(path string, n *yaml.Node, prefix string) {
	if n.Kind != yaml.MappingNode {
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
		if k.Kind != yaml.ScalarNode {
			l.problem(position(path, k), prefix, "keys must be plain names")
			continue
		}
		key := k.Value
		if prefix != "" {
			key = prefix + "." + k.Value
		}
		if prev, ok := seen[key]; ok {
			l.problem(position(path, k), key, "defined twice; the first is at line %d", prev.Line)
			continue
		}
		seen[key] = k

		f, isKey := keyIndex[key]
		switch {
		case isKey:
			l.fileValue(path, key, f, k, v)
		case sectionIndex[key]:
			if v.Kind == yaml.ScalarNode && v.Tag == "!!null" {
				continue
			}
			l.walk(path, v, key)
		default:
			l.problem(position(path, k), key, "unknown key")
		}
	}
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

	var val value
	val.where = where
	switch {
	case f.list && !isFileForm && v.Kind == yaml.SequenceNode:
		val.items = []string{}
		for _, item := range v.Content {
			if item.Kind != yaml.ScalarNode || item.Anchor != "" {
				l.problem(position(path, item), key, "list items must be single values")
				return
			}
			val.items = append(val.items, item.Value)
		}
	case v.Kind == yaml.ScalarNode:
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
		v, hasValue := l.opts.LookupEnv(f.env)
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
		switch {
		case hasValue && v != "" && hasFile && p != "":
			l.problem(f.env, f.key, "the secret is defined twice, as %s and as %s; use only one", f.env, fileVar)
		case hasFile && p != "":
			l.env[f.key] = value{where: fileVar, secretFile: p}
		case hasValue:
			l.env[f.key] = value{text: v, where: f.env}
		}
	}

	for _, kv := range l.opts.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "UDNS_") && !known[name] {
			l.problem(name, "", "unknown variable; see the list of variables in the configuration documentation")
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
		text, err := l.readSecretFile(v.secretFile)
		if err != nil {
			l.problem(v.where, f.key, "%v", err)
			return
		}
		v.text = text
	}
	if err := l.set(f, v); err != nil {
		l.problem(v.where, f.key, "%v", err)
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

// readSecretFile reads a secret from a file, without the final line break. The error
// names the file but never its content.
func (l *loader) readSecretFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("cannot read the secret file %s: %v", path, cause(err))
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("the secret file %s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSecretSize+1))
	if err != nil {
		return "", fmt.Errorf("cannot read the secret file %s: %v", path, err)
	}
	if len(data) > maxSecretSize {
		return "", fmt.Errorf("the secret file %s is larger than %s", path, formatSize(maxSecretSize))
	}
	text := strings.TrimRight(string(data), "\r\n")
	if text == "" {
		return "", fmt.Errorf("the secret file %s is empty", path)
	}
	if info.Mode().Perm()&0o007 != 0 {
		l.warn("the secret file %s can be accessed by other users (mode %04o); restrict it with chmod 600",
			path, info.Mode().Perm())
	}
	return text, nil
}

// cause returns the reason of a file error without repeating the path.
func cause(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

package mcp

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/store"
)

// form reads a JSON object field by field and rejects unknown or duplicate keys.
type form struct {
	what     string
	fields   map[string]jsontext.Value
	known    map[string]bool
	findings []finding
}

// maxObjectFields bounds how many keys any JSON object in an MCP request may contain.
const maxObjectFields = 64

var (
	errInvalidJSON   = errors.New("invalid JSON")
	errTooManyFields = errors.New("too many object fields")
	errNotObject     = errors.New("not a JSON object")
	errDuplicateKey  = errors.New("duplicate object key")
)

// validateJSON validates raw according to RFC 7493 (UTF-8, syntax, single top-level value,
// unique object member names) while aborting immediately if any JSON object at any nesting
// depth exceeds maxFields members.
func validateJSON(raw []byte, maxFields int) (tooManyDepth int, err error) {
	dec := jsontext.NewDecoder(bytes.NewBuffer(raw))
	topLevel := 0
	for {
		_, err := dec.ReadToken()
		if errors.Is(err, io.EOF) {
			if topLevel != 1 {
				return 0, errInvalidJSON
			}
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
		if topLevel > 0 {
			return 0, errInvalidJSON
		}
		depth := dec.StackDepth()
		if depth == 0 {
			topLevel++
			continue
		}
		if kind, length := dec.StackIndex(depth); kind == '{' && length > int64(maxFields)*2 {
			if !jsontext.Value(raw).IsValid(jsontext.AllowDuplicateNames(true)) {
				return 0, errInvalidJSON
			}
			return depth, errTooManyFields
		}
	}
}

// readJSONObject decodes a single JSON object into a map of raw field values, aborting if it
// exceeds maxFields members. Duplicate top-level keys are always rejected; when allowNestedDup
// is false, duplicate keys inside nested values are also rejected by the decoder.
func readJSONObject(raw jsontext.Value, maxFields int, allowNestedDup bool) (map[string]jsontext.Value, error) {
	if raw.Kind() != '{' {
		return nil, errNotObject
	}
	var dec *jsontext.Decoder
	if allowNestedDup {
		dec = jsontext.NewDecoder(bytes.NewBuffer(raw), jsontext.AllowDuplicateNames(true))
	} else {
		dec = jsontext.NewDecoder(bytes.NewBuffer(raw))
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return nil, errNotObject
	}
	fields := map[string]jsontext.Value{}
	for dec.PeekKind() != '}' {
		if len(fields) >= maxFields {
			return nil, errTooManyFields
		}
		keyTok, err := dec.ReadToken()
		if err != nil || keyTok.Kind() != '"' {
			return nil, errNotObject
		}
		key := keyTok.String()
		if _, dup := fields[key]; dup {
			return nil, errDuplicateKey
		}
		val, err := dec.ReadValue()
		if err != nil {
			return nil, errNotObject
		}
		fields[key] = bytes.Clone(val)
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '}' {
		return nil, errNotObject
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, errNotObject
	}
	return fields, nil
}

func readForm(body jsontext.Value) (*form, error) {
	f := &form{what: "arguments", fields: map[string]jsontext.Value{}, known: map[string]bool{}}
	if len(body) == 0 || body.Kind() == 'n' {
		return f, nil
	}
	if _, err := validateJSON(body, maxObjectFields); err != nil {
		if errors.Is(err, errTooManyFields) && body.Kind() == '{' {
			return nil, invalid("invalid_request", finding{Detail: fmt.Sprintf("An object in the arguments has more than %d fields.", maxObjectFields)})
		}
		return nil, malformed("Arguments must be a JSON object.")
	}
	fields, err := readJSONObject(body, maxObjectFields, true)
	if err != nil {
		return nil, malformed("Arguments must be a JSON object.")
	}
	f.fields = fields
	return f, nil
}

func (f *form) fail(name, format string, args ...any) {
	f.findings = append(f.findings, fieldFinding(name, fmt.Sprintf(format, args...)))
}

func (f *form) has(name string) bool {
	f.known[name] = true
	return f.fields[name] != nil
}

func (f *form) value(name string) jsontext.Value {
	if !f.has(name) {
		f.fail(name, "Is missing.")
	}
	return f.fields[name]
}

func (f *form) orNull(name string, read func()) bool {
	v := f.value(name)
	if v != nil && v.Kind() != 'n' {
		read()
	}
	return v != nil && v.Kind() == 'n'
}

func (f *form) text(name string, limit int) string {
	v := f.value(name)
	if v == nil {
		return ""
	}
	var text string
	if v.Kind() != '"' || json.Unmarshal(v, &text) != nil {
		f.fail(name, "Must be a text.")
		return ""
	}
	if utf8.RuneCountInString(text) > limit {
		f.fail(name, "Has more than %d characters.", limit)
		return ""
	}
	return text
}

func (f *form) optionalText(name string, limit int) (string, bool) {
	if !f.has(name) {
		return "", false
	}
	v := f.fields[name]
	if v.Kind() == 'n' {
		return "", false
	}
	var text string
	if v.Kind() != '"' || json.Unmarshal(v, &text) != nil {
		f.fail(name, "Must be a text.")
		return "", true
	}
	if utf8.RuneCountInString(text) > limit {
		f.fail(name, "Has more than %d characters.", limit)
		return "", true
	}
	return text, true
}

func (f *form) optionalBool(name string) *bool {
	if !f.has(name) {
		return nil
	}
	v := f.fields[name]
	if v.Kind() == 'n' {
		return nil
	}
	k := v.Kind()
	if k != 't' && k != 'f' {
		f.fail(name, "Must be true or false.")
		return nil
	}
	b := k == 't'
	return &b
}

func (f *form) word(name string, words ...string) string {
	text := ""
	if v := f.value(name); v == nil {
		return ""
	} else if v.Kind() != '"' || json.Unmarshal(v, &text) != nil || !slices.Contains(words, text) {
		f.fail(name, "Must be one of: %s.", strings.Join(words, ", "))
		return ""
	}
	return text
}

func (f *form) texts(name string, most int) []string {
	v := f.value(name)
	if v == nil {
		return nil
	}
	if v.Kind() != '[' {
		f.fail(name, "Must be a list of 1 to %d items.", most)
		return nil
	}
	dec := jsontext.NewDecoder(bytes.NewBuffer(v))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '[' {
		f.fail(name, "Must be a list of 1 to %d items.", most)
		return nil
	}
	before := len(f.findings)
	var out []string
	for dec.PeekKind() != ']' {
		if len(out) >= most {
			f.findings = f.findings[:before]
			f.fail(name, "Must be a list of 1 to %d items.", most)
			return nil
		}
		raw, err := dec.ReadValue()
		if err != nil {
			f.findings = f.findings[:before]
			f.fail(name, "Must be a list of 1 to %d items.", most)
			return nil
		}
		var text string
		if raw.Kind() != '"' || json.Unmarshal(raw, &text) != nil {
			f.item(name, len(out), "Must be a text.")
		}
		out = append(out, text)
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != ']' || len(out) == 0 {
		f.findings = f.findings[:before]
		f.fail(name, "Must be a list of 1 to %d items.", most)
		return nil
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		f.findings = f.findings[:before]
		f.fail(name, "Must be a list of 1 to %d items.", most)
		return nil
	}
	return out
}

func (f *form) item(name string, index int, detail string) {
	fd := fieldFinding(name, detail)
	fd.Index = &index
	f.findings = append(f.findings, fd)
}

func (f *form) integer(name string, limit, other uint32) uint32 {
	if !f.has(name) {
		return other
	}
	var n uint32
	if v := f.fields[name]; v.Kind() != '0' || json.Unmarshal(v, &n) != nil || n > limit {
		f.fail(name, "Must be a whole number from 0 to %d.", limit)
	}
	return n
}

func (f *form) optionalIntRange(name string, minVal, maxVal, def int) int {
	if !f.has(name) {
		return def
	}
	v := f.fields[name]
	if v.Kind() == 'n' {
		return def
	}
	var n int
	if v.Kind() != '0' || json.Unmarshal(v, &n) != nil || n < minVal || n > maxVal {
		f.fail(name, "Must be a whole number from %d to %d.", minVal, maxVal)
		return def
	}
	return n
}

func (f *form) optionalPageSize(name string, maxVal int, allowAll bool) (val int, isAll, present bool) {
	if !f.has(name) {
		return 0, false, false
	}
	v := f.fields[name]
	if v.Kind() == 'n' {
		return 0, false, false
	}
	if allowAll && v.Kind() == '"' {
		var text string
		if json.Unmarshal(v, &text) == nil && text == "all" {
			return 0, true, true
		}
		f.fail(name, "Must be a whole number from 1 to %d or \"all\".", maxVal)
		return 0, false, true
	}
	var n int
	if v.Kind() != '0' || json.Unmarshal(v, &n) != nil || n < 1 || n > maxVal {
		if allowAll {
			f.fail(name, "Must be a whole number from 1 to %d or \"all\".", maxVal)
		} else {
			f.fail(name, "Must be a whole number from 1 to %d.", maxVal)
		}
		return 0, false, true
	}
	return n, false, true
}

func (f *form) objects(name string, most int) []*form {
	v := f.value(name)
	if v == nil {
		return nil
	}
	if v.Kind() != '[' {
		f.fail(name, "Must be a list of 1 to %d objects.", most)
		return nil
	}
	dec := jsontext.NewDecoder(bytes.NewBuffer(v))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '[' {
		f.fail(name, "Must be a list of 1 to %d objects.", most)
		return nil
	}
	var out []*form
	for dec.PeekKind() != ']' {
		if len(out) >= most {
			f.fail(name, "Must be a list of 1 to %d objects.", most)
			return nil
		}
		raw, err := dec.ReadValue()
		if err != nil || raw.Kind() != '{' {
			f.fail(name, "Must be a list of 1 to %d objects.", most)
			return nil
		}
		fields, err := readJSONObject(raw, maxObjectFields, false)
		if err != nil {
			f.fail(name, "Must be a list of 1 to %d objects.", most)
			return nil
		}
		out = append(out, &form{what: "item", fields: fields, known: map[string]bool{}})
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != ']' || len(out) == 0 {
		f.fail(name, "Must be a list of 1 to %d objects.", most)
		return nil
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		f.fail(name, "Must be a list of 1 to %d objects.", most)
		return nil
	}
	return out
}

// readPositiveUint32s streams a JSON array of at most most elements without allocating
// past the limit, returning parsed values and the indices of any non-positive or invalid items.
func readPositiveUint32s(v jsontext.Value, most int) (values []uint32, bad []int, ok bool) {
	if v.Kind() != '[' {
		return nil, nil, false
	}
	dec := jsontext.NewDecoder(bytes.NewBuffer(v))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '[' {
		return nil, nil, false
	}
	for dec.PeekKind() != ']' {
		if len(values) >= most {
			return nil, nil, false
		}
		raw, err := dec.ReadValue()
		if err != nil {
			return nil, nil, false
		}
		var n uint32
		if raw.Kind() != '0' || json.Unmarshal(raw, &n) != nil || n == 0 {
			bad = append(bad, len(values))
		}
		values = append(values, n)
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != ']' {
		return nil, nil, false
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, nil, false
	}
	return values, bad, true
}

func (f *form) version(name string) store.Version {
	before := len(f.findings)
	text := f.text(name, 64)
	if len(f.findings) == before && !isVersion(text) {
		f.fail(name, "Must be a version, as it was read.")
	}
	return versionOf(text)
}

func (f *form) all() []finding {
	for name := range f.fields {
		if !f.known[name] {
			known := slices.Sorted(maps.Keys(f.known))
			if len(known) == 0 {
				return append(f.findings, finding{Detail: "There is a field that does not exist. This " + f.what + " takes no fields."})
			}
			return append(f.findings, finding{Detail: "There is a field that does not exist. This " + f.what + " has: " +
				strings.Join(known, ", ") + "."})
		}
	}
	return f.findings
}

func (f *form) done() error {
	if findings := f.all(); len(findings) > 0 {
		return invalid("invalid_request", findings...)
	}
	return nil
}

func versionOf(text string) store.Version {
	v, err := store.ParseVersion(text)
	if err != nil || v.IsZero() {
		return store.Version{Server: math.MaxUint64}
	}
	return v
}

func isVersion(text string) bool {
	return text != "" && len(text) <= 64 && strings.IndexFunc(text, func(c rune) bool {
		return (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '-' && c != '_'
	}) < 0
}

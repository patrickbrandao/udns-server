package mcp

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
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

func readForm(body jsontext.Value) (*form, error) {
	f := &form{what: "arguments", fields: map[string]jsontext.Value{}, known: map[string]bool{}}
	if len(body) == 0 || body.Kind() == 'n' {
		return f, nil
	}
	if !body.IsValid() || body.Kind() != '{' || json.Unmarshal(body, &f.fields) != nil {
		return nil, malformed("Arguments must be a JSON object.")
	}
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
	var items []jsontext.Value
	if v.Kind() != '[' || json.Unmarshal(v, &items) != nil || len(items) == 0 || len(items) > most {
		f.fail(name, "Must be a list of 1 to %d items.", most)
		return nil
	}
	out := make([]string, len(items))
	for i, item := range items {
		if item.Kind() != '"' || json.Unmarshal(item, &out[i]) != nil {
			f.item(name, i, "Must be a text.")
		}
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

func (f *form) objects(name string, most int) []*form {
	v := f.value(name)
	if v == nil {
		return nil
	}
	var items []map[string]jsontext.Value
	if v.Kind() != '[' || json.Unmarshal(v, &items) != nil || len(items) == 0 || len(items) > most {
		f.fail(name, "Must be a list of 1 to %d objects.", most)
		return nil
	}
	out := make([]*form, len(items))
	for i, fields := range items {
		out[i] = &form{what: "item", fields: fields, known: map[string]bool{}}
	}
	return out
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

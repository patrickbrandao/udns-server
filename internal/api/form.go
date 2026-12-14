package api

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// form reads the object of a body field by field, and gathers everything that is wrong in it. Every field that
// the request may have has to be read, or asked for with has: the others are refused.
type form struct {
	fields   map[string]jsontext.Value
	known    map[string]bool
	findings []finding
}

// readForm reads a body. JSON with a name twice, or that is not UTF-8, is refused: programs do not agree on what
// it says.
func readForm(body []byte) (*form, error) {
	f := &form{known: map[string]bool{}}
	if !jsontext.Value(body).IsValid() {
		return nil, malformed("The body is not valid JSON.")
	}
	if jsontext.Value(body).Kind() != '{' || json.Unmarshal(body, &f.fields) != nil {
		return nil, malformed("The body is not a JSON object.")
	}
	return f, nil
}

func (f *form) fail(name, format string, args ...any) {
	f.findings = append(f.findings, fieldFinding(name, fmt.Sprintf(format, args...)))
}

// has says whether the request has a field that it may leave out.
func (f *form) has(name string) bool {
	f.known[name] = true
	return f.fields[name] != nil
}

// value returns a field that the request must have, or nil.
func (f *form) value(name string) jsontext.Value {
	if !f.has(name) {
		f.fail(name, "Is missing.")
	}
	return f.fields[name]
}

// orNull calls read for a field that is not null, and reports whether it is. The request must have the field.
func (f *form) orNull(name string, read func()) (null bool) {
	v := f.value(name)
	if v != nil && v.Kind() != 'n' {
		read()
	}
	return v.Kind() == 'n'
}

// text returns a text of up to limit characters.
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

func (f *form) boolean(name string) bool {
	v := f.value(name)
	if k := v.Kind(); v != nil && k != 't' && k != 'f' {
		f.fail(name, "Must be true or false.")
	}
	return v.Kind() == 't'
}

// word returns one of some texts, or "".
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

// texts returns a list of 1 to most texts.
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

// item reports something wrong in an item of a list.
func (f *form) item(name string, index int, detail string) {
	finding := fieldFinding(name, detail)
	finding.Index = &index
	f.findings = append(f.findings, finding)
}

// instant returns an instant in UTC.
func (f *form) instant(name string) time.Time {
	text := f.text(name, 40)
	t, err := time.Parse(time.RFC3339, text)
	if text != "" && (err != nil || !strings.HasSuffix(text, "Z")) {
		f.fail(name, "Must be an instant in UTC, such as 2026-01-31T12:00:00Z.")
	}
	return t
}

// done returns everything that is wrong, or nil. The name of a field that does not exist is not repeated: it may
// be anything.
func (f *form) done() error {
	for name := range f.fields {
		if !f.known[name] {
			known := slices.Sorted(maps.Keys(f.known))
			f.findings = append(f.findings, finding{Detail: "There is a field that does not exist. This request has: " +
				strings.Join(known, ", ") + "."})
			break
		}
	}
	if len(f.findings) == 0 {
		return nil
	}
	return invalid("invalid_request", f.findings...)
}

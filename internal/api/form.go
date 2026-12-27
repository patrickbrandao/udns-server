package api

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// form reads the object of a body field by field, and gathers everything that is wrong in it. Every field that
// the request may have has to be read, or asked for with has: the others are refused.
type form struct {
	what     string // "request", or "item" of a list of it
	fields   map[string]jsontext.Value
	known    map[string]bool
	findings []finding
}

// maxObjectFields bounds how many keys any JSON object in an API request may contain.
// Every request schema has at most 15 fields, so 64 leaves ample headroom while preventing
// wide-object memory amplification (~13 MiB per 1 MiB body of short distinct keys).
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

// readForm reads a body. JSON with a name twice, or that is not UTF-8, is refused: programs do not agree on what
// it says.
func readForm(body []byte) (*form, error) {
	f := &form{what: "request", known: map[string]bool{}}
	if _, err := validateJSON(body, maxObjectFields); err != nil {
		if errors.Is(err, errTooManyFields) {
			if jsontext.Value(body).Kind() != '{' {
				return nil, malformed("The body is not a JSON object.")
			}
			return nil, invalid("invalid_request", finding{Detail: fmt.Sprintf("An object in the request has more than %d fields.", maxObjectFields)})
		}
		return nil, malformed("The body is not valid JSON.")
	}
	fields, err := readJSONObject(jsontext.Value(body), maxObjectFields, true)
	if err != nil {
		return nil, malformed("The body is not a JSON object.")
	}
	f.fields = fields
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

// item reports something wrong in an item of a list.
func (f *form) item(name string, index int, detail string) {
	finding := fieldFinding(name, detail)
	finding.Index = &index
	f.findings = append(f.findings, finding)
}

// instant returns an instant in UTC.
func (f *form) instant(name string) time.Time {
	before := len(f.findings)
	text := f.text(name, 40)
	if len(f.findings) != before {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, text)
	if text == "" || err != nil || !strings.HasSuffix(text, "Z") {
		f.fail(name, "Must be an instant in UTC, such as 2026-01-31T12:00:00Z.")
		return time.Time{}
	}
	return t
}

// integer returns a whole number from zero to the limit, or other when the request does not have the field.
func (f *form) integer(name string, limit, other uint32) uint32 {
	if !f.has(name) {
		return other
	}
	var n uint32
	// Only digits: 3e2 and 300.0 are the same number for some programs, and not for others.
	if v := f.fields[name]; v.Kind() != '0' || json.Unmarshal(v, &n) != nil || n > limit {
		f.fail(name, "Must be a whole number from 0 to %d.", limit)
	}
	return n
}

// objects returns a list of 1 to most objects. Each one is a form of its own: see add.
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

// all returns everything that is wrong. The name of a field that does not exist is not repeated: it may be
// anything.
func (f *form) all() []finding {
	for name := range f.fields {
		if !f.known[name] {
			known := slices.Sorted(maps.Keys(f.known))
			return append(f.findings, finding{Detail: "There is a field that does not exist. This " + f.what + " has: " +
				strings.Join(known, ", ") + "."})
		}
	}
	return f.findings
}

// done returns everything that is wrong as an error, or nil.
func (f *form) done() error {
	if findings := f.all(); len(findings) > 0 {
		return invalid("invalid_request", findings...)
	}
	return nil
}

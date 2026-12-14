package contract

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// schema is the part of JSON Schema that the contract uses, with its references followed.
type schema struct {
	kinds        []string // string, integer, boolean, object, array and null; none with choices
	words        []any    // the only values, or nil
	props        map[string]*schema
	required     []string
	closed, open bool // additionalProperties is false, or true
	items        *schema
	min, max     map[string]int64 // of Length, Items, Properties and imum
	pattern      *regexp.Regexp
	instant      bool
	choices      []*schema // oneOf
	secret       bool
}

// instantPattern is the form of an instant: RFC 3339, in UTC and in capital letters.
var instantPattern = regexp.MustCompile(
	`^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?Z$`)

func validInstant(text string) bool {
	_, err := time.Parse(time.RFC3339Nano, text) // the day exists
	return err == nil && instantPattern.MatchString(text)
}

var fieldName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// keywords has every keyword accepted, with the kind of value that it is about, or "" for any. JSON Schema
// ignores a limit that is of another kind, which is a mistake that nobody would see.
var keywords = map[string]string{
	"$ref": "", "description": "", "type": "", "enum": "", "const": "", "default": "", "oneOf": "", "allOf": "",
	"properties": "object", "required": "object", "additionalProperties": "object", "minProperties": "object",
	"items": "array", "minItems": "array", "maxItems": "array",
	"minLength": "string", "maxLength": "string", "pattern": "string", "format": "string",
	"x-free-text": "string", "x-secret": "string",
	"minimum": "integer", "maximum": "integer",
}

// schema reads the schema at a place of the document.
func (l *loader) schema(v any, at string) *schema {
	raw, ok := v.(map[string]any)
	if !ok {
		l.fail(at, "a schema is an object")
		return &schema{open: true}
	}
	if _, ok := raw["$ref"]; ok {
		return l.schemaRef(raw, at)
	}
	s := &schema{kinds: l.kinds(raw, at), min: map[string]int64{}, max: map[string]int64{}}
	for _, word := range slices.Sorted(maps.Keys(raw)) {
		kind, known := keywords[word]
		switch {
		case !known:
			l.fail(at, "the keyword %s is not one of those that are checked", word)
		case kind != "" && !slices.Contains(s.kinds, kind):
			l.fail(at, "%s is only for a schema of the type %s", word, kind)
		}
	}
	if list, ok := raw["allOf"]; ok {
		return l.merged(raw, list, at)
	}
	if list, ok := raw["oneOf"]; ok {
		l.only(raw, at, "oneOf", "description")
		choices, _ := list.([]any)
		if len(choices) < 2 {
			l.fail(at, "oneOf needs two schemas or more")
		}
		for i, choice := range choices {
			s.choices = append(s.choices, l.schema(choice, fmt.Sprintf("%s/oneOf/%d", at, i)))
		}
		return s
	}
	if len(s.kinds) == 0 {
		l.fail(at, "a schema needs type, const, $ref, oneOf or allOf")
		return s
	}
	l.limits(s, raw, at)
	l.text(s, raw, at)
	l.object(s, raw, at)
	if v, ok := raw["default"]; ok {
		if err := s.check(v, "default"); err != nil {
			l.fail(at, "%v", err)
		}
	}
	return s
}

func (l *loader) schemaRef(raw map[string]any, at string) *schema {
	l.only(raw, at, "$ref", "description")
	target, where := l.follow(raw, at, "schemas")
	if target == nil {
		return &schema{open: true}
	}
	if s, ok := l.schemas[where]; ok {
		if s == nil {
			l.fail(at, "the reference leads back to itself")
			return &schema{open: true}
		}
		return s
	}
	l.schemas[where] = nil
	s := l.schema(target, where)
	l.schemas[where] = s
	return s
}

func (l *loader) kinds(raw map[string]any, at string) []string {
	if _, ok := raw["const"]; ok {
		if _, ok := raw["const"].(string); !ok {
			l.fail(at, "const is a text")
		}
		l.only(raw, at, "const", "description")
		return []string{"string"}
	}
	var out []string
	switch t := raw["type"].(type) {
	case nil:
		return nil
	case string:
		out = []string{t}
	case []any:
		for _, v := range t {
			text, _ := v.(string)
			out = append(out, text)
		}
		if len(out) != 2 || out[1] != "null" || out[0] == "null" {
			l.fail(at, "a list in type has one type and null")
		}
	default:
		l.fail(at, "type is a text or a list")
	}
	for _, kind := range out {
		if !slices.Contains([]string{"string", "integer", "boolean", "object", "array", "null"}, kind) {
			l.fail(at, "the type %q is not one of those that are checked", kind)
		}
	}
	return out
}

// limits reads the limits of a schema, which every text, number and list must have.
func (l *loader) limits(s *schema, raw map[string]any, at string) {
	for _, what := range []string{"Length", "Items", "Properties", "imum"} {
		for word, limits := range map[string]map[string]int64{"min" + what: s.min, "max" + what: s.max} {
			v, ok := raw[word]
			if !ok {
				continue
			}
			n, ok := integer(v)
			if !ok || n < 0 && what != "imum" {
				l.fail(at, "%s is not a valid limit", word)
			}
			limits[what] = n
		}
		low, hasLow := s.min[what]
		high, hasHigh := s.max[what]
		if hasLow && hasHigh && low > high {
			l.fail(at, "min%s is above max%s", what, what)
		}
	}
	switch has := func(limits map[string]int64, what string) bool { _, ok := limits[what]; return ok }; {
	case slices.Contains(s.kinds, "array") && !has(s.max, "Items"):
		l.fail(at, "a list needs maxItems")
	case slices.Contains(s.kinds, "integer") && raw["enum"] == nil && (!has(s.min, "imum") || !has(s.max, "imum")):
		l.fail(at, "a number needs minimum and maximum")
	case slices.Contains(s.kinds, "string") && raw["enum"] == nil && raw["const"] == nil && raw["format"] == nil && !has(s.max, "Length"):
		l.fail(at, "a text needs maxLength")
	}
}

// text reads what is only of texts, and the lists of words. Every text says what it is: one of a list of words, something
// in a format, or free, which whoever shows it must not trust.
func (l *loader) text(s *schema, raw map[string]any, at string) {
	says := 0
	if word, ok := raw["const"]; ok {
		s.words = []any{word}
		says++
	}
	if list, ok := raw["enum"]; ok {
		words, _ := list.([]any)
		seen := map[any]bool{}
		for _, word := range words {
			if kind := kindOf(word); kind == "object" || kind == "array" || !slices.Contains(s.kinds, kind) || seen[word] {
				l.fail(at, "enum has a value that is repeated or not of the type")
				return
			}
			seen[word] = true
		}
		if len(words) == 0 || slices.Contains(s.kinds, "null") != seen[nil] {
			l.fail(at, "enum is empty, or does not agree with the type about null")
		}
		s.words = words
		says++
	}
	if text, ok := raw["pattern"].(string); ok {
		pattern, err := regexp.Compile(text)
		if err != nil {
			l.fail(at, "the pattern is not valid: %v", err)
		}
		s.pattern = pattern
		says++
	} else if raw["pattern"] != nil {
		l.fail(at, "the pattern is not a text")
	}
	if format, ok := raw["format"]; ok {
		if format != "date-time" {
			l.fail(at, "the only format that is checked is date-time")
		}
		s.instant = true
		says++
	}
	for _, word := range []string{"x-free-text", "x-secret"} {
		if v, ok := raw[word]; ok && v != true {
			l.fail(at, "%s is true, or is not there", word)
		}
	}
	s.secret = raw["x-secret"] == true
	if raw["x-free-text"] == true {
		says++
	}
	if slices.Contains(s.kinds, "string") && says != 1 {
		l.fail(at, "a text has one, and only one, of enum, const, format, pattern and x-free-text")
	}
}

// object reads the members of an object, and the items of a list.
func (l *loader) object(s *schema, raw map[string]any, at string) {
	if slices.Contains(s.kinds, "array") {
		if raw["items"] == nil {
			l.fail(at, "a list needs items")
			s.items = &schema{open: true}
		} else {
			s.items = l.schema(raw["items"], at+"/items")
		}
	}
	if !slices.Contains(s.kinds, "object") {
		return
	}
	switch v := raw["additionalProperties"]; v {
	case nil:
	case true, false:
		s.open, s.closed = v == true, v == false
	default:
		l.fail(at, "additionalProperties is true or false")
	}
	props, ok := raw["properties"].(map[string]any)
	if !ok && !s.open {
		l.fail(at, "an object needs properties")
	}
	s.props = map[string]*schema{}
	for _, name := range slices.Sorted(maps.Keys(props)) {
		if !fieldName.MatchString(name) {
			l.fail(at, "the name of the field %s is not in snake_case", name)
		}
		s.props[name] = l.schema(props[name], at+"/properties/"+name)
	}
	s.required = l.texts(raw["required"], at+"/required")
	for _, name := range s.required {
		if s.props[name] == nil {
			l.fail(at, "the required field %s is not in properties", name)
		}
	}
}

// merged reads allOf, which is only for adding fields to an object.
func (l *loader) merged(raw map[string]any, list any, at string) *schema {
	l.only(raw, at, "allOf", "description")
	s := &schema{kinds: []string{"object"}, props: map[string]*schema{}}
	parts, _ := list.([]any)
	if len(parts) < 2 {
		l.fail(at, "allOf needs two schemas or more")
	}
	for i, part := range parts {
		p := l.schema(part, fmt.Sprintf("%s/allOf/%d", at, i))
		if !slices.Equal(p.kinds, s.kinds) || p.closed || p.open {
			l.fail(at, "allOf is only for objects without additionalProperties")
			continue
		}
		for name, prop := range p.props {
			if s.props[name] != nil {
				l.fail(at, "the field %s is in two parts of allOf", name)
			}
			s.props[name] = prop
		}
		s.required = append(s.required, p.required...)
	}
	return s
}

// kindOf returns the type of a value that came from JSON.
func kindOf(v any) string {
	switch v := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case json.Number:
		if _, ok := integer(v); ok {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return ""
}

func integer(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.ParseInt(n.String(), 10, 64)
	return i, err == nil
}

// check says what is wrong in a value, without repeating it: it may be a secret. An object has only the
// fields of its schema, also in an answer, where JSON Schema would let any other pass.
func (s *schema) check(v any, at string) error {
	if len(s.choices) > 0 {
		return s.checkChoices(v, at)
	}
	fail := func(format string, args ...any) error { return fmt.Errorf("%s: %s", at, fmt.Sprintf(format, args...)) }
	kind := kindOf(v)
	if len(s.kinds) > 0 && !slices.Contains(s.kinds, kind) {
		return fail("is %s, and not %s", kind, strings.Join(s.kinds, " or "))
	}
	if s.words != nil && !slices.Contains(s.words, v) {
		return fail("is not one of the values of the list")
	}
	var size int64
	what := ""
	switch v := v.(type) {
	case string:
		what, size = "Length", int64(utf8.RuneCountInString(v))
		if s.pattern != nil && !s.pattern.MatchString(v) {
			return fail("does not match the pattern %s", s.pattern)
		}
		if s.instant && !validInstant(v) {
			return fail("is not an instant in UTC")
		}
	case json.Number:
		what = "imum"
		size, _ = integer(v)
	case []any:
		what, size = "Items", int64(len(v))
		for i, item := range v {
			if err := s.items.check(item, fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
	case map[string]any:
		what, size = "Properties", int64(len(v))
		if err := s.checkFields(v, at); err != nil {
			return err
		}
	}
	if low, ok := s.min[what]; ok && size < low {
		return fail("is below min%s", what)
	}
	if high, ok := s.max[what]; ok && size > high {
		return fail("is above max%s", what)
	}
	return nil
}

func (s *schema) checkFields(v map[string]any, at string) error {
	for _, name := range s.required {
		if _, ok := v[name]; !ok {
			return fmt.Errorf("%s: the field %s is missing", at, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(v)) {
		prop := s.props[name]
		switch {
		case prop != nil:
			if err := prop.check(v[name], at+"."+name); err != nil {
				return err
			}
		case !s.open:
			return fmt.Errorf("%s: the field %q is not in the contract", at, name)
		}
	}
	return nil
}

func (s *schema) checkChoices(v any, at string) error {
	var errs []error
	for _, choice := range s.choices {
		if err := choice.check(v, at); err != nil {
			errs = append(errs, err)
		}
	}
	switch len(s.choices) - len(errs) {
	case 1:
		return nil
	case 0:
		return fmt.Errorf("%s: follows none of the schemas of oneOf: %w", at, errors.Join(errs...))
	default:
		return fmt.Errorf("%s: follows more than one of the schemas of oneOf", at)
	}
}

// secrets returns the texts of a value that the contract marks with x-secret.
func (s *schema) secrets(v any) []string {
	var out []string
	for _, choice := range s.choices {
		out = append(out, choice.secrets(v)...)
	}
	switch v := v.(type) {
	case string:
		if s.secret {
			out = append(out, v)
		}
	case []any:
		for _, item := range v {
			if s.items != nil {
				out = append(out, s.items.secrets(item)...)
			}
		}
	case map[string]any:
		for name, prop := range s.props {
			out = append(out, prop.secrets(v[name])...)
		}
	}
	return out
}

// each calls f for the schema and for every other one inside it, once.
func (s *schema) each(seen map[*schema]bool, f func(*schema)) {
	if s == nil || seen[s] {
		return
	}
	seen[s] = true
	f(s)
	s.items.each(seen, f)
	for _, choice := range s.choices {
		choice.each(seen, f)
	}
	for _, name := range slices.Sorted(maps.Keys(s.props)) {
		s.props[name].each(seen, f)
	}
}

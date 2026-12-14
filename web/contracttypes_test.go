package web

import (
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
)

var updateContract = flag.Bool("update-contract", false, "write src/api/contract.ts and src/api/problem-codes.json from the contract")

// contractFile is the copy of openapi.yaml in JSON, which is also there when the image is built.
const contractFile = "../internal/api/openapi.json"

// compareGenerated fails when a file of src/api is not what the contract gives, or writes it.
func compareGenerated(t *testing.T, file, want string) {
	t.Helper()
	folder, err := os.OpenRoot("src/api")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = folder.Close() }()
	if *updateContract {
		if err := folder.WriteFile(file, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := folder.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s is not what the contract says: run go test ./web -run Contract -update-contract", file)
	}
}

// TestContractTypes proves that the types of the interface are the ones of the contract
// (specs/011). After a change to the contract:
//
//	go test ./web -run Contract -update-contract
func TestContractTypes(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(contractFile)
	if err != nil {
		t.Fatal(err)
	}
	text, err := contractTypes(data)
	if err != nil {
		t.Fatal(err)
	}
	compareGenerated(t, "contract.ts", text)
}

// contractSchema is what the contract may say of a value (internal/api/contract).
type contractSchema struct {
	Ref         string                     `json:"$ref"`
	Description string                     `json:"description"`
	Type        any                        `json:"type"` // one name, or a list
	Enum        []any                      `json:"enum"`
	Const       *string                    `json:"const"`
	OneOf       []*contractSchema          `json:"oneOf"`
	AllOf       []*contractSchema          `json:"allOf"`
	Properties  map[string]*contractSchema `json:"properties"`
	Required    []string                   `json:"required"`
	Items       *contractSchema            `json:"items"`
	Pattern     string                     `json:"pattern"`
	Format      string                     `json:"format"`
	Secret      bool                       `json:"x-secret"`
}

// Where a schema is used. A text is another type in each: what comes may have been written by
// somebody else, and what goes was typed by who sends it.
const (
	inRequest = "request"
	inAnswer  = "answer"
)

type typeWriter struct {
	schemas map[string]*contractSchema
	used    map[string]string // by name, where the ones that are not only a text or a number are used
	err     error
}

const schemaPrefix = "#/components/schemas/"

// contractTypes writes in TypeScript the schemas of the bodies of a contract.
func contractTypes(data []byte) (string, error) {
	var contract struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas   map[string]*contractSchema `json:"schemas"`
			Responses map[string]json.RawMessage `json:"responses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &contract); err != nil {
		return "", err
	}
	w := typeWriter{schemas: contract.Components.Schemas, used: make(map[string]string)}
	type message struct {
		Content map[string]struct {
			Schema *contractSchema `json:"schema"`
		} `json:"content"`
	}
	read := func(raw json.RawMessage, where string) {
		var m message
		w.fail(json.Unmarshal(raw, &m))
		for _, c := range m.Content {
			if c.Schema.Ref != "" { // the contract itself is the only body without a name
				w.typeOf(c.Schema, where)
			}
		}
	}
	for _, path := range contract.Paths {
		for method, raw := range path {
			if method == "parameters" {
				continue
			}
			var o struct {
				RequestBody json.RawMessage            `json:"requestBody"`
				Responses   map[string]json.RawMessage `json:"responses"`
			}
			w.fail(json.Unmarshal(raw, &o))
			if o.RequestBody != nil {
				read(o.RequestBody, inRequest)
			}
			for _, r := range o.Responses {
				read(r, inAnswer)
			}
		}
	}
	for _, r := range contract.Components.Responses {
		read(r, inAnswer)
	}

	var out strings.Builder
	out.WriteString(`/*
 * Written from openapi.yaml by web/contracttypes_test.go: do not change it by hand.
 *
 *     go test ./web -run Contract -update-contract
 *
 * A text of an answer is Untrusted (see untrusted.ts), unless its format or its pattern leaves only
 * printable ASCII in it, and it is not a secret. One of a request is Sent.
 */

import type { Sent, Untrusted } from "../untrusted";
`)
	for _, name := range slices.Sorted(maps.Keys(w.used)) {
		out.WriteString(w.declare(name))
	}
	return out.String(), w.err
}

func (w *typeWriter) fail(err error) {
	if w.err == nil {
		w.err = err
	}
}

// declare writes the type of a schema with a name.
func (w *typeWriter) declare(name string) string {
	s := w.schemas[name]
	where := w.used[name]
	out := "\n" + comment("", s.Description)
	var parents []string
	for _, part := range s.AllOf {
		if part.Ref != "" {
			parents = append(parents, w.typeOf(part, where))
			continue
		}
		s = part
	}
	if len(s.Properties) == 0 {
		return out + fmt.Sprintf("export type %s = %s;\n", name, w.typeOfWhole(s, where))
	}
	out += "export interface " + name
	if len(parents) > 0 {
		out += " extends " + strings.Join(parents, ", ")
	}
	out += " {\n"
	for _, field := range slices.Sorted(maps.Keys(s.Properties)) {
		p := s.Properties[field]
		mark := "?"
		if slices.Contains(s.Required, field) {
			mark = ""
		}
		out += comment("  ", p.Description) + fmt.Sprintf("  %s%s: %s;\n", field, mark, w.typeOf(p, where))
	}
	return out + "}\n"
}

func comment(indent, text string) string {
	if text == "" {
		return ""
	}
	text = strings.ReplaceAll(strings.Join(strings.Fields(text), " "), "*/", "* /")
	return indent + "/** " + text + " */\n"
}

// typeOf writes the type of a value. What is an object, a choice between objects or a list of words
// is declared with its name; everything else is written in its place.
func (w *typeWriter) typeOf(s *contractSchema, where string) string {
	if s.Ref == "" {
		return w.typeOfWhole(s, where)
	}
	name := strings.TrimPrefix(s.Ref, schemaPrefix)
	target := w.schemas[name]
	if target == nil {
		w.fail(fmt.Errorf("there is no schema %s", s.Ref))
		return "never"
	}
	if target.Enum != nil {
		w.used[name] = ""
		return name
	}
	if target.Properties == nil && target.AllOf == nil && target.OneOf == nil {
		return w.typeOfWhole(target, where)
	}
	if before, ok := w.used[name]; !ok {
		w.used[name] = where
		w.declare(name) // finds what it uses
	} else if before != where {
		w.fail(fmt.Errorf("%s is in a request and in an answer: its texts would need two types", name))
	}
	return name
}

func (w *typeWriter) typeOfWhole(s *contractSchema, where string) string {
	var types []string
	switch {
	case s.Enum != nil:
		for _, word := range s.Enum {
			text, err := json.Marshal(word)
			w.fail(err)
			types = append(types, string(text))
		}
	case s.Const != nil:
		return fmt.Sprintf("%q", *s.Const)
	case s.OneOf != nil:
		for _, choice := range s.OneOf {
			types = append(types, w.typeOf(choice, where))
		}
	default:
		names, ok := s.Type.([]any)
		if !ok {
			names = []any{s.Type}
		}
		for _, name := range names {
			types = append(types, w.typeOfKind(s, name, where))
		}
	}
	return strings.Join(types, " | ")
}

func (w *typeWriter) typeOfKind(s *contractSchema, kind any, where string) string {
	switch kind {
	case "null":
		return "null"
	case "boolean":
		return "boolean"
	case "integer":
		return "number"
	case "string":
		switch {
		case s.Format == "date-time", s.Pattern != "" && !s.Secret && onlyPrintable(s.Pattern):
			return "string"
		case where == inRequest:
			return "Sent"
		}
		return "Untrusted"
	case "array":
		item := w.typeOf(s.Items, where)
		if strings.Contains(item, " ") {
			item = "(" + item + ")"
		}
		return item + "[]"
	}
	w.fail(fmt.Errorf("a value of the type %v has no type in TypeScript", kind))
	return "never"
}

// onlyPrintable tells whether a text that follows the pattern, from its start to its end, has only
// printable ASCII: nothing in it is hidden, or changes the direction of what is around it.
func onlyPrintable(pattern string) bool {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil || re.Op != syntax.OpConcat || len(re.Sub) < 2 {
		return false
	}
	last := len(re.Sub) - 1
	return re.Sub[0].Op == syntax.OpBeginText && re.Sub[last].Op == syntax.OpEndText &&
		!slices.ContainsFunc(re.Sub[1:last], func(part *syntax.Regexp) bool { return !printable(part) })
}

func printable(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r < ' ' || r > '~' {
				return false
			}
		}
		return re.Flags&syntax.FoldCase == 0
	case syntax.OpCharClass: // pairs of the first and the last one of each range
		return len(re.Rune) > 0 && re.Rune[0] >= ' ' && re.Rune[len(re.Rune)-1] <= '~'
	case syntax.OpEmptyMatch:
		return true
	case syntax.OpCapture, syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat, syntax.OpConcat, syntax.OpAlternate:
		return !slices.ContainsFunc(re.Sub, func(part *syntax.Regexp) bool { return !printable(part) })
	default:
		return false
	}
}

func TestOnlyPrintable(t *testing.T) {
	t.Parallel()
	for pattern, want := range map[string]bool{
		"^[0-9A-Za-z_-]+$":                     true,
		"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$":      true,
		"^[a-z_]+(\\.[a-z_]+)*$":               true,
		"^[0-9]+ [0-9]+ [0-9A-Za-z+/=]+$":      true,
		"^[!-~]+$":                             true,
		"[^.]\\.$":                             false, // the start is free
		"^__Host-":                             false, // and here the end
		"^[^.]+$":                              false,
		"^.+$":                                 false,
		"^a|b$":                                false,
		"^[\\p{L}\\p{N}][\\p{L}\\p{N}._@+-]*$": false,
		"^é$":                                  false,
		"^[a-z]|x$":                            false,
		"^\\s$":                                false,
		"^(?i:k)$":                             false, // also the sign of kelvin
	} {
		if got := onlyPrintable(pattern); got != want {
			t.Errorf("onlyPrintable(%q) = %t, want %t", pattern, got, want)
		}
	}
}

// TestContractTypesOfTexts proves which texts of the contract cannot get in the page by mistake.
func TestContractTypesOfTexts(t *testing.T) {
	t.Parallel()
	text, err := contractTypes([]byte(`{
		"paths": {"/a": {"parameters": [], "post": {
			"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/New"}}}},
			"responses": {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Made"}}}}}
		}}},
		"components": {"schemas": {
			"Name": {"type": "string", "x-free-text": true},
			"Word": {"type": "string", "enum": ["one", "two"]},
			"New": {"type": "object", "required": ["name"], "properties": {
				"name": {"$ref": "#/components/schemas/Name"}, "word": {"$ref": "#/components/schemas/Word"}}},
			"Made": {"description": "What  was\nmade. */", "type": "object", "required": ["id", "names", "end", "key", "word"], "properties": {
				"id": {"type": "string", "pattern": "^[a-z]+$"},
				"key": {"type": "string", "pattern": "^[a-z]+$", "x-secret": true},
				"end": {"oneOf": [{"type": "string", "format": "date-time"}, {"type": "null"}]},
				"names": {"type": ["array", "null"], "items": {"$ref": "#/components/schemas/Name"}},
				"word": {"$ref": "#/components/schemas/Word"}}},
			"Other": {"type": "object", "properties": {}}
		}}}`))
	if err != nil {
		t.Fatal(err)
	}
	const want = `
/** What was made. * / */
export interface Made {
  end: string | null;
  id: string;
  key: Untrusted;
  names: Untrusted[] | null;
  word: Word;
}

export interface New {
  name: Sent;
  word?: Word;
}

export type Word = "one" | "two";
`
	if _, got, _ := strings.Cut(text, "untrusted\";\n"); got != want {
		t.Errorf("the types are:\n%s\nwant:\n%s", got, want)
	}
}

// TestContractTypesRefusals proves that what has no right type is an error, and not a guess.
func TestContractTypesRefusals(t *testing.T) {
	t.Parallel()
	const contract = `{"paths": {"/a": {"post": {
		"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Both"}}}},
		"responses": {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/%s"}}}}}
	}}}, "components": {"schemas": {
		"Both": {"type": "object", "properties": {"a": {"type": "string"}}},
		"Number": {"type": "object", "properties": {"a": {"type": "number"}}}}}}`
	for name, want := range map[string]string{
		"Both": "in a request and in an answer", "Number": "no type in TypeScript", "None": "there is no schema",
	} {
		if _, err := contractTypes(fmt.Appendf(nil, contract, name)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", name, err, want)
		}
	}
}

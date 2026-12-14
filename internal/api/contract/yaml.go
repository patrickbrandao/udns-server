package contract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	"go.yaml.in/yaml/v4"
)

var plainInteger = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// FromYAML turns a document into JSON, with the members in the same order. It refuses what JSON does not
// have, such as aliases and repeated keys, and what YAML may read in a way that nobody expects, such as
// a date or a decimal number out of quotes.
func FromYAML(data []byte) ([]byte, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc, rest yaml.Node
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("the YAML cannot be read: %w", err)
	}
	if err := decoder.Decode(&rest); !errors.Is(err, io.EOF) {
		return nil, errors.New("there is more than one YAML document, or the end cannot be read")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, errors.New("the YAML document is empty")
	}
	var compact, out bytes.Buffer
	if err := writeJSON(&compact, doc.Content[0]); err != nil {
		return nil, err
	}
	if err := json.Indent(&out, compact.Bytes(), "", " "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func writeJSON(out *bytes.Buffer, node *yaml.Node) error {
	fail := func(text string) error { return fmt.Errorf("line %d: %s", node.Line, text) }
	if node.Anchor != "" {
		return fail("anchors are not accepted")
	}
	switch node.Kind {
	case yaml.MappingNode:
		seen := map[string]bool{}
		out.WriteByte('{')
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i]
			switch {
			case key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str":
				return fmt.Errorf("line %d: a key is not a text; write it in quotes", key.Line)
			case seen[key.Value]:
				return fmt.Errorf("line %d: the key %s is repeated", key.Line, key.Value)
			}
			seen[key.Value] = true
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeJSON(out, key); err != nil {
				return err
			}
			out.WriteByte(':')
			if err := writeJSON(out, node.Content[i+1]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	case yaml.SequenceNode:
		out.WriteByte('[')
		for i, item := range node.Content {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeJSON(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case yaml.ScalarNode:
		return writeScalar(out, node, fail)
	default:
		return fail("aliases are not accepted")
	}
	return nil
}

func writeScalar(out *bytes.Buffer, node *yaml.Node, fail func(string) error) error {
	switch tag := node.ShortTag(); {
	case tag == "!!str":
		encoder := json.NewEncoder(out) // ends in a line break, which json.Indent takes away
		encoder.SetEscapeHTML(false)
		return encoder.Encode(node.Value)
	case tag == "!!bool" && (node.Value == "true" || node.Value == "false"),
		tag == "!!null" && node.Value == "null",
		tag == "!!int" && plainInteger.MatchString(node.Value):
		out.WriteString(node.Value)
		return nil
	case node.Value == "":
		return fail("a value is missing")
	default:
		return fail("the value " + node.Value + " is not a text, an integer, true, false or null; write it in quotes if it is a text")
	}
}

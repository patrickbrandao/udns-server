// Command newinputs makes inputs for a fuzz target that it never had, from the ones that it has.
// scripts/check-fuzz.sh runs them in a single process: what the target keeps for each input that it did not know
// yet grows with them, and not with the same inputs again (docs/development.md, "Long fuzzing").
//
// Most changes keep what the input is: a letter becomes another letter, and a digit another digit, so that a
// DNS query or a line of text is still one, about another name. The same folder gives always the same inputs.
//
// Usage: newinputs <folder of inputs> <new folder> <how many>
package main

import (
	"bufio"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// header is the first line of an input of `go test`.
const header = "go test fuzz v1"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "newinputs:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 3 {
		return errors.New("usage: newinputs <folder of inputs> <new folder> <how many>")
	}
	count, err := strconv.Atoi(args[2])
	if err != nil {
		return err
	}
	if count <= 0 {
		return errors.New("the number of new inputs must be positive")
	}
	inputs, err := read(args[0])
	if err != nil {
		return err
	}
	if len(inputs) == 0 {
		return fmt.Errorf("%s has no input to start from", args[0])
	}
	made, err := vary(inputs, count)
	if err != nil {
		return err
	}
	if err := os.Mkdir(args[1], 0o700); err != nil { //nolint:gosec // G703: the folder that the caller chose
		return err
	}
	// With names this long, the lines of the tests, that one buffer of fmt has together, are more than it keeps for the
	// next time, also with the fewest inputs: otherwise it would count as memory that goes away with more of them.
	for i, text := range made {
		if err := os.WriteFile(filepath.Join(args[1], fmt.Sprintf("%064x", i)), []byte(text), 0o600); err != nil { //nolint:gosec // G703: as above
			return err
		}
	}
	return nil
}

// value is one of the arguments of a target, as its type and what is between the parentheses.
type value struct {
	typ, text string
	// content is the one of a string or of bytes, and isText says that it is one.
	content []byte
	isText  bool
}

func (v value) String() string {
	if v.isText {
		return v.typ + "(" + strconv.Quote(string(v.content)) + ")"
	}
	return v.typ + "(" + v.text + ")"
}

// read returns the inputs of a folder, in the order of their names.
func read(folder string) (inputs [][]value, err error) {
	files, err := os.ReadDir(folder)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(folder, f.Name())) //nolint:gosec // G304: the folder that the caller chose
		if err != nil {
			return nil, err
		}
		values, err := parse(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name(), err)
		}
		inputs = append(inputs, values)
	}
	return inputs, nil
}

// parse reads an input: a line for each value, after the header.
func parse(text string) (values []value, err error) {
	lines := bufio.NewScanner(strings.NewReader(text))
	lines.Buffer(nil, len(text)+1)
	if !lines.Scan() || lines.Text() != header {
		return nil, fmt.Errorf("the first line is not %q", header)
	}
	for lines.Scan() {
		line := lines.Text()
		if line == "" {
			continue
		}
		typ, rest, found := strings.Cut(line, "(")
		inside, closed := strings.CutSuffix(rest, ")")
		if !found || !closed {
			return nil, fmt.Errorf("%q is not a value", line)
		}
		v := value{typ: typ, text: inside}
		if typ == "string" || typ == "[]byte" {
			content, err := strconv.Unquote(inside)
			if err != nil {
				return nil, fmt.Errorf("%q: %w", line, err)
			}
			v.content, v.isText = []byte(content), true
		}
		values = append(values, v)
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	if len(values) == 0 {
		return nil, errors.New("it has no value")
	}
	return values, nil
}

// bits has the types whose values are drawn, with their size.
var bits = map[string]int{"uint8": 8, "uint16": 16, "uint32": 32, "uint64": 64, "uint": 64,
	"int8": 7, "int16": 15, "int32": 31, "int64": 63, "int": 63}

// maxTries is how many inputs that were there already may come one after the other. Each one makes the texts of
// the next one longer, so only a target without texts, which has few inputs, gets here.
const maxTries = 1000

// vary returns count inputs, all of them different from each other and from the ones given.
func vary(inputs [][]value, count int) ([]string, error) {
	random := rand.New(rand.NewPCG(111, 111)) //nolint:gosec // G404: the same inputs each time
	seen := make(map[string]bool, len(inputs)+count)
	for _, values := range inputs {
		seen[encode(values)] = true
	}
	made := make([]string, 0, count)
	for longer := 0; len(made) < count; {
		values := append([]value(nil), inputs[(len(made)+longer)%len(inputs)]...)
		for i, v := range values {
			switch size := bits[v.typ]; {
			case v.isText:
				values[i].content = change(random, v.content, longer)
			case size > 0 && random.IntN(2) == 0:
				values[i].text = strconv.FormatUint(random.Uint64()>>(64-size), 10)
			}
		}
		text := encode(values)
		if seen[text] {
			if longer++; longer == maxTries { // an input with little to change has only so many others of its size
				return nil, fmt.Errorf("only %d of %d new inputs: the target does not have so many", len(made), count)
			}
			continue
		}
		longer = 0
		seen[text] = true
		made = append(made, text)
	}
	return made, nil
}

func encode(values []value) string {
	var out strings.Builder
	out.WriteString(header + "\n")
	for _, v := range values {
		out.WriteString(v.String() + "\n")
	}
	return out.String()
}

// change returns other bytes, with longer letters more: half of the time all the letters and digits are other ones, which
// is a message about another name, and otherwise from one to four bytes are, which leaves the words of a text.
func change(random *rand.Rand, b []byte, longer int) []byte {
	b = append([]byte(nil), b...)
	if random.IntN(2) == 0 {
		for i, c := range b {
			b[i] = another(random, c, c)
		}
	} else if len(b) > 0 {
		for range 1 + random.IntN(4) {
			i := random.IntN(len(b))
			b[i] = another(random, b[i], byte(random.IntN(256)&0xff))
		}
	}
	for range longer {
		i := random.IntN(len(b) + 1)
		b = append(b[:i], append([]byte{another(random, 'a', 0)}, b[i:]...)...)
	}
	return b
}

// another returns a byte of the same class as c, or other when it is neither a letter nor a digit.
func another(random *rand.Rand, c, other byte) byte {
	switch {
	case c >= 'a' && c <= 'z':
		return "abcdefghijklmnopqrstuvwxyz"[random.IntN(26)]
	case c >= 'A' && c <= 'Z':
		return "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[random.IntN(26)]
	case c >= '0' && c <= '9':
		return "0123456789"[random.IntN(10)]
	}
	return other
}

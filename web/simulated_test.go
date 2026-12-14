package web

import (
	"bytes"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// simulatedMarks has, for each file of web/src/mock, a text that is in no other part of the interface
// and that a build keeps. A file with nothing to find has an empty one, and the reason beside it.
var simulatedMarks = map[string]string{
	"AccountHint.tsx":  "Simulated accounts",
	"PrototypeBar.tsx": "Somebody else changes the records before my next save",
	"rules.ts":         "This password is too common.",
	"scenario.ts":      "conflictNext",
	"server.ts":        "Your role in this zone only allows reading.",
	"state.ts":         "prototype-only",
	"extras.tsx":       "", // it only puts together what the first two have
	"shapes.ts":        "", // only types
}

// TestNothingSimulatedInDist fails when the interface that the server delivers has something of the
// simulated data of the prototype: its accounts, its password or its answers. It runs only when
// the interface is built, as in `make check` and in the image.
func TestNothingSimulatedInDist(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir("src/mock")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".test.") {
			continue
		}
		mark, known := simulatedMarks[e.Name()]
		if !known {
			t.Errorf("src/mock/%s has no mark in simulatedMarks", e.Name())
			continue
		}
		source, err := os.ReadFile("src/mock/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(source, []byte(mark)) {
			t.Errorf("src/mock/%s does not have %q anymore: choose another mark", e.Name(), mark)
		}
	}

	if !Built() {
		t.Skip("web/dist not built")
	}
	// A text of the pages, to know that the search looks where they are.
	const ofPages = "Give access to the zone"
	found := false
	err = fs.WalkDir(FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		content, err := fs.ReadFile(FS(), name)
		if err != nil {
			return err
		}
		found = found || bytes.Contains(content, []byte(ofPages))
		for file, mark := range simulatedMarks {
			if mark != "" && bytes.Contains(content, []byte(mark)) {
				t.Errorf("dist/%s has %q, of src/mock/%s", name, mark, file)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Errorf("no file of dist/ has %q: the search does not see the pages", ofPages)
	}
}

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestZones(t *testing.T) {
	t.Parallel()
	zones, err := readZones()
	must(t, err)
	_, err = buildZones(zones)
	must(t, err)
	names, err := questionNames(zones, questionFile)
	must(t, err)
	for _, name := range []string{"example.", "www.example.", "empty.parent.example.", "parent.example.", `a\.b.example.`, "*.hollow.example."} {
		if !slices.Contains(names, name) {
			t.Errorf("%s is not asked for", name)
		}
	}
	if slices.Contains(names, "b.example.") {
		t.Error("the dot inside a label divides it")
	}
	_, err = allQuestions(names)
	must(t, err)

	// What is asked, so that an accepted difference with a mistake in its name is noticed here.
	asked := map[subject]bool{}
	for _, d := range []string{"bind", "knot", "nsd"} {
		for _, name := range names {
			for _, typ := range typeNames {
				for _, m := range modes {
					asked[subject{d, name, typ.name, m.name}] = true
				}
			}
		}
		for _, raw := range rawMessages() {
			asked[subject{d, raw.label, messageType, "udp"}] = true
			asked[subject{d, raw.label, messageType, "tcp"}] = true
		}
	}
	for i := range acceptedDifferences {
		a := &acceptedDifferences[i]
		if a.reason == "" || a.fields == "" || len(a.subjects()) == 0 {
			t.Errorf("%+v: without a reason, a field or a question", a)
		}
		for _, s := range a.subjects() {
			if !asked[s] {
				t.Errorf("%s is not asked: %s", s, a.reason)
			}
		}
	}
	if _, err := judge(nil, acceptedDifferences); err != nil {
		t.Error(err)
	}
}

func TestZoneFileErrors(t *testing.T) {
	t.Parallel()
	const head = "@ 60 SOA ns.other. admin.other. 1 2 3 4 5\n@ 60 NS ns.other.\n"
	for name, c := range map[string]struct{ text, want string }{
		"fields":     {"a 60 A\n", "line 1"},
		"TTL":        {"; comment\n\na never A 192.0.2.1\n", "line 3: TTL"},
		"two TTL":    {head + "a 60 A 192.0.2.1\na 61 A 192.0.2.2\n", "more than one TTL"},
		"owner":      {head + "a..b 60 A 192.0.2.1\n", "a..b"},
		"type":       {head + "a 60 NONE 192.0.2.1\n", "a NONE"},
		"data":       {head + "a 60 A 192.0.2\n", "a A"},
		"zone rules": {"a 60 A 192.0.2.1\n", "SOA"},
	} {
		lines, err := readZoneFile(c.text)
		if err == nil {
			_, err = buildZones([]zone{{name: "example.", lines: lines}})
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, err := questionNames(nil, "a.\na.\n"); err == nil {
		t.Error("a name that is there twice is not refused")
	}
}

package metrics

import (
	"bufio"
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestWriterOutput(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	w.Family("udns_test_total", "Help with \\ and\nnew line.", Counter)
	w.Sample(1, L("a", "x"), L("b", `quote " backslash \ newline`+"\n"))
	w.Sample(2.5, L("a", "y"))
	w.Family("udns_gauge", "A gauge.", Gauge)
	w.Sample(math.Inf(1))
	w.Family("udns_gauge_neg", "Another.", Gauge)
	w.Sample(math.Inf(-1))
	w.Family("udns_gauge_nan", "NaN.", Gauge)
	w.Sample(math.NaN())
	w.Family("udns_gauge_big", "Big.", Gauge)
	w.Sample(1e21)
	if err := w.Err(); err != nil {
		t.Fatal(err)
	}
	want := `# HELP udns_test_total Help with \\ and\nnew line.
# TYPE udns_test_total counter
udns_test_total{a="x",b="quote \" backslash \\ newline\n"} 1
udns_test_total{a="y"} 2.5
# HELP udns_gauge A gauge.
# TYPE udns_gauge gauge
udns_gauge +Inf
# HELP udns_gauge_neg Another.
# TYPE udns_gauge_neg gauge
udns_gauge_neg -Inf
# HELP udns_gauge_nan NaN.
# TYPE udns_gauge_nan gauge
udns_gauge_nan NaN
# HELP udns_gauge_big Big.
# TYPE udns_gauge_big gauge
udns_gauge_big 1e+21
`
	if got := buf.String(); got != want {
		t.Errorf("output:\n%s\nwant:\n%s", got, want)
	}
	validateExposition(t, buf.String())
}

// TestWriterInvalidUTF8 reproduces the review of task 005: a label value with invalid
// UTF-8 made the whole exposition invalid. Each invalid byte becomes U+FFFD, and valid
// text, including U+FFFD itself, is kept.
func TestWriterInvalidUTF8(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	w.Family("udns_test", "Help \xff\xfe: \xff\xfe.", Gauge)
	w.Sample(1, L("v", "a\xffb\xfe\xfdc\xe2\x82 é \uFFFD \"\n"))
	if err := w.Err(); err != nil {
		t.Fatal(err)
	}
	want := "# HELP udns_test Help \uFFFD\uFFFD: \uFFFD\uFFFD.\n" +
		"# TYPE udns_test gauge\n" +
		"udns_test{v=\"a\uFFFDb\uFFFD\uFFFDc\uFFFD\uFFFD é \uFFFD \\\"\\n\"} 1\n"
	if got := buf.String(); got != want {
		t.Errorf("output:\n%q\nwant:\n%q", got, want)
	}
	validateExposition(t, buf.String())

	for _, s := range []string{"", "plain", "é", "\xff", "\xc3", "a\x80b"} {
		if got := validUTF8(s); !utf8.ValidString(got) || (utf8.ValidString(s) && got != s) {
			t.Errorf("validUTF8(%q) = %q", s, got)
		}
	}
}

func TestWriterMisuse(t *testing.T) {
	tests := []struct {
		name  string
		write func(w *Writer)
		want  string
	}{
		{"no prefix", func(w *Writer) { w.Family("other_total", "", Counter) }, "invalid metric name"},
		{"bad character", func(w *Writer) { w.Family("udns_a-b", "", Gauge) }, "invalid metric name"},
		{"leading digit", func(w *Writer) { w.Family("9udns", "", Gauge) }, "invalid metric name"},
		{"empty name", func(w *Writer) { w.Family("", "", Gauge) }, "invalid metric name"},
		{"unknown type", func(w *Writer) { w.Family("udns_x", "", Type("summary")) }, "unknown type"},
		{"counter suffix", func(w *Writer) { w.Family("udns_x", "", Counter) }, "must end in _total"},
		{"family twice", func(w *Writer) {
			w.Family("udns_x", "", Gauge)
			w.Family("udns_x", "", Gauge)
		}, "written twice"},
		{"sample of a histogram", func(w *Writer) { w.Family("udns_x", "", Histogram); w.Sample(1) }, "has to be written with Distribution"},
		{"distribution of a gauge", func(w *Writer) { w.Family("udns_x", "", Gauge); w.Distribution(nil, []uint64{1}, 1) }, "a distribution of"},
		{"distribution without a count", func(w *Writer) { w.Family("udns_x", "", Histogram); w.Distribution([]float64{1}, []uint64{1}, 1) }, "a distribution of"},
		{"distribution written twice", func(w *Writer) {
			w.Family("udns_x", "", Histogram)
			w.Distribution(nil, []uint64{1}, 1)
			w.Distribution(nil, []uint64{1}, 1)
		}, "written twice"},
		{"sample first", func(w *Writer) { w.Sample(1) }, "before any family"},
		{"negative counter", func(w *Writer) {
			w.Family("udns_x_total", "", Counter)
			w.Sample(-1)
		}, "invalid value"},
		{"NaN counter", func(w *Writer) {
			w.Family("udns_x_total", "", Counter)
			w.Sample(math.NaN())
		}, "invalid value"},
		{"bad label", func(w *Writer) {
			w.Family("udns_x", "", Gauge)
			w.Sample(1, L("a:b", ""))
		}, "invalid label name"},
		{"reserved label", func(w *Writer) {
			w.Family("udns_x", "", Gauge)
			w.Sample(1, L("__name", ""))
		}, "invalid label name"},
		{"repeated label", func(w *Writer) {
			w.Family("udns_x", "", Gauge)
			w.Sample(1, L("a", "1"), L("a", "2"))
		}, "repeated"},
		{"sample twice", func(w *Writer) {
			w.Family("udns_x", "", Gauge)
			w.Sample(1, L("a", "1"))
			w.Sample(2, L("a", "1"))
		}, "written twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			w := NewWriter(&buf)
			tt.write(w)
			err := w.Err()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Err() = %v, want it to contain %q", err, tt.want)
			}
			// After the first misuse, nothing else is written and the error stays.
			n := buf.Len()
			w.Family("udns_after", "", Gauge)
			w.Sample(1)
			if buf.Len() != n || !errors.Is(w.Err(), err) {
				t.Errorf("writer kept writing after a misuse: %q", buf.String())
			}
		})
	}
}

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	r.Register(CollectorFunc(func(w *Writer) {
		w.Family("udns_one", "One.", Gauge)
		w.Sample(1)
	}))
	r.Register(CollectorFunc(func(w *Writer) {
		w.Family("udns_two", "Two.", Gauge)
		w.Sample(2)
	}))
	var out bytes.Buffer
	n, err := r.WriteTo(&out)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(out.Len()) || !strings.Contains(out.String(), "udns_one 1\n") ||
		strings.Index(out.String(), "udns_one") > strings.Index(out.String(), "udns_two") {
		t.Errorf("WriteTo = %d, %q", n, out.String())
	}

	r.Register(CollectorFunc(func(w *Writer) { w.Family("udns_one", "Again.", Gauge) }))
	out.Reset()
	if _, err := r.WriteTo(&out); err == nil || out.Len() != 0 {
		t.Errorf("WriteTo with a repeated family = %v, wrote %q", err, out.String())
	}
}

// validateExposition checks the structure of the text format: every sample belongs to
// the family declared just before it by HELP and TYPE, and names are valid.
func validateExposition(t *testing.T, text string) {
	t.Helper()
	sc := bufio.NewScanner(strings.NewReader(text))
	var family, typ string
	families := map[string]bool{}
	expect := ""
	for sc.Scan() {
		line := sc.Text()
		if !utf8.ValidString(line) {
			t.Errorf("line %q is not valid UTF-8", line)
		}
		switch {
		case strings.HasPrefix(line, "# HELP "):
			name, _, _ := strings.Cut(strings.TrimPrefix(line, "# HELP "), " ")
			if families[name] {
				t.Errorf("family %s declared twice", name)
			}
			families[name] = true
			family = name
			expect = "# TYPE " + name + " "
		case strings.HasPrefix(line, "# TYPE "):
			if !strings.HasPrefix(line, expect) {
				t.Errorf("TYPE line %q does not follow its HELP line", line)
			}
			typ = strings.TrimPrefix(line, expect)
			if typ != string(Counter) && typ != string(Gauge) && typ != string(Histogram) {
				t.Errorf("unknown type in %q", line)
			}
			expect = ""
		case strings.HasPrefix(line, "#"):
			t.Errorf("unexpected comment %q", line)
		default:
			name := line
			if i := strings.IndexAny(line, "{ "); i >= 0 {
				name = line[:i]
			}
			belongs := name == family
			if typ == string(Histogram) {
				belongs = name == family+"_bucket" || name == family+"_sum" || name == family+"_count"
			}
			if !belongs || expect != "" {
				t.Errorf("sample %q outside of its family (%s)", line, family)
			}
			if !strings.HasPrefix(name, Prefix) || !validName(name) {
				t.Errorf("invalid sample name in %q", line)
			}
			if strings.Count(line, " ") < 1 {
				t.Errorf("sample without value: %q", line)
			}
		}
	}
	if len(families) == 0 {
		t.Error("no family in the output")
	}
}

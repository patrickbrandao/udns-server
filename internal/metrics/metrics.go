// Package metrics exposes the Prometheus metrics and the health checks of the server
// (specs/014).
//
// The text exposition format of Prometheus is written here, with the standard library
// only: D-0024 does not list a metrics library. A Registry holds Collectors; on each
// scrape it asks every Collector to write its families through a Writer, in the order
// they were registered. Every metric name starts with "udns_".
//
// Handler serves /metrics, /healthz and /readyz on the metrics address, which listens
// only on 127.0.0.1 by default and has no authentication.
package metrics

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// Prefix starts the name of every metric of the server.
const Prefix = "udns_"

// ContentType is the media type of the text exposition format, version 0.0.4.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// Type is the type of a metric family.
type Type string

// Metric types used by the server.
const (
	Counter   Type = "counter"
	Gauge     Type = "gauge"
	Histogram Type = "histogram"
)

// Label is a label name and value of a sample.
type Label struct {
	Name, Value string
}

// L returns a Label.
func L(name, value string) Label {
	return Label{Name: name, Value: value}
}

// Collector writes metric families on each scrape. Collect is called from the HTTP
// handler, possibly by several requests at once, so it must be safe for concurrent use.
type Collector interface {
	Collect(w *Writer)
}

// CollectorFunc adapts a function to the Collector interface.
type CollectorFunc func(w *Writer)

// Collect calls f(w).
func (f CollectorFunc) Collect(w *Writer) { f(w) }

// Writer writes metric families in the text exposition format. Each family starts
// with Family and is followed by its samples. The first misuse, such as an invalid
// name or a family written twice, is kept in Err and stops the output.
type Writer struct {
	buf    *bytes.Buffer
	family string
	typ    Type
	labels map[string]bool // label sets of the current family, to refuse repeats
	seen   map[string]bool // families already written
	err    error
}

// NewWriter returns a Writer that appends to buf.
func NewWriter(buf *bytes.Buffer) *Writer {
	return &Writer{buf: buf, seen: map[string]bool{}}
}

// Err returns the first misuse of the Writer, or nil.
func (w *Writer) Err() error {
	return w.err
}

func (w *Writer) fail(format string, a ...any) {
	if w.err == nil {
		w.err = fmt.Errorf("metrics: "+format, a...)
	}
}

// Family starts a metric family. name must start with Prefix, and a counter's name must
// end in "_total".
func (w *Writer) Family(name, help string, typ Type) {
	if w.err != nil {
		return
	}
	switch {
	case !strings.HasPrefix(name, Prefix) || !validName(name):
		w.fail("invalid metric name %q", name)
		return
	case typ != Counter && typ != Gauge && typ != Histogram:
		w.fail("metric %s: unknown type %q", name, typ)
		return
	case typ == Counter && !strings.HasSuffix(name, "_total"):
		w.fail("counter %s: the name must end in _total", name)
		return
	case w.seen[name]:
		w.fail("metric %s written twice", name)
		return
	}
	w.seen[name] = true
	w.family = name
	w.typ = typ
	w.labels = map[string]bool{}
	w.buf.WriteString("# HELP ")
	w.buf.WriteString(name)
	w.buf.WriteByte(' ')
	w.buf.WriteString(escapeHelp(help))
	w.buf.WriteString("\n# TYPE ")
	w.buf.WriteString(name)
	w.buf.WriteByte(' ')
	w.buf.WriteString(string(typ))
	w.buf.WriteByte('\n')
}

// Sample writes one sample of the current family.
func (w *Writer) Sample(value float64, labels ...Label) {
	if w.typ == Histogram {
		w.fail("histogram %s: a sample has to be written with Distribution", w.family)
	}
	w.sample("", value, labels...)
}

// Distribution writes the samples of the current family, which is a Histogram, for a set of labels. counts has how
// many values there were up to each of the bounds and above the one before, and at the end how many there were above
// all of them.
func (w *Writer) Distribution(bounds []float64, counts []uint64, sum float64, labels ...Label) {
	if w.err != nil {
		return
	}
	if w.typ != Histogram || len(counts) != len(bounds)+1 {
		w.fail("metric %s: a distribution of %d bounds and %d counts", w.family, len(bounds), len(counts))
		return
	}
	total := uint64(0)
	for i, count := range counts {
		total += count
		bound := math.Inf(1)
		if i < len(bounds) {
			bound = bounds[i]
		}
		w.sample("_bucket", float64(total), append(slices.Clone(labels), L("le", formatValue(bound)))...)
	}
	w.sample("_sum", sum, labels...)
	w.sample("_count", float64(total), labels...)
}

func (w *Writer) sample(suffix string, value float64, labels ...Label) {
	if w.err != nil {
		return
	}
	if w.family == "" {
		w.fail("sample written before any family")
		return
	}
	if w.typ == Counter && (value < 0 || math.IsNaN(value)) {
		w.fail("counter %s: invalid value %v", w.family, value)
		return
	}
	var set strings.Builder
	for i, l := range labels {
		if !validLabelName(l.Name) {
			w.fail("metric %s: invalid label name %q", w.family, l.Name)
			return
		}
		for _, prev := range labels[:i] {
			if prev.Name == l.Name {
				w.fail("metric %s: label %s repeated", w.family, l.Name)
				return
			}
		}
		if i > 0 {
			set.WriteByte(',')
		}
		set.WriteString(l.Name)
		set.WriteString(`="`)
		set.WriteString(escapeLabel(l.Value))
		set.WriteByte('"')
	}
	key := set.String()
	if w.labels[suffix+"{"+key] {
		w.fail("metric %s: sample {%s} written twice", w.family, key)
		return
	}
	w.labels[suffix+"{"+key] = true

	w.buf.WriteString(w.family)
	w.buf.WriteString(suffix)
	if key != "" {
		w.buf.WriteByte('{')
		w.buf.WriteString(key)
		w.buf.WriteByte('}')
	}
	w.buf.WriteByte(' ')
	w.buf.WriteString(formatValue(value))
	w.buf.WriteByte('\n')
}

// formatValue writes a sample value as Prometheus expects.
func formatValue(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// validName reports whether s matches [a-zA-Z_:][a-zA-Z0-9_:]*.
func validName(s string) bool {
	for i, c := range s {
		switch {
		case c == '_' || c == ':' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return s != ""
}

// validLabelName reports whether s matches [a-zA-Z_][a-zA-Z0-9_]* and does not start
// with "__", which Prometheus reserves.
func validLabelName(s string) bool {
	return validName(s) && !strings.Contains(s, ":") && !strings.HasPrefix(s, "__")
}

var (
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	labelEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
)

func escapeHelp(s string) string  { return helpEscaper.Replace(validUTF8(s)) }
func escapeLabel(s string) string { return labelEscaper.Replace(validUTF8(s)) }

// validUTF8 returns s with each byte that is not part of valid UTF-8 replaced by
// U+FFFD. The exposition format requires UTF-8, and a single invalid byte in a label
// value, such as one taken from a log error, would make Prometheus refuse the whole
// scrape.
func validUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 2*utf8.UTFMax)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteRune(utf8.RuneError)
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// Registry holds the collectors of the server. Its methods are safe for concurrent use.
type Registry struct {
	mu         sync.Mutex
	collectors []Collector
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{}
}

// Register adds collectors, which write after the ones already registered.
func (r *Registry) Register(cs ...Collector) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.collectors = append(r.collectors, cs...)
}

// Gather writes every family of every collector to buf. On a misuse by a collector it
// returns the error, and buf holds only what was written before it.
func (r *Registry) Gather(buf *bytes.Buffer) error {
	r.mu.Lock()
	cs := append([]Collector(nil), r.collectors...)
	r.mu.Unlock()

	w := NewWriter(buf)
	for _, c := range cs {
		c.Collect(w)
		if w.err != nil {
			return w.err
		}
	}
	return nil
}

// WriteTo writes every family to out, all at once. It writes nothing on a misuse by a
// collector.
func (r *Registry) WriteTo(out io.Writer) (int64, error) {
	var buf bytes.Buffer
	if err := r.Gather(&buf); err != nil {
		return 0, err
	}
	return buf.WriteTo(out)
}

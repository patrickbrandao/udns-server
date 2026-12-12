package log

import (
	"io"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// splitMix is a small generator of test data (SplitMix64), repeatable from its seed.
type splitMix uint64

func (s *splitMix) next() uint64 {
	*s += 0x9e3779b97f4a7c15
	z := uint64(*s)
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

// intN returns a number from 0 to n-1.
func (s *splitMix) intN(n int) int { return int(s.next()>>33) % n }

// TestTextBudgetKeepsTheLine checks that the texts a record keeps (setTexts), cut to
// textBudget, give the line of the whole texts, with random records whose texts end around
// the points where the encoder and the budget cut them, with characters of every width
// and escapes. The seed is logged, so that a failure can be repeated.
func TestTextBudgetKeepsTheLine(t *testing.T) {
	seed := splitMix(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	rng := seed
	pieces := []string{"a", "é", "日", "\U0001F600", "\"", "\x01", "\xff", "\u2028"}
	// text returns at least n bytes: random pieces, then a random chunk of them repeated.
	// Half of the texts are mostly ASCII, which the encoder writes byte for byte, so that
	// they reach the points where it cuts a text.
	text := func(n int) string {
		var b strings.Builder
		ascii := rng.intN(2) == 0
		for b.Len() < min(n, 256) {
			p := pieces[rng.intN(len(pieces))]
			if ascii && rng.intN(64) != 0 {
				p = "a"
			}
			b.WriteString(p)
		}
		chunk := b.String()
		for b.Len() < n {
			b.WriteString(chunk[:min(len(chunk), n-b.Len()+utf8.UTFMax)])
		}
		return b.String()
	}
	length := func() int {
		switch rng.intN(4) {
		case 0:
			return rng.intN(40)
		case 1:
			return MaxRecordSize/maxEscape + rng.intN(64) - 32
		case 2:
			return textBudget + rng.intN(64) - 32
		}
		return rng.intN(2 * textBudget)
	}
	// Fewer records under the race detector, which makes each one far slower.
	records := 120
	if raceEnabled {
		records = 30
	}
	var enc encoder
	for i := range records {
		fields := make([]Field, rng.intN(5))
		for j := range fields {
			switch rng.intN(4) {
			case 0:
				fields[j] = Int(text(rng.intN(6)+1), j)
			case 1:
				addr := netip.MustParseAddr("fe80::1").WithZone(text(rng.intN(20) + 1))
				fields[j] = IP(text(rng.intN(6)+1), addr)
			case 2:
				fields[j] = String(text(length()), text(rng.intN(10)))
			default:
				fields[j] = String(text(rng.intN(6)+1), text(length()))
			}
		}
		msg := text(length())
		at := time.Unix(int64(i), 0)
		want := string(enc.encode(nil, newEvent(TypeDebug, LevelDebug, at, msg, fields...), "ns1", MaxRecordSize))
		kept := newEvent(TypeDebug, LevelDebug, at, "", append([]Field(nil), fields...)...)
		n := textSize(msg, kept.fields)
		kept.setTexts(msg, n)
		if got := string(enc.encode(nil, kept, "ns1", MaxRecordSize)); got != want {
			t.Fatalf("record %d: the texts kept give another line:\n%.300q\nwant\n%.300q", i, got, want)
		}
		total := len(kept.msg)
		for _, f := range kept.fields {
			total += len(f.Key) + len(f.str)
		}
		if total != n || n > textBudget {
			t.Fatalf("record %d: %d bytes of text kept, textSize %d, budget %d", i, total, n, textBudget)
		}
	}
}

// TestZoneIsEscaped checks that the zone of an IP field, which netip takes as any text,
// is escaped like a string, so that the line stays one valid JSON object.
func TestZoneIsEscaped(t *testing.T) {
	addr := netip.MustParseAddr("fe80::1").WithZone("eth0\",\"admin\":true\n")
	r := newRecord(TypeQuery, LevelInfo, time.Unix(0, 0), "q", IP("client", addr), IP("v4", netip.MustParseAddr("192.0.2.1")))
	checkUnique(t, r.buf)
	m := decode(t, string(r.buf))
	if m["client"] != "fe80::1%eth0\",\"admin\":true\n" || m["admin"] != nil || m["v4"] != "192.0.2.1" {
		t.Errorf("record %s", r.buf)
	}
}

// TestDroppedRecordCopiesNothing checks that a record dropped by a full queue, in memory
// or in records, is dropped before its texts are copied: Log does not allocate for it.
func TestDroppedRecordCopiesNothing(t *testing.T) {
	if raceEnabled {
		t.Skip("allocations are counted without the race detector")
	}
	for name, opts := range map[string]Options{
		"memory":   {Query: []Destination{DestStdout}, Stdout: io.Discard, holdGeneral: make(chan struct{}), generalMemory: 4096},
		"capacity": {Query: []Destination{DestStdout}, Stdout: io.Discard, holdGeneral: make(chan struct{}), GeneralCapacity: 4},
	} {
		t.Run(name, func(t *testing.T) {
			l, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			defer giveUp(t, l)
			for l.general.dropped.Load() == 0 {
				l.Log(TypeQuery, LevelInfo, "query", queryFields(0)...)
			}
			fields := queryFields(1)
			if n := testing.AllocsPerRun(100, func() { l.Log(TypeQuery, LevelInfo, "query", fields...) }); n != 0 {
				t.Errorf("a dropped record allocates %.0f times", n)
			}
		})
	}
}

// TestRunTimeKeys checks keys built at run time (D-0053, "Textos dos registros de log"):
// a record charges and copies them like its other texts, and the cache of the redaction
// keeps copies of at most maxCachedKeys of them, never the block of a record, so that keys
// that are part of large blocks hold nothing once their records are written.
func TestRunTimeKeys(t *testing.T) {
	fields := []Field{Int("k"+strings.Repeat("x", 40), 1), Int(strings.Repeat("y", 9), 2)}
	want := eventMemory + allocSize(2*fieldSize, true) + stringSize(len("m")+41+9)
	if got := eventSize("m", fitFields(nil, fields)); got != want {
		t.Errorf("record with keys of 41 and 9 bytes charged %d, want %d", got, want)
	}
	// encode encodes records with keys of 33 bytes built for them, from the n-th, and
	// with data when it is not empty: the record copies its key into the block of its
	// texts, of more than 1 KiB with the data, so a cache that kept the key of a record
	// would keep that block.
	encode := func(enc *encoder, from, count int, data string) {
		for i := from; i < from+count; i++ {
			e := newEvent(TypeQuery, LevelInfo, time.Unix(0, 0), "m", Int(numbered(33, i), 1), String("data", data))
			e.setTexts(e.msg, textSize(e.msg, e.fields))
			enc.line = enc.encode(enc.line[:0], e, "ns1", MaxRecordSize)
			if len(enc.secret) > maxCachedKeys {
				t.Fatalf("the cache holds %d keys, more than %d", len(enc.secret), maxCachedKeys)
			}
		}
	}
	var many encoder
	encode(&many, 0, maxCachedKeys+64, "")
	// A cache almost full, with the key "data" and maxCachedKeys-2 keys built at run time.
	data := strings.Repeat("d", 1<<10)
	var enc encoder
	base := heapInUse()
	encode(&enc, 0, maxCachedKeys-2, data)
	grown := float64(heapInUse()) - float64(base)
	t.Logf("%d keys in the cache; heap grew %.0f bytes", len(enc.secret), grown)
	// Copies of the keys and the map: far less than a block of a record per cached key,
	// which would be more than 4 MiB.
	if len(enc.secret) != maxCachedKeys-1 || grown > 2<<20 {
		t.Errorf("the cache holds %.0f bytes for %d keys", grown, len(enc.secret))
	}
	runtime.KeepAlive(&enc)
	runtime.KeepAlive(data)
}

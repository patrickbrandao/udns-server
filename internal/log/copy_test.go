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

// TestTextBudgetKeepsTheLine checks that the texts a record keeps (fitTexts and setTexts),
// cut to textBudget, give the line of the whole texts, with random records whose texts end
// around the points where the encoder and the budget cut them, with characters of every
// width and escapes, and with keys that name secrets, whose values are not written. Each
// record is kept twice: with no verdict of the redaction, as the first record with its keys,
// and with the verdicts of a dispatcher that has seen them. The seed is logged, so that a
// failure can be repeated.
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
	// key returns a short random key, or a key that names a secret: a word of the lists, or
	// more than maxSecretKey letters.
	secretKeys := []string{"password", "token", "api_key", "Authorization", strings.Repeat("k", maxSecretKey+1)}
	key := func() string {
		if rng.intN(3) == 0 {
			return secretKeys[rng.intN(len(secretKeys))]
		}
		return text(rng.intN(6) + 1)
	}
	// Fewer records under the race detector, which makes each one far slower.
	records := 120
	if raceEnabled {
		records = 30
	}
	var enc encoder
	for i := range records {
		fields := make([]Field, rng.intN(6))
		for j := range fields {
			switch rng.intN(4) {
			case 0:
				fields[j] = Int(key(), j)
			case 1:
				addr := netip.MustParseAddr("fe80::1").WithZone(text(rng.intN(20) + 1))
				fields[j] = IP(key(), addr)
			case 2:
				fields[j] = String(text(length()), text(rng.intN(10)))
			default:
				fields[j] = String(key(), text(length()))
			}
		}
		msg := text(length())
		at := time.Unix(int64(i), 0)
		want := string(enc.encode(nil, newEvent(TypeDebug, LevelDebug, at, msg, fields...), "ns1", MaxRecordSize))
		known := newKeyVerdicts()
		whole := len(msg)
		for _, f := range fields {
			known.store(f.Key, isSecretKey(f.Key))
			whole += len(f.Key) + len(f.str)
		}
		for _, verdicts := range []*keyVerdicts{nil, known} {
			kept := newEvent(TypeDebug, LevelDebug, at, "", append([]Field(nil), fields...)...)
			keptMsg, n := fitTexts(msg, kept.fields, verdicts)
			kept.setTexts(keptMsg, n)
			if got := string(enc.encode(nil, kept, "ns1", MaxRecordSize)); got != want {
				t.Fatalf("record %d, verdicts %v: the texts kept give another line:\n%.300q\nwant\n%.300q", i, verdicts != nil, got, want)
			}
			// Only the texts of fields without a verdict may pass the budget, each by at
			// most the budget; when the texts do not fit in it, the text of a field whose
			// key names a secret is not kept.
			total, unknown := len(kept.msg), 0
			for _, f := range kept.fields {
				total += len(f.Key) + len(f.str)
				switch verdicts.of(f.Key) {
				case verdictUnknown:
					unknown += len(f.str)
				case verdictSecret:
					if f.str != "" && whole > textBudget {
						t.Fatalf("record %d: the value of %.40q is kept", i, f.Key)
					}
				}
			}
			if total != n || n-unknown > textBudget {
				t.Fatalf("record %d: %d bytes of text kept (%d without a verdict), fitTexts %d, budget %d", i, total, unknown, n, textBudget)
			}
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
			// Also a record of more than 64 KiB of text, cut with the verdicts.
			large := []Field{String("password", strings.Repeat("s", 1<<20)), String("data", strings.Repeat("d", 100<<10))}
			if n := testing.AllocsPerRun(100, func() { l.Log(TypeQuery, LevelInfo, "query", large...) }); n != 0 {
				t.Errorf("a dropped record of more than 64 KiB allocates %.0f times", n)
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
			e.setTexts(fitTexts(e.msg, e.fields, nil))
			enc.line = enc.encode(enc.line[:0], e, "ns1", MaxRecordSize)
			if len(enc.secret) > maxCachedKeys {
				t.Fatalf("the cache holds %d keys, more than %d", len(enc.secret), maxCachedKeys)
			}
		}
	}
	// The cache holds at most 4096 keys (encode.go), and is emptied when it has them all.
	// The records have 4096 + 64 keys built for them, and the key "data": the cache is full
	// with data and the first 4095, and is emptied for the next one, so it ends with the
	// last 65 and data.
	var many encoder
	encode(&many, 0, 4096+64, "")
	if len(many.secret) != 66 {
		t.Errorf("after 4161 keys, the cache holds %d, want 66", len(many.secret))
	}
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

// TestTextBudgetIsTheLine checks that a record keeps no more text than its line can show:
// 64 KiB, plus the margin of textBudget for what the encoder reads past the limit before it
// cuts a string (the quotes and the largest escape, twice) and for a character cut at the
// end (4 bytes), that is 65,556 bytes, whatever the length of the text.
func TestTextBudgetIsTheLine(t *testing.T) {
	const budget = 64<<10 + 2*(2+6) + 4
	huge := strings.Repeat("m", 1<<20)
	for name, rec := range map[string]struct {
		msg    string
		fields []Field
	}{
		"message":         {huge, nil},
		"value":           {"", []Field{String("data", huge)}},
		"message, values": {huge[:40000], []Field{String("a", huge[:30000]), String("b", huge)}},
	} {
		verdicts := newKeyVerdicts()
		for _, key := range []string{"data", "a", "b"} {
			verdicts.store(key, false)
		}
		msg, n := fitTexts(rec.msg, append([]Field(nil), rec.fields...), verdicts)
		if n != budget || len(msg) > budget {
			t.Errorf("%s: %d bytes of text kept, want %d", name, n, budget)
		}
	}
}

// TestSecretValueTakesNoBudget checks fitTexts with the verdicts of the redaction: the value
// of a key that names a secret is not kept and takes nothing from the fields after it, the
// value of a key without a verdict is kept and takes nothing either, and a key of more than
// 128 letters names a secret without a verdict stored. Only the fields that the line shows
// are kept, so a value of 1 MiB under a key that names a secret holds nothing.
func TestSecretValueTakesNoBudget(t *testing.T) {
	verdicts := newKeyVerdicts()
	for _, key := range []string{"password", "user", "name", "data"} {
		verdicts.store(key, isSecretKey(key))
	}
	long := strings.Repeat("k", 129)
	if verdicts.of(long) != verdictSecret || verdicts.of(strings.Repeat("k", 128)) != verdictUnknown ||
		verdicts.of(strings.Repeat("_", 200)+"k") != verdictUnknown || verdicts.of("token") != verdictUnknown ||
		verdicts.of("password") != verdictSecret || verdicts.of("user") != verdictPublic {
		t.Fatal("wrong verdicts")
	}
	secret := strings.Repeat("s", 1<<20)
	data := strings.Repeat("d", 70000)
	for _, key := range []string{"password", long} {
		fields := []Field{String(key, secret), String("user", "alice"), Int("port", 53), String("name", "example.com.")}
		msg, n := fitTexts("login failed", fields, verdicts)
		if fields[0].str != "" || fields[1].str != "alice" || fields[3].str != "example.com." ||
			n != len(msg)+len(key)+len("useralice")+len("port")+len("nameexample.com.") {
			t.Errorf("%.20s: fields kept %q, %q, %q (%d bytes)", key, fields[0].str, fields[1].str, fields[3].str, n)
		}
	}
	// A value without a verdict is kept up to what is left, and takes nothing: the next
	// value keeps as much as if it were not there.
	fields := []Field{String("token", data), String("data", data)}
	if _, n := fitTexts("m", fields, verdicts); len(fields[0].str) != textBudget-len("mtoken") ||
		len(fields[1].str) != textBudget-len("mtokendata") || n != len("mtokendata")+len(fields[0].str)+len(fields[1].str) {
		t.Errorf("values kept: %d and %d bytes, %d in all", len(fields[0].str), len(fields[1].str), n)
	}
	// A value whose key names no secret takes what it keeps: here, all that is left, so the
	// next field keeps nothing.
	fields = []Field{String("data", data), String("name", data)}
	if _, n := fitTexts("m", fields, verdicts); n != textBudget || len(fields[0].str) != textBudget-len("mdata") ||
		fields[1].Key != "" || fields[1].str != "" {
		t.Errorf("values kept: %d and %d bytes, %d in all", len(fields[0].str), len(fields[1].str), n)
	}
}

// TestDispatcherStoresVerdicts checks that the verdicts the dispatcher finds reach Log: once a
// record with a key is written, Log knows whether the key names a secret.
func TestDispatcherStoresVerdicts(t *testing.T) {
	out := newCollector()
	l, err := New(Options{Query: []Destination{DestStdout}, Stdout: out})
	if err != nil {
		t.Fatal(err)
	}
	defer shutdown(t, l, waitTimeout)
	if l.verdicts.of("password") != verdictUnknown {
		t.Fatal("a verdict before any record")
	}
	l.Log(TypeQuery, LevelInfo, "m", String("password", "x"), String("user", "alice"), Int(strings.Repeat("k", 65), 1))
	out.wait(t, 1)
	if l.verdicts.of("password") != verdictSecret || l.verdicts.of("user") != verdictPublic ||
		l.verdicts.of(strings.Repeat("k", 65)) != verdictUnknown {
		t.Errorf("verdicts after a record: %d, %d, %d", l.verdicts.of("password"), l.verdicts.of("user"),
			l.verdicts.of(strings.Repeat("k", 65)))
	}
}

// TestKeyVerdictSlots checks the slots of keyVerdicts: a key keeps its verdict while one of
// its two slots holds it, a new verdict of a key replaces the old one, and keys that share
// slots replace each other without ever giving one key the verdict of another.
func TestKeyVerdictSlots(t *testing.T) {
	v := newKeyVerdicts()
	v.store("a", true)
	v.store("a", false)
	if v.of("a") != verdictPublic {
		t.Errorf("a: %d after a new verdict", v.of("a"))
	}
	// Many more keys than slots: each verdict found is the one stored for that key.
	for i := range 3 * verdictSlots {
		v.store(numbered(12, i), i%2 == 0)
	}
	known := 0
	for i := range 3 * verdictSlots {
		switch got := v.of(numbered(12, i)); {
		case got == verdictUnknown:
		case got == verdictSecret != (i%2 == 0):
			t.Fatalf("key %d: verdict %d", i, got)
		default:
			known++
		}
	}
	if known == 0 || known > verdictSlots {
		t.Errorf("%d verdicts kept in %d slots", known, verdictSlots)
	}
	// A key whose first slot is taken by another uses its second one, if free; a key whose
	// two slots are taken replaces the verdict of its first slot. The seed is random: the
	// key is one whose two slots differ.
	v = newKeyVerdicts()
	key := "x"
	for i := 0; ; i++ {
		if a, b := v.slotsOf(key); a != b {
			break
		}
		key = numbered(8, i)
	}
	a, b := v.slotsOf(key)
	a.Store(&keyVerdict{key: "other", secret: true})
	v.store(key, false)
	if v.of(key) != verdictPublic || a.Load().key != "other" || b.Load().key != key {
		t.Errorf("%s with its first slot taken: %d", key, v.of(key))
	}
	b.Store(&keyVerdict{key: "another", secret: true})
	v.store(key, true)
	if v.of(key) != verdictSecret || a.Load().key != key || b.Load().key != "another" {
		t.Errorf("%s with both slots taken: %d", key, v.of(key))
	}
	var none *keyVerdicts
	none.store("x", true)
	if none.of("x") != verdictUnknown {
		t.Error("a nil keyVerdicts knows a verdict")
	}
}

// TestLogLeavesOutSecretValues checks that Log cuts the texts with the verdicts of its
// logger: a value of 1 MiB under a key that names a secret is charged and kept up to 64 KiB
// while the key has no verdict, and not at all once it has one.
func TestLogLeavesOutSecretValues(t *testing.T) {
	l, err := New(Options{Query: []Destination{DestStdout}, Stdout: io.Discard, holdGeneral: make(chan struct{})})
	if err != nil {
		t.Fatal(err)
	}
	defer giveUp(t, l)
	fields := []Field{String("password", strings.Repeat("s", 1<<20)), String("user", "alice")}
	charged := func() int64 {
		before := l.general.bytes.Load()
		l.Log(TypeQuery, LevelInfo, "login failed", fields...)
		return l.general.bytes.Load() - before
	}
	slice := fitFields(nil, fields)
	if got, want := charged(), eventCharge(slice, textBudget+len("user")+len("alice")); got != want {
		t.Errorf("without verdicts: %d bytes charged, want %d", got, want)
	}
	l.verdicts.store("password", true)
	l.verdicts.store("user", false)
	if got, want := charged(), eventCharge(slice, len("login failedpassworduseralice")); got != want {
		t.Errorf("with verdicts: %d bytes charged, want %d", got, want)
	}
}

// TestEmptyTextsHoldNothing checks that a record whose texts are all empty, but cut from a
// large block of the caller, holds nothing of the block: an empty string still points into
// the memory it was cut from.
func TestEmptyTextsHoldNothing(t *testing.T) {
	l, err := New(Options{Query: []Destination{DestStdout}, Stdout: io.Discard, holdGeneral: make(chan struct{})})
	if err != nil {
		t.Fatal(err)
	}
	defer giveUp(t, l)
	base := heapInUse()
	func() {
		block := strings.Repeat("b", 32<<20)
		for i := range 16 {
			empty := block[i:i]
			l.Log(TypeQuery, LevelInfo, empty, String(empty, empty), Int(empty, i))
		}
	}()
	if grown := float64(heapInUse()) - float64(base); grown > 8<<20 || len(l.general.ch) != 16 {
		t.Errorf("16 records of empty texts hold %.0f bytes, %d queued", grown, len(l.general.ch))
	}
}

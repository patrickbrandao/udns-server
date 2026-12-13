package log

import (
	"fmt"
	"hash/maphash"
	"io"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestTextsKeptWholeUpToTheBudget checks the edge of the texts kept whole: a record of up to
// 65,556 bytes of text (64 KiB, plus 20: textBudget) keeps them all, even the value of a key
// that names a secret, and one of 65,557 bytes keeps only what its line shows, without that
// value.
func TestTextsKeptWholeUpToTheBudget(t *testing.T) {
	const budget = 65556
	for _, extra := range []int{0, 1} {
		value := strings.Repeat("s", budget+extra-len("mpassworduseralice"))
		fields := []Field{String("password", value), String("user", "alice")}
		msg, n := fitTexts("m", fields, nil)
		whole := extra == 0
		switch {
		case whole && (n != budget || fields[0].str != value):
			t.Errorf("%d bytes of text: %d kept, value of %d bytes, want all", budget, n, len(fields[0].str))
		case !whole && (n != len("mpassworduseralice") || fields[0].str != "" || fields[1].str != "alice" || msg != "m"):
			t.Errorf("%d bytes of text: %d kept, value of %d bytes, want none of the value", budget+1, n, len(fields[0].str))
		}
	}
}

// TestVerdictTableSize checks the size of the table of verdicts: 4096 slots, 32 KiB of
// pointers (encode.go).
func TestVerdictTableSize(t *testing.T) {
	slots := reflect.TypeFor[keyVerdicts]().Field(1)
	if slots.Name != "slots" || slots.Type.Len() != 4096 || slots.Type.Size() != 32<<10 {
		t.Errorf("table of verdicts: %s of %d slots, %d bytes", slots.Name, slots.Type.Len(), slots.Type.Size())
	}
}

// TestVerdictTableHoldsCopies checks that the table of verdicts and the cache of the
// dispatcher keep copies of the keys, never the keys of the records, which are part of the
// block of texts of each record: after 1000 records of 8 KiB of text, each with a new key,
// the logger, idle, holds far less than one block per key (about 8 MiB).
func TestVerdictTableHoldsCopies(t *testing.T) {
	l, err := New(Options{Query: []Destination{DestStdout}, Stdout: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer shutdown(t, l, waitTimeout)
	o := l.outputs[0]
	value := strings.Repeat("v", 8<<10)
	base := heapInUse()
	// The records are logged at once: those the entry queue drops never reach the cache, and
	// those the output queue drops were encoded, so their keys did.
	const records = 1000
	for i := range records {
		l.Log(TypeQuery, LevelInfo, "m", String(fmt.Sprintf("k%d", i), value))
	}
	waitState(t, func() bool {
		return o.received.Load()+l.general.dropped.Load() == records && o.gen.bytes.Load() == 0 && len(o.gen.ch) == 0
	})
	grown := float64(heapInUse()) - float64(base)
	stored := 0
	for i := range records {
		if l.verdicts.of(fmt.Sprintf("k%d", i)) == verdictPublic {
			stored++
		}
	}
	t.Logf("idle logger after %d records with new keys: heap grew %.0f bytes, %d verdicts stored", records, grown, stored)
	if grown > 4<<20 || stored == 0 {
		t.Errorf("idle logger holds %.0f bytes after %d records with new keys (%d verdicts stored)", grown, records, stored)
	}
}

// TestIsSecretKeyAllocatesNothing checks that deciding a key allocates nothing, so that Log
// may decide the keys of a large record without allocating (TestLargeRecordAllocations).
// Under the race detector, which adds allocations, the counts are only logged.
func TestIsSecretKeyAllocatesNothing(t *testing.T) {
	for _, key := range []string{
		"password", "duration_ms", "keyIDs", "APIKey", "tokensid", "recoverycodesleft", "is_secret_key_set",
		"Session-Ttl", "privateKey", "clé_privée", strings.Repeat("ab_", 42), strings.Repeat("k", 129),
		strings.Repeat("_", 4000) + "token",
	} {
		n := testing.AllocsPerRun(20, func() { isSecretKey(key) })
		if n != 0 && !raceEnabled {
			t.Errorf("isSecretKey(%.20q) allocates %.0f times", key, n)
		} else if n != 0 {
			t.Logf("isSecretKey(%.20q) allocates %.0f times under the race detector", key, n)
		}
	}
}

// TestBothSplitsAreRead checks that each reading of a key gives both splits of a glued word:
// tokensid is tokens and id, with the longest first words, and token and sid, with the
// shortest.
func TestBothSplitsAreRead(t *testing.T) {
	words := func(s *keyScan, l *wordList) []string {
		var out []string
		for _, w := range l.words[:l.n] {
			out = append(out, string(s.word(w)))
		}
		return strings.Fields(strings.Join(out, " "))
	}
	for _, r := range []keyReading{splitAcronyms, joinAcronyms, ignoreCase} {
		var s keyScan
		if !s.scan("user_tokensid") {
			t.Fatal("scan failed")
		}
		differ := s.readWords(r)
		if long, short := words(&s, &s.long), words(&s, &s.short); !differ ||
			strings.Join(long, " ") != "user tokens id" || strings.Join(short, " ") != "user token sid" {
			t.Errorf("reading %d: long %q, short %q, differ %v", r, long, short, differ)
		}
		if s.readWords(r) != true || !s.scan("user_passhash") || s.readWords(r) {
			t.Errorf("reading %d: passhash has two splits", r)
		}
	}
}

// TestVisibleNamesWithDigits checks that a visible name stays visible with digits at the end
// of its words (key_path1), as it is written in redact.go, and that a word around it still
// makes another name.
func TestVisibleNamesWithDigits(t *testing.T) {
	for _, key := range []string{"key_path1", "keyPath2", "KEY_PATH3", "key1_path", "public_key2", "token_role1"} {
		if isSecretKey(key) {
			t.Errorf("isSecretKey(%q) = true, want false", key)
		}
	}
	for _, key := range []string{"master_key_path1", "key_path1_value", "key2"} {
		if !isSecretKey(key) {
			t.Errorf("isSecretKey(%q) = false, want true", key)
		}
	}
}

// TestReadingAfterASeparator checks the readings of isSecretKey around a separator, which
// ends the word and the case before it: TOKENX_a is tokenx and a, though TOKENXa is token and
// xa; AB_Xpin is ab and xpin, though ABXpin is abx and pin. It also checks a part of the lists
// past the start of a word (xpasswordpolicy), and two glued words in one key, the second
// shorter than the first (privatekey_passwdset is privatekey, passwd and set: a fact).
func TestReadingAfterASeparator(t *testing.T) {
	for key, want := range map[string]bool{
		"TOKENX_a": false, "TOKENXa": true, "TOKENXs_a": false, "TOKENXsa": true, "AB_Xpin": false, "ABXpin": true,
		"xpasswordpolicy": true, "zzcredentialx": true, "privatekey_passwdset": false, "privatekey_passwdsetx": true,
	} {
		if got := isSecretKey(key); got != want {
			t.Errorf("isSecretKey(%q) = %v, want %v", key, got, want)
		}
	}
}

// TestDroppedRecordReadsNoKey checks that a record that the queue cannot take, even with the
// least text it may keep, is dropped before its keys are read: with 64 keys of 61 words,
// whose reading takes far more than the rest of Log, it costs about as much as a dropped
// query. The fastest of many calls is compared, so that a loaded machine only slows some.
func TestDroppedRecordReadsNoKey(t *testing.T) {
	l, err := New(Options{Query: []Destination{DestStdout}, Stdout: io.Discard, holdGeneral: make(chan struct{}), generalMemory: 4096})
	if err != nil {
		t.Fatal(err)
	}
	defer giveUp(t, l)
	for l.general.dropped.Load() == 0 {
		l.Log(TypeQuery, LevelInfo, "query", queryFields(0)...)
	}
	// Keys of 60 words and a secret word, each read in full: their values take nothing, so
	// every key is read.
	value := strings.Repeat("v", 1<<20)
	long := make([]Field, 64)
	for i := range long {
		long[i] = String(fmt.Sprintf("%stoken%02d", strings.Repeat("a_", 60), i), value)
	}
	query := queryFields(1)
	fastest := func(fields []Field) time.Duration {
		best := time.Hour
		for range 200 {
			start := time.Now()
			l.Log(TypeQuery, LevelInfo, "m", fields...)
			best = min(best, time.Since(start))
		}
		return best
	}
	fastest(long)
	big, small := fastest(long), fastest(query)
	// Reading the keys takes about 200 µs (10 ms under the race detector); the rest of Log,
	// well under 1 µs (5 µs).
	t.Logf("dropped record: %v with 64 keys of 61 words, %v for a query", big, small)
	if big > 25*time.Microsecond+20*small {
		t.Errorf("a dropped record with 64 keys of 61 words takes %v (a query %v)", big, small)
	}
	if s := l.Stats(); s.General.Len == 0 {
		t.Errorf("no record queued: %+v", s.General)
	}
}

// TestLeastText checks the least text that a record keeps, found before its keys are read:
// all its text when it fits in textBudget; otherwise the message and the keys, within
// textBudget.
func TestLeastText(t *testing.T) {
	big := strings.Repeat("v", 70000)
	for _, c := range []struct {
		msg    string
		fields []Field
		want   int
	}{
		{"m", []Field{String("user", "alice")}, len("museralice")},
		{"m", []Field{String("password", big), String("user", "alice")}, len("mpassworduser")},
		{big, []Field{String("user", "alice")}, textBudget},
		{"m", []Field{String(big, "x"), Int("n", 1)}, textBudget},
	} {
		if got := leastText(c.msg, c.fields); got != c.want {
			t.Errorf("leastText(%.10q, %d fields) = %d, want %d", c.msg, len(c.fields), got, c.want)
		}
		if _, kept := fitTexts(c.msg, append([]Field(nil), c.fields...), nil); kept < c.want {
			t.Errorf("fitTexts keeps %d bytes, less than leastText %d", kept, c.want)
		}
	}
}

// TestNoRecordChargedPastTheLimit checks that a record is never charged more than the memory
// limit of its queue, nor holds more than it is charged: a record larger than the whole limit
// is dropped, also by an empty queue; and the largest record, 64 fields of 1 MiB under keys of
// 70 bytes, as the first record with those keys, is charged what it holds, far less than the
// limit of the security queue.
func TestNoRecordChargedPastTheLimit(t *testing.T) {
	l, err := New(Options{Service: []Destination{DestStdout}, Stdout: io.Discard, holdSecurity: make(chan struct{}), securityMemory: 16 << 10})
	if err != nil {
		t.Fatal(err)
	}
	defer giveUp(t, l)
	// A record of 20 KiB of text, and one whose short key and message fit, but which keeps
	// 64 KiB of its value.
	l.Security(LevelWarn, "login failed", String("user", strings.Repeat("u", 20<<10)))
	l.Security(LevelWarn, "login failed", String("data", strings.Repeat("d", 70000)))
	if s := l.Stats(); s.Security.Dropped != 2 || s.Security.Len != 0 || l.security.bytes.Load() != 0 {
		t.Errorf("records larger than the limit: %+v, %d bytes charged", s.Security, l.security.bytes.Load())
	}

	l, err = New(Options{Service: []Destination{DestStdout}, Stdout: io.Discard, holdSecurity: make(chan struct{})})
	if err != nil {
		t.Fatal(err)
	}
	defer giveUp(t, l)
	value := strings.Repeat("v", 1<<20)
	for _, name := range []string{"u", "password_"} {
		fields := make([]Field, 64)
		for i := range fields {
			fields[i] = String(fmt.Sprintf("%s%s%02d", name, strings.Repeat("u", 68-len(name)), i), value)
		}
		e := newEvent(TypeSecurity, LevelWarn, time.Time{}, "m", append([]Field(nil), fields...)...)
		e.fields = fitFields(nil, e.fields)
		_, text := fitTexts("m", e.fields, nil)
		before := l.security.bytes.Load()
		l.Security(LevelWarn, "m", fields...)
		charged := l.security.bytes.Load() - before
		t.Logf("64 fields of 1 MiB under keys %s...: %d bytes of text kept, %d bytes charged", name, text, charged)
		if want := eventCharge(e.fields, text); charged != want || text > textBudget || charged > 80<<10 {
			t.Errorf("64 fields of 1 MiB under keys %s...: %d bytes charged, want %d (%d bytes of text)", name, charged, want, text)
		}
	}
}

// TestDigitsAfterAGluedWord checks that the digits at the end of a glued word are left out of
// its split (splitGlued), as they are of any word: passhash1 is pass and hash, and
// ratelimitkey1 is rate, limit and key, a visible name.
func TestDigitsAfterAGluedWord(t *testing.T) {
	for key, want := range map[string]bool{
		"passhash1": true, "adminpass2": true, "tokensid3": true, "userpw1": true, "otpcode2": true,
		"recoverycode1": true, "sessionids2": true, "pwhash9": true, "pinhash1": true, "authdata7": true,
		"ADMINPASS2": true, "x_adminpass2": true, "ratelimitkey1": false, "passwordset1": false,
	} {
		if got := isSecretKey(key); got != want {
			t.Errorf("isSecretKey(%q) = %v, want %v", key, got, want)
		}
	}
}

// TestLogAsksTheVerdicts checks that Log decides a key of a record of more than textBudget
// bytes of text with isSecretKey only when no verdict is stored for it: once the verdicts of
// its keys are stored, as a dispatcher stores them, Log decides none; a key longer than
// maxCachedKey, never stored, is decided at each record.
func TestLogAsksTheVerdicts(t *testing.T) {
	l, err := New(Options{Query: []Destination{DestStdout}, Stdout: io.Discard, holdGeneral: make(chan struct{})})
	if err != nil {
		t.Fatal(err)
	}
	defer giveUp(t, l)
	var decided []string
	l.verdicts.decided = func(key string) { decided = append(decided, key) }
	value := strings.Repeat("v", 1<<20)
	longest, longer := strings.Repeat("k", maxCachedKey), "_"+strings.Repeat("k", maxCachedKey)
	fields := []Field{String("password", value), String("user", "alice"), String(longest, "x"), String(longer, "y"), String("data", value)}
	logged := func() []string {
		decided = nil
		l.Log(TypeQuery, LevelInfo, "m", fields...)
		return decided
	}
	all := []string{"password", "user", longest, longer, "data"}
	if got := logged(); !reflect.DeepEqual(got, all) {
		t.Errorf("without verdicts, Log decides %.20q, want %.20q", got, all)
	}
	for _, f := range fields {
		l.verdicts.store(f.Key, isSecretKey(f.Key))
	}
	if got := logged(); !reflect.DeepEqual(got, []string{longer}) {
		t.Errorf("with the verdicts stored, Log decides %.20q, want only the key of %d bytes", got, len(longer))
	}
	if s := l.Stats(); s.General.Dropped != 0 || s.General.Len != 2 {
		t.Errorf("records: %+v", s.General)
	}
}

// TestUpperCaseOfAnyScript checks that the single reading of a key without upper case letters
// (keyScan.secret) is not taken for a key with upper case letters of any script, of two, three
// or four bytes: ÉÉpw is é and épw in the first reading, and éé and pw, a secret, in the
// second. In lower case, éépw is one word, and no secret.
func TestUpperCaseOfAnyScript(t *testing.T) {
	for _, key := range []string{
		"ÉÉpw", "ΣΣsid", "xÉÉpin", "éÉÉpw", "ÉÉsid", "ÉÉotp", "ЖЖpin", "ẞẞpw", "\U00010400\U00010400otp",
	} {
		if !isSecretKey(key) {
			t.Errorf("isSecretKey(%q) = false, want true", key)
		}
		if lower := strings.ToLower(key); isSecretKey(lower) {
			t.Errorf("isSecretKey(%q) = true, want false", lower)
		}
	}
}

// TestVerdictOfTheWholeKey checks that the cache and the table of verdicts compare whole keys:
// of two keys of 65 to 128 bytes that differ only in the last byte, only in the third, or only
// in one of the middle, one names a secret and the other does not, and each gets its own
// verdict, the one of isSecretKey, even when the table looks for the second where it stored
// the first.
func TestVerdictOfTheWholeKey(t *testing.T) {
	check := func(first, second string) {
		if isSecretKey(first) == isSecretKey(second) {
			t.Fatalf("%q and %q have the same verdict", first, second)
		}
		v := newKeyVerdicts()
		// The slots of a key depend on the seed: take one that puts the first key, stored in
		// an empty table, in a slot of the second.
		for {
			stored, _ := v.slotsOf(first)
			if a, b := v.slotsOf(second); stored == a || stored == b {
				break
			}
			v.seed = maphash.MakeSeed()
		}
		enc := encoder{verdicts: v}
		enc.isSecret(first)
		if v.of(first) == verdictUnknown || v.of(second) != verdictUnknown {
			t.Errorf("only %q stored: verdict %d, and %d for %q", first, v.of(first), v.of(second), second)
		}
		for _, key := range []string{second, first} {
			want := isSecretKey(key)
			if got := v.secret(key); got != want {
				t.Errorf("table: secret(%q) = %v, want %v", key, got, want)
			}
			if got := enc.isSecret(key); got != want {
				t.Errorf("cache: isSecret(%q) = %v, want %v", key, got, want)
			}
			if got := v.secret(key); got != want {
				t.Errorf("table, both keys stored: secret(%q) = %v, want %v", key, got, want)
			}
		}
	}
	for n := 65; n <= maxCachedKey; n++ {
		pad := strings.Repeat("u", n-len("_pin"))
		for _, pair := range [][2]string{{pad + "_pin", pad + "_pie"}, {"pin_" + pad, "pie_" + pad}} {
			check(pair[0], pair[1])
			check(pair[1], pair[0])
		}
	}
	// With the first and the last 32 bytes equal, and more.
	for side := 32; 2*side+len("_pin_") <= maxCachedKey; side++ {
		pad := strings.Repeat("u", side)
		check(pad+"_pin_"+pad, pad+"_pie_"+pad)
		check(pad+"_pie_"+pad, pad+"_pin_"+pad)
	}
}

// TestLargeRecordStack checks the stack of goroutines that log a record of more than
// textBudget bytes of text whose keys have verdicts stored: it stays below 6 KiB, as with a
// query, since the scratch of isSecretKey (about 12 KiB) is on the stack only when a key has
// no verdict. It was measured at up to 4 KiB, and at 13.9 KiB or more when that scratch is in
// a frame of Log (isSecretKey inlined). It may be as low as 0: some goroutines take stacks
// already counted before they started. Under the race detector, which makes frames larger, the
// sizes are only logged.
func TestLargeRecordStack(t *testing.T) {
	l, err := New(Options{Query: []Destination{DestStdout}, Stdout: io.Discard, holdGeneral: make(chan struct{})})
	if err != nil {
		t.Fatal(err)
	}
	defer giveUp(t, l)
	value := strings.Repeat("v", 1<<20)
	large := []Field{String("data", value), String("password", value), String("user", "alice")}
	for _, f := range large {
		l.verdicts.store(f.Key, isSecretKey(f.Key))
	}
	// stack returns the stack in use per goroutine of n goroutines that each log fields once
	// and wait.
	stack := func(msg string, fields []Field) float64 {
		const n = 200
		var before, after runtime.MemStats
		var ready, done sync.WaitGroup
		release := make(chan struct{})
		// A collection frees stacks that are not in use, which the goroutines would take
		// without growing StackInuse, but not always all of them; one while they run would
		// shrink their stacks.
		runtime.GC()
		defer debug.SetGCPercent(debug.SetGCPercent(-1))
		runtime.ReadMemStats(&before)
		for range n {
			ready.Add(1)
			done.Add(1)
			go func() {
				defer done.Done()
				l.Log(TypeQuery, LevelInfo, msg, fields...)
				ready.Done()
				<-release
			}()
		}
		ready.Wait()
		runtime.ReadMemStats(&after)
		close(release)
		done.Wait()
		return (float64(after.StackInuse) - float64(before.StackInuse)) / n
	}
	query, big := stack("query", queryFields(1)), stack("m", large)
	t.Logf("stack per goroutine: %.0f bytes after a query, %.0f after a record of 2 MiB with verdicts stored", query, big)
	if !raceEnabled && big > 6<<10 {
		t.Errorf("stack per goroutine: %.0f bytes after a record of 2 MiB with verdicts stored (%.0f after a query)", big, query)
	}
	if s := l.Stats(); s.General.Dropped != 0 {
		t.Errorf("records dropped: %+v", s.General)
	}
}

// TestCacheOfLongestKeys checks the memory of the cache of the redaction full of keys of
// maxCachedKey bytes, with their verdicts stored: about 512 KiB of copies of the keys, the
// map and the verdicts, under 1.25 MiB (encode.go).
func TestCacheOfLongestKeys(t *testing.T) {
	verdicts := newKeyVerdicts()
	enc := encoder{verdicts: verdicts}
	keys := make([]string, maxCachedKeys-1)
	for i := range keys {
		keys[i] = numbered(maxCachedKey, i)
	}
	base := heapInUse()
	for _, key := range keys {
		enc.isSecret(key)
	}
	grown := float64(heapInUse()) - float64(base)
	// A verdict may replace another (keyVerdicts): most keys keep theirs.
	stored := 0
	for _, key := range keys {
		if verdicts.of(key) != verdictUnknown {
			stored++
		}
	}
	t.Logf("%d keys of %d bytes in the cache, %d verdicts stored: heap grew %.0f bytes", len(enc.secret), maxCachedKey, stored, grown)
	if len(enc.secret) != maxCachedKeys-1 || stored < len(keys)/2 || grown > 1.25*(1<<20) {
		t.Errorf("%d keys of %d bytes in the cache, %d verdicts stored: heap grew %.0f bytes", len(enc.secret), maxCachedKey, stored, grown)
	}
	runtime.KeepAlive(&enc)
	runtime.KeepAlive(keys)
}

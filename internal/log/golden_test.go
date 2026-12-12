package log

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// goldenCase is a record of TestLinesAsBeforeTheCopy.
type goldenCase struct {
	name   string
	msg    string
	fields []Field
}

// secretFill is the text of every value whose key names a secret in goldenCases: it must
// never reach a line.
const secretFill = "Q"

// goldenCases are records around the cuts of the texts: values of keys that name a secret,
// from 1 byte to 1 MiB, before, between and after other fields; several such values; keys
// of more than maxSecretKey letters; long messages, values and zones; and random records
// from a fixed seed.
func goldenCases() []goldenCase {
	rep := strings.Repeat
	var cases []goldenCase
	add := func(name, msg string, fields ...Field) {
		cases = append(cases, goldenCase{name, msg, fields})
	}
	others := func() []Field {
		return []Field{String("user", "alice"), Int("port", 53), String("name", "example.com.")}
	}
	sizes := []int{1, 10, 1000, 10923, 32768, 65000, 65450, 65530, 65536, 65537, 65560, 65600, 70000, 131072, 1 << 20}
	for _, n := range sizes {
		for _, key := range []string{"password", "Authorization", "cookie", rep("k", maxSecretKey+1)} {
			for at := 0; at <= 3; at++ {
				f := others()
				f = append(f[:at], append([]Field{String(key, rep(secretFill, n))}, f[at:]...)...)
				add(fmt.Sprintf("secret %.12s of %d at %d", key, n, at), "login failed", f...)
			}
		}
		add(fmt.Sprintf("two secrets of %d", n), "m", String("token", rep(secretFill, n)),
			String("api_key", rep(secretFill, n)), String("user", "alice"), String("data", rep("d", n)), Int("after", 1))
		add(fmt.Sprintf("three secrets of %d among values", n), "m", String("a", rep("a", n/3)),
			String("secret", rep(secretFill, n)), String("b", rep("b", n/3)), String("x-api-key", rep(secretFill, n)),
			String("c", rep("c", n/3)), String("session_id", rep(secretFill, n)), String("tail", "t"))
		add(fmt.Sprintf("message of %d then a secret", n), rep("m", n), String("password", rep(secretFill, n)),
			String("user", "alice"))
		add(fmt.Sprintf("secret zone of %d", n), "m", IP("token", netip.MustParseAddr("fe80::1").WithZone(rep(secretFill, n))),
			String("user", "alice"))
		add(fmt.Sprintf("long key of %d", n), "m", Int(rep("k", n), 1), String("user", "alice"))
		// A key of more than maxSecretKey letters names a secret; a shorter one does not.
		value := rep("v", n)
		if n > maxSecretKey {
			value = rep(secretFill, n)
		}
		add(fmt.Sprintf("long key of %d with a value", n), "m", String(rep("k", n), value), String("user", "alice"))
		add(fmt.Sprintf("long key of %d separators", n), "m", String(rep("_", n)+"x", rep("v", n)), String("user", "alice"))
		add(fmt.Sprintf("value of %d then fields", n), "m", String("data", rep("v", n)), Int("after", 1), String("tail", "t"))
		add(fmt.Sprintf("escaped value of %d", n), "m", String("data", rep("\x01", n)), String("password", rep(secretFill, n)),
			Int("after", 1))
	}
	// Random records, from a fixed seed: keys that name secrets or not, texts of every
	// width and escapes, around the cuts.
	rng := splitMix(48)
	pieces := []string{"a", "b", "_", "é", "日", "\U0001F600", "\"", "\\", "\x01", "\xff", " ", "\n", "K", "1"}
	// text returns at least n bytes: random pieces, then a random chunk of them repeated.
	text := func(n int) string {
		var b strings.Builder
		ascii := rng.intN(2) == 0
		for b.Len() < min(n, 512) {
			p := pieces[rng.intN(len(pieces))]
			if ascii && rng.intN(50) != 0 {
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
	keys := []string{"client", "name", "password", "token", "cookie", "api_key", "time", "msg", "data", "data", "x", "",
		rep("k", maxSecretKey+1)}
	length := func() int {
		switch rng.intN(6) {
		case 0, 1, 2:
			return rng.intN(40)
		case 3:
			return 10900 + rng.intN(60)
		case 4:
			return 65500 + rng.intN(120)
		}
		return rng.intN(140000)
	}
	for i := range 200 {
		f := make([]Field, rng.intN(8))
		for j := range f {
			k := keys[rng.intN(len(keys))]
			if rng.intN(5) == 0 {
				k = text(rng.intN(12))
			}
			value := func() string {
				if isSecretKey(k) {
					return rep(secretFill, length())
				}
				return text(length())
			}
			switch rng.intN(6) {
			case 0:
				f[j] = Int(k, j)
			case 1:
				f[j] = IP(k, netip.MustParseAddr("fe80::2").WithZone("z"+rep("y", rng.intN(30))))
			case 2:
				f[j] = String(text(length()), "v")
			default:
				f[j] = String(k, value())
			}
		}
		add(fmt.Sprintf("random %d", i), text(length()), f...)
	}
	return cases
}

// goldenLog logs each record of cases twice through a Logger, the second time with the
// verdicts of the redaction that the first left, and returns the lines written. Under the
// race detector, which makes each record far slower, only one record in every
// raceGoldenStep is logged, and its lines are empty for the others.
func goldenLog(t *testing.T, cases []goldenCase) []string {
	t.Helper()
	out := newCollector()
	at := time.Unix(1700000000, 123456789)
	l, err := New(Options{Server: "ns1", Debug: []Destination{DestStdout}, Stdout: out, Now: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	lines := make([]string, 0, 2*len(cases))
	written := 0
	for i, c := range cases {
		if raceEnabled && i%raceGoldenStep != 0 {
			lines = append(lines, "", "")
			continue
		}
		for range 2 {
			l.Log(TypeDebug, LevelDebug, c.msg, c.fields...)
			written++
			lines = append(lines, out.wait(t, written)[written-1])
		}
	}
	shutdown(t, l, waitTimeout)
	return lines
}

// raceGoldenStep is the step between the records of goldenCases logged under the race
// detector.
const raceGoldenStep = 8

// lineHash is the hash of a line in goldenHashes.
func lineHash(line string) string {
	h := sha256.Sum256([]byte(line))
	return hex.EncodeToString(h[:8])
}

// TestLinesAsBeforeTheCopy checks the lines of goldenCases against the lines that the
// logger wrote before it copied the texts of a record (commit 749f096^, parent of task 042),
// kept as hashes in goldenHashes: copying only what a line shows changes no line, and a
// value whose key names a secret takes nothing from the fields after it (task 048). Every
// record is logged twice, before and after the dispatcher has found the verdicts of its
// keys. No value of a key that names a secret reaches a line.
func TestLinesAsBeforeTheCopy(t *testing.T) {
	cases := goldenCases()
	if len(cases) != len(goldenHashes) {
		t.Fatalf("%d cases, %d hashes", len(cases), len(goldenHashes))
	}
	lines := goldenLog(t, cases)
	for i, c := range cases {
		if raceEnabled && i%raceGoldenStep != 0 {
			continue
		}
		for j, line := range lines[2*i : 2*i+2] {
			if got := lineHash(line); got != goldenHashes[i] {
				t.Errorf("%s (logged %d times): line %.200q... has hash %s, want %s", c.name, j+1, line, got, goldenHashes[i])
			}
			if strings.Contains(line, secretFill+secretFill) {
				t.Errorf("%s: a secret reached the line: %.200q", c.name, line)
			}
		}
	}
}

// goldenHashes are the hashes (lineHash) of the lines of goldenCases written by the logger
// of commit 749f096^, the parent of task 042, which kept the texts of the caller.
var goldenHashes = []string{
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"414cbf4aea86eee0",
	"0179d67a29318d20",
	"7c6ccfde2573b9ca",
	"ba4b2b5f3091840f",
	"3965fb3f2e9f0507",
	"06aeff257cc1ca5e",
	"5db773afd0391c5b",
	"796f06a14067c283",
	"1a3765d8b9323a4b",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"849fe1f87ac5ba76",
	"2edf2ed4f10773cb",
	"03b3778f0b672058",
	"ba4b2b5f3091840f",
	"d6b623001309d69e",
	"3e59e9475eed4b1d",
	"8e122f0122c0dc53",
	"23e1a03e1c47f19a",
	"ecff55c6425d1066",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"dcd984ef0aa7586d",
	"8b7a958cc6d52dd8",
	"51435c206422a74e",
	"ba4b2b5f3091840f",
	"aba72aeb91ebcd3d",
	"aba72aeb91ebcd3d",
	"1c589c847f5a35b5",
	"a3cdc18a4ce2a63d",
	"231ce062aa0f3f3d",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"a50c621485b78bf6",
	"bb50eeb951dad589",
	"8e79aac539987df8",
	"ba4b2b5f3091840f",
	"1cc7ad80b0dd8243",
	"1cc7ad80b0dd8243",
	"26d67633b4de1c87",
	"cf8e144044088282",
	"2d1316857c32cd80",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"48c35297eca944fd",
	"439c4cb5af610e48",
	"06968e10073ebbc0",
	"ba4b2b5f3091840f",
	"8652dddef9a203b8",
	"8652dddef9a203b8",
	"b7cd780960b7faba",
	"9e3b869ef45cf85c",
	"2d1316857c32cd80",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"5f739261f7fb9541",
	"fb06c04d4c8f6eb7",
	"2b0fff3568ad76ca",
	"ba4b2b5f3091840f",
	"eb1b06001f3ea1c5",
	"eb1b06001f3ea1c5",
	"ea39df97dcc524be",
	"713f38cbe5b1ccfa",
	"2d1316857c32cd80",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"41c502a383025c25",
	"24f05304ae846567",
	"d7dd35f68ec34f12",
	"ba4b2b5f3091840f",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"29bda03118d41ca7",
	"2d1316857c32cd80",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"41c502a383025c25",
	"a9497d0488b1a92c",
	"d7dd35f68ec34f12",
	"ba4b2b5f3091840f",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"29bda03118d41ca7",
	"2d1316857c32cd80",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"41c502a383025c25",
	"dc3c8bfeb7e0b86a",
	"d7dd35f68ec34f12",
	"ba4b2b5f3091840f",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"29bda03118d41ca7",
	"2d1316857c32cd80",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"41c502a383025c25",
	"dc3c8bfeb7e0b86a",
	"d7dd35f68ec34f12",
	"ba4b2b5f3091840f",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"29bda03118d41ca7",
	"2d1316857c32cd80",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"41c502a383025c25",
	"fe16795e6f0e4609",
	"d7dd35f68ec34f12",
	"ba4b2b5f3091840f",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"29bda03118d41ca7",
	"2d1316857c32cd80",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"41c502a383025c25",
	"bf8c34b0d6927588",
	"d7dd35f68ec34f12",
	"ba4b2b5f3091840f",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"29bda03118d41ca7",
	"2d1316857c32cd80",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"41c502a383025c25",
	"e2d32dee9706b977",
	"d7dd35f68ec34f12",
	"ba4b2b5f3091840f",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"29bda03118d41ca7",
	"2d1316857c32cd80",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"41c502a383025c25",
	"41f57827b7b571ff",
	"d7dd35f68ec34f12",
	"ba4b2b5f3091840f",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"29bda03118d41ca7",
	"2d1316857c32cd80",
	"f02b727b9c78856a",
	"f4e91af295d2bbac",
	"837e4d0e225e4e96",
	"fa6d37d1eed4a33d",
	"f875e2ef0242b84d",
	"6c2181e0928bff60",
	"6648529b42107a0e",
	"60a96ddd925746a9",
	"fe19d069606a2e93",
	"da63cd733f033fe9",
	"eed0dba50b4c0ef6",
	"bb873fe259baac90",
	"ccc8898d4a1bf9d1",
	"a94684626530c7ca",
	"8e069d26b65c526b",
	"af2aa62e4c2ac0c5",
	"41c502a383025c25",
	"56a6d714458c4849",
	"d7dd35f68ec34f12",
	"ba4b2b5f3091840f",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"68a09faff8f1e07d",
	"29bda03118d41ca7",
	"2d1316857c32cd80",
	"6d795ebd6bbe0a98",
	"e410d575e35867f7",
	"f15d68e31a2b6b53",
	"bd3b9f59512ba8da",
	"dd75d9223635c8c3",
	"d8bb5ab9c44f0cbc",
	"8d7cca502ba5937f",
	"574876d29f0dfcb9",
	"1d3c3a9a2a873b65",
	"3427436f5b46b1fc",
	"cbe7e8f7423826d5",
	"f5d9f148ee6ece35",
	"fa2825f770859c2c",
	"4ebf3217f65b7443",
	"752873f944c520d6",
	"f94ad62ba5dfc018",
	"23d952b4ec37cbd8",
	"5a2a9ae0f0c3b77e",
	"9edb3806540e0f04",
	"7443b3963abeedc3",
	"9959730b3557c527",
	"1f4bfc1870af720e",
	"d869153c167440a1",
	"96a5006cb399b371",
	"e2ac45f05c14c7f8",
	"696cfc2b40a1218c",
	"d983dde619ccbb18",
	"e111a144e8efa558",
	"31f1a6419ac0a23d",
	"db04dc7284937893",
	"fe145ef0e21efe2f",
	"e7cab62b990ef20d",
	"abe5a9886e374a88",
	"7499e88045f66821",
	"67643848d189783d",
	"dba2b16b2684115c",
	"d89b1bb88c28598e",
	"264974e63e8a4cf3",
	"49bca5414830b661",
	"2b0d65a31f505db9",
	"3217f695954f76e6",
	"e6c1caf20bba59b8",
	"e411e534ca2cb91e",
	"e8d828e68aa07bd4",
	"92c2b8d95e98b172",
	"1547a4e16bce2f8e",
	"aaacdbd0e3dffe7f",
	"d7263397682ff801",
	"4d049f470919d4e4",
	"1884f60c5f8a3439",
	"8df3f75bac09bea9",
	"5ddb6889c5dcc136",
	"75b5e138f86dd6e4",
	"c61896bfb95b714f",
	"a1c84eb9025d675b",
	"7e4b7ddc7312e0a1",
	"3195fed157c1beb1",
	"61a489e7f1fe2576",
	"eb722598f6a1ebdd",
	"37a23ad4b7b217be",
	"d7001a429e348a00",
	"e4d9a72bddc68489",
	"49c4d5f0de68ac59",
	"17bf40a1d78b8207",
	"f8bab65a71a8205d",
	"0e9df6823584f118",
	"64f66de5c41c6c33",
	"f5803706c41fca92",
	"a6e2dac2ad357e03",
	"b147e2f58ae94e85",
	"28e7bd8fe74846b5",
	"a3f1c08b9eb0ab8c",
	"9894dce1c52959ea",
	"0938bcf6d77cabdc",
	"d99bd335989be7f2",
	"259010d426cf4085",
	"fd8686bfc7e946e8",
	"050e2d1a1868519c",
	"8212d606aeb2b370",
	"fd966aae6e289e28",
	"865442a726b2aaea",
	"367687a95de30423",
	"95a90479fa99ac34",
	"5a1d000c3b8ce0c4",
	"daae15eef79459e0",
	"ded00e30ca9f30a9",
	"574ba4e52476d002",
	"7aa688c99644c1aa",
	"53c4d35dbd352f22",
	"032a6e4d68667c26",
	"74f50ca8d607bd3b",
	"2a1cdf06141d644b",
	"b612fd7bee500a72",
	"34e6dae53eb7dd3f",
	"65ea344c25305530",
	"df6892f9098b4599",
	"9764663613529de8",
	"eb25135395e9fdc8",
	"8a92554369babbcf",
	"2d04508de3b8f410",
	"a1ebec440f8744de",
	"bc5ad16fe577f0e4",
	"bdf9aaf6d3be2bef",
	"7b4625e2c0e80f9f",
	"4fa415b11480b308",
	"1b2a3c67165d87ad",
	"5ef551ae1d785e5d",
	"2c6d3ab19584179d",
	"de3e0b490b088ee1",
	"d5d3a99a5d35d056",
	"14170b75772ea285",
	"312966b216cb79c0",
	"d30ff9d7169bb15c",
	"513cd6a2fbc14422",
	"d322e0f8f2ef4e0a",
	"b3a6988f99730a04",
	"9c9b959900b7255a",
	"7e1839e1a21de24e",
	"fb6d0c8e75e380a9",
	"e860be0c0be2179f",
	"7a25a993fbef238c",
	"c3b85e873a5f8282",
	"c3cf1b2598678f36",
	"5053b7266441b55c",
	"62fc4ff9fb474396",
	"63f3e98e6f8fa8d7",
	"6e5147cce079f63a",
	"fa2e92ad0f25c41e",
	"082db4cb311b7377",
	"2787981846c5c330",
	"df360a3ecb4002c1",
	"46cc1bb5a5ad6386",
	"0367dc24f999c641",
	"f683cc7ee8296553",
	"ace98d6c954fe049",
	"f575f4a41bd9831b",
	"912102a410bb6de4",
	"139b82e540fea5ac",
	"cec7405bdabd657d",
	"f53b4bda6b991275",
	"70a130cfeb681958",
	"16c85196d78f7dd5",
	"0621927ca38b7a54",
	"2e078f3a02c1564a",
	"ad9ab140115c02ca",
	"a684f7a9d19ee46b",
	"2144d32c59805da1",
	"c9009c8635f4846d",
	"2c9634d860cd4931",
	"09cbb85806f0eda7",
	"b7c639449bae2153",
	"6eb3e795fa245d8d",
	"930b78b2ed0fe56a",
	"103faecad07e0b0f",
	"eae3a593848c0814",
	"6ebe8a2c28668d16",
	"1accf827e043e506",
	"b4f893990ebb38cf",
	"303be359819ca7a3",
	"7c4e103e57465b9c",
	"a500015065997fef",
	"a8b2127c7786ad10",
	"e668fba5295ff8a0",
	"81c3119b719bcfbb",
	"a20b311deeeb0319",
	"4e122bf4b36ef11c",
	"a149e2f49d927317",
	"ab7632dc5dc81017",
	"ba6971aada138ea3",
	"4523d1bc8cfaae14",
	"78978e39a89739dc",
	"412d0998b65171c5",
	"22eefce61fc15d29",
	"9a8ad90371e9186b",
	"665b3a8cf4dc70d6",
	"18b2bbdc6f718ab7",
	"78c9d8bf426c2d8a",
	"204adf940a73f699",
	"46c1f711d0b0e948",
	"1626375620a620e6",
	"23d2e4ba4999b4f3",
	"893b434efd7cdc6e",
	"2f8815a43317b658",
	"e174e9073d1c200d",
	"8ec6e781eff8451f",
	"70c767b3fc043b0e",
	"b7e21005925c51ef",
	"f9ebe367d781a21e",
	"e8fc916bb4a3ab05",
	"f2944fab69945500",
	"84096166806fe4e2",
	"07cea457a9c6b037",
	"2d99b93089fbbad8",
	"d000e103255ca166",
	"963cbbc7a56bbb86",
	"4ff3f5c1c5616ac8",
	"4bc5c2ed6d43251f",
	"96f855a619e7ee95",
	"8d44861f95c593ca",
	"a2de42e5594e3192",
}

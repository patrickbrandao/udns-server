package dns

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"hash"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// tsigSigner signs as a client and as a server, written from RFC 8945, section 4.3, apart from
// the code under test. Its fields are the ones of the record, as they go in the message.
type tsigSigner struct {
	name, algorithm string // in the format of the message
	class           Class
	ttl             uint32
	time            uint64
	fudge, err      uint16
	other           string
	cut             int // bytes of the MAC left out

	hash   func() hash.Hash
	secret []byte
}

const (
	wireSHA256 = "\x0bhmac-sha256\x00"
	wireSHA512 = "\x0bhmac-sha512\x00"
	wireKey    = "\x04host\x07example\x00"
)

func (s tsigSigner) mac(requestMAC, msg string) string {
	var in []byte
	if requestMAC != "" {
		in = append(binary.BigEndian.AppendUint16(in, uint16(len(requestMAC)&0xffff)), requestMAC...)
	}
	in = append(in, msg...)
	in = append(in, strings.ToLower(s.name)...)
	in = append(in, 0, 255, 0, 0, 0, 0)
	in = append(in, strings.ToLower(s.algorithm)...)
	in = append(in, s.timers()...)
	in = binary.BigEndian.AppendUint16(in, s.err)
	in = binary.BigEndian.AppendUint16(in, uint16(len(s.other)&0xffff))
	in = append(in, s.other...)
	h := hmac.New(s.hash, s.secret)
	h.Write(in)
	sum := string(h.Sum(nil))
	return sum[:len(sum)-s.cut]
}

func (s tsigSigner) timers() string {
	b := binary.BigEndian.AppendUint64(nil, s.time)
	return string(binary.BigEndian.AppendUint16(b, s.fudge)[2:])
}

// record returns the TSIG record with that MAC.
func (s tsigSigner) record(id, mac string) string {
	data := s.algorithm + s.timers() + string(binary.BigEndian.AppendUint16(nil, uint16(len(mac)&0xffff))) + mac + id
	data += string(binary.BigEndian.AppendUint16(nil, s.err))
	data += string(binary.BigEndian.AppendUint16(nil, uint16(len(s.other)&0xffff))) + s.other
	return rr(s.name, TypeTSIG, s.class, s.ttl, data)
}

// sign returns msg with the TSIG record.
func (s tsigSigner) sign(requestMAC, msg string) string {
	return withRecord(msg, s.record(msg[:2], s.mac(requestMAC, msg)))
}

// withRecord adds a record to the additional section.
func withRecord(msg, record string) string {
	b := []byte(msg + record)
	binary.BigEndian.PutUint16(b[10:], binary.BigEndian.Uint16(b[10:])+1)
	return string(b)
}

const tsigNow = 1_800_000_000

func unixTime(sec int64) time.Time { return time.Unix(sec, 0) }

// newSigner returns a signer with a random secret, and the key of the server.
func newSigner(t testing.TB, a TSIGAlgorithm) (tsigSigner, *TSIGKey) {
	t.Helper()
	s := tsigSigner{name: wireKey, algorithm: wireSHA256, class: ClassANY, time: tsigNow, fudge: 300, hash: sha256.New}
	if a == TSIGHMACSHA512 {
		s.algorithm, s.hash = wireSHA512, sha512.New
	}
	s.secret = make([]byte, a.Size())
	_, err := rand.Read(s.secret)
	must(t, err)
	key, err := NewTSIGKey(mustName(t, "Host.example"), a, s.secret)
	must(t, err)
	return s, key
}

func finder(keys ...*TSIGKey) func(Name) *TSIGKey {
	byName := make(map[Name]*TSIGKey)
	for _, k := range keys {
		byName[k.Name()] = k
	}
	return func(n Name) *TSIGKey { return byName[n] }
}

// updateMessage is a DNS UPDATE as an ACME client sends it.
func updateMessage() string {
	return header(0x2800, 1, 0, 1, 0) + qname + "\x00\x06\x00\x01" +
		rr("\x0f_acme-challenge"+toQName, TypeTXT, ClassIN, 60, "\x05token")
}

// emptyAnswer is the answer to updateMessage.
func emptyAnswer(rcode uint16) string {
	return header(0xa800|rcode, 1) + qname + "\x00\x06\x00\x01"
}

func TestTSIGVectors(t *testing.T) {
	file, err := os.ReadFile("testdata/tsig-bind.txt")
	must(t, err)
	secret := bytes.Repeat([]byte{0xaa}, 131)
	key256, err := NewTSIGKey(mustName(t, "rfc256.example"), TSIGHMACSHA256, secret)
	must(t, err)
	key512, err := NewTSIGKey(mustName(t, "rfc512.example"), TSIGHMACSHA512, secret)
	must(t, err)
	found := make(map[TSIGError]int)
	_, vectors, _ := strings.Cut(string(file), "\n\n")
	for v := range strings.SplitSeq(strings.TrimSpace(vectors), "\n\n") {
		lines := strings.Split(v, "\n")
		field := make(map[string]string)
		for _, line := range lines[1:] {
			k, value, _ := strings.Cut(line, " ")
			field[k] = value
		}
		now, err := strconv.ParseInt(field["now"], 10, 64)
		must(t, err)
		code, err := strconv.ParseUint(field["error"], 10, 16)
		must(t, err)
		want := TSIGError(code)
		found[want]++
		t.Run(lines[0], func(t *testing.T) {
			m := unpack(t, string(unhex(t, field["request"])))
			ts, err := m.VerifyTSIG(unixTime(now), finder(key256, key512))
			if want == 0 && err != nil || want != 0 && !errors.Is(err, want) {
				t.Fatalf("VerifyTSIG: %v, want %v", err, want)
			}
			// The answer without its TSIG record has to become the same again.
			answer := unhex(t, field["answer"])
			_, off, ok := unpack(t, string(answer)).TSIG()
			if !ok || len(answer)-off != ts.Len() {
				t.Fatalf("a TSIG record of %d bytes, Len is %d", len(answer)-off, ts.Len())
			}
			plain := bytes.Clone(answer[:off])
			binary.BigEndian.PutUint16(plain[10:], binary.BigEndian.Uint16(plain[10:])-1)
			got, err := ts.Sign(plain, unixTime(now))
			must(t, err)
			if !bytes.Equal(got, answer) {
				t.Errorf("answer\n%x, want\n%x", got, answer)
			}
		})
	}
	if found[0] != 9 || found[TSIGBadTime] != 3 || found[TSIGBadSig] != 2 || found[TSIGBadKey] != 3 {
		t.Errorf("vectors by error: %v", found)
	}
}

// stampOf returns the stamp of an accepted message.
func stampOf(t *testing.T, ts TSIG) TSIGStamp {
	t.Helper()
	stamp, ok := ts.Stamp()
	if !ok {
		t.Fatal("an accepted message has no stamp")
	}
	return stamp
}

// checkNoStamp checks that a message that was not accepted gives nothing to keep.
func checkNoStamp(t *testing.T, name string, ts TSIG) {
	t.Helper()
	if stamp, ok := ts.Stamp(); ok || stamp != (TSIGStamp{}) {
		t.Errorf("%s: a message that was not accepted has the stamp %v", name, stamp)
	}
}

// TestTSIGEveryByte changes each byte of a signed message. The bytes that the MAC does not cover
// as they are, where some changes are accepted, and the rest of the TSIG record but the MAC get
// every other value. The others, which only the MAC protects, get the 8 values that differ in
// one bit, and so does every byte with the second algorithm, where only the MAC is another.
func TestTSIGEveryByte(t *testing.T) {
	for _, tt := range []struct {
		algorithm TSIGAlgorithm
		bits      bool
		// The messages accepted: any change in the 2 bytes of the ID, and the other case of
		// the 18 letters of "host", "example", "hmac" and "sha".
		accepted int
		// The messages that Unpack reads, and so VerifyTSIG sees, at least.
		read int
	}{{TSIGHMACSHA256, false, 2*255 + 18, 10000}, {TSIGHMACSHA512, true, 2*8 + 18, 1000}} {
		s, key := newSigner(t, tt.algorithm)
		find := finder(key)
		plain := updateMessage()
		msg := s.sign("", plain)
		original, err := unpack(t, msg).VerifyTSIG(unixTime(tsigNow), find)
		must(t, err)
		// What the MAC does not cover as it is: the ID, which the one in the TSIG record
		// replaces, and the case of the names of the key and of the algorithm (RFC 8945,
		// sections 4.3.2 and 4.3.3).
		nameOff := len(plain)
		algorithmOff := nameOff + len(s.name) + recordFixedLen
		macOff := algorithmOff + len(s.algorithm) + 10
		everyValue := func(i int) bool {
			return !tt.bits && (i < 2 || i >= nameOff && i < macOff || i >= macOff+tt.algorithm.Size())
		}
		same := func(i int, c byte) bool {
			switch {
			case i < 2:
				return true
			case i >= nameOff && i < nameOff+len(s.name), i >= algorithmOff && i < algorithmOff+len(s.algorithm):
				return lower(c) == lower(msg[i])
			}
			return false
		}
		accepted, read := 0, 0
		changed, m := []byte(msg), new(Message)
		for i := range changed {
			for mask := 1; mask < 256; mask++ {
				if mask&(mask-1) != 0 && !everyValue(i) {
					continue
				}
				c := msg[i] ^ byte(mask)
				changed[i] = c
				if m.Unpack(changed) != nil {
					continue
				}
				read++
				ts, err := m.VerifyTSIG(unixTime(tsigNow), find)
				if same(i, c) {
					if err != nil || stampOf(t, ts) != stampOf(t, original) {
						t.Fatalf("byte %d changed to %#x: %v", i, c, err)
					}
					accepted++
				} else if err == nil {
					t.Fatalf("byte %d changed to %#x, and the message was accepted", i, c)
				}
			}
			changed[i] = msg[i]
		}
		if accepted != tt.accepted || read < tt.read {
			t.Errorf("%v: %d messages accepted, want %d; %d read", tt.algorithm, accepted, tt.accepted, read)
		}
		for i := range len(msg) {
			if m.Unpack([]byte(msg[:i])) == nil {
				if _, err := m.VerifyTSIG(unixTime(tsigNow), find); err == nil {
					t.Errorf("the first %d bytes were accepted", i)
				}
			}
		}
	}
}

func TestTSIGTime(t *testing.T) {
	const most = 1<<48 - 1
	tests := []struct {
		name         string
		signed       uint64
		fudge        uint16
		now          int64
		bad          bool
		answerServer uint64 // the time of the server, when bad
	}{
		{"now", tsigNow, 300, tsigNow, false, 0},
		{"300 s ago", tsigNow, 300, tsigNow + 300, false, 0},
		{"301 s ago", tsigNow, 300, tsigNow + 301, true, tsigNow + 301},
		{"300 s ahead", tsigNow, 300, tsigNow - 300, false, 0},
		{"301 s ahead", tsigNow, 300, tsigNow - 301, true, tsigNow - 301},
		{"less tolerance", tsigNow, 5, tsigNow + 5, false, 0},
		{"past less tolerance", tsigNow, 5, tsigNow + 6, true, tsigNow + 6},
		{"no tolerance", tsigNow, 0, tsigNow, false, 0},
		{"past no tolerance", tsigNow, 0, tsigNow - 1, true, tsigNow - 1},
		{"more tolerance than the server", tsigNow, 65535, tsigNow + 301, true, tsigNow + 301},
		{"above 32 bits", 1<<32 + 5, 300, 1<<32 - 5, false, 0},
		{"same lower 32 bits", tsigNow + 1<<32, 300, tsigNow, true, tsigNow},
		{"zero", 0, 300, tsigNow, true, tsigNow},
		{"largest", most, 300, tsigNow, true, tsigNow},
		{"largest, in time", most, 300, most, false, 0},
		{"server past the largest", 5, 300, math.MaxInt64, true, most},
		{"server before 1970", 100, 300, -1 << 40, false, 0},
	}
	s, key := newSigner(t, TSIGHMACSHA256)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := s
			s.time, s.fudge = tt.signed, tt.fudge
			msg := s.sign("", updateMessage())
			ts, err := unpack(t, msg).VerifyTSIG(unixTime(tt.now), finder(key))
			if tt.bad != errors.Is(err, TSIGBadTime) || !tt.bad && err != nil {
				t.Fatalf("VerifyTSIG: %v, want BADTIME %v", err, tt.bad)
			}
			if !tt.bad {
				stamp := stampOf(t, ts)
				if stamp.Time.Unix() != int64(tt.signed&most) || stamp.Key != key.Name() {
					t.Errorf("Stamp = %v", stamp)
				}
				return
			}
			// The time of a clock that is wrong must not be kept: it would block the key.
			checkNoStamp(t, "BADTIME", ts)
			// Signed, with the time and the tolerance of the client, and the time of the server.
			s.err = uint16(TSIGBadTime)
			s.other = string(binary.BigEndian.AppendUint64(nil, tt.answerServer)[2:])
			mac := tsigSigner.mac(withoutAnswer(s), "", updateMessage())
			want := s.sign(mac, emptyAnswer(9))
			got, err := ts.Sign([]byte(emptyAnswer(9)), unixTime(tt.now))
			must(t, err)
			if string(got) != want {
				t.Errorf("answer\n%x, want\n%x", got, want)
			}
			if len(got) != len(emptyAnswer(9))+ts.Len() {
				t.Errorf("Len = %d, the record has %d bytes", ts.Len(), len(got)-len(emptyAnswer(9)))
			}
		})
	}
}

// withoutAnswer returns the signer without the fields that only an answer has.
func withoutAnswer(s tsigSigner) tsigSigner {
	s.err, s.other = 0, ""
	return s
}

func TestTSIGAnswer(t *testing.T) {
	for _, a := range []TSIGAlgorithm{TSIGHMACSHA256, TSIGHMACSHA512} {
		s, key := newSigner(t, a)
		half := a.Size() / 2
		for _, cut := range []int{0, 1, half} {
			s.cut = cut
			request := s.mac("", updateMessage())
			m := unpack(t, s.sign("", updateMessage()))
			ts, err := m.VerifyTSIG(unixTime(tsigNow-7), finder(key))
			if err != nil {
				t.Fatalf("%v, MAC cut by %d: %v", a, cut, err)
			}
			// The MAC of the answer is cut as the one of the request, and covers that one as it
			// came (RFC 8945, sections 5.2.2.1 and 7).
			check := func(answer tsigSigner, rcode uint16, server int64) {
				t.Helper()
				want := answer.sign(request, emptyAnswer(rcode))
				got, err := ts.Sign([]byte(emptyAnswer(rcode)), unixTime(server))
				must(t, err)
				if string(got) != want || len(got) != len(emptyAnswer(rcode))+ts.Len() {
					t.Errorf("%v, MAC cut by %d: Len %d, answer\n%x, want\n%x", a, cut, ts.Len(), got, want)
				}
			}
			answer := s
			answer.time = tsigNow + 2
			check(answer, 0, tsigNow+2)
			// BADTIME is signed too.
			if err := ts.Repeated(); !errors.Is(err, TSIGBadTime) {
				t.Fatalf("Repeated: %v", err)
			}
			answer.time, answer.err = tsigNow, uint16(TSIGBadTime)
			answer.other = string(binary.BigEndian.AppendUint64(nil, tsigNow+3)[2:])
			check(answer, 9, tsigNow+3)
		}
	}
}

// TestTSIGMACLength gives to the server a MAC of a length that is not allowed: shorter than half,
// longer than whole, or empty. The key is checked before (RFC 8945, section 5.2).
func TestTSIGMACLength(t *testing.T) {
	for _, a := range []TSIGAlgorithm{TSIGHMACSHA256, TSIGHMACSHA512} {
		s, key := newSigner(t, a)
		_, same := newSigner(t, a) // the name of the key, and another secret
		_, another := newSigner(t, TSIGHMACSHA256+TSIGHMACSHA512-a)
		mac := s.mac("", updateMessage()) + strings.Repeat("\x00", 1000)
		for _, size := range []int{0, 1, 9, 10, a.Size()/2 - 1, a.Size() + 1, 1000} {
			name := fmt.Sprintf("%v, MAC of %d bytes", a, size)
			msg := withRecord(updateMessage(), s.record("\x12\x34", mac[:size]))
			checkMalformedTSIG(t, name, msg, key)
			checkMalformedTSIG(t, name+", wrong secret", msg, same)
			for _, find := range []func(Name) *TSIGKey{finder(), finder(another)} {
				ts, err := unpack(t, msg).VerifyTSIG(unixTime(tsigNow), find)
				if !errors.Is(err, TSIGBadKey) {
					t.Errorf("%s, without the key: %v, want BADKEY", name, err)
				}
				checkNoStamp(t, name, ts)
				got, err := ts.Sign([]byte(emptyAnswer(9)), unixTime(tsigNow))
				must(t, err)
				answer := s
				answer.err = uint16(TSIGBadKey)
				if want := withRecord(emptyAnswer(9), answer.record("\x12\x34", "")); string(got) != want {
					t.Errorf("%s: answer\n%x, want\n%x", name, got, want)
				}
			}
		}
	}
}

// TestTSIGConstantTime reads the source of the package, because no behavior tells a comparison in
// constant time from another, and a clock is not a reliable test.
//
// It follows the MAC that came in a message, the field mac of tsigRecord: without it there is
// nothing to compare. What it asks of the code is that the field is never copied, sliced,
// indexed, pointed to or given to another function, in any file. It can only be:
//
//   - an argument of hmac.Equal, itself and not through a variable, in any position;
//   - the argument of len, because the length is no secret;
//   - on the left side of an assignment;
//   - appended by the method data of tsigRecord, which writes the record. What that method returns
//     has the MAC too, and this test does not follow it: it is for Sign, which compares nothing.
//
// Code that is right and written in another way fails too: write it in this way. The test goes
// by the name of the field, whatever the variable before it is. It does not see who reads the MAC
// from the message again, without the field.
func TestTSIGConstantTime(t *testing.T) {
	files, err := filepath.Glob("*.go")
	must(t, err)
	source := func(n ast.Node) string {
		var b strings.Builder
		must(t, printer.Fprint(&b, token.NewFileSet(), n))
		return b.String()
	}
	compared := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		must(t, err)
		imported := false // crypto/hmac, by its name
		for _, i := range file.Imports {
			switch path, _ := strconv.Unquote(i.Path.Value); path {
			case "crypto/hmac":
				imported = i.Name == nil
			case "bytes", "slices", "strings", "reflect":
				if name == "tsig.go" {
					t.Errorf("tsig.go imports %s, whose comparisons stop at the first difference", path)
				}
			}
		}
		for _, d := range file.Decls {
			f, ok := d.(*ast.FuncDecl)
			writes := ok && f.Recv != nil && source(f.Recv.List[0].Type) == "*tsigRecord" && f.Name.Name == "data"
			var path []ast.Node
			ast.Inspect(d, func(n ast.Node) bool {
				if n == nil {
					path = path[:len(path)-1]
					return true
				}
				path = append(path, n)
				e, ok := n.(*ast.SelectorExpr)
				if !ok || e.Sel.Name != "mac" {
					return true
				}
				around := path[len(path)-2]
				switch around := around.(type) {
				case *ast.AssignStmt:
					ok = slices.Contains(around.Lhs, ast.Expr(e))
				case *ast.CallExpr:
					called := source(around.Fun)
					equal := called == "hmac.Equal" && imported
					if equal {
						compared++
					}
					// The field mac of TSIGKey is a function: to call it is something else.
					ok = equal || called == "len" || called == "append" && writes || around.Fun == ast.Expr(e)
				default:
					ok = false
				}
				if !ok {
					t.Errorf("%s uses the MAC of a message in a way that this test does not allow: %s", name, source(around))
				}
				return true
			})
		}
	}
	if compared == 0 {
		t.Error("no MAC is compared with hmac.Equal")
	}
}

// countedHash writes down what is done with a hash.
type countedHash struct {
	hash.Hash
	work *[]string
}

func (h countedHash) Write(b []byte) (int, error) {
	*h.work = append(*h.work, fmt.Sprintf("write %d", len(b)))
	return h.Hash.Write(b)
}

func (h countedHash) Sum(b []byte) []byte {
	*h.work = append(*h.work, "sum")
	return h.Hash.Sum(b)
}

// TestTSIGNoKey fixes what takes the place of a key that does not exist: the HMAC of the same
// algorithm, with a secret of zeros. TestTSIGSameWork sees what is written to a hash, and not how
// long the hash takes: a cheaper one with the same size would pass there.
func TestTSIGNoKey(t *testing.T) {
	message := []byte("any message")
	for a, start := range map[TSIGAlgorithm]func() hash.Hash{TSIGHMACSHA256: sha256.New, TSIGHMACSHA512: sha512.New} {
		right := hmac.New(start, make([]byte, start().Size()))
		right.Write(message)
		k := &noTSIGKeys[a]
		got := k.mac()
		got.Write(message)
		if k.algorithm != a || !bytes.Equal(got.Sum(nil), right.Sum(nil)) {
			t.Errorf("%v: %x, of %v; want %x", a, got.Sum(nil), k.algorithm, right.Sum(nil))
		}
	}
}

// TestTSIGSameWork counts the work of VerifyTSIG, without a clock: a message with a key that does
// not exist takes the same MAC as one with a wrong signature, which takes the same as a right one.
func TestTSIGSameWork(t *testing.T) {
	var work []string
	counted := func(k TSIGKey) TSIGKey {
		start := k.mac
		k.mac = func() hash.Hash {
			h := start()
			work = append(work, fmt.Sprintf("start %d", h.Size()))
			return countedHash{h, &work}
		}
		return k
	}
	saved := noTSIGKeys
	t.Cleanup(func() { noTSIGKeys = saved })
	for i, k := range noTSIGKeys {
		noTSIGKeys[i] = counted(k)
	}
	for _, a := range []TSIGAlgorithm{TSIGHMACSHA256, TSIGHMACSHA512} {
		s, right := newSigner(t, a)
		_, wrong := newSigner(t, a) // the name of the key, and another secret
		_, another := newSigner(t, TSIGHMACSHA256+TSIGHMACSHA512-a)
		renamed := *right
		renamed.name = mustName(t, "other.example")
		for _, cut := range []int{0, a.Size() / 2} {
			s.cut = cut
			m := unpack(t, s.sign("", updateMessage()))
			verify := func(key *TSIGKey, want error) []string {
				t.Helper()
				if key != nil {
					k := counted(*key)
					key = &k
				}
				work = nil
				if _, err := m.VerifyTSIG(unixTime(tsigNow), func(Name) *TSIGKey { return key }); !errors.Is(err, want) {
					t.Fatalf("%v, MAC cut by %d: %v, want %v", a, cut, err, want)
				}
				return work
			}
			want := verify(right, nil)
			if !slices.Contains(want, "sum") {
				t.Fatalf("%v: the work is not counted: %q", a, want)
			}
			for _, tt := range []struct {
				name string
				key  *TSIGKey
				err  error
			}{
				{"wrong signature", wrong, TSIGBadSig},
				{"unknown key", nil, TSIGBadKey},
				{"key of another algorithm", another, TSIGBadKey},
				{"key with another name", &renamed, TSIGBadKey},
			} {
				if got := verify(tt.key, tt.err); !slices.Equal(got, want) {
					t.Errorf("%v, MAC cut by %d, %s: the work is %q, want %q", a, cut, tt.name, got, want)
				}
			}
		}
	}
}

// checkMalformedTSIG checks that the message deserves a FORMERR without TSIG.
func checkMalformedTSIG(t *testing.T, name, msg string, key *TSIGKey) {
	t.Helper()
	ts, err := unpack(t, msg).VerifyTSIG(unixTime(tsigNow), finder(key))
	var refused TSIGError
	if !errors.Is(err, ErrFormat) || errors.As(err, &refused) {
		t.Errorf("%s: %v, want an error of format", name, err)
	}
	checkNoTSIG(t, name, ts)
}

func checkNoTSIG(t *testing.T, name string, ts TSIG) {
	t.Helper()
	answer := []byte(emptyAnswer(1))
	got, err := ts.Sign(bytes.Clone(answer), unixTime(tsigNow))
	if err != nil || !bytes.Equal(got, answer) || ts.Len() != 0 {
		t.Errorf("%s: Sign gives %x, %v, and Len %d; want no TSIG", name, got, err, ts.Len())
	}
	checkNoStamp(t, name, ts)
}

func TestTSIGMalformed(t *testing.T) {
	s, key := newSigner(t, TSIGHMACSHA256)
	plain := updateMessage()
	data := func(s tsigSigner) string { // of a valid record
		r := s.record(plain[:2], s.mac("", plain))
		return r[len(s.name)+recordFixedLen:]
	}
	change := func(f func(s *tsigSigner)) string {
		s := s
		f(&s)
		return s.sign("", plain)
	}
	raw := func(data string) string { return withRecord(plain, rr(s.name, TypeTSIG, ClassANY, 0, data)) }
	tests := map[string]string{
		"class IN":     change(func(s *tsigSigner) { s.class = ClassIN }),
		"TTL 1":        change(func(s *tsigSigner) { s.ttl = 1 }),
		"negative TTL": change(func(s *tsigSigner) { s.ttl = 1 << 31 }),
		"error":        change(func(s *tsigSigner) { s.err = 18 }),
		// The same name is in the question, at offset 12.
		"compressed algorithm": raw("\xc0\x0c" + data(s)[len(wireSHA256):]),
		"algorithm cut":        raw(wireSHA256[:5]),
		"no data":              raw(""),
		"extra byte":           raw(data(s) + "\x00"),
		"MAC past the end":     raw(wireSHA256 + s.timers() + "\x00\x20" + strings.Repeat("a", 37)),
		"other past the end":   raw(data(s)[:len(data(s))-2] + "\x00\x01"),
	}
	for size := range len(data(s)) {
		tests[fmt.Sprintf("%d bytes of data", size)] = raw(data(s)[:size])
	}
	for name, msg := range tests {
		checkMalformedTSIG(t, name, msg, key)
	}
	if _, err := unpack(t, raw(data(s))).VerifyTSIG(unixTime(tsigNow), finder(key)); err != nil {
		t.Errorf("the record that the tests change: %v", err)
	}
	// Other data in a request has no meaning, and is signed (RFC 8945, section 4.2).
	other := change(func(s *tsigSigner) { s.other = strings.Repeat("x", 5000) })
	if _, err := unpack(t, other).VerifyTSIG(unixTime(tsigNow), finder(key)); err != nil {
		t.Errorf("with other data: %v", err)
	}

	ts, err := unpack(t, plain).VerifyTSIG(unixTime(tsigNow), finder(key))
	if !errors.Is(err, ErrNoTSIG) || errors.Is(err, ErrFormat) {
		t.Errorf("without TSIG: %v", err)
	}
	checkNoTSIG(t, "without TSIG", ts)
	if err := ts.Repeated(); !errors.Is(err, ErrNoTSIG) {
		t.Errorf("Repeated without TSIG: %v", err)
	}
}

func TestTSIGKeyCheck(t *testing.T) {
	s, key := newSigner(t, TSIGHMACSHA256)
	other, key512 := newSigner(t, TSIGHMACSHA512)
	with := func(f func(s *tsigSigner)) tsigSigner {
		s := s
		f(&s)
		return s
	}
	zero := with(func(s *tsigSigner) { s.name, s.secret = "\x04none\x00", make([]byte, 32) })
	root := with(func(s *tsigSigner) { s.name = "\x00" })
	short512 := other
	short512.algorithm, short512.cut = "\x0fhmac-sha512-256\x00", 32
	tests := []struct {
		name   string
		signer tsigSigner
		find   func(Name) *TSIGKey
		want   error // nil when accepted
	}{
		{"right", s, finder(key), nil},
		{"upper case", with(func(s *tsigSigner) { s.name, s.algorithm = "\x04HOST\x07EXAMPLE\x00", "\x0bHMAC-SHA256\x00" }),
			finder(key), nil},
		{"unknown key", with(func(s *tsigSigner) { s.name = "\x05other\x07example\x00" }), finder(key), TSIGBadKey},
		{"parent of the key", with(func(s *tsigSigner) { s.name = "\x07example\x00" }), finder(key), TSIGBadKey},
		{"root", root, finder(key), TSIGBadKey},
		{"no keys", s, func(Name) *TSIGKey { return nil }, TSIGBadKey},
		{"secret of zeros without a key", zero, finder(key), TSIGBadKey},
		{"key with another name", with(func(s *tsigSigner) { s.name = "\x05other\x07example\x00" }),
			func(Name) *TSIGKey { return key }, TSIGBadKey},
		{"empty key", s, func(Name) *TSIGKey { return new(TSIGKey) }, TSIGBadKey},
		{"wrong secret", with(func(s *tsigSigner) { s.secret = other.secret[:32] }), finder(key), TSIGBadSig},
		{"key of another algorithm", s, finder(key512), TSIGBadKey},
		{"key of another algorithm, same secret", with(func(s *tsigSigner) { s.secret = other.secret }),
			finder(key512), TSIGBadKey},
		{"unknown algorithm", with(func(s *tsigSigner) { s.algorithm = "\x09hmac-sha1\x00" }), finder(key), TSIGBadKey},
		// The names of HMAC_SHA256_128 and HMAC_SHA512_256 in dnspython (docs/dns.md).
		{"hmac-sha256-128", with(func(s *tsigSigner) { s.algorithm, s.cut = "\x0fhmac-sha256-128\x00", 16 }),
			finder(key), TSIGBadKey},
		{"hmac-sha512-256", short512, finder(key512), TSIGBadKey},
		{"algorithm is the root", with(func(s *tsigSigner) { s.algorithm = "\x00" }), finder(key), TSIGBadKey},
		{"algorithm with two labels", with(func(s *tsigSigner) { s.algorithm = "\x0bhmac-sha256\x01a\x00" }),
			finder(key), TSIGBadKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts, err := unpack(t, tt.signer.sign("", updateMessage())).VerifyTSIG(unixTime(tsigNow),
				func(n Name) *TSIGKey {
					if n != n.Lower() {
						t.Errorf("find got %v, not in lower case", n)
					}
					return tt.find(n)
				})
			if !errors.Is(err, tt.want) {
				t.Fatalf("%v, want %v", err, tt.want)
			}
			if tt.want == nil {
				return
			}
			// Not signed, whatever the server does next.
			checkNoStamp(t, tt.name, ts)
			if ts.digest != [sha512.Size]byte{} || !errors.Is(ts.Repeated(), ErrNoTSIG) {
				t.Errorf("the right signature of a refused message is kept: %x", ts.digest)
			}
			got, err := ts.Sign([]byte(emptyAnswer(9)), unixTime(tsigNow+1))
			must(t, err)
			answer := tt.signer
			answer.time = tsigNow + 1
			var code TSIGError
			if !errors.As(err, &code) && !errors.As(tt.want, &code) {
				t.Fatal("no code")
			}
			answer.err = uint16(code)
			want := withRecord(emptyAnswer(9), answer.record("\x12\x34", ""))
			if string(got) != want || len(got) != len(emptyAnswer(9))+ts.Len() {
				t.Errorf("answer\n%x, want\n%x", got, want)
			}
		})
	}
}

// TestTSIGForwarded changes the ID of a signed message, as a forwarder does.
func TestTSIGForwarded(t *testing.T) {
	s, key := newSigner(t, TSIGHMACSHA256)
	msg := "\xab\xcd" + s.sign("", updateMessage())[2:]
	ts, err := unpack(t, msg).VerifyTSIG(unixTime(tsigNow), finder(key))
	must(t, err)
	got, err := ts.Sign([]byte("\xab\xcd"+emptyAnswer(0)[2:]), unixTime(tsigNow))
	must(t, err)
	// The client gets its own ID back, and verifies the answer.
	want := "\xab\xcd" + s.sign(s.mac("", updateMessage()), emptyAnswer(0))[2:]
	if string(got) != want {
		t.Errorf("answer\n%x, want\n%x", got, want)
	}
}

func TestTSIGRepeated(t *testing.T) {
	s, key := newSigner(t, TSIGHMACSHA512)
	msg := s.sign("", updateMessage())
	verify := func(msg string) TSIG {
		t.Helper()
		ts, err := unpack(t, msg).VerifyTSIG(unixTime(tsigNow), finder(key))
		must(t, err)
		return ts
	}
	first := verify(msg)
	stamp := stampOf(t, first)
	if want := (TSIGStamp{key.Name(), unixTime(tsigNow).UTC(), [64]byte([]byte(s.mac("", updateMessage())))}); stamp != want {
		t.Errorf("Stamp = %v, want %v", stamp, want)
	}
	// The copies that anyone can make without the secret.
	cut := withRecord(updateMessage(), s.record("\x12\x34", s.mac("", updateMessage())[:32]))
	upper := withRecord(updateMessage(), strings.Replace(s.record("\x12\x34", s.mac("", updateMessage())), "host", "HosT", 1))
	for name, again := range map[string]string{"same": msg, "ID": "\x00\x00" + msg[2:], "cut MAC": cut, "case": upper} {
		ts := verify(again)
		if stampOf(t, ts) != stamp {
			t.Errorf("%s: another stamp for a repeated message", name)
		}
	}
	later := s
	later.time++
	ts := verify(later.sign("", updateMessage()))
	if got := stampOf(t, ts); got.Digest == stamp.Digest || !got.Time.After(stamp.Time) {
		t.Errorf("another message, one second later, has the stamp %v", got)
	}

	if err := first.Repeated(); !errors.Is(err, TSIGBadTime) {
		t.Errorf("Repeated: %v", err)
	}
	checkNoStamp(t, "repeated", first)
	got, err := first.Sign([]byte(emptyAnswer(9)), unixTime(tsigNow+3))
	must(t, err)
	answer := s
	answer.err, answer.other = 18, string(binary.BigEndian.AppendUint64(nil, tsigNow+3)[2:])
	if want := answer.sign(s.mac("", updateMessage()), emptyAnswer(9)); string(got) != want {
		t.Errorf("answer\n%x, want\n%x", got, want)
	}
}

// TestTSIGWithBuilder answers as a server does, within the limit of UDP.
func TestTSIGWithBuilder(t *testing.T) {
	s, key := newSigner(t, TSIGHMACSHA256)
	m := unpack(t, s.sign("", header(0x0100, 1)+question))
	ts, err := m.VerifyTSIG(unixTime(tsigNow), finder(key))
	must(t, err)
	buf := make([]byte, MinUDPSize)
	var b Builder
	start := func() {
		b.Reset(buf, Header{ID: m.Header.ID, Response: true, Authoritative: true})
		must(t, b.Reserve(ts.Len()))
		must(t, b.AddQuestion(m.Question))
	}
	start()
	for b.AddRecord(SectionAnswer, Record{m.Question.Name, TypeA, ClassIN, 60, []byte{192, 0, 2, 1}}) == nil {
	}
	if !b.Header.Truncated {
		t.Fatal("the answer is not truncated")
	}
	start() // RFC 8945, section 5.3: only the question and TSIG
	b.Header.Truncated = true
	msg := finish(t, &b)
	plain := string(msg)
	msg, err = ts.Sign(msg, unixTime(tsigNow))
	must(t, err)
	if want := s.sign(s.mac("", header(0x0100, 1)+question), plain); string(msg) != want {
		t.Errorf("answer\n%x, want\n%x", msg, want)
	}
	if &msg[0] != &buf[0] {
		t.Error("Sign left the buffer, whose space was reserved")
	}

	if _, err := ts.Sign(make([]byte, headerLen-1), unixTime(tsigNow)); !errors.Is(err, ErrHeader) {
		t.Errorf("Sign without a header: %v", err)
	}
	if _, err := ts.Sign(make([]byte, MaxMessageLen-ts.Len()+1), unixTime(tsigNow)); !errors.Is(err, ErrNoSpace) {
		t.Errorf("Sign without space: %v", err)
	}
}

func TestTSIGAlgorithms(t *testing.T) {
	for name, want := range map[string]TSIGAlgorithm{
		"hmac-sha256": TSIGHMACSHA256, "HMAC-SHA512": TSIGHMACSHA512,
	} {
		a, err := ParseTSIGAlgorithm(name)
		if err != nil || a != want || a.String() != strings.ToLower(name) {
			t.Errorf("%s: %v, %v", name, a, err)
		}
	}
	for _, name := range []string{"", "hmac-sha1", "hmac-md5.sig-alg.reg.int", "hmac-sha256.", "hmac-\u017fha256", "unknown"} {
		if a, err := ParseTSIGAlgorithm(name); !errors.Is(err, ErrTSIGAlgorithm) || a != 0 {
			t.Errorf("%q: %v, %v", name, a, err)
		}
	}
	n := mustName(t, "k.example")
	for _, a := range []TSIGAlgorithm{0, 3, 255} {
		if a.String() != "unknown" || a.Size() != 0 {
			t.Errorf("algorithm %d: %v, %d", uint8(a), a, a.Size())
		}
		if k, err := NewTSIGKey(n, a, make([]byte, 200)); !errors.Is(err, ErrTSIGAlgorithm) || k != nil {
			t.Errorf("key of algorithm %d: %v, %v", uint8(a), k, err)
		}
	}
	for a, size := range map[TSIGAlgorithm]int{TSIGHMACSHA256: 32, TSIGHMACSHA512: 64} {
		if k, err := NewTSIGKey(n, a, make([]byte, size-1)); !errors.Is(err, ErrTSIGSecret) || k != nil {
			t.Errorf("%v with a short secret: %v, %v", a, k, err)
		}
		k, err := NewTSIGKey(n, a, make([]byte, size))
		must(t, err)
		if k.Name() != n || k.Algorithm() != a {
			t.Errorf("key = %v", k)
		}
	}
}

// TestTSIGKeyCopiesSecret changes the bytes given to NewTSIGKey, as a caller that clears them.
func TestTSIGKeyCopiesSecret(t *testing.T) {
	s, _ := newSigner(t, TSIGHMACSHA256)
	given := bytes.Clone(s.secret)
	key, err := NewTSIGKey(mustName(t, "host.example"), TSIGHMACSHA256, given)
	must(t, err)
	clear(given)
	if _, err := unpack(t, s.sign("", updateMessage())).VerifyTSIG(unixTime(tsigNow), finder(key)); err != nil {
		t.Error(err)
	}
}

func TestTSIGSecretIsNotShown(t *testing.T) {
	s, key := newSigner(t, TSIGHMACSHA256)
	ts, err := unpack(t, s.sign("", updateMessage())).VerifyTSIG(unixTime(tsigNow), finder(key))
	must(t, err)
	if got, want := key.String(), "TSIG key host.example. (hmac-sha256)"; got != want {
		t.Errorf("String = %q, want %q", got, want)
	}
	type holder struct {
		Key     TSIGKey
		Pointer *TSIGKey
		key     TSIGKey
		pointer *TSIGKey
		list    []TSIGKey
		byName  map[string]TSIGKey
		any     any
		ts      TSIG
	}
	h := holder{*key, key, *key, key, []TSIGKey{*key}, map[string]TSIGKey{"k": *key}, *key, ts}
	var texts []string
	for _, v := range []any{key, *key, h, &h, ts, &ts, []*TSIGKey{key}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "% x", "%d", "%o", "%c", "%U", "%t"} {
			texts = append(texts, fmt.Sprintf(verb, v))
		}
		j, err := json.Marshal(v)
		must(t, err)
		texts = append(texts, string(j))
	}
	for _, e := range []error{ErrNoTSIG, ErrTSIGAlgorithm, ErrTSIGSecret, errTSIGFormat, TSIGBadKey, TSIGBadSig, TSIGBadTime, TSIGError(1)} {
		texts = append(texts, e.Error())
	}
	// Eight bytes of the secret, in any form that a verb or an encoding gives.
	part := s.secret[8:16]
	forms := []string{
		string(part), string(s.secret), hex.EncodeToString(part), strings.ToUpper(hex.EncodeToString(part)),
		strings.Trim(fmt.Sprintf("% x", part), "[]"), strings.Trim(fmt.Sprintf("%d", part), "[]"),
		strings.Trim(fmt.Sprintf("%o", part), "[]"), strings.Trim(fmt.Sprintf("%#v", part), "[]byte{}"),
		strings.Trim(fmt.Sprintf("%U", part), "[]"), strings.Trim(fmt.Sprintf("%c", part), "[]"),
		base64.StdEncoding.EncodeToString(s.secret)[:24],
	}
	for _, text := range texts {
		for _, form := range forms {
			if strings.Contains(text, form) {
				t.Fatalf("the secret is in %q, as %q", text, form)
			}
		}
	}
	// The same search finds the secret where it is shown.
	if shown := fmt.Sprintf("%v", struct{ b []byte }{s.secret}); !slices.ContainsFunc(forms,
		func(form string) bool { return strings.Contains(shown, form) }) {
		t.Error("the search does not find a secret that is shown")
	}
}

// TestTSIGCost gives what an anonymous client can send at most, and limits the memory.
func TestTSIGCost(t *testing.T) {
	s, key := newSigner(t, TSIGHMACSHA256)
	s.other = strings.Repeat("x", 60000)
	unsigned := s
	unsigned.name = "\x05other\x07example\x00"
	for name, msg := range map[string]string{
		"signed":      s.sign("", updateMessage()),
		"unknown key": unsigned.sign("", updateMessage()),
		"malformed":   withRecord(updateMessage(), rr(s.name, TypeTSIG, ClassANY, 0, strings.Repeat("\x00", 60000))),
	} {
		m, find, now := unpack(t, msg), finder(key), unixTime(tsigNow)
		const rounds = 50
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range rounds {
			_, _ = m.VerifyTSIG(now, find)
		}
		runtime.ReadMemStats(&after)
		if used := (after.TotalAlloc - before.TotalAlloc) / rounds; used > 4096 {
			t.Errorf("%s: verifying a message of %d bytes takes %d bytes of memory", name, len(msg), used)
		}
	}
}

// TestTSIGChangedBuffer changes the message after Unpack, a defect of the caller that must not
// stop the process.
func TestTSIGChangedBuffer(t *testing.T) {
	s, key := newSigner(t, TSIGHMACSHA256)
	msg := []byte(s.sign("", updateMessage()))
	_, start, _ := unpack(t, string(msg)).TSIG()
	for i := range msg {
		m := new(Message)
		must(t, m.Unpack(msg))
		original := msg[i]
		for _, c := range []byte{0, 0x3f, 0xc0, 0xff} {
			msg[i] = c
			_, err := m.VerifyTSIG(unixTime(tsigNow), finder(key))
			if i == start && c == 0xff && !errors.Is(err, ErrFormat) {
				t.Errorf("with a bad pointer as the name: %v", err)
			}
		}
		msg[i] = original
	}
}

func FuzzTSIG(f *testing.F) {
	secret := bytes.Repeat([]byte{0xaa}, 131) // RFC 4231, test cases 6 and 7
	s := tsigSigner{name: wireKey, algorithm: wireSHA512, class: ClassANY, fudge: 300, hash: sha512.New, secret: secret}
	key, err := NewTSIGKey(mustName(f, "host.example"), TSIGHMACSHA512, secret)
	must(f, err)
	s.time = tsigNow
	f.Add([]byte(updateMessage()), uint64(tsigNow), uint16(300), []byte(nil), uint8(0), uint16(40), byte(1))
	f.Add([]byte(s.sign("", updateMessage())), uint64(tsigNow+301), uint16(300), []byte("other"), uint8(32), uint16(60), byte(0xc0))
	f.Add([]byte(withRecord(updateMessage(), s.record("\x12\x34", ""))), uint64(0), uint16(0), []byte(nil), uint8(33), uint16(11), byte(255))
	f.Fuzz(func(t *testing.T, msg []byte, signed uint64, fudge uint16, other []byte, cut uint8, pos uint16, value byte) {
		m := new(Message)
		if m.Unpack(msg) != nil {
			return
		}
		given := bytes.Clone(msg)
		ts, err := m.VerifyTSIG(unixTime(tsigNow), finder(key))
		if !bytes.Equal(msg, given) {
			t.Fatal("VerifyTSIG changed the message")
		}
		checkTSIGAnswer(t, ts, err)

		if _, _, ok := m.TSIG(); !ok && len(msg)+len(other) < MaxMessageLen-200 && binary.BigEndian.Uint16(msg[10:]) < 0xffff {
			s := s
			cut %= sha512.Size + 1
			s.time, s.fudge, s.other, s.cut = signed&(1<<48-1), fudge, string(other), int(cut)
			good := s.sign("", string(msg[:len(msg):len(msg)]))
			m := unpack(t, good)
			ts, err := m.VerifyTSIG(unixTime(tsigNow), finder(key))
			distance := max(s.time, tsigNow) - min(s.time, tsigNow)
			switch {
			case cut > 32:
				if !errors.Is(err, ErrFormat) {
					t.Fatalf("a MAC cut by %d: %v", cut, err)
				}
			case distance > uint64(min(fudge, 300)):
				if !errors.Is(err, TSIGBadTime) {
					t.Fatalf("signed %d s away: %v", distance, err)
				}
			case err != nil:
				t.Fatalf("a message signed by the rules: %v\n%x", err, good)
			}
			checkTSIGAnswer(t, ts, err)
			if cut <= 32 && ts.macLen != sha512.Size-int(cut) {
				t.Fatalf("a MAC cut by %d, and the one of the answer has %d bytes", cut, ts.macLen)
			}
			// Without the key, the length of the MAC does not matter.
			if _, err := m.VerifyTSIG(unixTime(tsigNow), finder()); !errors.Is(err, TSIGBadKey) {
				t.Fatalf("with an unknown key and a MAC cut by %d: %v", cut, err)
			}
			msg = []byte(good)
		}
		// A buffer that changes after Unpack is a defect of the caller, not a reason to stop.
		if m.Unpack(msg) == nil && int(pos) < len(msg) {
			msg[pos] ^= value
			ts, err := m.VerifyTSIG(unixTime(tsigNow), finder(key))
			checkTSIGAnswer(t, ts, err)
		}
	})
}

// checkTSIGAnswer checks that the answer has a TSIG record when it has to, and can be read.
func checkTSIGAnswer(t *testing.T, ts TSIG, err error) {
	t.Helper()
	var code TSIGError
	refused := errors.As(err, &code)
	answer, signErr := ts.Sign([]byte(emptyAnswer(0)), unixTime(tsigNow))
	if signErr != nil || len(answer) != len(emptyAnswer(0))+ts.Len() {
		t.Fatalf("Sign: %v, %d bytes, Len is %d", signErr, len(answer), ts.Len())
	}
	r, _, ok := unpack(t, string(answer)).TSIG()
	if ok != (err == nil || refused) {
		t.Fatalf("after %v, the answer has TSIG: %v", err, ok)
	}
	if _, stamped := ts.Stamp(); stamped != (err == nil) {
		t.Fatalf("after %v, the message has a stamp: %v", err, stamped)
	}
	if signed := err == nil || code == TSIGBadTime; signed != (ts.key != nil) || signed != (ts.macLen > 0) {
		t.Fatalf("after %v, the answer has a MAC of %d bytes", err, ts.macLen)
	}
	if ok && (r.Class != ClassANY || r.TTL != 0) {
		t.Fatalf("record %+v", r)
	}
}

func TestTSIGReserveNearMaxNames(t *testing.T) {
	// Near-255-byte key name and near-255-byte question name on a 512-byte UDP limit.
	longLabel := strings.Repeat("a", 63)
	longName := mustName(t, longLabel+"."+longLabel+"."+longLabel+"."+strings.Repeat("b", 60))
	if longName.Len() != 254 {
		t.Fatalf("longName.Len() = %d, want 254", longName.Len())
	}
	secret := bytes.Repeat([]byte{0x55}, 64)
	key, err := NewTSIGKey(longName, TSIGHMACSHA512, secret)
	must(t, err)

	signer := tsigSigner{
		name: string(longName.AppendWire(nil)), algorithm: wireSHA512,
		class: ClassANY, time: tsigNow, fudge: 300, hash: sha512.New, secret: secret,
	}
	var qb Builder
	qb.Reset(make([]byte, MaxMessageLen), Header{ID: 0x3333})
	must(t, qb.AddQuestion(Question{Name: longName, Type: TypeTXT, Class: ClassIN}))
	req := signer.sign("", string(finish(t, &qb)))

	m := unpack(t, req)
	if !m.HasTSIG() {
		t.Fatal("HasTSIG = false")
	}
	ts, err := m.VerifyTSIG(unixTime(tsigNow), finder(key))
	must(t, err)

	// Calling Repeated increases Len() by 6 bytes and must happen before Reserve.
	beforeLen := ts.Len()
	if !errors.Is(ts.Repeated(), TSIGBadTime) {
		t.Fatal("Repeated did not return TSIGBadTime")
	}
	if ts.Len() != beforeLen+6 {
		t.Fatalf("Len after Repeated = %d, want %d", ts.Len(), beforeLen+6)
	}

	// On a 512-byte buffer, Header + TSIG fits, but adding the 254-byte Question returns ErrNoSpace.
	var b Builder
	buf := make([]byte, MinUDPSize)
	b.Reset(buf, Header{ID: 0x3333, Response: true, RCode: RCodeNotAuth})
	must(t, b.Reserve(ts.Len()))
	if err := b.AddQuestion(m.Question); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("AddQuestion = %v, want ErrNoSpace", err)
	}
	b.Header.Truncated = true
	plain := finish(t, &b)
	signed, err := ts.Sign(plain, unixTime(tsigNow))
	must(t, err)
	if len(signed) > MinUDPSize {
		t.Fatalf("signed response = %d bytes, exceeds %d", len(signed), MinUDPSize)
	}
	var check Message
	must(t, check.Unpack(signed))
	if !check.Header.Truncated || !check.HasTSIG() || check.HasQuestion {
		t.Fatalf("unexpected signed response: TC=%v HasTSIG=%v HasQuestion=%v",
			check.Header.Truncated, check.HasTSIG(), check.HasQuestion)
	}
}

func TestValidTSIGFormat(t *testing.T) {
	s256, _ := newSigner(t, TSIGHMACSHA256)
	s512, _ := newSigner(t, TSIGHMACSHA512)
	plain := updateMessage()
	data := func(s tsigSigner) string {
		r := s.record(plain[:2], s.mac("", plain))
		return r[len(s.name)+recordFixedLen:]
	}
	change := func(f func(s *tsigSigner)) string {
		s := s256
		f(&s)
		return s.sign("", plain)
	}
	raw := func(rdata string) string { return withRecord(plain, rr(s256.name, TypeTSIG, ClassANY, 0, rdata)) }

	validCases := map[string]string{
		"hmac-sha256": s256.sign("", plain),
		"hmac-sha512": s512.sign("", plain),
		"unknown algorithm passthrough": func() string {
			s := s256
			s.algorithm = "\x09hmac-sha1\x00"
			return s.sign("", plain)
		}(),
	}
	for name, msg := range validCases {
		m := unpack(t, msg)
		if !m.ValidTSIGFormat() {
			t.Errorf("%s: ValidTSIGFormat() = false, want true", name)
		}
	}

	invalidCases := map[string]string{
		"no TSIG":              plain,
		"RDLENGTH 0":           raw(""),
		"class IN":             change(func(s *tsigSigner) { s.class = ClassIN }),
		"TTL 1":                change(func(s *tsigSigner) { s.ttl = 1 }),
		"negative TTL":         change(func(s *tsigSigner) { s.ttl = 1 << 31 }),
		"non-zero error":       change(func(s *tsigSigner) { s.err = 18 }),
		"compressed algorithm": raw("\xc0\x0c" + data(s256)[len(wireSHA256):]),
		"truncated RDATA":      raw(data(s256)[:12]),
		"trailing byte":        raw(data(s256) + "\x00"),
		"empty MAC":            withRecord(plain, s256.record(plain[:2], "")),
	}
	for name, msg := range invalidCases {
		m := unpack(t, msg)
		if m.ValidTSIGFormat() {
			t.Errorf("%s: ValidTSIGFormat() = true, want false", name)
		}
	}
}

func BenchmarkVerifyTSIG(b *testing.B) {
	s, key := newSigner(b, TSIGHMACSHA256)
	wrong, unknown := s, s
	wrong.secret = bytes.Repeat([]byte{1}, 32)
	unknown.name = "\x04none\x07example\x00"
	large := s
	large.other = strings.Repeat("x", 65000)
	for _, tt := range []struct {
		name   string
		signer tsigSigner
	}{{"right", s}, {"wrong secret", wrong}, {"unknown key", unknown}, {"64 KB", large}} {
		b.Run(tt.name, func(b *testing.B) {
			m, find, now := unpack(b, tt.signer.sign("", updateMessage())), finder(key), unixTime(tsigNow)
			b.ReportAllocs()
			for b.Loop() {
				_, _ = m.VerifyTSIG(now, find)
			}
		})
	}
}

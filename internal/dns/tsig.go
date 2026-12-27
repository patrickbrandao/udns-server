package dns

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"time"
)

const (
	// TSIGTolerance is how far the time of a signed message may be from the time of the
	// server (specs/013; the value that RFC 8945, section 10, recommends).
	TSIGTolerance = 300 * time.Second

	// tsigFudge is the tolerance, in the field of the record.
	tsigFudge = uint16(TSIGTolerance / time.Second)
	// tsigFixedLen is the length of the data of a TSIG record without the name of the
	// algorithm, the MAC and the other data (RFC 8945, section 4.2).
	tsigFixedLen = 16
	// tsigTimeLen is the length of a time in a TSIG record.
	tsigTimeLen = 6
	// maxTSIGTime is the largest time that fits in it.
	maxTSIGTime = 1<<(8*tsigTimeLen) - 1
	// minTSIGMAC is the smallest length of a truncated MAC, when half of the whole MAC is
	// not larger (RFC 8945, section 5.2.2.1).
	minTSIGMAC = 10
)

const errTSIGFormat = formatError("TSIG record that does not fit its format")

// Errors of TSIG that are not in an answer.
var (
	// ErrNoTSIG means that the message is not signed.
	ErrNoTSIG = errors.New("dns: message without TSIG")
	// ErrTSIGAlgorithm means that the algorithm is not one of those of TSIGAlgorithm.
	ErrTSIGAlgorithm = errors.New("unknown TSIG algorithm; use hmac-sha256 or hmac-sha512")
	// ErrTSIGSecret means that the secret is shorter than what the algorithm gives
	// (RFC 8945, section 8).
	ErrTSIGSecret = errors.New("the TSIG secret is too short; it needs 32 bytes for hmac-sha256 and 64 for hmac-sha512")
)

// TSIGError is the reason why a signature was refused. It goes in the TSIG record of the
// answer, whose response code is RCodeNotAuth. The numbers are in the same registry as those
// of RCode, but 16 has two meanings: BADSIG here, BADVERS there.
type TSIGError uint16

// Errors of RFC 8945, section 3. There is no BADTRUNC: every length of MAC that the RFC allows
// is accepted.
const (
	TSIGBadSig  TSIGError = 16
	TSIGBadKey  TSIGError = 17
	TSIGBadTime TSIGError = 18
)

// Error returns the name of the error. It says nothing about the message or the key.
func (e TSIGError) Error() string {
	switch e {
	case TSIGBadSig:
		return "dns: TSIG refused: BADSIG, the signature does not match"
	case TSIGBadKey:
		return "dns: TSIG refused: BADKEY, unknown key or algorithm"
	case TSIGBadTime:
		return "dns: TSIG refused: BADTIME, signed at a time that is not accepted"
	default:
		return "dns: TSIG refused"
	}
}

// TSIGAlgorithm is an algorithm of TSIG. The zero value is none.
type TSIGAlgorithm uint8

// Algorithms that the server accepts (specs/013).
const (
	TSIGHMACSHA256 TSIGAlgorithm = iota + 1
	TSIGHMACSHA512
)

// tsigAlgorithms describes each algorithm: its name (RFC 8945, section 6), and its hash.
var tsigAlgorithms = [...]struct {
	text string
	name Name
	size int
	hash func() hash.Hash
}{
	TSIGHMACSHA256: {"hmac-sha256", Name{wire: "\x0bhmac-sha256"}, sha256.Size, sha256.New},
	TSIGHMACSHA512: {"hmac-sha512", Name{wire: "\x0bhmac-sha512"}, sha512.Size, sha512.New},
}

func (a TSIGAlgorithm) valid() bool { return a > 0 && int(a) < len(tsigAlgorithms) }

// String returns the name of the algorithm, without a dot at the end.
func (a TSIGAlgorithm) String() string {
	if !a.valid() {
		return "unknown"
	}
	return tsigAlgorithms[a].text
}

// Size returns the length of a whole MAC, which is also the smallest length of a secret.
func (a TSIGAlgorithm) Size() int {
	if !a.valid() {
		return 0
	}
	return tsigAlgorithms[a].size
}

// ParseTSIGAlgorithm reads what TSIGAlgorithm.String writes, in any case of ASCII letters.
func ParseTSIGAlgorithm(s string) (TSIGAlgorithm, error) {
	for i := range tsigAlgorithms {
		if a := TSIGAlgorithm(i & 0xff); a.valid() && equalFold(s, tsigAlgorithms[i].text) {
			return a, nil
		}
	}
	return 0, ErrTSIGAlgorithm
}

// tsigAlgorithmOf returns the algorithm with that name in a message, or zero.
func tsigAlgorithmOf(n Name) TSIGAlgorithm {
	for i := range tsigAlgorithms {
		if a := TSIGAlgorithm(i & 0xff); a.valid() && n.Equal(tsigAlgorithms[i].name) {
			return a
		}
	}
	return 0
}

// TSIGKey is a key of TSIG: a secret that the server shares with a client. It is immutable,
// and never shows its secret: not in text, whatever the verb of fmt, and not in JSON.
type TSIGKey struct {
	name      Name // in lower case
	algorithm TSIGAlgorithm
	// mac starts a MAC with the secret, which is nowhere else. It is a function because fmt
	// does not call the methods of a value in a field that is not exported: it prints what
	// is there, also behind a pointer with some verbs, but of a function only the address.
	mac func() hash.Hash
}

// macOf returns the mac of a key. It copies the secret.
func macOf(a TSIGAlgorithm, secret []byte) func() hash.Hash {
	secret = append([]byte(nil), secret...)
	return func() hash.Hash { return hmac.New(tsigAlgorithms[a].hash, secret) }
}

// NewTSIGKey returns the key with that name, which is used with that algorithm only (RFC 8945,
// section 10). It copies the secret.
func NewTSIGKey(name Name, a TSIGAlgorithm, secret []byte) (*TSIGKey, error) {
	if !a.valid() {
		return nil, ErrTSIGAlgorithm
	}
	if len(secret) < a.Size() {
		return nil, ErrTSIGSecret
	}
	return &TSIGKey{name: name.Lower(), algorithm: a, mac: macOf(a, secret)}, nil
}

// Name returns the name of the key, in lower case.
func (k TSIGKey) Name() Name { return k.name }

// Algorithm returns the algorithm of the key.
func (k TSIGKey) Algorithm() TSIGAlgorithm { return k.algorithm }

// String returns the name and the algorithm of the key.
func (k TSIGKey) String() string {
	return "TSIG key " + k.name.String() + " (" + k.algorithm.String() + ")"
}

// GoString is String, for the verb %#v.
func (k TSIGKey) GoString() string { return k.String() }

// noTSIGKeys has, for each algorithm, the key that takes the place of one that does not exist.
var noTSIGKeys = func() (keys [len(tsigAlgorithms)]TSIGKey) {
	for i := range keys {
		a := TSIGAlgorithm(i & 0xff)
		keys[i] = TSIGKey{algorithm: a, mac: macOf(a, make([]byte, a.Size()))}
	}
	return keys
}()

// TSIG is what the answer to a signed message needs of it. VerifyTSIG makes it. It keeps
// nothing of the buffer of the message.
//
// The zero value is the one of a message without TSIG, or with one that cannot be read, whose
// answer has none either (RFC 8945, section 5.3): Len is zero and Sign does nothing.
type TSIG struct {
	present   bool
	name      Name // of the key, as it came
	algorithm Name
	id        uint16 // of the message, before any forwarder changed it
	time      uint64 // when the message was signed
	fudge     uint16
	err       TSIGError // zero when the message was accepted

	// key is nil unless the MAC is right. Without it, the answer is not signed (RFC 8945,
	// section 5.3.2).
	key *TSIGKey
	// digest is the whole MAC of the message, of which the first macLen bytes came in it. The
	// MAC of the answer has the same length. Both are zero when key is nil.
	digest  [sha512.Size]byte
	macLen  int
	chained bool // true after the first chained response message (RFC 8945 §5.3.1)
}

// tsigRecord is a TSIG record that was read. Its slices are part of the message.
type tsigRecord struct {
	name      Name
	algorithm Name
	time      uint64
	fudge     uint16
	mac       []byte
	id        uint16
	err       uint16
	other     []byte
}

// VerifyTSIG verifies the TSIG record of a message that a client sent (RFC 8945, section 5.2).
// It has to come before any use of the records of the message. It is not cheap: for a DNS UPDATE
// with one record it takes about ten times as long as Unpack, and the time grows with the length
// of the message, all of which is signed. A limit on the messages of each client has to count it.
//
// find returns the key with a name, given in lower case, or nil. A key of another algorithm
// is the same as none. now is the time of the server.
//
// What to answer depends on the error:
//
//   - nil: the message is authentic, and the answer is signed;
//   - ErrNoTSIG: the message is not signed, and neither is the answer;
//   - an error that matches ErrFormat: FORMERR, without TSIG;
//   - a TSIGError: NOTAUTH, with the TSIG record that Sign makes: signed for TSIGBadTime, and
//     with an empty MAC for the others.
//
// The time is the only protection against a repeated message here: see Stamp.
//
// The work depends on the message, and not on whether the key exists: it is the same for a key
// that does not exist and for a wrong signature. The answer tells one from the other all the
// same, as the RFC requires.
func (m *Message) VerifyTSIG(now time.Time, find func(name Name) *TSIGKey) (TSIG, error) {
	if m.tsig == 0 {
		return TSIG{}, ErrNoTSIG
	}
	r, ok := m.readTSIG()
	if !ok {
		return TSIG{}, errTSIGFormat
	}
	a := tsigAlgorithmOf(r.algorithm)
	t := TSIG{present: true, name: r.name, algorithm: r.algorithm, id: r.id, time: r.time, fudge: r.fudge}
	if a == 0 {
		return t.refuse(TSIGBadKey)
	}
	name := r.name.Lower()
	key := find(name)
	known := key != nil && key.algorithm == a && key.name == name
	// The key is checked before the MAC (RFC 8945, section 5.2). A length that is not allowed
	// is refused without computing the MAC, with any key or none. An empty MAC is only for
	// answers (RFC 8945, section 5.2.2.1).
	if len(r.mac) > a.Size() || len(r.mac) < max(minTSIGMAC, a.Size()/2) {
		if !known {
			return t.refuse(TSIGBadKey)
		}
		return TSIG{}, errTSIGFormat
	}
	if !known {
		key = &noTSIGKeys[a]
	}
	signed := m.raw[:m.tsig]
	additional := binary.BigEndian.Uint16(signed[10:]) - 1
	key.sum(t.digest[:0], nil, signed, additional, &r)
	// In constant time: how long it takes must not tell how many bytes are right.
	match := hmac.Equal(r.mac, t.digest[:len(r.mac)])
	switch {
	case !known:
		return t.refuse(TSIGBadKey)
	case !match:
		return t.refuse(TSIGBadSig)
	}
	t.key, t.macLen = key, len(r.mac)
	// The client may ask for less tolerance than the server has, not for more.
	server := tsigTime(now)
	if max(server, t.time)-min(server, t.time) > uint64(min(t.fudge, tsigFudge)) {
		return t.refuse(TSIGBadTime)
	}
	return t, nil
}

// refuse returns t with the error. It clears the digest of a message that is not authentic: it
// is the signature that the message should have, which nobody else may know.
func (t TSIG) refuse(err TSIGError) (TSIG, error) {
	t.err = err
	if t.key == nil {
		t.digest = [sha512.Size]byte{}
	}
	return t, err
}

// ValidTSIGFormat reports whether the message carries a syntactically valid request TSIG record
// according to RFC 8945, section 4.2 (Class ANY, TTL 0, uncompressed algorithm name, well-formed
// RDATA, Error 0, and a non-empty MAC). Unlike VerifyTSIG, it does not require the key or algorithm
// to be locally known, allowing passthrough forwarders to reject malformed TSIG records with
// FORMERR before forwarding.
func (m *Message) ValidTSIGFormat() bool {
	if m.tsig == 0 {
		return false
	}
	r, ok := m.readTSIG()
	return ok && len(r.mac) > 0
}

// readTSIG reads the TSIG record, or returns false when its format is wrong (RFC 8945, section
// 4.2). The class and the TTL have a single value, and the name of the algorithm cannot be
// compressed. The record goes to the end of the message.
func (m *Message) readTSIG() (r tsigRecord, ok bool) {
	var buf nameBuffer
	n, off, err := readName(m.raw, m.tsig, len(m.raw), &buf, nil)
	if err != nil {
		return r, false
	}
	r.name = Name{wire: string(buf[:n])}
	f, err := readFixed(m.raw, off)
	if err != nil || f.typ != TypeTSIG || f.class != ClassANY || f.ttl != 0 {
		return r, false
	}
	data := m.raw[f.off:f.end]
	if n, ok = plainName(data); !ok || len(data)-(n+1) < tsigFixedLen {
		return r, false
	}
	r.algorithm = Name{wire: string(data[:n])}
	data = data[n+1:]
	r.time = uint64(binary.BigEndian.Uint16(data))<<32 | uint64(binary.BigEndian.Uint32(data[2:]))
	r.fudge = binary.BigEndian.Uint16(data[6:])
	size := int(binary.BigEndian.Uint16(data[8:]))
	if size > len(data)-tsigFixedLen {
		return r, false
	}
	r.mac = data[10 : 10+size]
	data = data[10+size:]
	r.id = binary.BigEndian.Uint16(data)
	r.err = binary.BigEndian.Uint16(data[2:])
	r.other = data[6:]
	// A request has no error (RFC 8945, section 4.2).
	return r, r.err == 0 && int(binary.BigEndian.Uint16(data[4:])) == len(r.other)
}

// sum appends to dst the MAC of a message (RFC 8945, section 4.3). msg is the message without
// the TSIG record, additional is what its count of additional records is without it, and
// request is the MAC of the message that it answers, if it is an answer. The ID that counts is
// the one in r.
func (k *TSIGKey) sum(dst, request, msg []byte, additional uint16, r *tsigRecord) []byte {
	h := k.mac()
	var buf [2*MaxNameLen + 32]byte
	b := buf[:0]
	if len(request) > 0 {
		b = binary.BigEndian.AppendUint16(b, uint16(len(request)&0xffff))
		b = append(b, request...)
	}
	b = binary.BigEndian.AppendUint16(b, r.id)
	b = append(b, msg[2:headerLen-2]...)
	b = binary.BigEndian.AppendUint16(b, additional)
	h.Write(b)
	h.Write(msg[headerLen:])

	b = append(r.name.appendLower(buf[:0]), 0)
	b = binary.BigEndian.AppendUint16(b, uint16(ClassANY))
	b = binary.BigEndian.AppendUint32(b, 0) // TTL
	b = append(r.algorithm.appendLower(b), 0)
	b = appendTSIGTime(b, r.time)
	b = binary.BigEndian.AppendUint16(b, r.fudge)
	b = binary.BigEndian.AppendUint16(b, r.err)
	b = binary.BigEndian.AppendUint16(b, uint16(len(r.other)&0xffff))
	h.Write(b)
	h.Write(r.other)
	return h.Sum(dst)
}

// sumTimers appends to dst the RFC 8945 §5.3.1 MAC for the 2nd+ message in a multi-message
// response chain: Prior MAC (len || mac) || DNS message (with original ID and ARCOUNT-1) ||
// TSIG Timers ONLY (Time Signed 6 B + Fudge 2 B).
func (k *TSIGKey) sumTimers(dst, priorMAC, msg []byte, additional uint16, r *tsigRecord) []byte {
	h := k.mac()
	if len(priorMAC) > 0 {
		var lbuf [2]byte
		binary.BigEndian.PutUint16(lbuf[:], uint16(len(priorMAC)&0xffff))
		h.Write(lbuf[:])
		h.Write(priorMAC)
	}
	var hdr [headerLen]byte
	binary.BigEndian.PutUint16(hdr[0:2], r.id)
	copy(hdr[2:headerLen-2], msg[2:headerLen-2])
	binary.BigEndian.PutUint16(hdr[headerLen-2:headerLen], additional)
	h.Write(hdr[:])
	h.Write(msg[headerLen:])

	var timers [tsigTimeLen + 2]byte
	tb := appendTSIGTime(timers[:0], r.time)
	tb = binary.BigEndian.AppendUint16(tb, r.fudge)
	h.Write(tb)
	return h.Sum(dst)
}

// TSIGStamp tells an accepted message from the others of the same key. Two stamps are equal, with
// ==, when one message is a repetition of the other.
type TSIGStamp struct {
	// Key is the name of the key, in lower case.
	Key Name
	// Time is when the client signed the message, in whole seconds and in UTC.
	Time time.Time
	// Digest is the whole MAC, computed here, with zeros after it if the algorithm gives less.
	// It is the same for every repetition of the message. The ID of the message and the MAC
	// that came in it are not, because a forwarder may change the ID, and anyone can cut the
	// MAC.
	Digest [sha512.Size]byte
}

// Stamp returns what a server keeps to refuse repetitions, and true, only for a message that was
// accepted. For any other, also one refused for its time, it returns the zero value and false:
// if the time of a message from a clock that is ahead were kept, every message of the key would
// be refused until then.
//
// A message can be repeated by who sees it, and VerifyTSIG accepts it again while its time is
// within the tolerance. A server that refuses repetitions keeps, for each key, the latest time
// and the digests of the messages with that time, and calls Repeated for a message with an
// earlier time (RFC 8945, section 5.2.3) or with one of those digests.
func (t *TSIG) Stamp() (TSIGStamp, bool) {
	if t.key == nil || t.err != 0 {
		return TSIGStamp{}, false
	}
	at := time.Unix(int64(t.time&maxTSIGTime), 0).UTC()
	return TSIGStamp{Key: t.key.name, Time: at, Digest: t.digest}, true
}

// Repeated refuses a message that VerifyTSIG accepted, because the server has seen it before
// or has seen a later one (RFC 8945, section 5.2.3). It returns TSIGBadTime, and the answer is
// the one of that error. From then on, the message has no Stamp.
func (t *TSIG) Repeated() error {
	if t.key == nil {
		return ErrNoTSIG
	}
	t.err = TSIGBadTime
	return TSIGBadTime
}

// Len returns the length of the TSIG record that Sign adds, for Builder.Reserve. Repeated
// changes it.
func (t *TSIG) Len() int {
	if !t.present {
		return 0
	}
	n := t.name.Len() + recordFixedLen + t.algorithm.Len() + tsigFixedLen + t.macLen
	if t.err == TSIGBadTime {
		n += tsigTimeLen
	}
	return n
}

// Sign appends the TSIG record to a finished answer to the message. now is the time of the
// server. The answer cannot change after it.
//
// The MAC is as long as the one of the message: RFC 8945, section 7, wants it at least that long,
// and the clients of BIND 9.20 refuse it longer than their key says. After TSIGBadKey and
// TSIGBadSig it is empty: the answer is not signed (RFC 8945, section 5.3.2).
func (t *TSIG) Sign(msg []byte, now time.Time) ([]byte, error) {
	if !t.present {
		return msg, nil
	}
	if len(msg) < headerLen {
		return msg, ErrHeader
	}
	r := tsigRecord{
		name: t.name, algorithm: t.algorithm, id: t.id, err: uint16(t.err),
		time: tsigTime(now), fudge: tsigFudge,
	}
	if t.err == TSIGBadTime {
		// The time of the client, so that it accepts the answer, and the one of the server,
		// so that it knows what is wrong (RFC 8945, section 5.2.3).
		var server [tsigTimeLen]byte
		r.other = appendTSIGTime(server[:0], r.time)
		r.time, r.fudge = t.time, t.fudge
	}
	if t.key != nil {
		var mac [sha512.Size]byte
		r.mac = t.key.sum(mac[:0], t.digest[:t.macLen], msg, binary.BigEndian.Uint16(msg[10:]), &r)[:t.macLen]
	}
	return AppendRecord(msg, Record{Name: r.name, Type: TypeTSIG, Class: ClassANY, Data: r.data()})
}

// KeyName returns the lowercase TSIG key name if the message was authenticated with TSIG.
func (t TSIG) KeyName() Name {
	if t.key == nil {
		return Name{}
	}
	return t.key.name
}

// SignChain appends a TSIG record to a message in a multi-message transfer stream (AXFR/IXFR)
// and updates the chaining digest for the next message per RFC 8945 §5.3.1: the first message
// includes all TSIG variables, and every subsequent message signs over Prior MAC || message ||
// TSIG Timers ONLY (Time Signed + Fudge).
func (t *TSIG) SignChain(msg []byte, now time.Time) ([]byte, error) {
	if !t.present {
		return msg, nil
	}
	if t.err != 0 {
		// TSIG error responses (e.g. TSIGBadTime) are never chained and follow RFC 8945 §5.2.3/§5.3.2.
		return t.Sign(msg, now)
	}
	if len(msg) < headerLen {
		return msg, ErrHeader
	}
	r := tsigRecord{
		name: t.name, algorithm: t.algorithm, id: t.id, err: uint16(t.err),
		time: tsigTime(now), fudge: tsigFudge,
	}
	var computed []byte
	var mac [sha512.Size]byte
	if t.key != nil {
		if !t.chained {
			computed = t.key.sum(mac[:0], t.digest[:t.macLen], msg, binary.BigEndian.Uint16(msg[10:]), &r)[:t.macLen]
		} else {
			computed = t.key.sumTimers(mac[:0], t.digest[:t.macLen], msg, binary.BigEndian.Uint16(msg[10:]), &r)[:t.macLen]
		}
		r.mac = computed
	}
	out, err := AppendRecord(msg, Record{Name: r.name, Type: TypeTSIG, Class: ClassANY, Data: r.data()})
	if err != nil {
		return nil, err
	}
	if t.key != nil {
		t.chained = true
		// Update running digest for subsequent message in the chain (RFC 8945 §5.3.1).
		copy(t.digest[:], computed)
	}
	return out, nil
}

// TSIGResponseVerifier verifies a single- or multi-message DNS response stream signed with
// TSIG per RFC 8945 §5.3.1, accumulating every unsigned intermediate message (up to 99 in a
// row) into the running HMAC and verifying subsequent signed messages with Timers-Only
// variables.
type TSIGResponseVerifier struct {
	key         *TSIGKey
	h           hash.Hash
	priorMAC    []byte
	msgCount    int
	unsignedRun int
	inited      bool
	failed      bool
}

// NewResponseVerifier starts stateful TSIG verification of a DNS response stream answering a
// request whose TSIG MAC was requestMAC (RFC 8945 §5.3.1).
func (k *TSIGKey) NewResponseVerifier(requestMAC []byte) *TSIGResponseVerifier {
	return &TSIGResponseVerifier{
		key:      k,
		priorMAC: append([]byte(nil), requestMAC...),
	}
}

// Verify unpacks msg and verifies it as the next message in the response stream.
func (v *TSIGResponseVerifier) Verify(msg []byte, now time.Time) error {
	var m Message
	if err := m.Unpack(msg); err != nil {
		if v != nil {
			v.failed = true
		}
		return err
	}
	return v.VerifyMessage(&m, now)
}

// VerifyMessage verifies an already-unpacked response message as the next frame in the stream.
func (v *TSIGResponseVerifier) VerifyMessage(m *Message, now time.Time) error {
	if v == nil || v.key == nil {
		return ErrNoTSIG
	}
	if v.failed {
		return TSIGBadSig
	}
	if m == nil || len(m.raw) < headerLen {
		v.failed = true
		return ErrHeader
	}
	if !m.HasTSIG() {
		// RFC 8945 §5.3.1: first message MUST be signed; at most 99 consecutive unsigned
		// messages may appear between signed messages (at most 100 messages since last TSIG).
		if v.msgCount == 0 || v.unsignedRun >= 99 {
			v.failed = true
			return ErrNoTSIG
		}
		if !v.inited {
			v.h = v.key.mac()
			if len(v.priorMAC) > 0 {
				var lbuf [2]byte
				binary.BigEndian.PutUint16(lbuf[:], uint16(len(v.priorMAC)&0xffff))
				v.h.Write(lbuf[:])
				v.h.Write(v.priorMAC)
			}
			v.inited = true
		}
		v.h.Write(m.raw)
		v.unsignedRun++
		v.msgCount++
		return nil
	}

	r, ok := m.readTSIGResponse()
	if !ok {
		v.failed = true
		return errTSIGFormat
	}
	a := tsigAlgorithmOf(r.algorithm)
	if a != v.key.algorithm || !r.name.Equal(v.key.name) {
		v.failed = true
		return TSIGBadKey
	}
	if len(r.mac) > a.Size() || len(r.mac) < max(minTSIGMAC, a.Size()/2) {
		v.failed = true
		return TSIGBadSig
	}
	signed := m.raw[:m.tsig]
	additional := binary.BigEndian.Uint16(signed[10:]) - 1
	var want [sha512.Size]byte
	var got []byte
	if v.msgCount == 0 {
		got = v.key.sum(want[:0], v.priorMAC, signed, additional, &r)
	} else {
		if !v.inited {
			v.h = v.key.mac()
			if len(v.priorMAC) > 0 {
				var lbuf [2]byte
				binary.BigEndian.PutUint16(lbuf[:], uint16(len(v.priorMAC)&0xffff))
				v.h.Write(lbuf[:])
				v.h.Write(v.priorMAC)
			}
		}
		var hdr [headerLen]byte
		binary.BigEndian.PutUint16(hdr[0:2], r.id)
		copy(hdr[2:headerLen-2], signed[2:headerLen-2])
		binary.BigEndian.PutUint16(hdr[headerLen-2:headerLen], additional)
		v.h.Write(hdr[:])
		v.h.Write(signed[headerLen:])
		var timers [tsigTimeLen + 2]byte
		tb := appendTSIGTime(timers[:0], r.time)
		tb = binary.BigEndian.AppendUint16(tb, r.fudge)
		v.h.Write(tb)
		got = v.h.Sum(want[:0])
	}
	if !hmac.Equal(r.mac, got[:len(r.mac)]) {
		v.failed = true
		return TSIGBadSig
	}
	if r.err != 0 {
		v.failed = true
		return TSIGError(r.err)
	}
	if v.msgCount > 0 && len(r.other) != 0 {
		// Timers-Only HMAC (RFC 8945 §5.3.1) does not cover Other Data, which MUST be empty when Error == 0.
		v.failed = true
		return errTSIGFormat
	}
	server := tsigTime(now)
	if max(server, r.time)-min(server, r.time) > uint64(min(r.fudge, tsigFudge)) {
		v.failed = true
		return TSIGBadTime
	}
	v.priorMAC = append(v.priorMAC[:0], got[:len(r.mac)]...)
	v.h = nil
	v.inited = false
	v.unsignedRun = 0
	v.msgCount++
	return nil
}

// UnsignedRun reports how many consecutive trailing messages have not yet been covered by a TSIG RR.
func (v *TSIGResponseVerifier) UnsignedRun() int {
	if v == nil {
		return 0
	}
	return v.unsignedRun
}

// Finish confirms that at least one message was verified and the final message carried a valid TSIG.
func (v *TSIGResponseVerifier) Finish() error {
	if v == nil {
		return nil
	}
	if v.failed {
		return TSIGBadSig
	}
	if v.msgCount == 0 || v.unsignedRun > 0 {
		return ErrNoTSIG
	}
	return nil
}

// ReserveLen returns the exact wire length of a TSIG record signed by key k (for Builder.Reserve).
func (k *TSIGKey) ReserveLen() int {
	if k == nil {
		return 0
	}
	alg := tsigAlgorithmName(k.algorithm)
	return k.name.Len() + recordFixedLen + alg.Len() + tsigFixedLen + k.algorithm.Size()
}

// SignRequest signs an outgoing DNS request (AXFR, IXFR, SOA, NOTIFY, UPDATE) with key k
// and returns the signed wire message and the computed MAC for response verification.
func (k *TSIGKey) SignRequest(msg []byte, now time.Time) (signed []byte, macOut []byte, err error) {
	if k == nil {
		return msg, nil, nil
	}
	if len(msg) < headerLen {
		return nil, nil, ErrHeader
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	r := tsigRecord{
		name:      k.name,
		algorithm: tsigAlgorithmName(k.algorithm),
		id:        id,
		time:      tsigTime(now),
		fudge:     tsigFudge,
	}
	var mac [sha512.Size]byte
	computed := k.sum(mac[:0], nil, msg, binary.BigEndian.Uint16(msg[10:]), &r)
	r.mac = computed
	macCopy := append([]byte(nil), computed...)
	out, err := AppendRecord(msg, Record{Name: r.name, Type: TypeTSIG, Class: ClassANY, Data: r.data()})
	if err != nil {
		return nil, nil, err
	}
	return out, macCopy, nil
}

// VerifyResponse verifies a single-message TSIG-signed DNS response (or the first response
// message) using the request MAC reqMAC (all TSIG variables per RFC 8945 §5.3). For
// multi-message AXFR/IXFR transfer streams, use NewResponseVerifier per RFC 8945 §5.3.1.
func (k *TSIGKey) VerifyResponse(msg, reqMAC []byte, now time.Time) ([]byte, error) {
	if k == nil {
		return nil, ErrNoTSIG
	}
	var m Message
	if err := m.Unpack(msg); err != nil {
		return nil, err
	}
	if m.tsig == 0 {
		return nil, ErrNoTSIG
	}
	r, ok := m.readTSIGResponse()
	if !ok {
		return nil, errTSIGFormat
	}
	a := tsigAlgorithmOf(r.algorithm)
	if a != k.algorithm || !r.name.Equal(k.name) {
		return nil, TSIGBadKey
	}
	if len(r.mac) > a.Size() || len(r.mac) < max(minTSIGMAC, a.Size()/2) {
		return nil, TSIGBadSig
	}
	signed := m.raw[:m.tsig]
	additional := binary.BigEndian.Uint16(signed[10:]) - 1
	var want [sha512.Size]byte
	got := k.sum(want[:0], reqMAC, signed, additional, &r)
	if !hmac.Equal(r.mac, got[:len(r.mac)]) {
		return nil, TSIGBadSig
	}
	if r.err != 0 {
		return nil, TSIGError(r.err)
	}
	server := tsigTime(now)
	if max(server, r.time)-min(server, r.time) > uint64(min(r.fudge, tsigFudge)) {
		return nil, TSIGBadTime
	}
	return append([]byte(nil), got[:len(r.mac)]...), nil
}

// readTSIGResponse parses a TSIG RR in a response (allowing non-zero r.err).
func (m *Message) readTSIGResponse() (r tsigRecord, ok bool) {
	var buf nameBuffer
	n, off, err := readName(m.raw, m.tsig, len(m.raw), &buf, nil)
	if err != nil {
		return r, false
	}
	r.name = Name{wire: string(buf[:n])}
	f, err := readFixed(m.raw, off)
	if err != nil || f.class != ClassANY || f.ttl != 0 {
		return r, false
	}
	data := m.raw[f.off:f.end]
	if n, ok = plainName(data); !ok || len(data)-(n+1) < tsigFixedLen {
		return r, false
	}
	r.algorithm = Name{wire: string(data[:n])}
	data = data[n+1:]
	r.time = uint64(binary.BigEndian.Uint16(data))<<32 | uint64(binary.BigEndian.Uint32(data[2:]))
	r.fudge = binary.BigEndian.Uint16(data[6:])
	size := int(binary.BigEndian.Uint16(data[8:]))
	if size > len(data)-tsigFixedLen {
		return r, false
	}
	r.mac = data[10 : 10+size]
	data = data[10+size:]
	r.id = binary.BigEndian.Uint16(data)
	r.err = binary.BigEndian.Uint16(data[2:])
	r.other = data[6:]
	return r, int(binary.BigEndian.Uint16(data[4:])) == len(r.other)
}

func tsigAlgorithmName(a TSIGAlgorithm) Name {
	for i := range tsigAlgorithms {
		if TSIGAlgorithm(i&0xff) == a {
			return tsigAlgorithms[i].name
		}
	}
	return Name{}
}

// data returns the data of the record.
func (r *tsigRecord) data() []byte {
	b := make([]byte, 0, r.algorithm.Len()+tsigFixedLen+len(r.mac)+len(r.other))
	b = r.algorithm.AppendWire(b)
	b = appendTSIGTime(b, r.time)
	b = binary.BigEndian.AppendUint16(b, r.fudge)
	b = binary.BigEndian.AppendUint16(b, uint16(len(r.mac)&0xffff))
	b = append(b, r.mac...)
	b = binary.BigEndian.AppendUint16(b, r.id)
	b = binary.BigEndian.AppendUint16(b, r.err)
	b = binary.BigEndian.AppendUint16(b, uint16(len(r.other)&0xffff))
	return append(b, r.other...)
}

// tsigTime returns the time in the form of a TSIG record: seconds since 1970, in 48 bits.
func tsigTime(t time.Time) uint64 {
	return uint64(min(max(t.Unix(), 0), maxTSIGTime))
}

func appendTSIGTime(b []byte, t uint64) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(t>>32&0xffff))
	return binary.BigEndian.AppendUint32(b, uint32(t&0xffffffff))
}

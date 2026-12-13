package dns

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unsafe"
)

// header returns a header with the given flags and counts.
func header(flags uint16, counts ...uint16) string {
	b := binary.BigEndian.AppendUint16(nil, 0x1234)
	b = binary.BigEndian.AppendUint16(b, flags)
	for i := range 4 {
		var c uint16
		if i < len(counts) {
			c = counts[i]
		}
		b = binary.BigEndian.AppendUint16(b, c)
	}
	return string(b)
}

// rr returns a record with the name, already in the format of the message.
func rr(name string, t Type, class Class, ttl uint32, data string) string {
	b := binary.BigEndian.AppendUint16([]byte(name), uint16(t))
	b = binary.BigEndian.AppendUint16(b, uint16(class))
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)&0xffff))
	return string(b) + data
}

const (
	qname    = "\x07example\x03com\x00" // at offset 12 after a header
	question = qname + "\x00\x01\x00\x01"
	toQName  = "\xc0\x0c"
)

// opt returns an OPT record.
func opt(size uint16, ttl uint32, options string) string {
	return rr("\x00", TypeOPT, Class(size), ttl, options)
}

func unpack(t testing.TB, msg string) *Message {
	t.Helper()
	m := new(Message)
	if err := m.Unpack([]byte(msg)); err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	return m
}

func TestUnpackQuery(t *testing.T) {
	cookie := "\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08"
	unknown := "\xff\xf0\x00\x00"
	m := unpack(t, header(0x0120, 1, 0, 0, 1)+question+opt(1232, 1<<15|1<<3, cookie+unknown))
	want := Header{ID: 0x1234, RecursionDesired: true, AuthenticData: true}
	if m.Header != want {
		t.Errorf("header = %+v, want %+v", m.Header, want)
	}
	if !m.HasQuestion || m.Question != (Question{mustName(t, "example.com"), TypeA, ClassIN}) {
		t.Errorf("question = %v %+v", m.HasQuestion, m.Question)
	}
	if !m.HasEDNS || m.EDNS.UDPSize != 1232 || m.EDNS.Version != 0 || !m.EDNS.DO ||
		string(m.EDNS.Options) != cookie+unknown {
		t.Errorf("EDNS = %v %+v", m.HasEDNS, m.EDNS)
	}
	var codes []uint16
	for code, data := range m.EDNS.Options.All() {
		codes = append(codes, code, uint16(len(data)&0xffff))
	}
	if !slices.Equal(codes, []uint16{10, 8, 0xfff0, 0}) {
		t.Errorf("options = %v", codes)
	}
	if m.Len(SectionAdditional) != 0 {
		t.Error("OPT counted as a record")
	}
	for r := range m.Records(SectionAdditional) {
		t.Errorf("OPT returned as a record: %+v", r)
	}
	if _, _, ok := m.TSIG(); ok {
		t.Error("TSIG in a message without it")
	}
}

func TestHeaderBits(t *testing.T) {
	for bits := range uint32(1 << 16) {
		msg := []byte(header(uint16(bits & 0xffff)))
		h := readHeader(msg)
		h.put(msg)
		if got, want := binary.BigEndian.Uint16(msg[2:]), uint16(bits&0xffbf); got != want {
			t.Fatalf("flags %04x came out as %04x, want %04x", bits, got, want)
		}
	}
	h := readHeader([]byte(header(0xac15)))
	if h != (Header{ID: 0x1234, Response: true, Opcode: OpcodeUpdate, Authoritative: true, CheckingDisabled: true, RCode: RCodeRefused}) {
		t.Errorf("header = %+v", h)
	}
}

// TestUnpackResponse reads names compressed in each of the types that allow it, or that a
// receiver has to take anyway (RFC 3597, section 4).
func TestUnpackResponse(t *testing.T) {
	full := qname
	mail := "\x04mail" + toQName
	mailFull := "\x04mail" + qname
	tests := []struct {
		typ        Type
		data, want string
	}{
		{TypeNS, mail, mailFull}, {TypeMD, mail, mailFull}, {TypeMF, mail, mailFull},
		{TypeCNAME, toQName, full}, {TypeMB, mail, mailFull}, {TypeMG, mail, mailFull},
		{TypeMR, mail, mailFull}, {TypePTR, mail, mailFull},
		{TypeSOA, toQName + mail + strings.Repeat("\xc0", 20), full + mailFull + strings.Repeat("\xc0", 20)},
		{TypeMINFO, mail + toQName, mailFull + full},
		{TypeMX, "\xc0\x0c" + mail, "\xc0\x0c" + mailFull},
		{TypeRP, mail + toQName, mailFull + full},
		{TypeAFSDB, "\x00\x01" + mail, "\x00\x01" + mailFull},
		{TypeRT, "\x00\x01" + mail, "\x00\x01" + mailFull},
		{TypePX, "\x00\x01" + mail + toQName, "\x00\x01" + mailFull + full},
		{TypeSRV, "\x00\x01\x00\x02\x00\x35" + mail, "\x00\x01\x00\x02\x00\x35" + mailFull},
		{TypeNAPTR, "\x00\x01\x00\x02\x01s\x00\x02\xc0\x0c" + mail, "\x00\x01\x00\x02\x01s\x00\x02\xc0\x0c" + mailFull},
		{TypeSIG, strings.Repeat("\xc0", 18) + toQName + "\xc0\x0c", strings.Repeat("\xc0", 18) + full + "\xc0\x0c"},
		{TypeNXT, toQName + "\xc0\x0c", full + "\xc0\x0c"},
		// Compression is not allowed here: what looks like a pointer is data.
		{TypeA, toQName, toQName}, {TypeTXT, toQName, toQName}, {TypeDNAME, toQName, toQName},
		{TypeRRSIG, toQName, toQName}, {TypeSVCB, toQName, toQName}, {Type(731), toQName, toQName},
		// DNS UPDATE: no data.
		{TypeMX, "", ""}, {TypeANY, "", ""},
	}
	for _, tt := range tests {
		m := unpack(t, header(0x8400, 1, 1)+question+rr(toQName, tt.typ, ClassIN, 300, tt.data))
		want := []Record{{mustName(t, "example.com"), tt.typ, ClassIN, 300, []byte(tt.want)}}
		if got := slices.Collect(m.Records(SectionAnswer)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, want %+v", tt.typ, got, want)
		}
	}
}

func TestUnpackSections(t *testing.T) {
	tsig := rr("\x03key\x00", TypeTSIG, ClassANY, 0, "opaque")
	msg := header(0x2800, 1, 1, 2, 4) + question +
		rr(toQName, TypeA, ClassNONE, 0, "\x01\x02\x03\x04") +
		rr(toQName, TypeTXT, ClassIN, 1<<31-1, "\x01a") +
		rr(toQName, TypeTXT, ClassIN, 1<<31, "\x01b") +
		rr(toQName, TypeAAAA, ClassIN, 1, strings.Repeat("\x00", 16)) +
		opt(4096, 0, "") +
		rr(toQName, TypeA, ClassIN, 2, "\x05\x06\x07\x08") +
		tsig
	m := unpack(t, msg)
	for s, want := range [][]uint32{{0}, {1<<31 - 1, 0}, {1, 2}} { // RFC 2181, section 8
		var ttls []uint32
		for r := range m.Records(Section(s & 3)) {
			ttls = append(ttls, r.TTL)
		}
		if !slices.Equal(ttls, want) || m.Len(Section(s&3)) != len(want) {
			t.Errorf("section %d has TTLs %v and length %d, want %v", s, ttls, m.Len(Section(s&3)), want)
		}
	}
	for range m.Records(SectionAdditional) {
		break // stops without reading the rest
	}
	if m.Len(numSections) != 0 || len(slices.Collect(m.Records(numSections))) != 0 {
		t.Error("records in a section that does not exist")
	}
	r, off, ok := m.TSIG()
	want := Record{mustName(t, "key"), TypeTSIG, ClassANY, 0, []byte("opaque")}
	if !ok || off != len(msg)-len(tsig) || !reflect.DeepEqual(r, want) {
		t.Errorf("TSIG = %+v at %d (%v)", r, off, ok)
	}

	// What the iterator returns is a copy.
	raw := []byte(msg)
	if err := m.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	records := slices.Collect(m.Records(SectionAnswer))
	clear(raw)
	if string(records[0].Data) != "\x01\x02\x03\x04" || records[0].Name != mustName(t, "example.com") {
		t.Error("a record changed with the buffer of the message")
	}
	// The buffer was changed while in use, against the contract: no records, and no panic.
	for i := range raw {
		raw[i] = 0xff
	}
	for s := range Section(numSections) {
		for range m.Records(s) {
			t.Error("record read from a buffer that has none")
		}
	}
	if _, _, ok := m.TSIG(); ok {
		t.Error("TSIG read from a buffer that has none")
	}
}

func TestUnpackErrors(t *testing.T) {
	a := rr(toQName, TypeA, ClassIN, 0, "\x01\x02\x03\x04")
	tsig := rr("\x00", TypeTSIG, ClassANY, 0, "")
	tests := []struct {
		name     string
		msg      string
		err      error
		question bool
		edns     bool
	}{
		{"empty", "", ErrHeader, false, false},
		{"11 bytes", header(0)[:11], ErrHeader, false, false},
		{"only a header", header(0), nil, false, false},
		{"longer than 65535", header(0) + strings.Repeat("\x00", MaxMessageLen), errTooLong, false, false},
		{"trailing byte", header(0, 1) + question + "\x00", errTrailing, true, false},
		{"trailing bytes after OPT", header(0, 1, 0, 0, 1) + question + opt(512, 0, "") + "\x00", errTrailing, true, true},
		{"two questions", header(0, 2) + question + question, errQuestions, false, false},
		{"65535 questions", header(0, 0xffff) + question, errQuestions, false, false},
		{"no question", header(0, 1), errShort, false, false},
		{"question without class", header(0, 1) + question[:len(question)-1], errShort, false, false},
		{"bad name in the question", header(0, 1) + toQName + "\x00\x01\x00\x01", errPointer, false, false},
		{"65535 answers, none there", header(0, 1, 0xffff) + question, errShort, true, false},
		{"65535 of each, one there", header(0, 1, 0xffff, 0xffff, 0xffff) + question + a, errShort, true, false},
		{"record without data length", header(0, 0, 1) + a[:11], errPointer, false, false},
		{"cut fixed part", header(0, 1, 1) + question + a[:11], errShort, true, false},
		{"cut data", header(0, 1, 1) + question + a[:len(a)-1], errShort, true, false},
		{"MX without a name", header(0, 1, 1) + question + rr(toQName, TypeMX, ClassIN, 0, "\x00\x01"), errShort, true, false},
		{"MX of one byte", header(0, 1, 1) + question + rr(toQName, TypeMX, ClassIN, 0, "\x00"), errRDataFormat, true, false},
		{"NAPTR with a cut string", header(0, 1, 1) + question + rr(toQName, TypeNAPTR, ClassIN, 0, "\x00\x00\x00\x00\x00\x09a"), errRDataFormat, true, false},
		{"NAPTR of the fixed part", header(0, 1, 1) + question + rr(toQName, TypeNAPTR, ClassIN, 0, "\x00\x00\x00\x00"), errRDataFormat, true, false},
		{"NS with bytes left", header(0, 1, 1) + question + rr(toQName, TypeNS, ClassIN, 0, toQName+"\x00"), errRDataFormat, true, false},
		{"SOA with 19 bytes", header(0, 1, 1) + question + rr(toQName, TypeSOA, ClassIN, 0, toQName+toQName+strings.Repeat("\x00", 19)), errRDataFormat, true, false},
		// The name would go on into the next record.
		// The second byte of the pointer would be the first one of the next record. The data of
		// NXT may have any bytes after the name, so nothing else refuses it.
		{"pointer cut by the end of the data", header(0, 1, 2) + question + rr(toQName, TypeNXT, ClassIN, 0, "\xc0") + rr("\x0caaaaaaaaaaaa\x00", TypeA, ClassIN, 0, ""), errShort, true, false},
		{"NS longer than its data", header(0, 1, 2) + question + rr(toQName, TypeNS, ClassIN, 0, "\x05a") + a, errShort, true, false},
		{"OPT as an answer", header(0, 1, 1) + question + opt(512, 0, ""), errOPTPlace, true, true},
		{"OPT as authority", header(0, 1, 0, 1) + question + opt(512, 0, ""), errOPTPlace, true, true},
		{"two OPT", header(0, 1, 0, 0, 2) + question + opt(512, 0, "") + opt(512, 0, ""), errOPTTwice, true, true},
		{"OPT with a name", header(0, 1, 0, 0, 1) + question + rr(toQName, TypeOPT, 512, 0, ""), errOPTName, true, true},
		{"OPT with a pointer to the root", header(0, 1, 0, 0, 1) + question + rr("\xc0\x18", TypeOPT, 512, 0, ""), errOPTName, true, true},
		{"option header cut", header(0, 1, 0, 0, 1) + question + opt(512, 0, "\x00\x0a\x00"), errOPTOptions, true, true},
		{"option data cut", header(0, 1, 0, 0, 1) + question + opt(512, 0, "\x00\x0a\x00\x02a"), errOPTOptions, true, true},
		{"TSIG as an answer", header(0, 1, 1) + question + tsig, errTSIGPlace, true, false},
		{"two TSIG", header(0, 1, 0, 0, 2) + question + tsig + tsig, errTSIGPlace, true, false},
		{"TSIG before OPT", header(0, 1, 0, 0, 2) + question + tsig + opt(512, 0, ""), errTSIGPlace, true, false},
		{"trailing byte after TSIG", header(0, 1, 0, 0, 1) + question + tsig + "\x00", errTrailing, true, false},
	}
	m := new(Message)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := m.Unpack([]byte(tt.msg))
			if !errors.Is(err, tt.err) {
				t.Fatalf("error = %v, want %v", err, tt.err)
			}
			if err == nil {
				return
			}
			if errors.Is(err, ErrHeader) == errors.Is(err, ErrFormat) {
				t.Errorf("%v must be either ErrHeader or ErrFormat", err)
			}
			if (m.Header.ID == 0x1234) != errors.Is(err, ErrFormat) {
				t.Errorf("header = %+v with the error %v", m.Header, err)
			}
			if m.HasQuestion != tt.question || m.HasEDNS != tt.edns {
				t.Errorf("question, EDNS = %v, %v, want %v, %v", m.HasQuestion, m.HasEDNS, tt.question, tt.edns)
			}
			if _, _, ok := m.TSIG(); ok || m.Len(SectionAnswer) != 0 || len(slices.Collect(m.Records(SectionAnswer))) != 0 {
				t.Error("a malformed message has records")
			}
			if !strings.HasPrefix(err.Error(), "dns: ") {
				t.Errorf("error without the package: %v", err)
			}
		})
	}
}

func TestCheckHeader(t *testing.T) {
	const response, query, notify, update = 0x8000, 0x0110, 0x2000, 0x2800
	tests := []struct {
		name string
		msg  string
		err  error
	}{
		{"empty", "", ErrHeader},
		{"11 bytes", header(query)[:11], ErrHeader},
		{"query", header(query, 1), nil},
		{"query with OPT and TSIG", header(query, 1, 0, 0, 2), nil},
		{"query with 3 additional records", header(query, 1, 0, 0, 3), errQueryCounts},
		{"query with 65535 additional records", header(query, 1, 0, 0, 0xffff), errQueryCounts},
		{"query with 256 additional records", header(query, 1, 0, 0, 0x100), errQueryCounts},
		{"query with an answer", header(query, 1, 1), errQueryCounts},
		{"query with 256 answers", header(query, 1, 0x100), errQueryCounts},
		{"IXFR", header(query, 1, 0, 1, 2), nil}, // RFC 1995, section 3
		{"query with 2 authority records", header(query, 1, 0, 2), errQueryCounts},
		{"query with 256 authority records", header(query, 1, 0, 0x100), errQueryCounts},
		{"query without a question", header(query, 0, 0, 0, 1), nil}, // RFC 7873, section 5.4
		// The answer to these is not FORMERR, or does not depend on the counts.
		{"NOTIFY", header(notify, 1, 1), nil},
		{"DNS UPDATE", header(update, 1, 500, 500, 500), nil},
		{"unknown operation", header(0x7800, 9, 9, 9, 9), nil},
		{"response", header(response, 1, 1, 1, 1), ErrResponse},
		{"response with bad counts", header(response, 1, 9, 9, 9), ErrResponse},
		{"response to DNS UPDATE", header(response | update), ErrResponse},
	}
	for _, tt := range tests {
		h, err := CheckHeader([]byte(tt.msg))
		if !errors.Is(err, tt.err) {
			t.Errorf("%s: %v, want %v", tt.name, err, tt.err)
		}
		// One of the three: drop it, answer FORMERR, go on.
		drop := errors.Is(err, ErrHeader) || errors.Is(err, ErrResponse)
		if err != nil && drop == errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v does not say what to do", tt.name, err)
		}
		if len(tt.msg) >= headerLen && h != readHeader([]byte(tt.msg)) {
			t.Errorf("%s: header %+v", tt.name, h)
		}
	}
}

// TestUnknownEDNSVersion checks that the version is known, for BADVERS, however the options
// of that version look, and that the response code is whole.
func TestUnknownEDNSVersion(t *testing.T) {
	m := unpack(t, header(0x8001, 1, 0, 0, 1)+question+opt(100, 0xab01_0000, "\x00"))
	if m.EDNS.Version != 1 || m.EDNS.Options != nil || m.EDNS.DO {
		t.Errorf("EDNS = %+v", m.EDNS)
	}
	if m.Header.RCode != 0xab1 {
		t.Errorf("RCode = %#x, want 0xab1", uint16(m.Header.RCode))
	}
	if m.EDNS.MaxUDP() != 512 || (EDNS{UDPSize: 513}).MaxUDP() != 513 {
		t.Error("UDP sizes below 512 must count as 512, and only those")
	}
}

func TestOptions(t *testing.T) {
	var o Options
	var err error
	if o, err = o.Append(10, []byte("cookie")); err != nil {
		t.Fatal(err)
	}
	if o, err = o.Append(0xffff, nil); err != nil {
		t.Fatal(err)
	}
	if want := "\x00\x0a\x00\x06cookie\xff\xff\x00\x00"; string(o) != want || !o.valid() {
		t.Errorf("options = %q, want %q", o, want)
	}
	if same, err := o.Append(1, make([]byte, MaxMessageLen-len(o)-3)); !errors.Is(err, ErrOptions) || len(same) != len(o) {
		t.Errorf("options of 65536 bytes: %d bytes, %v", len(same), err)
	}
	if _, err := o.Append(1, make([]byte, MaxMessageLen+1)); !errors.Is(err, ErrOptions) {
		t.Errorf("option of 65536 bytes: %v", err)
	}
	for range o.All() {
		break
	}
	for range Options("\x00\x0a\x00\x06co").All() {
		t.Error("option read from cut options")
	}
}

// bomb returns a message of at most 64 KB whose names expand as much as possible: records
// with two names in their data, all of them pointers to a name of 255 bytes.
func bomb(t testing.TB) []byte {
	label := "\x3f" + strings.Repeat("a", 63)
	name := strings.Repeat(label, 3) + "\x3d" + strings.Repeat("b", 61) + "\x00"
	msg := header(0x2800, 1) + name + "\x00\x06\x00\x01"
	record := rr(toQName, TypeMINFO, ClassIN, 0, toQName+toQName)
	count := (MaxMessageLen - len(msg)) / len(record)
	b := []byte(msg + strings.Repeat(record, count))
	binary.BigEndian.PutUint16(b[8:], uint16(count&0xffff))
	if err := new(Message).Unpack(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// TestUnpackMemory checks that reading takes memory neither for what the message claims nor
// for what it expands to, and that the records of the worst message stay within the factor
// that the documentation gives.
func TestUnpackMemory(t *testing.T) {
	tests := hostileMessages(MaxMessageLen)
	tests["query"] = []byte(header(0x0100, 1, 0, 0, 1) + question + opt(1232, 0, "\x00\x0a\x00\x01a"))
	tests["false counts"] = []byte(header(0, 1, 0xffff, 0xffff, 0xffff) + question)
	tests["bomb"] = bomb(t)
	m := new(Message)
	for name, msg := range tests {
		// The number does not change from one time to another: a few are enough to tell an
		// allocation of Unpack from one of something else in the process.
		if n := testing.AllocsPerRun(3, func() { _ = m.Unpack(msg) }); n > 1 {
			t.Errorf("%s: Unpack makes %v allocations, want 1, the name of the question", name, n)
		}
	}

	if err := m.Unpack(tests["bomb"]); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	records := slices.Collect(m.Records(SectionAuthority))
	runtime.ReadMemStats(&after)
	if len(records) != m.Len(SectionAuthority) || len(records) < 4000 {
		t.Fatalf("%d records", len(records))
	}
	if used, limit := after.TotalAlloc-before.TotalAlloc, uint64(16<<20); used > limit {
		t.Errorf("the records of a message of 64 KB took %d bytes, limit %d", used, limit)
	}
	// What stays in memory: the records, and their names and data, in the sizes of the
	// allocator.
	kept := 0
	for _, r := range records {
		kept += int(unsafe.Sizeof(r)) + (len(r.Name.wire)+15)/16*16 + cap(r.Data)
	}
	if factor := (kept + len(tests["bomb"]) - 1) / len(tests["bomb"]); factor != 51 {
		t.Errorf("the records take %d times the length of the message, not the 51 of the documentation", factor)
	}
}

// parts is all that a message holds, to compare two of them.
type parts struct {
	Header   Header
	Question []Question
	EDNS     []EDNS
	Records  [numSections][]Record
	TSIG     []Record
}

func partsOf(m *Message) parts {
	p := parts{Header: m.Header}
	if m.HasQuestion {
		p.Question = append(p.Question, m.Question)
	}
	if m.HasEDNS {
		p.EDNS = append(p.EDNS, m.EDNS)
	}
	for s := range Section(numSections) {
		p.Records[s] = slices.Collect(m.Records(s))
	}
	if r, _, ok := m.TSIG(); ok {
		p.TSIG = append(p.TSIG, r)
	}
	return p
}

// write writes p into buf. full is false when something did not fit.
func (p *parts) write(t testing.TB, buf []byte) (msg []byte, full bool) {
	t.Helper()
	if len(buf) < headerLen {
		return nil, false
	}
	var b Builder
	b.Reset(buf, p.Header)
	b.Header.Truncated = false
	full = true
	check := func(err error) {
		t.Helper()
		if err != nil && !errors.Is(err, ErrNoSpace) {
			t.Fatalf("writing %+v: %v", p, err)
		}
		full = full && err == nil
	}
	for _, q := range p.Question {
		check(b.AddQuestion(q))
	}
	for _, e := range p.EDNS {
		check(b.SetEDNS(e))
	}
	for _, r := range p.TSIG {
		check(b.Reserve(r.Name.Len() + recordFixedLen + len(r.Data)))
	}
	if !full {
		return nil, false // not even the minimum
	}
	for s, records := range p.Records {
		for _, r := range records {
			check(b.AddRecord(Section(s&3), r))
		}
	}
	if full {
		b.Header.Truncated = p.Header.Truncated
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	for _, r := range p.TSIG {
		if msg, err = AppendRecord(msg, r); err != nil {
			t.Fatalf("AppendRecord: %v", err)
		}
	}
	return msg, full
}

// plainLen returns the length of the message without compression.
func (p *parts) plainLen() int {
	n := headerLen
	for _, q := range p.Question {
		n += q.Name.Len() + 4
	}
	for _, e := range p.EDNS {
		n += optFixedLen + len(e.Options)
	}
	for _, records := range append(p.Records[:], p.TSIG) {
		for _, r := range records {
			n += r.Name.Len() + recordFixedLen + len(r.Data)
		}
	}
	return n
}

// scratch has the buffers of checkRoundTrip, with what the last call left there: with the race
// detector, new ones of 64 KB would cost more than all the rest.
var scratch [2][MaxMessageLen]byte

// checkRoundTrip writes what m holds and reads it again, whole and cut at limit.
func checkRoundTrip(t testing.TB, m *Message, limit int) {
	t.Helper()
	want := partsOf(m)
	msg, full := want.write(t, scratch[0][:])
	if !full {
		if n := want.plainLen(); n <= MaxMessageLen {
			t.Fatalf("a message of %d bytes without compression does not fit 65535", n)
		}
	} else {
		back := new(Message)
		if err := back.Unpack(msg); err != nil {
			t.Fatalf("reading what was written: %v\n%s", err, hex.Dump(msg))
		}
		if got := partsOf(back); !reflect.DeepEqual(got, want) {
			t.Fatalf("got  %+v\nwant %+v", got, want)
		}
		if len(msg) > want.plainLen() {
			t.Fatalf("%d bytes, more than the %d without compression", len(msg), want.plainLen())
		}
	}

	short, _ := want.write(t, scratch[1][:min(limit, MaxMessageLen)])
	if short == nil {
		return
	}
	if len(short) > limit {
		t.Fatalf("%d bytes written, limit %d", len(short), limit)
	}
	cut := new(Message)
	if err := cut.Unpack(short); err != nil {
		t.Fatalf("reading what was cut at %d: %v\n%s", limit, err, hex.Dump(short))
	}
	got := partsOf(cut)
	if !reflect.DeepEqual(got.Question, want.Question) || !reflect.DeepEqual(got.EDNS, want.EDNS) ||
		!reflect.DeepEqual(got.TSIG, want.TSIG) {
		t.Fatalf("cut at %d, got %+v\nwant the question, EDNS and TSIG of %+v", limit, got, want)
	}
	for s := range got.Records {
		// Records are left out from the end, except in the additional section, where a
		// smaller one may fit after a larger one that does not.
		have, all := got.Records[s], want.Records[s]
		if Section(s&3) == SectionAdditional {
			for _, r := range have {
				i := slices.IndexFunc(all, func(o Record) bool { return reflect.DeepEqual(o, r) })
				if i < 0 {
					t.Fatalf("record that was not there: %+v", r)
				}
				all = all[i+1:]
			}
			continue
		}
		if len(have) > len(all) || len(have) > 0 && !reflect.DeepEqual(have, all[:len(have)]) {
			t.Fatalf("cut at %d, section %d: got %+v\nwant the start of %+v", limit, s, have, all)
		}
		if len(have) < len(all) && !got.Header.Truncated {
			t.Fatalf("cut at %d, without TC: %d of %d records in section %d", limit, len(have), len(all), s)
		}
	}
}

func FuzzMessage(f *testing.F) {
	f.Add([]byte(header(0x0100, 1, 0, 0, 1)+question+opt(1232, 1<<15, "\x00\x0a\x00\x01a")), uint16(512))
	for _, msg := range hostileMessages(700) {
		f.Add(msg, uint16(512))
	}
	f.Fuzz(func(t *testing.T, msg []byte, limit uint16) {
		given := bytes.Clone(msg)
		m := new(Message)
		err := m.Unpack(msg)
		if !bytes.Equal(msg, given) {
			t.Fatal("Unpack changed the message")
		}
		if !errors.Is(err, ErrHeader) && len(msg) <= MaxMessageLen {
			checkKnownNames(t, msg)
		}
		if _, err := CheckHeader(msg); (len(msg) < headerLen) != errors.Is(err, ErrHeader) {
			t.Fatalf("CheckHeader of %d bytes: %v", len(msg), err)
		}
		if (len(msg) < headerLen) != errors.Is(err, ErrHeader) {
			t.Fatalf("%d bytes: %v", len(msg), err)
		}
		if err != nil {
			if len(msg) >= headerLen && !errors.Is(err, ErrFormat) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		for s := range Section(numSections) {
			if n := len(slices.Collect(m.Records(s))); n != m.Len(s) {
				t.Fatalf("section %d has %d records, Len is %d", s, n, m.Len(s))
			}
		}
		checkRoundTrip(t, m, int(limit))
	})
}

// readAll calls everything that reads a message.
func readAll(m *Message) (records int) {
	for s := range Section(numSections + 1) {
		records += m.Len(s)
		for r := range m.Records(s) {
			_ = ValidateData(r.Type, r.Data)
			_, _ = DataTarget(r.Type, r.Data)
			_ = r.Name.String()
		}
	}
	if r, off, ok := m.TSIG(); ok && (r.Type != TypeTSIG || off < headerLen) {
		panic("TSIG returned something else")
	}
	for range m.EDNS.Options.All() {
		records++
	}
	_ = m.EDNS.MaxUDP()
	var b Builder
	b.Reset(make([]byte, MinUDPSize), m.Header)
	_ = b.AddQuestion(m.Question)
	_ = b.SetEDNS(m.EDNS) // refuses options that are no longer valid
	_, _ = b.Finish()
	return records
}

// everyLayout returns a message with each way that names may be in the data of a record, the
// three sections, EDNS and TSIG.
func everyLayout() string {
	return header(0x2800, 1, 4, 3, 4) + question +
		rr(toQName, TypeNS, ClassIN, 1, "\x01a"+toQName) +
		rr(toQName, TypeSOA, ClassIN, 1, toQName+toQName+strings.Repeat("\x00", 20)) +
		rr(toQName, TypeNAPTR, ClassIN, 1, "\x00\x00\x00\x00\x01a\x00\x02bc"+toQName) +
		rr(toQName, TypeNXT, ClassIN, 1, toQName+"\x00\x01") +
		rr("\x01b"+toQName, TypeSIG, ClassIN, 1, strings.Repeat("\x00", 18)+toQName+"sig") +
		rr(toQName, TypePX, ClassIN, 1, "\x00\x01"+toQName+"\x01c"+toQName) +
		rr(toQName, TypeSVCB, ClassIN, 1, "\x00\x01\x01a\x00") +
		rr(toQName, TypeSRV, ClassIN, 1, "\x00\x01\x00\x01\x00\x01"+qname) +
		rr(toQName, TypeA, ClassANY, 0, "") +
		opt(1232, 1<<15, "\x00\x0a\x00\x02ab\xff\xf0\x00\x00") +
		rr("\x03key\x00", TypeTSIG, ClassANY, 0, "opaque")
}

// TestChangedBuffer changes each byte of a message after Unpack, as a server that uses a
// buffer again too early would. What comes out means nothing, but the process must go on.
func TestChangedBuffer(t *testing.T) {
	msg := []byte(everyLayout())
	m := new(Message)
	must(t, m.Unpack(msg))
	if n := readAll(m); n != 11 { // 9 common records and 2 options
		t.Fatalf("%d records and options", n)
	}
	for i, old := range msg {
		for _, c := range []byte{0, 1, 2, 12, old + 1, old - 1, 63, 64, 0xc0, 0xff} {
			msg[i] = c
			readAll(m)
		}
		msg[i] = old
	}
	// The same for the whole of it.
	for i := range 256 {
		for j := range msg {
			msg[j] = byte(i)
		}
		readAll(m)
	}
	// Records stops at the first record that Unpack would refuse: here, the data of NXT may end
	// in any bytes, and that of NS may not.
	msg = []byte(everyLayout())
	must(t, m.Unpack(msg))
	nxt := bytes.Index(msg, []byte(rr("", TypeNXT, ClassIN, 1, "")[:8]))
	msg[nxt+1] = byte(TypeNS)
	if n := len(slices.Collect(m.Records(SectionAnswer))); n != 3 {
		t.Errorf("%d records before the one that changed, want 3", n)
	}
	// A record that becomes another one is not taken for the TSIG record.
	msg = []byte(everyLayout())
	must(t, m.Unpack(msg))
	_, off, ok := m.TSIG()
	msg[off+6] = 0 // the lower half of the type, after the 5 bytes of the name
	if r, _, now := m.TSIG(); !ok || now {
		t.Errorf("TSIG returned %+v", r)
	}
}

// FuzzChangedBuffer reads a message whose buffer was changed, from an offset on, after Unpack.
func FuzzChangedBuffer(f *testing.F) {
	f.Add([]byte(everyLayout()), []byte("\xff\xff"), uint16(60))
	f.Add([]byte(everyLayout()), []byte(everyLayout()), uint16(1))
	f.Fuzz(func(t *testing.T, msg, change []byte, off uint16) {
		m := new(Message)
		if m.Unpack(msg) != nil {
			return
		}
		copy(msg[min(int(off), len(msg)):], change)
		readAll(m)
	})
}

func BenchmarkUnpackQuery(b *testing.B) {
	msg := []byte(header(0x0100, 1, 0, 0, 1) + question + opt(1232, 1<<15, "\x00\x0a\x00\x08abcdefgh"))
	m := new(Message)
	b.ReportAllocs()
	for b.Loop() {
		if err := m.Unpack(msg); err != nil {
			b.Fatal(err)
		}
	}
}

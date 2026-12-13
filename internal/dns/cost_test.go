package dns

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// noLimit is more steps than any message may take.
const noLimit = 1 << 30

// steps reads the records of msg, with a table of known names or not, without a limit. It
// returns what was read and the number of steps.
func steps(msg []byte, known *knownNames) (m Message, used int, err error) {
	cost := nameCost{left: noLimit, known: known}
	off, err := m.unpackQuestion(msg)
	if err != nil {
		return m, 0, err
	}
	err = m.unpackRecords(msg, off, &cost)
	return m, noLimit - cost.left, err
}

// checkKnownNames checks that a message reads the same with a table of known names as without.
func checkKnownNames(t testing.TB, msg []byte) {
	t.Helper()
	if len(msg) < headerLen {
		return
	}
	table := new(knownNames)
	plain, _, plainErr := steps(msg, nil)
	known, _, knownErr := steps(msg, table)
	if !errors.Is(knownErr, plainErr) {
		t.Fatalf("%v without known names, %v with them", plainErr, knownErr)
	}
	if plainErr == nil && !reflect.DeepEqual(plain, known) {
		t.Fatalf("without known names %+v\nwith them %+v", plain, known)
	}
	for off, e := range table[:min(len(msg), len(table))] {
		if e.size == 0 && e.jumps == 0 {
			continue
		}
		if n, _, err := readName(msg, off, len(msg), nil, nil); err != nil || n != int(e.size) {
			t.Fatalf("the name at %d is known to have %d bytes: %d, %v", off, e.size, n, err)
		}
	}
}

// compressor writes messages with the most compression that RFC 1035 allows: every name
// becomes a pointer to the longest end of it that is already there. It is not the one of
// Builder, which remembers a limited number of names.
type compressor struct {
	msg   []byte
	names map[string]int
	count uint16
}

// name writes a name. One that may not be compressed is whole, but others may point to it.
func (c *compressor) name(n Name, compress bool) {
	for ; !n.IsRoot(); n = n.Parent() {
		off, ok := c.names[n.wire]
		if ok && compress {
			c.msg = append(c.msg, pointerTo(off)...)
			return
		}
		if !ok && len(c.msg) <= maxPointer {
			c.names[n.wire] = len(c.msg)
		}
		c.msg = append(c.msg, n.wire[:1+int(n.wire[0])]...)
	}
	c.msg = append(c.msg, 0)
}

// add adds a record whose data is prefix, names and suffix, or returns false if it does not
// fit 64 KB.
func (c *compressor) add(owner Name, t Type, prefix, suffix string, names ...Name) bool {
	size := len(c.msg)
	c.name(owner, true)
	c.msg = append(c.msg, rr("", t, ClassIN, 60, prefix)...)
	start := len(c.msg) - len(prefix)
	_, compress := layoutOf(t)
	for _, n := range names {
		c.name(n, compress)
	}
	c.msg = append(c.msg, suffix...)
	if len(c.msg) > MaxMessageLen {
		c.msg = c.msg[:size]
		return false
	}
	binary.BigEndian.PutUint16(c.msg[start-2:], uint16((len(c.msg)-start)&0xffff))
	c.count++
	binary.BigEndian.PutUint16(c.msg[6:], c.count)
	return true
}

// pointerTo returns a compression pointer.
func pointerTo(off int) string {
	return string([]byte{0xc0 | byte(off>>8&0x3f), byte(off & 0xff)})
}

// legitimate returns messages of 64 KB with the longest names and the most compression, which
// a server has to accept, by what they have.
func legitimate(t testing.TB) map[string]*compressor {
	address := "\x01\x02\x03\x04"
	ip6 := func(i uint32) Name { // 34 labels
		var b strings.Builder
		for range 4 {
			b.WriteString(strconv.FormatUint(uint64(i&15), 16) + ".")
			i >>= 4
		}
		return mustName(t, b.String()+strings.Repeat("0.", 20)+"8.b.d.0.1.0.0.2.ip6.arpa")
	}
	// Names of up to 127 labels, most of them one label below the one before.
	tree := func(rnd *random, n int) []Name {
		names := make([]Name, 1, n+1)
		for i := range n {
			parent := names[len(names)-1]
			for parent.NumLabels() == maxLabels {
				parent = names[rnd.IntN(len(names))]
			}
			names = append(names, Name{wire: "\x01" + string(rune('a'+i%26)) + parent.wire})
		}
		return names
	}

	messages := map[string]*compressor{}
	write := func(what string, f func(c *compressor, rnd *random)) {
		c, rnd := &compressor{msg: []byte(header(0x2800)), names: map[string]int{}}, random(1)
		f(c, &rnd)
		messages[what] = c
	}
	write("a set of addresses, with a name of 127 labels", func(c *compressor, _ *random) {
		for c.add(mustName(t, strings.Repeat("a.", 127)), TypeA, address, "") {
		}
	})
	write("names of 255 bytes", func(c *compressor, _ *random) {
		long := func(i int) Name { return mustName(t, strconv.Itoa(1e6+i)+longText(255)[7:]) }
		for i := 0; c.add(long(i), TypePTR, "", "", long(i+1)); i++ {
		}
	})
	write("reverse names that lead to each other", func(c *compressor, rnd *random) {
		for c.add(ip6(rnd.Uint32N(1<<12)), TypeCNAME, "", "", ip6(rnd.Uint32N(1<<12))) {
		}
	})
	write("sets that a DNS UPDATE removes", func(c *compressor, rnd *random) {
		for c.add(ip6(rnd.Uint32N(1<<12)), TypePTR, "", "") {
		}
	})
	write("900 name servers and their addresses", func(c *compressor, _ *random) {
		zone := mustName(t, strings.Repeat("z.", 120))
		server := func(i int) Name { return Name{wire: "\x04" + strconv.Itoa(1000+i%900) + zone.wire} }
		for i := range 900 {
			c.add(zone, TypeNS, "", "", server(i))
		}
		for i := 0; c.add(server(i), TypeA, address, ""); i++ {
		}
	})
	write("every level of a name of 127 labels", func(c *compressor, rnd *random) {
		names := tree(rnd, maxLabels)
		slices.Reverse(names) // the first one is written whole
		for i := 0; c.add(names[i%127], TypeMINFO, "", "", names[(i+42)%127], names[(i+85)%127]); i++ {
		}
	})
	write("owners that are a pointer to the one before", func(c *compressor, _ *random) {
		// No program is known to do this, but RFC 1035 allows it, up to the limit of pointers.
		name := string(mustName(t, strings.Repeat("a.", 100)).AppendWire(nil))
		for i := 0; len(c.msg) < MaxMessageLen-255; i++ {
			owner := name
			if i%maxLabels > 0 {
				owner = pointerTo(len(c.msg) - 2 - recordFixedLen - len(address))
				if i%maxLabels == 1 {
					owner = pointerTo(len(c.msg) - len(name) - recordFixedLen - len(address))
				}
			}
			if len(c.msg) > maxPointer {
				owner = pointerTo(headerLen)
			}
			c.msg = append(c.msg, rr(owner, TypeA, ClassIN, 60, address)...)
			c.count++
		}
		binary.BigEndian.PutUint16(c.msg[6:], c.count)
	})
	write("3000 names of up to 127 labels", func(c *compressor, rnd *random) {
		names := tree(rnd, 3000)
		pick := func() Name { return names[rnd.IntN(len(names))] }
		for c.add(pick(), TypeMX, "\x00\x01", "", pick()) {
		}
	})
	write("names that begin in data that is not looked into", func(c *compressor, rnd *random) {
		for i := range uint32(64) {
			c.add(ip6(i), TypeSVCB, "\x00\x01", "\x00\x03\x00\x02\x01\xbb", ip6(1<<15|i<<6))
		}
		for c.add(ip6(1<<15|rnd.Uint32N(64)<<6), TypeNS, "", "", ip6(1<<15|rnd.Uint32N(64)<<6)) {
		}
	})
	write("every level of targets that are not looked into, from the shortest", func(c *compressor, _ *random) {
		zone := mustName(t, "example.org")
		for i := 0; ; i++ {
			target := mustName(t, strings.Repeat("a.", 122)+strconv.Itoa(100+i))
			if !c.add(zone, TypeHTTPS, "\x00\x01", "", target) {
				return
			}
			for _, n := range levels(target, 123, len(c.msg) < maxPointer) {
				c.add(n, TypeA, "", "")
			}
		}
	})
	return messages
}

// levels returns a name and the ones above it, count in all, from the shortest one or from the
// longest one.
func levels(n Name, count int, shortest bool) []Name {
	names := make([]Name, count)
	for i := range names {
		names[i], n = n, n.Parent()
	}
	if shortest {
		slices.Reverse(names)
	}
	return names
}

// TestUnpackUpdate checks that the server accepts an UPDATE whose names are compressed with the
// levels of a target that had to be whole. It is how miekg/dns compresses the UPDATE of a
// client that adds an HTTPS record and removes sets at names above its target.
func TestUnpackUpdate(t *testing.T) {
	zone, target := mustName(t, "example.org"), mustName(t, strings.Repeat("a.", 33))
	m := new(Message)
	for _, typ := range []Type{TypeHTTPS, TypeSVCB} {
		for count := range 34 {
			for _, shortest := range []bool{false, true} {
				c := &compressor{msg: []byte(header(0x2800, 1)), names: map[string]int{}}
				c.name(zone, true)
				c.msg = append(c.msg, "\x00\x06\x00\x01"...)
				c.add(zone, typ, "\x00\x01", "", target)
				for _, n := range levels(target, count, shortest) {
					c.add(n, TypeA, "", "")
				}
				// The records of an UPDATE are in the second section.
				binary.BigEndian.PutUint16(c.msg[6:], 0)
				binary.BigEndian.PutUint16(c.msg[8:], c.count)
				if err := m.Unpack(c.msg); err != nil || m.Len(SectionAuthority) != count+1 {
					t.Errorf("%s, %d levels, the shortest first: %t: %v", typ, count, shortest, err)
				}
				_, used, err := steps(c.msg, new(knownNames))
				if err != nil || used > len(c.msg)/2 {
					t.Errorf("%s, %d levels: %d steps for %d bytes, %v", typ, count, used, len(c.msg), err)
				}
				checkKnownNames(t, c.msg)
			}
		}
	}
}

// TestUnpackQuestionLevels checks that names compressed with the levels of the question are read
// once too. The question is read without counting its steps, before the records.
func TestUnpackQuestionLevels(t *testing.T) {
	name := mustName(t, strings.Repeat("a.", maxLabels))
	for _, shortest := range []bool{false, true} {
		c := &compressor{msg: []byte(header(0x2800, 1)), names: map[string]int{}}
		c.name(name, true)
		c.msg = append(c.msg, "\x00\x06\x00\x01"...)
		for _, n := range levels(name, maxLabels, shortest) {
			c.add(n, TypeA, "", "")
		}
		if err := new(Message).Unpack(c.msg); err != nil {
			t.Errorf("the shortest first: %t: %v", shortest, err)
		}
		if _, used, err := steps(c.msg, new(knownNames)); err != nil || used > 3*maxLabels {
			t.Errorf("the shortest first: %t: %d steps for %d names, %v", shortest, used, maxLabels, err)
		}
		checkKnownNames(t, c.msg)
	}
}

// TestUnpackLegitimate checks that the limit of steps is far from the messages that a program
// would write: see nameCost.
func TestUnpackLegitimate(t *testing.T) {
	m := new(Message)
	for what, c := range legitimate(t) {
		if err := m.Unpack(c.msg); err != nil || m.Len(SectionAnswer) != int(c.count) || len(c.msg) < MaxMessageLen-255 {
			t.Errorf("%s: %d bytes, %d records of %d, %v", what, len(c.msg), m.Len(SectionAnswer), c.count, err)
		}
		_, used, err := steps(c.msg, new(knownNames))
		if err != nil || used > len(c.msg)/2 {
			t.Errorf("%s: %d steps for %d bytes (%v), more than half a step per byte", what, used, len(c.msg), err)
		}
		t.Logf("%s: %d records, %.2f steps per byte", what, c.count, float64(used)/float64(len(c.msg)))
	}
}

// hostileMessages returns messages of at most size bytes whose names cost as much as possible.
func hostileMessages(size int) map[string][]byte {
	const first = headerLen + 1 + recordFixedLen // the data of the first record
	rnd := random(1)
	// message has names in the data of the first record, which is not looked into, and then
	// records with three names, each one a pointer that next gives.
	message := func(names string, next func() string) []byte {
		msg := header(0x2800) + rr("\x00", Type(731), ClassIN, 0, names)
		count := (size - len(msg)) / (recordFixedLen + 6)
		b := []byte(msg)
		for range count {
			b = append(b, rr(next(), TypeMINFO, ClassIN, 0, next()+next())...)
		}
		binary.BigEndian.PutUint16(b[6:], uint16(count&0xffff)+1)
		return b
	}
	room := min(size, maxPointer) / 3

	// Every name goes through as many pointers as a name can have.
	chain, last := "\x00", first
	for range maxLabels - 1 {
		next := first + len(chain)
		chain += "\x01a" + pointerTo(last)
		last = next
	}
	// Pointers to pointers, and no label.
	pointers := "\x00" + pointerTo(first)
	for i := range maxLabels - 2 {
		pointers += pointerTo(first + 1 + 2*i)
	}
	// Names that go to many others, in places that are not known.
	forest, trees := "\x00", []int{first}
	labels := []int{0}
	for len(forest) < room {
		i := len(trees) - 1 - rnd.IntN(min(len(trees), 4))
		n := rnd.IntN(4)
		if labels[i]+n >= maxLabels {
			i, n = 0, 1
		}
		trees, labels = append(trees, first+len(forest)), append(labels, labels[i]+n)
		forest += strings.Repeat("\x01a", n) + pointerTo(trees[i])
	}
	// Every level of names that end in a pointer, from the shortest one: each costs its labels.
	runs, starts := "\x00", []int{}
	for len(runs) < room {
		run := first + len(runs)
		for i := range 100 {
			starts = append(starts, run+2*(99-i))
		}
		runs += strings.Repeat("\x01a", 100) + pointerTo(first)
	}
	level := -1
	return map[string][]byte{
		"levels": message(runs, func() string {
			level = (level + 1) % len(starts)
			return pointerTo(starts[level])
		}),
		"chain":    message(chain, func() string { return pointerTo(last) }),
		"pointers": message(pointers, func() string { return pointerTo(first + 2*maxLabels - 3) }),
		"short chains of pointers": message(pointers, func() string {
			return pointerTo(first + 1 + 2*rnd.IntN(8))
		}),
		"forest": message(forest, func() string { return pointerTo(trees[len(trees)-1-rnd.IntN(len(trees)/2)]) }),
	}
}

// TestUnpackHostile checks that the messages that cost the most are refused, or read in few
// steps, and that the steps are the ones expected.
func TestUnpackHostile(t *testing.T) {
	for what, msg := range hostileMessages(1232) {
		_, plain, err := steps(msg, nil)
		if err != nil || plain <= len(msg)/2 {
			t.Errorf("%s: %d steps in %d bytes (%v): not a hostile message", what, plain, len(msg), err)
		}
	}
	// The form that gets the furthest without reaching the limit, in a message over UDP. What
	// changes this number changes which messages are refused.
	if _, used, err := steps(hostileMessages(1232)["pointers"], new(knownNames)); err != nil || used != 303 {
		t.Errorf("pointers in 1232 bytes: %d steps, want 303; %v", used, err)
	}
	for _, size := range []int{1232, MaxMessageLen} {
		for what, msg := range hostileMessages(size) {
			_, known, err := steps(msg, new(knownNames))
			must(t, err)
			err = new(Message).Unpack(msg)
			if want := known > len(msg); errors.Is(err, errSteps) != want || !want && err != nil {
				t.Errorf("%s, %d bytes, %d steps with known names: %v", what, len(msg), known, err)
			}
			t.Logf("%s, %d bytes: %d steps with known names, %v", what, len(msg), known, err)
		}
	}
}

// TestKnownNames checks that a name that leads to a known one has the same limits.
func TestKnownNames(t *testing.T) {
	owner := func(name string) string { return rr(name, TypeA, ClassIN, 0, "") }
	// The first name has size bytes, and the second one label more.
	long := func(size int) []byte {
		name := string(mustName(t, longText(size)).AppendWire(nil))
		return []byte(header(0, 0, 3) + owner(name) + owner(pointerTo(headerLen)) + owner("\x01a"+pointerTo(headerLen)))
	}
	// Each name is a pointer to the one before.
	pointers := func(count int) []byte {
		msg := header(0, 0, uint16((count+1)&0xffff)) + owner("\x01a\x00")
		last := headerLen
		for range count {
			next := len(msg)
			msg += owner(pointerTo(last))
			last = next
		}
		return []byte(msg)
	}
	for _, tt := range []struct {
		msg   []byte
		known error
	}{
		{long(253), nil},
		{long(254), errNameLen},
		{pointers(maxLabels), nil},
		{pointers(maxLabels + 1), errPointers},
	} {
		if _, _, err := steps(tt.msg, new(knownNames)); !errors.Is(err, tt.known) {
			t.Errorf("%d bytes: %v, want %v", len(tt.msg), err, tt.known)
		}
		checkKnownNames(t, tt.msg)
	}
	for _, msg := range hostileMessages(1232) {
		checkKnownNames(t, msg)
	}
}

// TestKnownNamesErrors checks that a message refused with known names is refused for the same
// reason as without them.
func TestKnownNamesErrors(t *testing.T) {
	owner := func(name string) string { return rr(name, TypeA, ClassIN, 0, "") }
	// The last name goes over both limits, of pointers and of length: it has 100 bytes, and a
	// pointer to 127 pointers, with 200 bytes before all of them or after.
	both := func(before bool) []byte {
		labels := strings.Repeat("\x01a", 100)
		msg, last := header(0, 0, maxLabels+2), headerLen
		if before {
			msg += owner("\x00")
		} else {
			msg += owner(labels + "\x00")
		}
		for i := range maxLabels {
			next := len(msg)
			if before && i == maxLabels-1 {
				msg += labels
			}
			msg, last = msg+rr(pointerTo(last), TypeA, ClassIN, 0, ""), next
		}
		return []byte(msg + owner(strings.Repeat("\x01b", 50)+pointerTo(last)))
	}
	// The second pointer of a name leads to a known one that ends after that pointer. Found by
	// a random search.
	overrun, err := hex.DecodeString("1234080b0001000a00000000017101710000010001c01000400001000000000000c01500010001000000000000" +
		"c00e000e000100000000000bc02d03787878027878c039c02100100001000000000000c00c00110001000000000004c010c02dc01500110001" +
		"000000000004c044c021c06c004000010000000000020101c039000e0001000000000004c021c044c08c00020001000000000002c039c02200" +
		"0e0001000000000004c03fc09c")
	must(t, err)
	for _, tt := range []struct {
		what string
		msg  []byte
		want error
	}{
		{"over both limits, the one of pointers first", both(false), errPointers},
		{"over both limits, the one of length first", both(true), errNameLen},
		{"known name that runs over the pointer to it", overrun, errShort},
	} {
		if _, _, err := steps(tt.msg, new(knownNames)); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.what, err, tt.want)
		}
		checkKnownNames(t, tt.msg)
	}
}

// TestKnownNamesRandom compares the two readings of many small messages, with and without
// errors, whose pointers lead mostly to labels and to other pointers.
func TestKnownNamesRandom(t *testing.T) {
	rnd := random(1)
	results := map[error]int{}
	for range 1500 {
		msg := []byte(header(0x2800, 1) + "\x01q\x01q\x00\x00\x01\x00\x01")
		places := []int{headerLen, headerLen + 2, headerLen + 4}
		name := func() {
			before := len(places)
			for range rnd.IntN(4) {
				places = append(places, len(msg))
				// The bytes of a label are labels too, for a pointer to its middle.
				label := []string{"\x01a", "\x02\x01a", "\x03\x01a\x00", "\x01\x00", "\x3f" + strings.Repeat("\x01", 63)}[rnd.IntN(5)]
				msg = append(msg, label...)
			}
			if rnd.IntN(4) == 0 {
				msg = append(msg, 0)
				return
			}
			places = append(places, len(msg))
			if rnd.IntN(64) == 0 {
				before = len(places) // also the labels of the same name
			}
			target := places[before-1-rnd.IntN(min(before, 12))]
			if rnd.IntN(16) == 0 {
				target += rnd.IntN(3)
			}
			msg = append(msg, pointerTo(target)...)
		}
		count := 4 + rnd.IntN(12)
		for range count {
			name()
			typ := []Type{Type(731), TypeNS, TypeMINFO}[rnd.IntN(3)]
			msg = append(msg, rr("", typ, ClassIN, 0, "")...)
			start := len(msg)
			for range int(1 + typ/TypeMINFO%2) {
				name()
			}
			binary.BigEndian.PutUint16(msg[start-2:], uint16((len(msg)-start)&0xffff))
		}
		binary.BigEndian.PutUint16(msg[6:], uint16(count&0xffff))
		checkKnownNames(t, msg)
		_, _, err := steps(msg, nil)
		results[err]++
	}
	if results[nil] < 500 || results[errPointer] < 50 || results[errNameLen] < 50 {
		t.Errorf("too few messages of some result: %v", results)
	}
	t.Log(results)
}

// TestKnownNamesSet checks that remembering a name goes no further than the first label that is
// known. What is after it was not paid for: a hostile message could have 127 labels remembered
// again by each pointer of 2 bytes.
func TestKnownNamesSet(t *testing.T) {
	msg := []byte("\x01a\x01b\x01c\x01d\x00")
	var known, want knownNames
	known[4].size = 4
	known.set(msg, 0, 8, 0)
	want[0].size, want[2].size, want[4].size = 8, 6, 4
	if known != want {
		t.Errorf("known names: %v", known[:len(msg)])
	}
}

// TestKnownNamesSteps has the steps of each name: a pointer, a label and the first label that is
// known are one each. So a name of 2 bytes may take 3.
func TestKnownNamesSteps(t *testing.T) {
	const names = "\x01a\x01b\x01c\x01d\x00"
	const first = headerLen + 1 + recordFixedLen
	total := 0
	msg := header(0, 0, 1) + rr("\x00", Type(731), ClassIN, 0, names)
	for i, tt := range []struct{ label, steps int }{
		{2, 3}, // the pointer, c and d
		{1, 3}, // the pointer, b, and c, which is known
		{0, 3},
		{0, 1}, // all that the pointer leads to is known
		{3, 1},
	} {
		msg += rr(pointerTo(first+2*tt.label), TypeA, ClassIN, 0, "")
		total += tt.steps
		b := []byte(msg)
		b[7] = byte(i + 2)
		if _, used, err := steps(b, new(knownNames)); err != nil || used != total {
			t.Errorf("name %d: %d steps in all, want %d; %v", i, used, total, err)
		}
		checkKnownNames(t, b)
	}
}

// TestKnownNamesEnd has a name that begins before the last offset that a pointer reaches, which is
// where the table ends, and goes on after it.
func TestKnownNamesEnd(t *testing.T) {
	const start = maxPointer - 3
	for _, tt := range []struct {
		names   string
		records int
		steps   int
	}{
		{"\x01a\x01b\x01c\x01d\x00", 1, 5},
		// Enough names for Unpack to need the table, so that anyone can send this message. The
		// first one is read whole, and then it is known from its beginning.
		{strings.Repeat("\x01a", maxLabels) + "\x00", 100, 1 + maxLabels + 99},
	} {
		before := strings.Repeat("\x00", start-headerLen-1-recordFixedLen)
		msg := header(0, 0, uint16((tt.records+1)&0xffff)) + rr("\x00", Type(731), ClassIN, 0, before+tt.names) +
			strings.Repeat(rr(pointerTo(start), TypeA, ClassIN, 0, ""), tt.records)
		if msg[start:start+2] != tt.names[:2] {
			t.Fatal("the name is not in its place")
		}
		m, used, err := steps([]byte(msg), new(knownNames))
		if err != nil || m.Len(SectionAnswer) != tt.records+1 || used != tt.steps {
			t.Errorf("%d records: %d, %d steps, want %d; %v", tt.records, m.Len(SectionAnswer), used, tt.steps, err)
		}
		checkKnownNames(t, []byte(msg))
		must(t, new(Message).Unpack([]byte(msg)))
		if _, plain, _ := steps([]byte(msg), nil); tt.records > 1 && plain <= len(msg)/2 {
			t.Errorf("%d steps without the table, in %d bytes: Unpack does not need it", plain, len(msg))
		}
	}
}

// TestUnpackStepLimit checks what is left of a message refused for the steps, which is read
// twice: the same as of any other malformed message.
func TestUnpackStepLimit(t *testing.T) {
	// Each record at the end leads to a place of its own, through up to 126 pointers.
	const first = headerLen + len(question) + optFixedLen + 1 + recordFixedLen
	pointers := "\x00" + pointerTo(first)
	for i := range maxLabels - 2 {
		pointers += pointerTo(first + 1 + 2*i)
	}
	msg := func(count int) []byte {
		s := header(0x0001, 1, 0, 0, uint16((count+2)&0xffff)) + question + opt(1232, 0xab01_8000, "") +
			rr("\x00", Type(731), ClassIN, 0, pointers)
		for i := range count {
			s += rr(pointerTo(first+2*(maxLabels-i)-3), TypeA, ClassIN, 0, "")
		}
		return []byte(s)
	}
	accepted := 0
	for count := range 10 {
		b := msg(count)
		_, used, err := steps(b, new(knownNames))
		must(t, err)
		m := new(Message)
		err = m.Unpack(b)
		if used <= len(b) {
			accepted++
			if err != nil || m.Len(SectionAdditional) != count+1 {
				t.Errorf("%d steps, %d bytes: %d records, %v", used, len(b), m.Len(SectionAdditional), err)
			}
			continue
		}
		if !errors.Is(err, errSteps) || !errors.Is(err, ErrFormat) {
			t.Fatalf("%d steps, %d bytes: %v", used, len(b), err)
		}
		want := Message{Header: readHeader(b), Question: Question{mustName(t, "example.com"), TypeA, ClassIN}, HasQuestion: true,
			HasEDNS: true, EDNS: EDNS{UDPSize: 1232, Version: 1, DO: true}}
		want.Header.RCode = 0xab1
		if !reflect.DeepEqual(*m, want) {
			t.Errorf("refused message: %+v", m)
		}
	}
	if accepted < 2 || accepted > 8 {
		t.Errorf("%d messages accepted, want some of each", accepted)
	}
	// The limit is one step for each byte. The data of the last record makes the message longer,
	// and takes no step.
	b := msg(9)
	_, used, err := steps(b, new(knownNames))
	must(t, err)
	for _, spare := range []int{-1, 0} {
		longer := append(slices.Clone(b), make([]byte, used+spare-len(b))...)
		binary.BigEndian.PutUint16(longer[len(b)-2:], uint16((len(longer)-len(b))&0xffff))
		if _, same, err := steps(longer, new(knownNames)); err != nil || same != used {
			t.Fatalf("%d steps in the longer message, %d before, %v", same, used, err)
		}
		if err := new(Message).Unpack(longer); errors.Is(err, errSteps) != (spare < 0) || spare == 0 && err != nil {
			t.Errorf("%d steps in %d bytes: %v", used, len(longer), err)
		}
	}
}

func benchmarkUnpack(b *testing.B, msg []byte) {
	m := new(Message)
	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	for b.Loop() {
		if err := m.Unpack(msg); err != nil && !errors.Is(err, errSteps) {
			b.Fatal(err)
		}
	}
}

func BenchmarkUnpackHostile(b *testing.B) {
	for _, size := range []int{1232, MaxMessageLen} {
		for what, msg := range hostileMessages(size) {
			b.Run(what+"/"+strconv.Itoa(size), func(b *testing.B) { benchmarkUnpack(b, msg) })
		}
	}
}

func BenchmarkUnpackLegitimate(b *testing.B) {
	for what, c := range legitimate(b) {
		b.Run(what, func(b *testing.B) { benchmarkUnpack(b, c.msg) })
	}
}

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/server"
)

// fakeDaemon, in the environment, makes the test binary one of the other servers: ours, in a
// process of its own, with the configuration that its last argument names.
const fakeDaemon = "UDNS_COMPARE_FAKE_DAEMON"

func TestMain(m *testing.M) {
	if os.Getenv(fakeDaemon) == "" {
		os.Exit(m.Run())
	}
	if err := serveFake(os.Args[len(os.Args)-1]); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func serveFake(config string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	port, err := os.ReadFile(config) //nolint:gosec // the configuration that the test wrote
	if err != nil {
		return err
	}
	zones, err := readZones()
	if err != nil {
		return err
	}
	made, err := buildZones(zones)
	if err != nil {
		return err
	}
	logs := &problems{}
	if _, err = server.Listen(ctx, server.Options{
		Address: "127.0.0.1:" + string(port), Handler: server.NewResponder(fixedZones{made}, logs).Respond, Logger: logs,
	}); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func fake(t *testing.T, name string) daemon {
	t.Helper()
	self, err := os.Executable()
	must(t, err)
	return daemon{
		name: name, version: []string{"echo", "fake 1.0"},
		run:    []string{"/usr/bin/env", fakeDaemon + "=1", self, "%s"},
		config: func(_, port string, _ []string) string { return port },
	}
}

// pendingAccepted is the only difference between ours and the fake ones, which have no server
// without data: they do not have the zone.
func pendingAccepted(servers ...string) []accepted {
	return []accepted{{
		reason: "the fake one does not have the zone", servers: servers, names: []string{"pending.test.", "www.pending.test."},
		fields: fieldRCode, holds: codes(2, 5),
	}}
}

// The whole program, with the code of the product in the place of the other servers.
func TestCompare(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var out bytes.Buffer
	if err := compare(t.Context(), dir, &out, []daemon{fake(t, "one"), fake(t, "two")}, pendingAccepted("one", "two")); err != nil {
		t.Fatalf("%v\n%s", err, &out)
	}
	for _, want := range []string{"compare: one: fake 1.0\n", " 0 new, 0 gone; 0 answers wrong by themselves; 0 lines in our log\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, &out)
		}
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("left behind: %v, %v", left, err)
	}
}

func TestCompareDaemonThatEnds(t *testing.T) {
	t.Parallel()
	d := daemon{name: "broken", run: []string{"sh", "-c", "echo the reason; exit 1"}, config: func(string, string, []string) string { return "" }}
	err := compare(t.Context(), t.TempDir(), &bytes.Buffer{}, []daemon{d}, nil)
	if err == nil || !strings.Contains(err.Error(), "it ended") || !strings.Contains(err.Error(), "the reason") {
		t.Errorf("got %v", err)
	}
	d.run = []string{filepath.Join(t.TempDir(), "nothing")}
	if err := compare(t.Context(), t.TempDir(), &bytes.Buffer{}, []daemon{d}, nil); err == nil {
		t.Error("a server that cannot start is not an error")
	}
}

func TestDaemonConfigs(t *testing.T) {
	t.Parallel()
	for _, d := range daemons {
		c := d.config("/work", "5300", []string{"example.", pendingZone})
		for _, want := range []string{"5300", `"example."`, "/work/example.zone", `"pending.test."`, "1232"} {
			if !strings.Contains(c, want) {
				t.Errorf("%s: no %s in\n%s", d.name, want, c)
			}
		}
	}
}

// small returns a comparison of ours with itself, whose names match keep. With change, the
// answers of one of the two are changed.
func small(t *testing.T, keep string, change func(q server.Query, msg []byte) []byte) *comparison {
	t.Helper()
	zones, err := readZones()
	must(t, err)
	c, stop, err := prepare(t.Context(), zones)
	must(t, err)
	t.Cleanup(stop)
	c.others = []target{{name: "other", address: c.ours.address, pending: c.ours.pending}}
	re := regexp.MustCompile(keep)
	c.questions = slices.DeleteFunc(c.questions, func(q question) bool { return !re.MatchString(q.name) })
	c.messages = slices.DeleteFunc(c.messages, func(m rawMessage) bool { return !re.MatchString(m.label) })
	if change != nil {
		made, err := buildZones(zones)
		must(t, err)
		whole := server.NewResponder(fixedZones{made}, c.logs).Respond
		l, address, err := listenWith(t.Context(), func(buf []byte, q server.Query) server.Reply {
			r := whole(buf, q)
			r.Message = change(q, r.Message)
			return r
		}, c.logs)
		must(t, err)
		t.Cleanup(func() { _ = l.Shutdown(context.Background()) })
		c.ours.address = address.String()
	}
	return c
}

// A defect in an answer is found, also when the list accepts another difference in the same
// question, and when the other server has the same defect.
func TestPlantedDefects(t *testing.T) {
	t.Parallel()
	replace := func(from, to string) func(server.Query, []byte) []byte {
		return func(_ server.Query, msg []byte) []byte {
			return bytes.ReplaceAll(msg, []byte(from), []byte(to))
		}
	}
	header := func(i int, off, on byte) func(server.Query, []byte) []byte {
		return func(_ server.Query, msg []byte) []byte {
			msg[i] = msg[i]&^off | on
			return msg
		}
	}
	for name, c := range map[string]struct {
		names  string
		change func(server.Query, []byte) []byte
		want   string // the fields that differ
		rule   string // what is wrong by specs/005 alone, if it is
	}{
		"address":         {"^www.example.$", replace("\xc0\x00\x02\x50", "\xc0\x00\x02\x51"), "answer", ""},
		"TTL":             {"^mail.example.$", replace("\x00\x00\x01\x2c", "\x00\x00\x01\x2d"), "answer", ""},
		"negative TTL":    {"^nothing.example.$", replace("\x00\x00\x00\x3c\x00", "\x00\x00\x0e\x10\x00"), "authority", ""},
		"NXDOMAIN":        {"^nothing.example.$", header(3, 0xf, 0), "rcode", ""},
		"AA":              {"^www.sub.example.$", header(2, 0, 4), "aa", ""},
		"RA":              {"^www.example.$", header(3, 0, 0x80), "ra", "with RA"},
		"RD":              {"^www.example.$", header(2, 1, 0), "rd", "RD is not the one of the query"},
		"letters":         {"^WwW.eXaMpLe.$", replace("\x03WwW\x07eXaMpLe", "\x03www\x07example"), "question", "letters included"},
		"order of CNAME":  {"^alias.example.$", swapAnswers, "order", ""},
		"missing glue":    {"^www.sub.example.$", dropLast, "additional", ""},
		"size of EDNS":    {"^www.example.$", replace("\x00\x00\x29\x04\xd0", "\x00\x00\x29\x10\x00"), "edns", "EDNS"},
		"pointer in SRV":  {"^_ssh._tcp.host1", shortenSRV, "answer", ""},
		"raw message":     {"^notify$", header(3, 0xf, 5), "rcode", "REFUSED, and not NOTIMP"},
		"nothing planted": {"^(www|alias).example.$|^notify$", func(_ server.Query, msg []byte) []byte { return msg }, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c2 := small(t, c.names, c.change)
			r := c2.run(t.Context())
			must(t, r.failed)
			found := slices.ContainsFunc(r.differences, func(d difference) bool { return slices.Contains(strings.Split(d.fields, ","), c.want) })
			if found != (c.want != "") || c.want == "" && len(r.differences) > 0 {
				t.Errorf("no difference in %q: %d differences, %s", c.want, len(r.differences), summary(r.differences))
			}
			broken := strings.Join(r.broken, "\n")
			if c.rule == "" && broken != "" || !strings.Contains(broken, c.rule) {
				t.Errorf("wrong by itself: want %q, got\n%s", c.rule, broken)
			}
			if c.want == "" {
				return
			}
			// A difference in other fields is accepted there, and this one is not.
			v, err := judge(r.differences[:1], []accepted{{
				servers: []string{"other"}, names: []string{r.differences[0].name}, types: []string{r.differences[0].typ}, modes: []string{r.differences[0].mode},
				fields: "cd", holds: always,
			}})
			if err != nil || len(v.unexpected) != 1 {
				t.Errorf("accepted: %+v, %v", v, err)
			}
		})
	}
}

// shortenSRV writes the target of an SRV with a pointer to the question, which RFC 2782 does not
// allow.
func shortenSRV(_ server.Query, msg []byte) []byte {
	target := []byte("\x05host1\x07rfc4592\x04test\x00")
	at := bytes.LastIndex(msg, target)
	if at < 40 {
		return msg
	}
	out := append(bytes.Clone(msg[:at]), 0xc0, 12+10) // after _ssh and _tcp
	out = append(out, msg[at+len(target):]...)
	out[at-7] = 8 // the length of the data
	return out
}

// swapAnswers changes the order of the two records of an answer that begins with a CNAME whose
// target is a name below the same zone.
func swapAnswers(_ server.Query, msg []byte) []byte {
	m, err := readMessage(msg)
	if err != nil || len(m.sections[answer]) != 2 || m.edns != nil {
		return msg
	}
	out := append(bytes.Clone(msg[:headerLen]), m.question...)
	slices.Reverse(m.sections[answer])
	for _, r := range m.sections[answer] {
		out = append(out, r.name...)
		out = append(out, byte(r.typ>>8), byte(r.typ&0xff), 0, 1, 0, 0, byte(r.ttl>>8&0xff), byte(r.ttl&0xff), 0, byte(len(r.data)&0xff))
		out = append(out, r.data...)
	}
	return out
}

// dropLast takes out the last record, when there is no OPT record after it.
func dropLast(_ server.Query, msg []byte) []byte {
	m, err := readMessage(msg)
	if err != nil || m.edns != nil || len(m.sections[additional]) == 0 {
		return msg
	}
	last := m.sections[additional][len(m.sections[additional])-1]
	msg[11]--
	return msg[:len(msg)-len(last.data)-12] // its name is a pointer
}

func TestJudge(t *testing.T) {
	t.Parallel()
	d := difference{
		subject: subject{"other", "a.", "A", "udp"}, fields: "rcode",
		ours: &message{rcode: 0}, theirs: &message{rcode: 2},
	}
	entry := accepted{reason: "because", servers: []string{"other"}, names: []string{"a."}, types: []string{"A"}, modes: []string{"udp"}, fields: "rcode", holds: codes(0, 2)}
	for name, c := range map[string]struct {
		change          func(*accepted)
		unexpected, old int
	}{
		"accepted":        {func(*accepted) {}, 0, 0},
		"another name":    {func(a *accepted) { a.names = []string{"b."} }, 1, 1},
		"another type":    {func(a *accepted) { a.types = []string{"NS"} }, 1, 1},
		"another mode":    {func(a *accepted) { a.modes = []string{"tcp"} }, 1, 1},
		"another server":  {func(a *accepted) { a.servers = []string{"bind"} }, 1, 1},
		"another field":   {func(a *accepted) { a.fields = "rcode,aa" }, 1, 0},
		"another code":    {func(a *accepted) { a.holds = codes(0, 3) }, 1, 0},
		"one more name":   {func(a *accepted) { a.names = []string{"a.", "b."} }, 0, 1},
		"every other one": {func(a *accepted) { a.types, a.modes, a.except = nil, nil, []string{"NS"} }, 0, (len(typeNames)-1)*len(modes) - 1},
	} {
		a := entry
		c.change(&a)
		v, err := judge([]difference{d}, []accepted{a})
		must(t, err)
		if len(v.unexpected) != c.unexpected || len(v.stale) != c.old || v.counts[0] != 1-c.unexpected {
			t.Errorf("%s: %d unexpected, %d stale, %d accepted", name, len(v.unexpected), len(v.stale), v.counts[0])
		}
	}
	if _, err := judge(nil, []accepted{entry, entry}); err == nil {
		t.Error("the same question in two entries is not an error")
	}
}

// What the report says, and its error, when something is wrong.
func TestReport(t *testing.T) {
	t.Parallel()
	c := small(t, "^www.example.$", func(_ server.Query, msg []byte) []byte {
		msg[3] |= 0x80
		return msg
	})
	c.questions = c.questions[:1]
	c.logs.Log(0, 0, "a problem")
	var out bytes.Buffer
	if err := c.report(t.Context(), &out, pendingAccepted("other")); !errors.Is(err, errFailed) {
		t.Errorf("got %v", err)
	}
	for _, want := range []string{
		"other: www.example.: ra: A over ", "wrong by specs/005", "--- 1 in the log of our server", "a problem",
		"other: www.example. A over udp: differs in ra\n  ours:\n    NOERROR", "... and ",
		"other: www.pending.test. TXT over udp: the answers are now equivalent, and differed in rcode: the fake one",
		" was not asked",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, &out)
		}
	}
}

// The answer to ANY is checked against the ones to the other types, since the other servers
// choose another set.
func TestAnyRules(t *testing.T) {
	t.Parallel()
	c := small(t, "^(all|www).example.$", nil)
	r := c.run(t.Context())
	must(t, r.failed)
	names := []string{"all.example.", "www.example."}
	if got := anyRules(c.ours.name, names, r.seen); len(got) > 0 {
		t.Errorf("got %s", got)
	}
	set := func(typ string) *message { return r.seen[subject{c.ours.name, "www.example.", typ, "tcp"}] }
	whole := set("ANY")
	for name, change := range map[string]struct {
		m    message
		want string
	}{
		"longer set":   {message{flags: whole.flags, sections: set("TXT").sections}, "the A set is shorter"},
		"another set":  {message{flags: whole.flags, sections: [3][]record{{{name: []byte{0}, data: []byte{1}}}}}, "not a whole set"},
		"both sets":    {message{flags: whole.flags, sections: [3][]record{slices.Concat(set("A").sections[0], set("TXT").sections[0])}}, "not a whole set"},
		"more than it": {message{flags: whole.flags, sections: [3][]record{set("A").sections[0], set("A").sections[0]}}, "more than an answer"},
	} {
		r.seen[subject{c.ours.name, "www.example.", "ANY", "tcp"}] = &change.m
		if got := strings.Join(anyRules(c.ours.name, names, r.seen), "\n"); !strings.Contains(got, change.want) {
			t.Errorf("%s: no %q in %q", name, change.want, got)
		}
	}
}

func TestRightLetters(t *testing.T) {
	t.Parallel()
	letters := map[string]bool{string(wire(t, "example.")): true, string(wire(t, "MaIl.example.")): true, string(wire(t, "www.example.")): true}
	for name, want := range map[string]bool{
		"WwW.ExAmple.": true, "ExAmple.": true, "example.": true, "MaIl.example.": true, "www.example.": true,
		"wWw.ExAmple.": false, "EXAMPLE.": false, "mail.example.": false, "mail.ExAmple.": false,
	} {
		if got := rightLetters(wire(t, "WwW.ExAmple."), wire(t, name), letters); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A server that loses the first messages, or that does not answer one of them, over UDP and TCP.
func TestAsk(t *testing.T) {
	t.Parallel()
	var lc net.ListenConfig
	conn, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	must(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	var got atomic.Int32
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := conn.ReadFrom(b)
			if err != nil {
				return
			}
			switch {
			case b[0] == 'n': // never answered
			case got.Add(1) <= 2: // lost
			default:
				_, _ = conn.WriteTo([]byte{'x', 'x', 'l', 'a', 't', 'e'}, from) // of an earlier query
				_, _ = conn.WriteTo(b[:n], from)
			}
		}
	}()
	c := &client{address: conn.LocalAddr().String(), patience: 200 * time.Millisecond, attempts: 50}
	defer c.close()
	if b, err := c.ask(t.Context(), "udp", []byte("id-one")); err != nil || string(b) != "id-one" {
		t.Errorf("got %q, %v", b, err)
	}
	if b, err := c.probe(t.Context(), "udp", []byte("id-two"), []byte("af-ter"), time.Second); err != nil || string(b) != "id-two" {
		t.Errorf("got %q, %v", b, err)
	}
	if b, err := c.probe(t.Context(), "udp", []byte("no-two"), []byte("af-ter"), time.Millisecond); err != nil || b != nil {
		t.Errorf("got %q, %v", b, err)
	}
	c.attempts = 2
	if b, err := c.ask(t.Context(), "udp", []byte("no-one")); !errors.Is(err, errNoAnswer) {
		t.Errorf("got %q, %v", b, err)
	}
	if b, err := c.probe(t.Context(), "udp", []byte("no-one"), []byte("no-two"), time.Millisecond); !errors.Is(err, errNoAnswer) {
		t.Errorf("got %q, %v", b, err)
	}
	// Nothing listens there over TCP.
	if b, err := c.ask(t.Context(), "tcp", []byte("id-one")); !errors.Is(err, errNoAnswer) {
		t.Errorf("got %q, %v", b, err)
	}
}

// A server that stops answering ends the comparison.
func TestNoAnswer(t *testing.T) {
	t.Parallel()
	c := small(t, "^www.example.$", func(q server.Query, msg []byte) []byte {
		if q.Transport == server.TCP {
			return nil
		}
		return msg
	})
	c.patience, c.attempts = 50*time.Millisecond, 2
	if err := c.report(t.Context(), &bytes.Buffer{}, nil); err == nil || !strings.Contains(err.Error(), "udns: www.example.") {
		t.Errorf("got %v", err)
	}
}

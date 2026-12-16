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
	if name := os.Getenv(fakeTool); name != "" {
		if err := fakeToolMain(name, os.Args[1:]); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		return
	}
	if os.Getenv(fakeDaemon) == "" {
		code := m.Run()
		if programDir != "" {
			_ = os.RemoveAll(programDir)
		}
		os.Exit(code)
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
		answerWith(t, c, func(q server.Query, r server.Reply) server.Reply {
			r.Message = change(q, r.Message)
			return r
		})
	}
	return c
}

// answerWith puts another server in the place of ours, whose answers are changed.
func answerWith(t *testing.T, c *comparison, change func(server.Query, server.Reply) server.Reply) {
	t.Helper()
	zones, err := readZones()
	must(t, err)
	made, err := buildZones(zones)
	must(t, err)
	whole := server.NewResponder(fixedZones{made}, c.logs).Respond
	for host, to := range map[string]*string{"127.0.0.1": &c.ours.address, "::1": &c.ours.six} {
		l, address, err := listenWith(t.Context(), host, func(buf []byte, q server.Query) server.Reply {
			return change(q, whole(buf, q))
		}, c.logs)
		must(t, err)
		t.Cleanup(func() { _ = l.Shutdown(context.Background()) })
		*to = address.String()
	}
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
		"address":              {"^www.example.$", replace("\xc0\x00\x02\x50", "\xc0\x00\x02\x51"), "answer", ""},
		"TTL":                  {"^mail.example.$", replace("\x00\x00\x01\x2c", "\x00\x00\x01\x2d"), "answer", ""},
		"negative TTL":         {"^nothing.example.$", replace("\x00\x00\x00\x3c\x00", "\x00\x00\x0e\x10\x00"), "authority", ""},
		"NXDOMAIN":             {"^nothing.example.$", header(3, 0xf, 0), "rcode", ""},
		"AA":                   {"^www.sub.example.$", header(2, 0, 4), "aa", ""},
		"RA":                   {"^www.example.$", header(3, 0, 0x80), "ra", "with RA"},
		"RD":                   {"^www.example.$", header(2, 1, 0), "rd", "RD is not the one of the query"},
		"letters":              {"^WwW.eXaMpLe.$", replace("\x03WwW\x07eXaMpLe", "\x03www\x07example"), "question", "letters included"},
		"letters of the owner": {"^WwW.eXaMpLe.$", replace("\xc0\x0c\x00\x01", "\x03www\x07example\x00\x00\x01"), "letters", "does not have the letters of the question"},
		"RD, header alone":     {"^record-in-answer-rd$", header(2, 1, 0), "rd", "RD is not the one of the query"},
		"order of CNAME":       {"^alias.example.$", swapAnswers, "order", ""},
		"missing glue":         {"^www.sub.example.$", dropLast, "additional", ""},
		"size of EDNS":         {"^www.example.$", replace("\x00\x00\x29\x04\xd0", "\x00\x00\x29\x10\x00"), "edns", "EDNS"},
		"pointer in SRV":       {"^_ssh._tcp.host1", shortenSRV, "answer", ""},
		"DO":                   {"^www.example.$", flipDO, "edns", "do:false"},
		"RRSIG":                {"^www.example.$", refuseRRSIG, "rcode", ""},
		"raw message":          {"^notify$", header(3, 0xf, 5), "rcode", "REFUSED, and not NOTIMP"},
		"nothing planted":      {"^(www|alias).example.$|^notify$", func(_ server.Query, msg []byte) []byte { return msg }, "", ""},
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

// flipDO takes DO out of the answers over TCP.
func flipDO(q server.Query, msg []byte) []byte {
	if m, err := readMessage(msg); q.Transport == server.TCP && err == nil && m.edns != nil {
		msg[len(msg)-4] = 0 // there are no options after it
	}
	return msg
}

// refuseRRSIG has no answer for the type, as a server whose signatures are not a set of the zone.
func refuseRRSIG(_ server.Query, msg []byte) []byte {
	if m, err := readMessage(msg); err == nil && strings.HasSuffix(questionOf(msg), " RRSIG") {
		out := append(bytes.Clone(msg[:headerLen]), m.question...)
		out[2] &^= flagAA >> 8
		out[3] |= 5
		clear(out[6:headerLen])
		if m.edns != nil {
			out[11] = 1
			out = append(out, msg[len(msg)-11:]...)
		}
		return out
	}
	return msg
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
	c.questions = c.questions[:len(modes)]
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
	c := &client{address: conn.LocalAddr().String(), patience: 200 * time.Millisecond, attempts: 50, tally: &tally{}}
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
	c.patience, c.ourPatience, c.attempts = 50*time.Millisecond, 50*time.Millisecond, 2
	if err := c.report(t.Context(), &bytes.Buffer{}, nil); err == nil || !strings.Contains(err.Error(), "udns: www.example.") {
		t.Errorf("got %v", err)
	}
}

// A server that loses some of the messages answers everything, to who asks again.
func TestLosses(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(n int32, q server.Query, r server.Reply) server.Reply
		want   []string
	}{
		"one in three over UDP": {func(n int32, q server.Query, r server.Reply) server.Reply {
			if q.Transport == server.UDP && n%3 == 0 {
				return server.Reply{}
			}
			return r
		}, []string{"asked again over udp, 2 in all, and 1 is the most"}},
		"the connection after each answer": {func(_ int32, q server.Query, r server.Reply) server.Reply {
			r.RCode = 1 // the listener closes the connection after FORMERR
			return r
		}, []string{"asked again over tcp, 1 in all, and 0 is the most: ", ", in a connection that had this answer before:\n    identifier "}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var n atomic.Int32
			c2 := small(t, "^www.example.$", nil)
			answerWith(t, c2, func(q server.Query, r server.Reply) server.Reply { return c.change(n.Add(1), q, r) })
			c2.workers = 1
			if c2.ourPatience = defaultPatience; strings.Contains(name, "UDP") {
				c2.ourPatience = 200 * time.Millisecond
			}
			r := c2.run(t.Context())
			if !errors.Is(r.failed, errLost) {
				t.Fatalf("got %v", r.failed)
			}
			for _, want := range c.want {
				if !strings.Contains(r.failed.Error(), want) {
					t.Errorf("no %q in %v", want, r.failed)
				}
			}
		})
	}
	// The first answer to a message that is not a question, which nothing else asks for again.
	c := small(t, "^notify$", nil)
	var n atomic.Int32
	answerWith(t, c, func(q server.Query, r server.Reply) server.Reply {
		if q.Message[2]>>3 == 4 && n.Add(1) == 1 {
			return server.Reply{}
		}
		return r
	})
	c.workers, c.ourPatience = 1, time.Second
	if r := c.run(t.Context()); r.failed != nil || c.tally.of("udp") != 1 {
		t.Errorf("%d lost, %v", c.tally.of("udp"), r.failed)
	}
}

// What the client would leave out: a second answer, one to nobody, and the ones that take long.
func TestStraysAndSlowAnswers(t *testing.T) {
	t.Parallel()
	zones, err := readZones()
	must(t, err)
	made, err := buildZones(zones)
	must(t, err)
	for name, c := range map[string]struct {
		keep string
		do   func(n int32, send func([]byte), answer []byte)
		slow time.Duration
		want string
		most int
	}{
		"right": {"^www.example.$|^plain$", func(_ int32, send func([]byte), answer []byte) { send(answer) }, time.Hour, "", 0},
		"each answer twice": {"^www.example.$", func(_ int32, send func([]byte), answer []byte) {
			send(answer)
			send(answer)
		}, time.Hour, "a message that no query waited for:\n    identifier ", 0},
		"only the last one twice": {"^plain$", func(n int32, send func([]byte), answer []byte) {
			if send(answer); n == 2 { // the query after the message
				send(answer)
			}
		}, time.Hour, "www.example. A: NOERROR", 1},
		"another identifier": {"^plain$", func(_ int32, send func([]byte), answer []byte) {
			send(append([]byte{0xff, 0xff}, answer[2:]...))
			send(answer)
		}, time.Hour, "identifier 65535", 0},
		"not a message": {"^plain$", func(_ int32, send func([]byte), answer []byte) {
			send([]byte("odd"))
			send(answer)
		}, time.Hour, "not a valid DNS message: 3 bytes: 6f6464", 0},
		"slow": {"^www.example.$", func(_ int32, send func([]byte), answer []byte) { send(answer) }, 0, " answers took 0s or more, and 16 is the most: 16, and the 0 of the other servers", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c2 := small(t, c.keep, nil)
			c2.workers, c2.others, c2.slow = 1, nil, c.slow
			c2.questions = slices.DeleteFunc(c2.questions, func(q question) bool { return q.mode.network != "udp" })
			responder := server.NewResponder(fixedZones{made}, c2.logs)
			var lc net.ListenConfig
			for host, to := range map[string]*string{"127.0.0.1:0": &c2.ours.address, "[::1]:0": &c2.ours.six} {
				conn, err := lc.ListenPacket(t.Context(), "udp", host)
				must(t, err)
				t.Cleanup(func() { _ = conn.Close() })
				*to = conn.LocalAddr().String()
				go func() {
					in, out := make([]byte, 2048), make([]byte, server.MaxUDPSize)
					for n := int32(1); ; n++ {
						size, from, err := conn.ReadFrom(in)
						if err != nil {
							return
						}
						reply := responder.Respond(out, server.Query{Message: in[:size], Transport: server.UDP})
						c.do(n, func(b []byte) { _, _ = conn.WriteTo(b, from) }, reply.Message)
					}
				}()
			}
			ctx := t.Context()
			r := &result{seen: make(map[subject]*message)}
			if len(c2.messages) > 0 { // only over UDP: there is no server over TCP here
				w := &worker{c: c2, clients: make(map[string]*client), out: func(f func(*result)) { f(r) }}
				must(t, c2.message(&c2.messages[0], "udp")(ctx, w))
				for _, cl := range w.clients {
					must(t, cl.finish(ctx, w.plain()))
				}
				r.broken = append(r.broken, c2.tally.strays...)
			} else if r = c2.run(ctx); r.failed != nil {
				t.Fatal(r.failed)
			}
			if got := strings.Join(r.broken, "\n"); c.want == "" && got != "" || !strings.Contains(got, c.want) || c.most > 0 && len(r.broken) > c.most {
				t.Errorf("no %q, or more than it, in\n%.2000s", c.want, got)
			}
			if name == "right" && (c2.tally.longest <= 0 || !strings.Contains(c2.tally.slowest, " over udp")) {
				t.Errorf("the longest wait is %v, of %s", c2.tally.longest, c2.tally.slowest)
			}
		})
	}
	// What another server does does not matter.
	var others tally
	others.stray("udp", []byte("odd"))
	if err := others.lose("tcp", errNoAnswer); err != nil || len(others.strays) > 0 || others.of("tcp") > 0 {
		t.Errorf("%v, %d strays and %d lost, of another server", err, len(others.strays), others.of("tcp"))
	}
}

// deadlines is a connection that, with eachRead, has more time after each thing that comes.
type deadlines struct {
	net.Conn
	eachRead bool
	more     time.Duration
}

func (d deadlines) Read(b []byte) (int, error) {
	n, err := d.Conn.Read(b)
	if d.eachRead {
		_ = d.SetReadDeadline(time.Now().Add(d.more))
	}
	return n, err
}

// When the server closes the connections that nobody uses.
func TestIdleConnections(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		closeAfter time.Duration // of the last message that came
		idle       time.Duration // what it should be
		extra      bool
		eachByte   bool // the time starts again with each byte
		want       string
	}{
		"right":           {250 * time.Millisecond, 200 * time.Millisecond, false, false, ""},
		"too soon":        {0, time.Hour, false, false, ", and not 1h0m0s"},
		"never":           {time.Hour, 0, false, false, "still open after "},
		"one more answer": {250 * time.Millisecond, 200 * time.Millisecond, true, false, "one more answer: 0102"},
		// The whole query comes in the end, because each byte extends the deadline.
		"a limit for each byte": {250 * time.Millisecond, 200 * time.Millisecond, false, true, "a query a byte at a time, at 127.0.0.1:"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var lc net.ListenConfig
			ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
			must(t, err)
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						defer func() { _ = conn.Close() }()
						for {
							b, err := receive(deadlines{conn, c.eachByte, c.closeAfter}, "tcp", time.Now().Add(c.closeAfter), nil)
							if err != nil {
								return
							}
							_, _ = conn.Write(appendFramed(nil, b))
							if c.extra {
								_, _ = conn.Write([]byte{0, 2, 1, 2})
							}
						}
					}()
				}
			}()
			address := ln.Addr().String()
			c2 := &comparison{ours: target{name: "udns", address: address, six: address}, idle: c.idle, ourPatience: ourPatience}
			wrong, took, err := c2.idleConnections(t.Context())
			must(t, err)
			if got := strings.Join(wrong, "\n"); c.want == "" && got != "" || !strings.Contains(got, c.want) {
				t.Errorf("no %q in\n%s", c.want, got)
			}
			if c.want == "" && took < c.closeAfter {
				t.Errorf("the longest took %v", took)
			}
		})
	}
}

// The connections that end too soon, too late, or with answers that are not the right ones.
func TestConnections(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(*comparison, server.Query, server.Reply) server.Reply
		idle   time.Duration
		want   string
	}{
		"right":                {func(_ *comparison, _ server.Query, r server.Reply) server.Reply { return r }, serverIdle, ""},
		"closed too soon":      {func(_ *comparison, _ server.Query, r server.Reply) server.Reply { r.RCode = 1; return r }, serverIdle, "answers did not come"},
		"closed for idle only": {func(_ *comparison, _ server.Query, r server.Reply) server.Reply { return r }, 0, "only after being idle"},
		"another answer": {func(_ *comparison, _ server.Query, r server.Reply) server.Reply {
			r.Message[3] ^= 3
			return r
		}, serverIdle, "differs from the same query alone in rcode"},
		"another identifier": {func(_ *comparison, _ server.Query, r server.Reply) server.Reply {
			r.Message[0] = 0xff
			return r
		}, serverIdle, "which no query that waits has"},
		"not a message": {func(_ *comparison, _ server.Query, r server.Reply) server.Reply {
			r.Message = r.Message[:len(r.Message)-1]
			return r
		}, serverIdle, "not a valid DNS message"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c2 := small(t, "^(www|huge|nothing).example.$", nil)
			r := c2.run(t.Context())
			must(t, r.failed)
			answerWith(t, c2, func(q server.Query, r server.Reply) server.Reply { return c.change(c2, q, r) })
			c2.idle = c.idle
			if c.want != "" && c.idle > 0 {
				c2.ourPatience = time.Second // some of these never have what they wait for
			}
			wrong, err := c2.connections(t.Context(), r.seen)
			must(t, err)
			if got := strings.Join(wrong, "\n"); c.want == "" && got != "" || !strings.Contains(got, c.want) {
				t.Errorf("no %q in\n%.2000s", c.want, got)
			}
		})
	}
}

// The rows that fix a size, which the other servers have in common with ours only if it is right.
func TestSizes(t *testing.T) {
	t.Parallel()
	c := small(t, "^(fit|over)-|^edns-size-", nil)
	r := c.run(t.Context())
	must(t, r.failed)
	n := 0
	for _, row := range rows {
		m := r.seen[subject{c.ours.name, row.name, row.typ, row.mode}]
		if m == nil {
			continue
		}
		n++
		if !row.holds(m) {
			t.Errorf("%s: %s", row.situation, m)
		}
		other := *m
		other.flags ^= flagTC
		other.size++
		if row.holds(&other) {
			t.Errorf("%s: also with the other TC", row.situation)
		}
	}
	if n != 10 {
		t.Errorf("%d rows about sizes", n)
	}
}

// What an accepted difference in the additional section could hide.
func TestAdditionalRules(t *testing.T) {
	t.Parallel()
	c := small(t, `^(all|svc|\*\.wild|www|mail|www\.sub).example.$|vast`, nil)
	r := c.run(t.Context())
	must(t, r.failed)
	if got := additionalRules(r.seen, c.addresses); len(got) > 0 {
		t.Errorf("got %s", got)
	}
	at := func(name, typ string) subject { return subject{c.ours.name, name, typ, "tcp"} }
	address := r.seen[at("www.example.", "A")].sections[answer][0]
	for name, change := range map[string]struct {
		s      subject
		change func([]record) []record
		want   string
	}{
		"one more in a set": {at("*.wild.example.", "HTTPS"), func(a []record) []record {
			other := address
			other.name = wire(t, "*.wild.example.")
			return append(a, other)
		}, "*.wild.example. A: not the set that the server has, whole: 2 records, and not 1"},
		"another name":  {at("*.wild.example.", "MX"), func(a []record) []record { return append(a, address) }, "www.example. A: no record of the answer leads to it"},
		"a set cut":     {at("www.sub.vast.test.", "A"), func(a []record) []record { return a[1:] }, "n0.sub.vast.test. AAAA: not the set that the server has, whole: 739 records, and not 740"},
		"a set made up": {at("www.sub.example.", "A"), func(a []record) []record { a[0].typ = typeMX; return a }, "MX: not the set that the server has, whole: 1 records, and not 0"},
	} {
		m := r.seen[change.s]
		if m == nil {
			t.Fatalf("%s was not asked", change.s)
		}
		changed := *m
		changed.sections[additional] = change.change(slices.Clone(m.sections[additional]))
		r.seen[change.s] = &changed
		if got := strings.Join(additionalRules(r.seen, c.addresses), "\n"); !strings.Contains(got, change.want) {
			t.Errorf("%s: no %q in\n%.1000s", name, change.want, got)
		}
		r.seen[change.s] = m
	}
	if vastRow(&message{flags: flagQR | flagTC}) {
		t.Error("an answer without anything passes for the one of the vast delegation")
	}
}

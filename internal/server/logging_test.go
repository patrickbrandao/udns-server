package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

type stubUpdateHandler struct {
	rcode dns.RCode
}

func (s stubUpdateHandler) ApplyUpdate(_ context.Context, _ TSIGKey, _ *dns.Update) dns.RCode {
	return s.rcode
}

func assertNoSecretLeak(t *testing.T, label, text string, secrets ...[]byte) {
	t.Helper()
	lower := strings.ToLower(text)
	for i, s := range secrets {
		if len(s) == 0 {
			continue
		}
		if len(s) >= 4 && strings.Contains(text, string(s)) {
			t.Fatalf("%s: raw secret[%d] leaked in debug text: %q", label, i, text)
		}
		hexFull := hex.EncodeToString(s)
		if strings.Contains(lower, hexFull) {
			t.Fatalf("%s: hex secret[%d] leaked in debug text: %q", label, i, text)
		}
		b64Full := base64.StdEncoding.EncodeToString(s)
		if strings.Contains(text, b64Full) {
			t.Fatalf("%s: base64 secret[%d] leaked in debug text: %q", label, i, text)
		}
		if len(s) >= 8 {
			hexPrefix := hex.EncodeToString(s[:8])
			if strings.Contains(lower, hexPrefix) {
				t.Fatalf("%s: hex prefix of secret[%d] leaked in debug text: %q", label, i, text)
			}
			b64Prefix := base64.RawStdEncoding.EncodeToString(s[:6])
			if strings.Contains(text, b64Prefix) {
				t.Fatalf("%s: base64 prefix of secret[%d] leaked in debug text: %q", label, i, text)
			}
		}
	}
}

func debugEventText(ev DebugEvent) string {
	return strings.Join([]string{
		ev.Request.Flags,
		ev.Request.Question,
		ev.Request.Answers,
		ev.Request.Authority,
		ev.Request.Additional,
		ev.Request.TSIGKey,
		ev.Response.Flags,
		ev.Response.Question,
		ev.Response.Answers,
		ev.Response.Authority,
		ev.Response.Additional,
		ev.Response.TSIGKey,
	}, "\n")
}

func TestQueryPortUDPAndTCP(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		r, _ := newResponder(testZones(t))
		gotCh := make(chan Query, 8)
		l := startAt(t, Options{
			Address: address,
			Handler: func(buf []byte, q Query) Reply {
				gotCh <- Query{Source: q.Source, Port: q.Port, Transport: q.Transport}
				return r.Respond(buf, q)
			},
		}, testTuning())

		queryMsg := ask("www.example", dns.TypeA).pack(t)
		updateMsg := buildUpdate(t, 0x2233, "example", dns.TypeSOA, dns.ClassIN, nil, nil, nil)

		cases := []struct {
			name      string
			network   string
			transport Transport
			msg       []byte
		}{
			{"UDP query", "udp", UDP, queryMsg},
			{"TCP query", "tcp", TCP, queryMsg},
			{"UDP update", "udp", UDP, updateMsg},
			{"TCP update", "tcp", TCP, updateMsg},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c := dial(t, l, tc.network)
				var wantPort uint16
				var wantAddr netip.Addr
				switch a := c.LocalAddr().(type) {
				case *net.UDPAddr:
					ap := a.AddrPort()
					wantAddr, wantPort = plainAddr(ap.Addr()), ap.Port()
				case *net.TCPAddr:
					ap := a.AddrPort()
					wantAddr, wantPort = plainAddr(ap.Addr()), ap.Port()
				default:
					t.Fatalf("unexpected local addr %T", c.LocalAddr())
				}
				if wantPort == 0 {
					t.Fatal("client local port = 0")
				}

				c.send(tc.msg)
				_ = c.receive()

				select {
				case got := <-gotCh:
					if got.Transport != tc.transport {
						t.Errorf("transport = %v, want %v", got.Transport, tc.transport)
					}
					if got.Source != wantAddr {
						t.Errorf("source = %v, want %v", got.Source, wantAddr)
					}
					if got.Port != wantPort {
						t.Errorf("port = %d, want %d", got.Port, wantPort)
					}
				case <-time.After(patience):
					t.Fatal("timed out waiting for handler query")
				}
			})
		}
	})
}

func TestQueryLogEvents(t *testing.T) {
	zExample := zoneOf(t, "example", apex+`www A 192.0.2.1`)
	zOther := zoneOf(t, "other.test", apex+`www A 198.51.100.1`)
	zRoot := zoneOf(t, ".", apex)
	src := zonesOf(zExample, zOther, zRoot)

	var mu sync.Mutex
	var events []QueryLogEvent
	takeEvents := func() []QueryLogEvent {
		mu.Lock()
		defer mu.Unlock()
		out := slices.Clone(events)
		events = nil
		return out
	}

	var loggedZone atomic.Pointer[dns.Name]
	var nowCalls atomic.Int64
	baseTime := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	var reverseClock atomic.Bool
	nowFn := func() time.Time {
		n := nowCalls.Add(1)
		if reverseClock.Load() && n%2 == 0 {
			return baseTime.Add(-time.Millisecond)
		}
		return baseTime.Add(time.Duration(n) * 250 * time.Microsecond)
	}

	r := NewResponderWithOptions(ResponderOptions{
		Source: src,
		Logger: &logs{},
		Now:    nowFn,
		ZoneQueryLog: func(z dns.Name) bool {
			target := loggedZone.Load()
			return target != nil && z.Equal(*target)
		},
		OnQueryLog: func(ev QueryLogEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})

	clientIP := netip.MustParseAddr("192.0.2.55")
	buf := make([]byte, dns.MaxMessageLen)

	// 1. Both global and per-zone query-log off: zero events.
	if g, d := r.Logging(); g || d {
		t.Fatalf("initial Logging() = (%v, %v), want (false, false)", g, d)
	}
	reply := r.Respond(buf[:MaxUDPSize], Query{Message: ask("www.example", dns.TypeA).pack(t), Source: clientIP, Port: 53001, Transport: UDP})
	if reply.RCode != dns.RCodeNoError {
		t.Fatalf("rcode = %s, want NOERROR", reply.RCode)
	}
	if got := takeEvents(); len(got) != 0 {
		t.Fatalf("events while disabled = %+v, want none", got)
	}

	// 2. Per-zone query-log active for "example" only.
	exName := name(t, "example")
	loggedZone.Store(&exName)

	// NOERROR in logged zone.
	repOK := r.Respond(buf[:MaxUDPSize], Query{Message: ask("www.example", dns.TypeA).pack(t), Source: clientIP, Port: 53002, Transport: UDP})
	// NXDOMAIN in logged zone (Name must be the queried name, not the RRL zone name).
	repNX := r.Respond(buf[:MaxUDPSize], Query{Message: ask("missing.example", dns.TypeAAAA).pack(t), Source: clientIP, Port: 53003, Transport: UDP})
	// NOERROR in non-logged zone: must NOT emit.
	_ = r.Respond(buf[:MaxUDPSize], Query{Message: ask("www.other.test", dns.TypeA).pack(t), Source: clientIP, Port: 53004, Transport: UDP})
	// REFUSED (unknown zone): must NOT emit while global is off.
	_ = r.Respond(buf[:MaxUDPSize], Query{Message: ask("nope.invalid", dns.TypeA).pack(t), Source: clientIP, Port: 53005, Transport: UDP})

	got := takeEvents()
	if len(got) != 2 {
		t.Fatalf("per-zone events = %d (%+v), want 2", len(got), got)
	}
	want0 := QueryLogEvent{
		Source: clientIP, Port: 53002, Transport: UDP,
		Zone: "example", Name: "www.example", Type: dns.TypeA,
		RCode: dns.RCodeNoError, Size: len(repOK.Message), Duration: 250 * time.Microsecond, View: "",
	}
	if !reflect.DeepEqual(got[0], want0) {
		t.Errorf("event[0] = %+v, want %+v", got[0], want0)
	}
	want1 := QueryLogEvent{
		Source: clientIP, Port: 53003, Transport: UDP,
		Zone: "example", Name: "missing.example", Type: dns.TypeAAAA,
		RCode: dns.RCodeNXDomain, Size: len(repNX.Message), Duration: 250 * time.Microsecond, View: "",
	}
	if !reflect.DeepEqual(got[1], want1) {
		t.Errorf("event[1] = %+v, want %+v", got[1], want1)
	}

	// 3. Dynamically enable global query-log without restarting Responder.
	loggedZone.Store(nil)
	r.SetLogging(true, false)
	if g, d := r.Logging(); !g || d {
		t.Fatalf("Logging() = (%v, %v), want (true, false)", g, d)
	}

	// NOERROR over TCP on other.test.
	repOther := r.Respond(buf, Query{Message: ask("www.other.test", dns.TypeA).pack(t), Source: clientIP, Port: 54001, Transport: TCP})
	// REFUSED on unknown zone.
	// Remove root zone from a separate responder to test true REFUSED (no hosted zone).
	rNoRoot := NewResponderWithOptions(ResponderOptions{
		Source:          zonesOf(zExample),
		Logger:          &logs{},
		Now:             nowFn,
		QueryLogEnabled: true,
		OnQueryLog: func(ev QueryLogEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	repRefused := rNoRoot.Respond(buf[:MaxUDPSize], Query{Message: ask("unknown.invalid", dns.TypeTXT).pack(t), Source: clientIP, Port: 54002, Transport: UDP})

	// FORMERR at header check (QUERY with ANCOUNT=1).
	badHdr := make([]byte, headerLen)
	binary.BigEndian.PutUint16(badHdr[0:2], 0x1111)
	binary.BigEndian.PutUint16(badHdr[6:8], 1) // ANCOUNT=1
	repFormErr := rNoRoot.Respond(buf[:MaxUDPSize], Query{Message: badHdr, Source: clientIP, Port: 54003, Transport: UDP})

	// NOTIMP (OpcodeNotify).
	notifyMsg := (&message{header: dns.Header{ID: 0x2222, Opcode: dns.OpcodeNotify}, name: "example", typ: dns.TypeSOA, class: dns.ClassIN}).pack(t)
	repNotImp := rNoRoot.Respond(buf[:MaxUDPSize], Query{Message: notifyMsg, Source: clientIP, Port: 54004, Transport: UDP})

	// Dropped messages (short packet and QR=1 response) must NOT emit QueryLogEvent.
	_ = rNoRoot.Respond(buf[:MaxUDPSize], Query{Message: []byte{1, 2, 3}, Source: clientIP, Port: 54005, Transport: UDP})
	respFlag := make([]byte, headerLen)
	respFlag[2] = 0x80 // QR=1
	_ = rNoRoot.Respond(buf[:MaxUDPSize], Query{Message: respFlag, Source: clientIP, Port: 54006, Transport: UDP})

	// Root zone query with reverse clock (negative duration clamped to 0).
	reverseClock.Store(true)
	nowCalls.Store(0)
	repRoot := r.Respond(buf[:MaxUDPSize], Query{Message: ask(".", dns.TypeSOA).pack(t), Source: clientIP, Port: 54007, Transport: UDP})
	reverseClock.Store(false)

	got = takeEvents()
	if len(got) != 5 {
		t.Fatalf("global events = %d (%+v), want 5", len(got), got)
	}
	if got[0].Zone != "other.test" || got[0].Name != "www.other.test" || got[0].Transport != TCP || got[0].Port != 54001 || got[0].Size != len(repOther.Message) {
		t.Errorf("other.test event = %+v", got[0])
	}
	if got[1].Zone != "" || got[1].Name != "unknown.invalid" || got[1].Type != dns.TypeTXT || got[1].RCode != dns.RCodeRefused || got[1].Size != len(repRefused.Message) {
		t.Errorf("REFUSED event = %+v", got[1])
	}
	if got[2].Zone != "" || got[2].Name != "" || got[2].Type != 0 || got[2].RCode != dns.RCodeFormErr || got[2].Size != len(repFormErr.Message) {
		t.Errorf("FORMERR event = %+v", got[2])
	}
	if got[3].Zone != "" || got[3].Name != "example" || got[3].Type != dns.TypeSOA || got[3].RCode != dns.RCodeNotImp || got[3].Size != len(repNotImp.Message) {
		t.Errorf("NOTIMP event = %+v", got[3])
	}
	if got[4].Zone != "." || got[4].Name != "." || got[4].RCode != dns.RCodeNoError || got[4].Size != len(repRoot.Message) || got[4].Duration != 0 {
		t.Errorf("root event = %+v", got[4])
	}

	// 4. Disable global query-log dynamically: stops emitting.
	r.SetLogging(false, false)
	_ = r.Respond(buf[:MaxUDPSize], Query{Message: ask("www.other.test", dns.TypeA).pack(t), Source: clientIP, Port: 54008, Transport: UDP})
	if got := takeEvents(); len(got) != 0 {
		t.Fatalf("events after disabling = %+v, want none", got)
	}
}

func TestQueryLogAndDebugRecoverFromPanics(t *testing.T) {
	// 1. Panic inside Source is recovered to SERVFAIL and still emits QueryLogEvent and DebugEvent.
	var gotQ []QueryLogEvent
	var gotD []DebugEvent
	r := NewResponderWithOptions(ResponderOptions{
		Source:          source(func() *dns.Zones { panic("boom source") }),
		Logger:          &logs{},
		QueryLogEnabled: true,
		DebugEnabled:    true,
		OnQueryLog:      func(ev QueryLogEvent) { gotQ = append(gotQ, ev) },
		OnDebug:         func(ev DebugEvent) { gotD = append(gotD, ev) },
	})
	rep := r.Respond(make([]byte, MaxUDPSize), Query{
		Message: ask("www.example", dns.TypeA).pack(t), Source: netip.MustParseAddr("192.0.2.1"), Port: 41000, Transport: UDP,
	})
	if rep.RCode != dns.RCodeServFail {
		t.Fatalf("rcode = %s, want SERVFAIL", rep.RCode)
	}
	if len(gotQ) != 1 || gotQ[0].RCode != dns.RCodeServFail || gotQ[0].Name != "www.example" {
		t.Fatalf("query log after panic = %+v", gotQ)
	}
	if len(gotD) != 1 || !gotD[0].HasReply || gotD[0].Response.RCode != dns.RCodeServFail {
		t.Fatalf("debug after panic = %+v", gotD)
	}

	// 2. Panic inside logging callbacks must never break or panic Respond.
	rBad := NewResponderWithOptions(ResponderOptions{
		Source:          zonesOf(zoneOf(t, "example", apex+`www A 192.0.2.1`)),
		Logger:          &logs{},
		QueryLogEnabled: true,
		DebugEnabled:    true,
		OnQueryLog:      func(QueryLogEvent) { panic("boom querylog") },
		OnDebug:         func(DebugEvent) { panic("boom debug") },
	})
	rep2 := rBad.Respond(make([]byte, MaxUDPSize), Query{
		Message: ask("www.example", dns.TypeA).pack(t), Source: netip.MustParseAddr("192.0.2.1"), Port: 41001, Transport: UDP,
	})
	if rep2.RCode != dns.RCodeNoError || len(rep2.Message) == 0 {
		t.Fatalf("reply damaged by panicking callback: %+v", rep2)
	}
}

func TestDebugEventsQueryAndUpdateNoTSIGSecrets(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	tsigClient, tsigKey := newTSIGClient(t, "acme.example", dns.TSIGHMACSHA256)
	wrongClient, _ := newTSIGClient(t, "acme.example", dns.TSIGHMACSHA256)
	unknownClient, _ := newTSIGClient(t, "unknown-key.example", dns.TSIGHMACSHA256)

	keys := newStaticKeys(TSIGKey{Key: tsigKey, Zone: name(t, "example"), Account: "editor"})

	var mu sync.Mutex
	var events []DebugEvent
	takeEvents := func() []DebugEvent {
		mu.Lock()
		defer mu.Unlock()
		out := slices.Clone(events)
		events = nil
		return out
	}

	r := NewResponderWithOptions(ResponderOptions{
		Source: zonesOf(zoneOf(t, "example", apex+`www A 192.0.2.1`)),
		Logger: &logs{},
		Keys:   keys,
		Update: stubUpdateHandler{rcode: dns.RCodeNoError},
		Now:    func() time.Time { return now },
		OnDebug: func(ev DebugEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})

	clientIP := netip.MustParseAddr("2001:db8::99")
	buf := make([]byte, dns.MaxMessageLen)

	// Debug disabled: zero events.
	_ = r.Respond(buf[:MaxUDPSize], Query{Message: ask("www.example", dns.TypeA).pack(t), Source: clientIP, Port: 55000, Transport: UDP})
	if got := takeEvents(); len(got) != 0 {
		t.Fatalf("debug events while off = %d, want 0", len(got))
	}

	// Dynamically enable debug.
	r.SetLogging(false, true)
	if g, d := r.Logging(); g || !d {
		t.Fatalf("Logging() = (%v, %v), want (false, true)", g, d)
	}

	// 1. Plain QUERY with EDNS DO=true.
	qMsg := ask("www.example", dns.TypeA)
	qMsg.header.ID = 0x1234
	qMsg.header.RecursionDesired = true
	qMsg.edns = &dns.EDNS{UDPSize: 4096, DO: true}
	rep := r.Respond(buf[:MaxUDPSize], Query{Message: qMsg.pack(t), Source: clientIP, Port: 55001, Transport: UDP})
	if rep.RCode != dns.RCodeNoError {
		t.Fatalf("query rcode = %s", rep.RCode)
	}
	got := takeEvents()
	if len(got) != 1 {
		t.Fatalf("debug events = %d, want 1", len(got))
	}
	ev := got[0]
	if ev.Source != clientIP || ev.Port != 55001 || ev.Transport != UDP || !ev.HasReply {
		t.Fatalf("event meta = %+v", ev)
	}
	if ev.Request.ID != 0x1234 || ev.Request.Opcode != dns.OpcodeQuery || ev.Request.Flags != "RD" {
		t.Errorf("request header = %+v", ev.Request)
	}
	if ev.Request.Question != "www.example. IN A" {
		t.Errorf("request question = %q", ev.Request.Question)
	}
	if !strings.Contains(ev.Request.Additional, "OPT udp=4096 ver=0 do=true") {
		t.Errorf("request additional = %q", ev.Request.Additional)
	}
	if ev.Response.ID != 0x1234 || ev.Response.Opcode != dns.OpcodeQuery || ev.Response.RCode != dns.RCodeNoError {
		t.Errorf("response header = %+v", ev.Response)
	}
	if ev.Response.Flags != "QR AA RD" {
		t.Errorf("response flags = %q, want %q", ev.Response.Flags, "QR AA RD")
	}
	if ev.Response.AnswerCount != 1 || !strings.Contains(ev.Response.Answers, "www.example. 300 IN A 192.0.2.1") {
		t.Errorf("response answers = count=%d %q", ev.Response.AnswerCount, ev.Response.Answers)
	}
	if !strings.Contains(ev.Response.Additional, "OPT udp=1232 ver=0 do=true") {
		t.Errorf("response additional = %q", ev.Response.Additional)
	}

	// 2. TSIG-signed QUERY: key name appears, MAC and shared secret MUST NOT appear.
	qSigned, qReqMAC := tsigClient.sign(t, ask("www.example", dns.TypeA).pack(t), now)
	repSigned := r.Respond(buf[:MaxUDPSize], Query{Message: qSigned, Source: clientIP, Port: 55002, Transport: UDP})
	if repSigned.RCode != dns.RCodeNoError {
		t.Fatalf("signed query rcode = %s", repSigned.RCode)
	}
	parsedRespTSIG := tsigClient.verifyAnswer(t, repSigned.Message, qReqMAC, 0)
	got = takeEvents()
	if len(got) != 1 {
		t.Fatalf("signed query debug events = %d, want 1", len(got))
	}
	ev = got[0]
	if ev.Request.TSIGKey != "acme.example" || ev.Response.TSIGKey != "acme.example" {
		t.Errorf("TSIGKey req=%q resp=%q, want acme.example", ev.Request.TSIGKey, ev.Response.TSIGKey)
	}
	if !strings.Contains(ev.Request.Additional, "TSIG key=acme.example alg=hmac-sha256 fudge=300 mac=[redacted]") {
		t.Errorf("request TSIG additional = %q", ev.Request.Additional)
	}
	if !strings.Contains(ev.Response.Additional, "TSIG key=acme.example alg=hmac-sha256 fudge=300 mac=[redacted]") {
		t.Errorf("response TSIG additional = %q", ev.Response.Additional)
	}
	assertNoSecretLeak(t, "signed QUERY", debugEventText(ev), tsigClient.secret, qReqMAC, parsedRespTSIG.mac)

	// 3. Authenticated DNS UPDATE with TSIG: decoded prerequisites + updates, NO secret/MAC leak.
	txtData, err := dns.ParseData(dns.TypeTXT, `"acme-token-value"`, name(t, "example"))
	must(t, err)
	prereq := dns.Record{Name: name(t, "www.example"), Type: dns.TypeA, Class: dns.ClassANY, TTL: 0}
	addTXT := dns.Record{Name: name(t, "_acme-challenge.example"), Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: txtData}
	delOld := dns.Record{Name: name(t, "old.example"), Type: dns.TypeTXT, Class: dns.ClassANY, TTL: 0}
	updRaw := buildUpdate(t, 0x5678, "example", dns.TypeSOA, dns.ClassIN, &dns.EDNS{UDPSize: 1232}, []dns.Record{prereq}, []dns.Record{addTXT, delOld})
	updSigned, updReqMAC := tsigClient.sign(t, updRaw, now.Add(time.Second))
	repUpd := r.Respond(buf, Query{Message: updSigned, Source: clientIP, Port: 55003, Transport: TCP})
	if repUpd.RCode != dns.RCodeNoError {
		t.Fatalf("UPDATE rcode = %s, want NOERROR", repUpd.RCode)
	}
	parsedUpdRespTSIG := tsigClient.verifyAnswer(t, repUpd.Message, updReqMAC, 0)
	got = takeEvents()
	if len(got) != 1 {
		t.Fatalf("UPDATE debug events = %d, want 1", len(got))
	}
	ev = got[0]
	if ev.Transport != TCP || ev.Port != 55003 || !ev.HasReply {
		t.Fatalf("UPDATE event meta = %+v", ev)
	}
	if ev.Request.Opcode != dns.OpcodeUpdate || ev.Request.Question != "example. IN SOA" {
		t.Errorf("UPDATE request header = %+v", ev.Request)
	}
	if ev.Request.AnswerCount != 1 || ev.Request.AuthorityCount != 2 {
		t.Errorf("UPDATE counts = ans:%d auth:%d", ev.Request.AnswerCount, ev.Request.AuthorityCount)
	}
	if !strings.Contains(ev.Request.Answers, "www.example. 0 ANY A") {
		t.Errorf("UPDATE prereq decoded = %q", ev.Request.Answers)
	}
	if !strings.Contains(ev.Request.Authority, `_acme-challenge.example. 60 IN TXT "acme-token-value"`) ||
		!strings.Contains(ev.Request.Authority, "old.example. 0 ANY TXT") {
		t.Errorf("UPDATE authority decoded = %q", ev.Request.Authority)
	}
	if ev.Request.TSIGKey != "acme.example" || ev.Response.TSIGKey != "acme.example" {
		t.Errorf("UPDATE TSIGKey req=%q resp=%q", ev.Request.TSIGKey, ev.Response.TSIGKey)
	}
	if !strings.Contains(ev.Request.Additional, "mac=[redacted]") || !strings.Contains(ev.Response.Additional, "mac=[redacted]") {
		t.Errorf("UPDATE additional req=%q resp=%q", ev.Request.Additional, ev.Response.Additional)
	}
	assertNoSecretLeak(t, "authenticated UPDATE", debugEventText(ev), tsigClient.secret, updReqMAC, parsedUpdRespTSIG.mac)

	// 4. Unauthenticated UPDATEs: BADSIG, BADKEY, BADTIME, and unsigned REFUSED.
	// Wrong secret -> BADSIG (NOTAUTH), body records not expanded, MACs/secrets not leaked.
	badSigMsg, badSigMAC := wrongClient.sign(t, updRaw, now.Add(2*time.Second))
	repBadSig := r.Respond(buf, Query{Message: badSigMsg, Source: clientIP, Port: 55004, Transport: TCP})
	if repBadSig.RCode != dns.RCodeNotAuth {
		t.Fatalf("BADSIG rcode = %s, want NOTAUTH", repBadSig.RCode)
	}
	// Unknown key -> BADKEY (NOTAUTH).
	badKeyMsg, badKeyMAC := unknownClient.sign(t, updRaw, now.Add(3*time.Second))
	repBadKey := r.Respond(buf, Query{Message: badKeyMsg, Source: clientIP, Port: 55005, Transport: TCP})
	if repBadKey.RCode != dns.RCodeNotAuth {
		t.Fatalf("BADKEY rcode = %s, want NOTAUTH", repBadKey.RCode)
	}
	// Stale time -> BADTIME (NOTAUTH, server signs response with TSIG).
	badTimeMsg, badTimeMAC := tsigClient.sign(t, updRaw, now.Add(-10*time.Minute))
	repBadTime := r.Respond(buf, Query{Message: badTimeMsg, Source: clientIP, Port: 55006, Transport: TCP})
	if repBadTime.RCode != dns.RCodeNotAuth {
		t.Fatalf("BADTIME rcode = %s, want NOTAUTH", repBadTime.RCode)
	}
	parsedBadTimeResp := tsigClient.verifyAnswer(t, repBadTime.Message, badTimeMAC, dns.TSIGBadTime)
	// Unsigned UPDATE -> REFUSED.
	repUnsigned := r.Respond(buf, Query{Message: updRaw, Source: clientIP, Port: 55007, Transport: TCP})
	if repUnsigned.RCode != dns.RCodeRefused {
		t.Fatalf("unsigned UPDATE rcode = %s, want REFUSED", repUnsigned.RCode)
	}

	got = takeEvents()
	if len(got) != 4 {
		t.Fatalf("unauthenticated UPDATE debug events = %d, want 4", len(got))
	}
	if !strings.Contains(got[0].Response.Additional, "err=BADSIG mac=[redacted]") || got[0].Request.Authority != "" {
		t.Errorf("BADSIG event = %+v", got[0])
	}
	assertNoSecretLeak(t, "BADSIG UPDATE", debugEventText(got[0]), tsigClient.secret, wrongClient.secret, badSigMAC)

	if !strings.Contains(got[1].Response.Additional, "err=BADKEY mac=[redacted]") || got[1].Request.TSIGKey != "unknown-key.example" {
		t.Errorf("BADKEY event = %+v", got[1])
	}
	assertNoSecretLeak(t, "BADKEY UPDATE", debugEventText(got[1]), unknownClient.secret, badKeyMAC)

	if !strings.Contains(got[2].Response.Additional, "err=BADTIME mac=[redacted]") {
		t.Errorf("BADTIME event = %+v", got[2])
	}
	assertNoSecretLeak(t, "BADTIME UPDATE", debugEventText(got[2]), tsigClient.secret, badTimeMAC, parsedBadTimeResp.mac)

	if got[3].Response.RCode != dns.RCodeRefused || got[3].Request.Authority != "" || got[3].Request.AuthorityCount != 2 {
		t.Errorf("unsigned UPDATE event = %+v", got[3])
	}

	// 5. Short/dropped packet emits DebugEvent with HasReply=false.
	_ = r.Respond(buf[:MaxUDPSize], Query{Message: []byte{0xde, 0xad}, Source: clientIP, Port: 55008, Transport: UDP})
	got = takeEvents()
	if len(got) != 1 || got[0].HasReply || got[0].Request.Size != 2 {
		t.Fatalf("short packet debug event = %+v", got)
	}
}

func TestDebugTruncationAndHelpers(t *testing.T) {
	// Many records in a single TCP answer trigger maxDebugRecords / maxDebugSectionBytes truncation.
	s, queries := hostileZone(t)
	var got []DebugEvent
	r := NewResponderWithOptions(ResponderOptions{
		Source:       s,
		Logger:       &logs{},
		DebugEnabled: true,
		OnDebug:      func(ev DebugEvent) { got = append(got, ev) },
	})
	rep := r.Respond(make([]byte, dns.MaxMessageLen), Query{
		Message: queries["many names"].pack(t), Source: netip.MustParseAddr("192.0.2.1"), Port: 60000, Transport: TCP,
	})
	if rep.RCode != dns.RCodeNoError || len(got) != 1 {
		t.Fatalf("rcode=%s events=%d", rep.RCode, len(got))
	}
	if !strings.HasSuffix(got[0].Response.Answers, debugTruncatedMarker) {
		t.Errorf("expected truncated answers, got len=%d tail=%q", len(got[0].Response.Answers), got[0].Response.Answers[max(0, len(got[0].Response.Answers)-40):])
	}
	if len(got[0].Response.Answers) > maxDebugSectionBytes+len(debugTruncatedMarker) {
		t.Errorf("answers exceeded cap: %d", len(got[0].Response.Answers))
	}

	// Single oversized TXT record (> maxDebugSectionBytes) truncates cleanly on first entry.
	var bigTXT strings.Builder
	for range 45 {
		bigTXT.WriteString(`"` + strings.Repeat("a", 250) + `" `)
	}
	zBig := zoneOf(t, "big.example", apex+"huge TXT "+bigTXT.String())
	got = nil
	rBig := NewResponderWithOptions(ResponderOptions{
		Source:       zonesOf(zBig),
		Logger:       &logs{},
		DebugEnabled: true,
		OnDebug:      func(ev DebugEvent) { got = append(got, ev) },
	})
	repBig := rBig.Respond(make([]byte, dns.MaxMessageLen), Query{
		Message: ask("huge.big.example", dns.TypeTXT).pack(t), Source: netip.MustParseAddr("192.0.2.1"), Port: 60001, Transport: TCP,
	})
	if repBig.RCode != dns.RCodeNoError || len(got) != 1 {
		t.Fatalf("big TXT rcode=%s events=%d", repBig.RCode, len(got))
	}
	if !strings.HasSuffix(got[0].Response.Answers, debugTruncatedMarker) {
		t.Errorf("expected single oversized record to truncate, len=%d", len(got[0].Response.Answers))
	}

	// Byte-limit truncation across multiple records before hitting maxDebugRecords (e.g. 5 records of ~2 KiB each).
	var medTXT strings.Builder
	for range 9 {
		medTXT.WriteString(`"` + strings.Repeat("b", 230) + `" `)
	}
	var multiZone strings.Builder
	multiZone.WriteString(apex)
	for i := range 6 {
		multiZone.WriteString("multi TXT " + strings.Replace(medTXT.String(), `"b`, `"`+string(byte('a'+i)), 1) + "\n")
	}
	got = nil
	rMulti := NewResponderWithOptions(ResponderOptions{
		Source:       zonesOf(zoneOf(t, "multi.example", multiZone.String())),
		Logger:       &logs{},
		DebugEnabled: true,
		OnDebug:      func(ev DebugEvent) { got = append(got, ev) },
	})
	repMulti := rMulti.Respond(make([]byte, dns.MaxMessageLen), Query{
		Message: ask("multi.multi.example", dns.TypeTXT).pack(t), Source: netip.MustParseAddr("192.0.2.1"), Port: 60002, Transport: TCP,
	})
	if repMulti.RCode != dns.RCodeNoError || len(got) != 1 {
		t.Fatalf("multi TXT rcode=%s events=%d", repMulti.RCode, len(got))
	}
	if !strings.HasSuffix(got[0].Response.Answers, debugTruncatedMarker) {
		t.Errorf("expected multi-record byte cap truncation, len=%d", len(got[0].Response.Answers))
	}

	// Direct helper edge-case checks.
	if flags := formatHeaderFlags(dns.Header{Response: true, Authoritative: true, Truncated: true, RecursionDesired: true, RecursionAvailable: true, AuthenticData: true, CheckingDisabled: true}); flags != "QR AA TC RD RA AD CD" {
		t.Errorf("flags = %q", flags)
	}
	if got := tsigErrorName(99); got != "99" {
		t.Errorf("tsigErrorName(99) = %q", got)
	}
	// Root wire name and escaped label bytes.
	if n, next, ok := readUncompressedWireName([]byte{0}); !ok || n != "." || next != 1 {
		t.Errorf("root wire name = (%q, %d, %v)", n, next, ok)
	}
	if n, _, ok := readUncompressedWireName([]byte{3, 'a', '.', 0x01, 0}); !ok || n != `a\046\001` {
		t.Errorf("escaped wire name = (%q, %v)", n, ok)
	}
	// Malformed / compressed / oversized wire names.
	for _, bad := range [][]byte{
		nil,
		{0xc0, 0x0c},                      // compression pointer
		{5, 'a', 'b'},                     // truncated label
		bytes.Repeat([]byte{1, 'a'}, 130), // > 255 bytes
	} {
		if _, _, ok := readUncompressedWireName(bad); ok {
			t.Errorf("expected failure for bad wire name %x", bad)
		}
	}
	// Malformed TSIG RDATA falls back to key-only redacted summary.
	if s := formatDebugTSIG("k.example", []byte{0}); s != "TSIG key=k.example mac=[redacted]" {
		t.Errorf("short TSIG format = %q", s)
	}
	// MAC size larger than remaining data.
	badMACLen := append([]byte{0}, make([]byte, 16)...)
	binary.BigEndian.PutUint16(badMACLen[1+8:1+10], 50)
	if _, _, _, ok := parseTSIGMeta(badMACLen); ok {
		t.Error("expected parseTSIGMeta to reject oversized macLen")
	}
	// OtherLen mismatch.
	badOtherLen := append([]byte{0}, make([]byte, 16)...)
	binary.BigEndian.PutUint16(badOtherLen[1+14:1+16], 3)
	if _, _, _, ok := parseTSIGMeta(badOtherLen); ok {
		t.Error("expected parseTSIGMeta to reject bad otherLen")
	}
	// appendDebugItem ignores empty string.
	var sb strings.Builder
	appendDebugItem(&sb, "")
	if sb.Len() != 0 {
		t.Errorf("appendDebugItem empty wrote %q", sb.String())
	}
}

// TestAllocationsWithLoggingDisabled confirms zero extra hot-path allocations when hooks
// are installed (as in production) but global query-log, per-zone query-log and debug are off.
func TestAllocationsWithLoggingDisabled(t *testing.T) {
	s, queries := hostileZone(t)
	r := NewResponderWithOptions(ResponderOptions{
		Source:          s,
		Logger:          &logs{},
		QueryLogEnabled: false,
		DebugEnabled:    false,
		ZoneQueryLog:    func(dns.Name) bool { return false },
		OnQueryLog:      func(QueryLogEvent) { t.Error("unexpected QueryLogEvent") },
		OnDebug:         func(DebugEvent) { t.Error("unexpected DebugEvent") },
	})
	buf := make([]byte, dns.MaxMessageLen)
	for what, m := range queries {
		m.edns = &dns.EDNS{UDPSize: 4096}
		msg := m.pack(t)
		want := 1.0
		if what == "chain" {
			want += dns.MaxAliases
		}
		for _, transport := range []Transport{UDP, TCP} {
			limit := MaxUDPSize
			if transport == TCP {
				limit = len(buf)
			}
			if n := minAllocsPerRun(10, want, func() {
				_ = r.Respond(buf[:limit], Query{Message: msg, Source: netip.MustParseAddr("192.0.2.1"), Port: 53000, Transport: transport})
			}); n > want {
				t.Errorf("%s (%v): %v allocations with logging disabled, want <= %v", what, transport, n, want)
			}
		}
	}
}

func TestLoggingConcurrentRace(t *testing.T) {
	src := zonesOf(zoneOf(t, "example", apex+`www A 192.0.2.1`))
	exName := name(t, "example")
	var qCount, dCount atomic.Int64
	var zoneOn atomic.Bool
	r := NewResponderWithOptions(ResponderOptions{
		Source: src,
		Logger: &logs{},
		ZoneQueryLog: func(z dns.Name) bool {
			return zoneOn.Load() && z.Equal(exName)
		},
		OnQueryLog: func(QueryLogEvent) { qCount.Add(1) },
		OnDebug:    func(DebugEvent) { dCount.Add(1) },
	})

	msg := ask("www.example", dns.TypeA).pack(t)
	var workersWG, togglerWG sync.WaitGroup
	stop := make(chan struct{})

	togglerWG.Add(1)
	go func() {
		defer togglerWG.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			r.SetLogging(i%2 == 0, i%3 == 0)
			zoneOn.Store(i%4 == 0)
			_, _ = r.Logging()
		}
	}()

	for g := range uint16(4) {
		workersWG.Add(1)
		go func(id uint16) {
			defer workersWG.Done()
			buf := make([]byte, MaxUDPSize)
			for i := range uint16(200) {
				rep := r.Respond(buf, Query{
					Message:   msg,
					Source:    netip.MustParseAddr("192.0.2.10"),
					Port:      40000 + id*1000 + i,
					Transport: UDP,
				})
				if rep.RCode != dns.RCodeNoError {
					t.Errorf("unexpected rcode %s", rep.RCode)
					return
				}
			}
		}(g)
	}

	workersWG.Wait()
	close(stop)
	togglerWG.Wait()
}

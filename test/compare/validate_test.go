package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	ourchecks "github.com/patrickbrandao/udns-server/internal/dnssec/validate"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// fakeTool, in the environment, makes the test binary one of the validators, or of the servers that have the signed
// zones: one that approves everything, and servers that send what ours does.
const (
	fakeTool    = "UDNS_COMPARE_FAKE_TOOL"
	fakeAddress = "UDNS_COMPARE_FAKE_ADDRESS" // a file with the address of our server
)

// programDir is the folder of the program of ourProgram, when there is one, which TestMain removes.
var programDir string

// ourProgram builds the server of the product, once.
var ourProgram = sync.OnceValues(func() (string, error) {
	dir, err := os.MkdirTemp("", "udns-compare-")
	if err != nil {
		return "", err
	}
	programDir = dir
	program := filepath.Join(dir, "udns-server")
	// Without -buildvcs=false, the go command asks Git about a main package, and fails where Git does.
	out, err := exec.Command("go", "build", "-buildvcs=false", "-o", program, "../../cmd/udns-server").CombinedOutput() //nolint:gosec // G204: a fixed command, for every test
	if err != nil {
		err = fmt.Errorf("%w\n%s", err, out)
	}
	return program, err
})

// fakeTools puts the fake programs in the PATH, and returns the command of our server, which leaves its address for them.
func fakeTools(t *testing.T) []string {
	t.Helper()
	self, err := os.Executable()
	must(t, err)
	ours, err := ourProgram()
	must(t, err)
	dir := t.TempDir()
	address := filepath.Join(dir, "address")
	for _, name := range []string{"dnssec-verify", "kzonecheck", "ldns-verify-zone", "delv", "unbound", "named", "knotd", "nsd"} {
		script := fmt.Sprintf("#!/bin/sh\nexport %s=%s %s='%s'\nexec '%s' \"$@\"\n", fakeTool, name, fakeAddress, address, self)
		if strings.Contains(name, "verify") || name == "kzonecheck" {
			script = "#!/bin/sh\nexit 0\n"
		}
		must(t, os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700))
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return []string{"/bin/sh", "-c", `printf %s "$UDNS_DNS_LISTEN" >"$0"; exec "$@"`, address, ours}
}

// fakeToolMain is the main of the fake programs.
func fakeToolMain(name string, args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	switch name {
	case "delv":
		return fakeDelv(ctx, args)
	case "unbound", "named", "knotd", "nsd":
		if args[0] == "-v" || args[0] == "--version" {
			fmt.Println("fake 1.0")
			return nil
		}
		config, err := os.ReadFile(args[len(args)-1]) //nolint:gosec // G703: the configuration that the test wrote
		if err != nil {
			return err
		}
		ours, err := os.ReadFile(os.Getenv(fakeAddress)) //nolint:gosec // G703: the file that the test names
		if err != nil {
			return err
		}
		port := regexp.MustCompile(`(?:127\.0\.0\.1@|listen-on port )(\d+)`).FindSubmatch(config)
		// The resolver asks who it is told to, which has everything.
		if stub := regexp.MustCompile(`stub-addr: (\S+)@(\d+)`).FindSubmatch(config); stub != nil {
			ours = []byte(net.JoinHostPort(string(stub[1]), string(stub[2])))
		}
		change := func(m *message) {
			m.flags = m.flags&^flagAA | flagRA
			if !bytes.Contains(lowerASCII(m.question), []byte("\x04bare")) {
				m.flags |= flagAD
			}
		}
		if name != "unbound" {
			change = nil
		}
		m, err := mangleAt(ctx, net.JoinHostPort("127.0.0.1", string(port[1])), string(ours), change)
		if err != nil {
			return err
		}
		<-ctx.Done()
		m.close()
	}
	return nil
}

func fakeDelv(ctx context.Context, args []string) error {
	after := func(flag string) string { return args[slices.Index(args, flag)+1] }
	name, err := packName(after("-q"))
	if err != nil {
		return err
	}
	typ, err := typeNumber(after("-t"))
	if err != nil {
		return err
	}
	c := newClient(args[0][1:] + ":" + after("-p"))
	defer c.close()
	m, err := c.query(ctx, "tcp", 1, name, typ)
	if err != nil {
		return err
	}
	switch {
	case m.rcode == nxDomain:
		fmt.Println(`; negative response, fully validated` + "\n;-$NXDOMAIN")
	case !slices.ContainsFunc(m.sections[answer], func(r record) bool { return r.typ == typ }):
		fmt.Println(`; negative response, fully validated` + "\n;-$NXRRSET")
	default:
		fmt.Println("; fully validated")
	}
	return nil
}

// TestApproveEverything has validators that approve everything, and other servers that answer exactly as ours does. So
// each defect goes unseen, what has to be refused is not, and no known difference is there: all of it has to be told.
func TestApproveEverything(t *testing.T) {
	command := fakeTools(t)
	cases, types := proofCases, signedTypes
	t.Cleanup(func() { proofCases, signedTypes = cases, types })
	// A case of each kind is enough here: each question is a process.
	signedTypes = []string{"A", "NSEC"}
	proofCases = nil
	seen := make(map[string]bool)
	for i := range cases {
		c := cases[i]
		c.names, _, _ = strings.Cut(c.names, " ")
		if key := fmt.Sprint(c.kind, c.resolver, c.insecure); !seen[key] || c.zone == cutZone || c.zone == wrongZone {
			seen[key] = true
			proofCases = append(proofCases, c)
		}
	}
	var out strings.Builder
	err := setup{store.DenialNSEC, 2}.validate(t.Context(), command, &folders{root: t.TempDir()}, &out)
	if !errors.Is(err, errFailed) {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, want := range []string{
		"unbound: defects: wrong signature: approved\n",
		"unbound udp: known refusals: www.signed.example. A: approved, and it is in the list of refusals: ",
		"dnssec-verify: defects: chain without a name: approved\n",
		"delv: defects: wrong DS: approved\n",
		"delv tcp: known refusals: any.w.cut.test. NS: approved, and it is in the list of refusals: ",
		"kzonecheck: known refusals: order.test.: approved, and it is in the list of refusals: ",
		"[nsd]: no answer differs like this: ",
		" 0 of them different without DNSSEC too; 0 new, ",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("without %q", want)
		}
	}
	// The control, without a defect, and what is right are not there.
	for _, odd := range []string{"defects: none", ": data: ", ": NXDOMAIN: ", ": whole zones: "} {
		if strings.Contains(out.String(), odd) {
			t.Errorf("with %q", odd)
		}
	}
	if t.Failed() {
		t.Log(out.String())
	}
}

// signedServer starts our server with a zone and returns what makes it wrong, and the DS records of the zone.
func signedServer(t *testing.T, s setup) (*ourServer, *breaker, [][]byte) {
	t.Helper()
	zones, err := signedZones()
	must(t, err)
	z := &zones[slices.IndexFunc(zones, func(z zone) bool { return z.name == brokenZone })]
	ours, err := newOurs(t.Context(), fakeTools(t), t.TempDir())
	must(t, err)
	b := &breaker{now: time.Now()}
	must(t, ours.change(t.Context(), func(db *store.Store) error {
		if err := errors.Join(putZones(t.Context(), db, []zone{*z}), enableIn(t.Context(), db, brokenZone, s)); err != nil {
			return err
		}
		b.keys, err = keysOf(t.Context(), db, brokenZone)
		return err
	}))
	must(t, ours.start(t.Context()))
	t.Cleanup(func() { ours.stop(syscall.SIGKILL) })
	b.zone, err = collect(t.Context(), ours.address, z, true)
	must(t, err)
	must(t, b.zone.check(s.keys))
	ds, err := trust(t.Context(), ours.address, brokenZone)
	must(t, err)
	if len(ds) != s.keys {
		t.Fatalf("%d keys, and not %d", len(ds), s.keys)
	}
	return ours, b, ds
}

// TestDefects gives each defect to the validator of the product, which shares no code with what makes them: the answers
// with one are bogus, and the ones without it are not.
func TestDefects(t *testing.T) {
	zone, err := dns.ParseName(brokenZone)
	must(t, err)
	for _, s := range setups {
		t.Run(s.String(), func(t *testing.T) {
			ours, b, ds := signedServer(t, s)
			c := newClient(ours.address)
			defer c.close()
			records := func(m *message) []dns.Record {
				var read dns.Message
				must(t, read.Unpack(m.pack()))
				return slices.Collect(read.Records(dns.SectionAnswer))
			}
			m, err := c.query(t.Context(), "tcp", 1, wire(t, brokenZone), typeDNSKEY)
			must(t, err)
			keys, err := ourchecks.TrustedKeys(zone, ds, records(m), b.now)
			must(t, err)
			if _, err := ourchecks.TrustedKeys(zone, otherDS(ds), records(m), b.now); !errors.Is(err, ourchecks.ErrBogus) {
				t.Errorf("another DS record: %v", err)
			}
			v := &ourchecks.Validator{Zone: zone, Keys: keys, Now: b.now}
			check := func(m *message) error {
				var read dns.Message
				must(t, read.Unpack(m.pack()))
				_, err := v.Message(&read)
				return err
			}
			for _, d := range defects() {
				if d.zone != nil {
					z, err := d.zone(b)
					must(t, err)
					before, err := b.zone.text()
					must(t, err)
					after, err := z.text()
					must(t, err)
					if (before == after) != (d.anchor != nil) {
						t.Errorf("%s: the zone is the same: %v", d.name, before == after)
					}
				}
				if d.message == nil {
					continue
				}
				m, err := c.query(t.Context(), "tcp", 1, wire(t, d.ask+"."+brokenZone), d.typ)
				must(t, err)
				if err := check(m); err != nil {
					t.Errorf("%s: without it: %v", d.name, err)
				}
				must(t, d.message(b, m))
				if err := check(m); !errors.Is(err, ourchecks.ErrBogus) {
					t.Errorf("%s: %v", d.name, err)
				}
			}
		})
	}
}

// TestVerdicts has what a validator may say of a defect, or of a question.
func TestVerdicts(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		verdict verdictOf
		reason  string
		want    string
	}{
		{verdictOf{true, "good"}, "", ""},
		{verdictOf{false, "Bad Signature"}, "bad signature", ""},
		{verdictOf{false, "bad"}, "", "refused, and nothing is wrong"},
		{verdictOf{true, "bad signature"}, "bad signature", "approved"},
		{verdictOf{false, "no memory"}, "bad signature", `refused, but without "bad signature"`},
	} {
		if err := c.verdict.wrongly(c.reason); fmt.Sprint(err) != c.want && (err != nil || c.want != "") {
			t.Errorf("%+v, for %q: %v", c.verdict, c.reason, err)
		}
	}
	const good, denied = "; fully validated\n", "; negative response, fully validated\n"
	for _, c := range []struct {
		c    proofCase
		said string
		ok   bool
	}{
		{proofCase{records: true}, good, true},
		{proofCase{records: true}, denied + ";-$NXRRSET\n", false},
		{proofCase{}, denied + ";-$NXRRSET\n", true},
		{proofCase{}, denied + ";-$NXDOMAIN\n", false},
		{proofCase{rcode: nxDomain}, denied + ";-$NXDOMAIN\n", true},
		{proofCase{records: true}, "; unsigned answer\n", false},
		{proofCase{records: true}, ";; resolution failed: broken trust chain\n", false},
	} {
		if err := c.c.judgeDelv(c.said); (err == nil) != c.ok {
			t.Errorf("%+v: %q: %v", c.c, c.said, err)
		}
	}
	secure := &message{flags: flagAD, sections: [3][]record{{{typ: typeA}}}}
	for _, c := range []struct {
		c  proofCase
		m  *message
		ok bool
	}{
		{proofCase{typ: typeA, records: true}, secure, true},
		{proofCase{typ: typeA, records: true, insecure: true}, secure, false},
		{proofCase{typ: typeA, records: true}, &message{sections: secure.sections}, false},
		{proofCase{typ: typeA, records: true}, &message{rcode: servFail}, false},
		{proofCase{typ: typeTXT}, &message{flags: flagAD}, true},
	} {
		if err := c.c.judgeMessage(c.m); (err == nil) != c.ok {
			t.Errorf("%+v: %v: %v", c.c, c.m, err)
		}
	}
}

// TestRefusals has the refusals that are known: each has to be there, for its reason, and only in its kind of proof.
func TestRefusals(t *testing.T) {
	t.Parallel()
	refused := errors.New("refused")
	for _, c := range []struct {
		denial store.Denial
		what   string
		err    error
		said   string
		wrong  int
	}{
		{store.DenialNSEC, "order.test.", refused, "Inconsistent NSEC(3) chain", 0},
		{store.DenialNSEC, "order.test.", refused, "no memory", 1},
		{store.DenialNSEC, "order.test.", nil, "", 1},
		{store.DenialNSEC3, "order.test.", nil, "", 0},
		{store.DenialNSEC3, "order.test.", refused, "Inconsistent NSEC(3) chain", 1},
		{store.DenialNSEC, "hard.test.", refused, "Inconsistent NSEC(3) chain", 1},
	} {
		r := &tested{denial: c.denial}
		r.add(byKnot, kindZone, c.what, c.err, c.said)
		if len(r.wrong) != c.wrong {
			t.Errorf("%+v: %q", c, r.wrong)
		}
	}
}

// TestPeerJudge has differences between signed answers: a known one, one that is not, and one of [compare].
func TestPeerJudge(t *testing.T) {
	t.Parallel()
	soa := record{name: wire(t, brokenZone), typ: typeSOA, class: classIN, data: []byte{0, 0}}
	link := func(from, to string) record {
		return record{name: wire(t, from), typ: typeNSEC, class: classIN, data: append(wire(t, to), 0, 1, 0x40)}
	}
	over, before := link(`\000.\001.hard.test.`, `\@\..hard.test.`), link(`\000.hard.test.`, `\000.\001.hard.test.`)
	name := link("zerottl.hard.test.", `\255\200.hard.test.`)
	denied := func(records ...record) *message {
		return &message{rcode: nxDomain, flags: flagAA, sections: [3][]record{authority: append([]record{soa}, records...)}}
	}
	for _, c := range []struct {
		server       string
		name         string
		ours, theirs *message
		known, plain int
		wrong        int
	}{
		{"nsd", "zzzzzz.hard.test.", denied(over, name), denied(over, name), 0, 0, 0},
		{"nsd", "zzzzzz.hard.test.", denied(over, name), denied(before, name), 1, 0, 0},
		// The other way around, the defect would be ours.
		{"nsd", "zzzzzz.hard.test.", denied(before, name), denied(over, name), 0, 0, 1},
		{"bind", "zzzzzz.hard.test.", denied(over, name), denied(before, name), 0, 0, 1},
		{"nsd", "zzzzzz.hard.test.", denied(over), denied(over, name), 0, 0, 1},
		{"bind", "a.hollow.hard.test.", &message{flags: flagAA, sections: denied().sections}, denied(), 1, 0, 0},
		{"bind", "zzzzzz.hard.test.", &message{flags: flagAA, sections: denied().sections}, denied(), 0, 0, 1},
		{"bind", "loop1.example.", &message{}, &message{rcode: servFail}, 0, 1, 0},
	} {
		r := &peerReport{counts: make(map[string]int)}
		r.judge(&signedAnswer{subject{c.server, c.name, "A", "tcp"}, store.DenialNSEC, wire(t, c.name), c.ours, c.theirs}, plainlyAccepted())
		if known := len(r.summary()); known != c.known || r.plain != c.plain || len(r.wrong) != c.wrong {
			t.Errorf("%s: %s: %d known, %d plain, wrong: %q", c.server, c.name, known, r.plain, r.wrong)
		}
		if gone := r.stale(store.DenialNSEC); len(gone) == 0 || c.known > 0 && len(gone) == len(allowedDifferences) {
			t.Errorf("%s: %s: gone: %q", c.server, c.name, gone)
		}
	}
	// What goes along with an answer has its signatures.
	address := record{name: wire(t, "ns1.hard.test."), typ: typeA, class: classIN, data: []byte{192, 0, 2, 1}}
	signature := record{name: address.name, typ: typeRRSIG, class: classIN, data: make([]byte, 100)}
	signature.data[1] = typeA
	whole := &message{sections: [3][]record{additional: {address, signature}}}
	bare := &message{sections: [3][]record{additional: {address}}}
	if f := signedDifferences(bare, whole, "tcp"); !slices.Equal(f, []string{"additional"}) {
		t.Errorf("an address without its signature: %q", f)
	}
	if f := slices.Concat(signedDifferences(bare, whole, "udp"), signedDifferences(whole, whole, "tcp"), signedDifferences(&message{}, whole, "tcp")); len(f) != 0 {
		t.Errorf("nothing is wrong, and: %q", f)
	}
}

// TestPeerZones has what the other servers do not take.
func TestPeerZones(t *testing.T) {
	t.Parallel()
	zones, err := signedZones()
	must(t, err)
	if theirs, without := peerZones("bind", zones, store.DenialNSEC); len(theirs) != len(zones)-1 || !without("a.w.cut.test.") || without("www.example.") {
		t.Errorf("BIND has %d zones of %d", len(theirs), len(zones))
	}
	long := strings.Repeat("l", 63) + "." + strings.Repeat("l", 63) + "." + strings.Repeat("l", 63) + "." + strings.Repeat("m", 53) + ".example."
	size := func(zones []zone) (n int) {
		for i := range zones {
			n += strings.Count(zones[i].text, "\n")
		}
		return n
	}
	if theirs, without := peerZones("nsd", zones, store.DenialNSEC3); size(theirs) >= size(zones) || !without(long) || without("www.example.") {
		t.Errorf("NSD has %d records of %d", size(theirs), size(zones))
	}
	if theirs, without := peerZones("nsd", zones, store.DenialNSEC); size(theirs) != size(zones) || without(long) {
		t.Error("with NSEC, NSD has everything")
	}
}

// TestSigning has what the RFCs give as examples.
func TestSigning(t *testing.T) {
	t.Parallel()
	// RFC 5155, appendix A, with its salt and iterations, is of no use here: without them, the hashes are the ones of
	// `nsec3hash - 1 0 <name>`, of BIND.
	if got := nsec3.EncodeToString(hashName(wire(t, "example."))); !strings.EqualFold(got, "3msev9usmd4br9s97v51r2tdvmr9iqo1") {
		t.Errorf("hash of example.: %s", got)
	}
	// RFC 6605, section 6.1.
	key := unhex(t, "0101030d")
	point, err := hex.DecodeString("1a88c88617b4c4d6da4aa37ec5d2b0c7a0f08a1e11ae0bb0bd9c5a1d1ae4ff00")
	must(t, err)
	key = append(key, append(point, point...)...)
	if a, b := dsOf(wire(t, "example.net."), key), dsOf(wire(t, "EXAMPLE.net."), key); !bytes.Equal(a, b) || len(a) != 36 || a[2] != algorithmP256 || a[3] != 2 {
		t.Errorf("DS records %x and %x", a, b)
	}
	// RFC 4034, section 6.1.
	order := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example.", `\001.z.example.`, "*.z.example.", `\200.z.example.`}
	for i, a := range order {
		for j, b := range order {
			if got := compareNames(wire(t, a), wire(t, b)); (got < 0) != (i < j) || (got == 0) != (i == j) {
				t.Errorf("%s and %s: %d", a, b, got)
			}
		}
	}
	for name, want := range map[string]string{`\000.\@\..example.`: `\000.\064\046.example.`, ".": ".", "*.a-b_c.": "*.a-b_c."} {
		if got := fileName(wire(t, name)); got != want {
			t.Errorf("%s in a file is %s, and not %s", name, got, want)
		}
	}
}

// TestMangler has a server between, over UDP and TCP, that changes what does not fit over UDP anymore.
func TestMangler(t *testing.T) {
	c := small(t, "www.example.", nil)
	long := false
	m, err := startMangler(t.Context(), c.ours.address, func(m *message) {
		m.flags &^= flagAA
		if long {
			for i := range 100 {
				m.sections[additional] = append(m.sections[additional], record{name: wire(t, "www.example."), typ: typeA, class: classIN, data: []byte{192, 0, 2, byte(i)}})
			}
		}
	})
	must(t, err)
	defer m.close()
	client := newClient(m.address)
	defer client.close()
	for _, long = range []bool{false, true} {
		for _, network := range []string{"udp", "tcp"} {
			got, err := client.query(t.Context(), network, 7, wire(t, "www.example."), typeA)
			must(t, err)
			cut := long && network == "udp"
			if got.flags&flagAA != 0 || (got.flags&flagTC != 0) != cut || (len(got.sections[answer]) == 0) != cut {
				t.Errorf("over %s, long %v:\n%s", network, long, got)
			}
		}
	}
	must(t, m.problem())
}

// TestMemory has a small zone where the large one would be, which fits, so what has to be refused is not.
func TestMemory(t *testing.T) {
	const records = 100
	command := fakeTools(t)
	port, err := freePort(t.Context(), "127.0.0.1")
	must(t, err)
	api := net.JoinHostPort("127.0.0.1", port)
	const first = "the-first-of-a-test"
	t.Setenv("UDNS_SYNC_NEW_GROUP", "true")
	t.Setenv("UDNS_ADMIN_USERNAME", memoryUser)
	t.Setenv("UDNS_ADMIN_PASSWORD", first)
	for _, c := range []struct{ fits, want string }{
		{fitsAll, ""},
		{fitsOneKey, `roll-key: "", and not "not_enough_memory"`},
		{fitsNothing, `enable: "", and not "not_enough_memory"`},
	} {
		dir := t.TempDir()
		must(t, memoryMake(t.Context(), dir, records))
		ours, err := newOurs(t.Context(), command, dir)
		must(t, err)
		ours.api = api
		must(t, ours.start(t.Context()))
		defer ours.stop(syscall.SIGKILL)
		var out strings.Builder
		m := memoryCase{ours: ours, api: api, denial: store.DenialNSEC, fits: c.fits, records: records, samples: 1, out: &out}
		if err := m.check(t.Context(), first); fmt.Sprint(err) != c.want && (err != nil || c.want != "") && !strings.HasPrefix(fmt.Sprint(err), c.want+":") {
			t.Errorf("%s: %v\n%s", c.fits, err, out.String())
		}
		if c.fits == fitsAll && !strings.Contains(out.String(), "signed with 2 keys after ") {
			t.Error(out.String())
		}
		if err := m.unsigned(t.Context()); c.fits == fitsAll && err == nil {
			t.Error("a signed zone is as it was")
		}
		ours.stop(syscall.SIGTERM)
	}
}

// TestMemoryListens has a server that takes connections only some time after it is asked for them.
func TestMemoryListens(t *testing.T) {
	port, err := freePort(t.Context(), "127.0.0.1")
	must(t, err)
	c := memoryCase{api: net.JoinHostPort("127.0.0.1", port)}
	done := make(chan error)
	go func() { done <- c.listens(t.Context()) }()
	select {
	case err := <-done:
		t.Fatalf("it did not wait: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", c.api)
	must(t, err)
	must(t, <-done)
	must(t, l.Close())
}

// TestCheckSignedZone verifies that signedZone.check enforces one signature per key on every set and chain record
// and enforces RFC 9077 NSEC/NSEC3 TTLs (min of SOA TTL and minimum).
func TestCheckSignedZone(t *testing.T) {
	for _, s := range []setup{{store.DenialNSEC3, 2}, {store.DenialNSEC, 2}} {
		t.Run(s.String(), func(t *testing.T) {
			_, b, _ := signedServer(t, s)
			if err := b.zone.check(2); err != nil {
				t.Fatalf("clean zone failed check: %v", err)
			}
			if err := b.zone.check(1); err == nil || !strings.Contains(err.Error(), "DNSKEY records") {
				t.Errorf("wrong key count: %v", err)
			}

			// Drop one of the two signatures from a data set (mail.hard.test. A).
			dropOne := func(owner []byte, covered uint16) *signedZone {
				z := b.zone.clone()
				i := slices.IndexFunc(z.added, func(r record) bool { return r.covered() == covered && sameName(r.name, owner) })
				if i < 0 {
					t.Fatalf("no RRSIG(%s) for %s", typeText(covered), nameText(owner))
				}
				z.added = slices.Delete(z.added, i, i+1)
				return z
			}
			if err := dropOne(broken(), typeA).check(2); err == nil || !strings.Contains(err.Error(), "signed by key tags") {
				t.Errorf("data set with one key only: %v", err)
			}

			// Replace the second signature's tag with the first key's tag (duplicate key).
			dup := b.zone.clone()
			var sigIdxs []int
			for i, r := range dup.added {
				if r.covered() == typeA && sameName(r.name, broken()) {
					sigIdxs = append(sigIdxs, i)
				}
			}
			if len(sigIdxs) != 2 {
				t.Fatalf("expected 2 RRSIG(A) for %s, got %d", brokenName, len(sigIdxs))
			}
			copy(dup.added[sigIdxs[1]].data[rrsigTag:rrsigTag+2], dup.added[sigIdxs[0]].data[rrsigTag:rrsigTag+2])
			if err := dup.check(2); err == nil || !strings.Contains(err.Error(), "signed by key tags") {
				t.Errorf("data set signed twice by same key: %v", err)
			}

			// Drop one signature from a chain record (NSEC/NSEC3).
			links := b.zone.links()
			link := b.zone.added[links[0]]
			if err := dropOne(link.name, link.typ).check(2); err == nil || !strings.Contains(err.Error(), "signed by key tags") {
				t.Errorf("chain record with one key only: %v", err)
			}

			// Chain record TTL set to 86400 instead of min(SOA TTL, minimum).
			badTTL := b.zone.clone()
			badTTL.added[links[0]].ttl = 86400
			if err := badTTL.check(2); err == nil || !strings.Contains(err.Error(), "has TTL 86400, want 60") {
				t.Errorf("chain record with TTL 86400: %v", err)
			}

			// Chain RRSIG TTL / original TTL mismatch.
			badSigTTL := b.zone.clone()
			sigIdx := slices.IndexFunc(badSigTTL.added, func(r record) bool {
				return r.covered() == link.typ && sameName(r.name, link.name)
			})
			badSigTTL.added[sigIdx].ttl = 86400
			if err := badSigTTL.check(2); err == nil || !strings.Contains(err.Error(), "RRSIG(") {
				t.Errorf("chain RRSIG with TTL 86400: %v", err)
			}

			// When SOA TTL is lower than minimum, wantTTL must follow SOA TTL.
			lowSOA := b.zone.clone()
			lowSOA.soaTTL = 30
			lowSOA.soaMinimum = 300
			if err := lowSOA.check(2); err == nil || !strings.Contains(err.Error(), "want 30 (min of SOA TTL 30 and minimum 300)") {
				t.Errorf("SOA TTL lower than minimum: %v", err)
			}
		})
	}
}

// TestLifeZones checks that the zones above and below have what the resolvers ask for.
func TestLifeZones(t *testing.T) {
	t.Parallel()
	for _, n := range lifeNames() {
		z, err := lifeZone(n)
		must(t, err)
		made, err := z.build()
		must(t, err)
		if made == nil {
			t.Error(n)
		}
	}
	w := &watcher{resolvers: make([]*resolver, 1), last: map[string]bool{"0three": true, "0one": true}}
	must(t, w.settle(t.Context(), true))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := w.settle(ctx, false); err == nil {
		t.Error("the zones are not insecure")
	}
}

func TestRunArguments(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"validate"}, {"memory-make"}, {"memory-check"}, {"other"}} {
		if _, err := run(t.Context(), args, nil); err == nil || !strings.Contains(err.Error(), "unknown arguments") {
			t.Errorf("%q: %v", args, err)
		}
	}
}

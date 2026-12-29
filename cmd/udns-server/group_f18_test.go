package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestF18CLIGroupOfflineAndUsage(t *testing.T) {
	// 1. Regression: `group secret` still works in text and --json modes.
	var out, errOut bytes.Buffer
	if code := run([]string{"group", "secret"}, &out, &errOut); code != exitOK {
		t.Fatalf("group secret exit=%d stderr=%q", code, errOut.String())
	}
	if sec := strings.TrimSpace(out.String()); len(sec) != 64 {
		t.Fatalf("group secret length=%d, want 64", len(sec))
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "secret", "--json"}, &out, &errOut); code != exitOK {
		t.Fatalf("group secret --json exit=%d stderr=%q", code, errOut.String())
	}
	var secRes groupSecretResult
	if err := json.Unmarshal(out.Bytes(), &secRes); err != nil || len(secRes.Secret) != 64 {
		t.Fatalf("unexpected group secret JSON: %q (err=%v)", out.String(), err)
	}

	// 2. Prepare offline database with testZone and a named view "internal".
	dataDir := t.TempDir()
	seedZone(t, dataDir)
	db, err := store.Open(t.Context(), dataDir)
	must(t, err)
	viewData, err := store.EncodeViewData(store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	must(t, err)
	_, err = db.Commit(t.Context(), store.Edit{
		Author: "test", Source: store.SourceCLI,
		Items: []store.EditItem{{Key: store.ZoneViewKey(dnsName(t, testZone), "internal"), Value: store.Value{Data: viewData}}},
	})
	must(t, err)
	must(t, db.Close())

	cfgFile := filepath.Join(t.TempDir(), "udns.yaml")
	must(t, os.WriteFile(cfgFile, []byte("data_dir: "+dataDir+"\n"), 0o600))

	// Empty list.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "list", "--config", cfgFile}, &out, &errOut); code != exitOK {
		t.Fatalf("group list exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "No record groups found") {
		t.Fatalf("unexpected empty group list output: %q", out.String())
	}

	// Create two groups offline.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "create", "--config", cfgFile, "--description", "Web defaults", "--allow-apex-ns", "--json", "std-web"}, &out, &errOut); code != exitOK {
		t.Fatalf("group create exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var cr groupCreateResult
	must(t, json.Unmarshal(out.Bytes(), &cr))
	if cr.Group == nil || cr.Group.Name != "std-web" || !cr.Group.AllowApexNS || cr.Group.Description != "Web defaults" {
		t.Fatalf("unexpected group create JSON: %+v", cr)
	}
	// Duplicate create fails with exitFailure.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "create", "--config", cfgFile, "std-web"}, &out, &errOut); code != exitFailure {
		t.Fatalf("duplicate group create exit=%d, want %d", code, exitFailure)
	}
	// Second group (disabled).
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "create", "--config", cfgFile, "--disabled", "mail-pack"}, &out, &errOut); code != exitOK {
		t.Fatalf("second group create exit=%d stderr=%q", code, errOut.String())
	}

	// Seed a record inside std-web to test `group show` and `group detach --materialize`.
	db, err = store.Open(t.Context(), dataDir)
	must(t, err)
	_, err = db.CommitGroupRRsets(t.Context(), store.GroupBatchRequest{
		Author: "test", Source: store.SourceCLI, Group: "std-web",
		Edits: []store.GroupRRsetEdit{{Owner: "app", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.80"}}},
	})
	must(t, err)
	must(t, db.Close())

	// List with --search and text/JSON formats.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "list", "--config", cfgFile}, &out, &errOut); code != exitOK {
		t.Fatalf("group list exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "std-web") || !strings.Contains(out.String(), "mail-pack") || !strings.Contains(out.String(), "disabled") {
		t.Fatalf("unexpected group list text:\n%s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "list", "--config", cfgFile, "--search", "mail", "--json"}, &out, &errOut); code != exitOK {
		t.Fatalf("group list --search exit=%d stderr=%q", code, errOut.String())
	}
	var lr groupListResult
	must(t, json.Unmarshal(out.Bytes(), &lr))
	if len(lr.Items) != 1 || lr.Items[0].Name != "mail-pack" {
		t.Fatalf("unexpected filtered group list: %+v", lr)
	}

	// Attach mail-pack then std-web at position 0 to testZone, and std-web to view internal.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "attach", "--config", cfgFile, "mail-pack", testZone}, &out, &errOut); code != exitOK {
		t.Fatalf("group attach mail-pack exit=%d stderr=%q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "attach", "--config", cfgFile, "--position", "0", "--json", "std-web", testZone}, &out, &errOut); code != exitOK {
		t.Fatalf("group attach std-web pos=0 exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var att groupLinkResult
	must(t, json.Unmarshal(out.Bytes(), &att))
	if len(att.RecordGroups) != 2 || att.RecordGroups[0] != "std-web" || att.RecordGroups[1] != "mail-pack" {
		t.Fatalf("expected [std-web mail-pack], got %+v", att)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "attach", "--config", cfgFile, "--view", "internal", "std-web", testZone}, &out, &errOut); code != exitOK {
		t.Fatalf("group attach view exit=%d stderr=%q", code, errOut.String())
	}

	// Show group in text and --json modes.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "show", "--config", cfgFile, "std-web"}, &out, &errOut); code != exitOK {
		t.Fatalf("group show exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "192.0.2.80") || !strings.Contains(out.String(), "view: internal") {
		t.Fatalf("unexpected group show text:\n%s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "show", "--config", cfgFile, "--json", "std-web"}, &out, &errOut); code != exitOK {
		t.Fatalf("group show --json exit=%d stderr=%q", code, errOut.String())
	}
	var sr groupShowResult
	must(t, json.Unmarshal(out.Bytes(), &sr))
	if sr.Group == nil || len(sr.RRsets) != 1 || len(sr.Zones) != 2 {
		t.Fatalf("unexpected group show JSON: %+v", sr)
	}

	// Delete while attached fails without --force.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "delete", "--config", cfgFile, "std-web"}, &out, &errOut); code != exitFailure {
		t.Fatalf("delete in-use group exit=%d, want %d", code, exitFailure)
	}
	if !strings.Contains(errOut.String(), "--force") {
		t.Fatalf("expected --force hint in stderr: %q", errOut.String())
	}

	// Detach std-web from testZone with --materialize, then force-delete std-web (still attached to view internal).
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "detach", "--config", cfgFile, "--materialize", "std-web", testZone}, &out, &errOut); code != exitOK {
		t.Fatalf("group detach --materialize exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "records materialized") {
		t.Fatalf("unexpected detach output: %q", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "delete", "--config", cfgFile, "--force", "--json", "std-web"}, &out, &errOut); code != exitOK {
		t.Fatalf("group delete --force exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	var dr groupDeleteResult
	must(t, json.Unmarshal(out.Bytes(), &dr))
	if !dr.Deleted || !dr.Force {
		t.Fatalf("unexpected group delete JSON: %+v", dr)
	}

	// Verify app/A was materialized as an own RRset on testZone.
	db, err = store.Open(t.Context(), dataDir)
	must(t, err)
	it, err := db.Item(t.Context(), store.RRsetKey(dnsName(t, testZone), dnsName(t, "app."+testZone), dns.TypeA))
	must(t, err)
	if it.Value.RRset == nil || it.Value.RRset.Len() != 1 {
		t.Fatalf("expected materialized app.example.com A record, got %+v", it)
	}
	must(t, db.Close())

	// Usage error checks.
	for _, badArgs := range [][]string{
		{"group", "show"},
		{"group", "create"},
		{"group", "delete"},
		{"group", "attach", "only-group"},
		{"group", "attach", "g", "z", "extra"},
		{"group", "attach", "--position", "-1", "g", "z"},
		{"group", "detach", "only-group"},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(badArgs, &out, &errOut); code != exitUsage {
			t.Errorf("args %v: exit=%d, want %d (stderr=%q)", badArgs, code, exitUsage, errOut.String())
		}
	}

	// Completion includes all group subcommands for bash and zsh.
	for _, shell := range []string{"bash", "zsh"} {
		out.Reset()
		errOut.Reset()
		if code := run([]string{"completion", shell}, &out, &errOut); code != exitOK {
			t.Fatalf("completion %s exit=%d", shell, code)
		}
		for _, sub := range []string{"secret", "list", "show", "create", "delete", "attach", "detach"} {
			if !strings.Contains(out.String(), sub) {
				t.Errorf("completion %s missing subcommand %q", shell, sub)
			}
		}
	}
}

func queryDNSSEC(t *testing.T, addr netip.AddrPort, qname string, qtype dns.Type) dns.Message {
	t.Helper()
	var b dns.Builder
	b.Reset(make([]byte, dns.MinUDPSize), dns.Header{ID: 0x4242})
	must(t, b.AddQuestion(dns.Question{Name: dnsName(t, qname), Type: qtype, Class: dns.ClassIN}))
	must(t, b.SetEDNS(dns.EDNS{UDPSize: 4096, DO: true}))
	wire, err := b.Finish()
	must(t, err)
	var d net.Dialer
	d.Timeout = 2 * time.Second
	conn, err := d.DialContext(t.Context(), "udp", addr.String())
	must(t, err)
	defer func() { _ = conn.Close() }()
	must(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = conn.Write(wire)
	must(t, err)
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	must(t, err)
	var resp dns.Message
	must(t, resp.Unpack(buf[:n]))
	return resp
}

func TestF18RecordGroupsLiveDNSDNSSECAndNotify(t *testing.T) {
	shortDir, err := os.MkdirTemp("", "udns-f18-")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	// Start a local UDP listener to capture outgoing DNS NOTIFY packets.
	var lc net.ListenConfig
	notifyPC, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	must(t, err)
	defer func() { _ = notifyPC.Close() }()
	udpAddr, ok := notifyPC.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("expected *net.UDPAddr, got %T", notifyPC.LocalAddr())
	}
	notifyPort := udpAddr.Port

	type notifyEvent struct {
		opcode dns.Opcode
		qname  dns.Name
	}
	notifyCh := make(chan notifyEvent, 8)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rerr := notifyPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			var msg dns.Message
			if perr := msg.Unpack(buf[:n]); perr != nil {
				continue
			}
			// Send a standard NOERROR NOTIFY reply so the sender stops retrying.
			var ack dns.Builder
			ack.Reset(make([]byte, dns.MinUDPSize), dns.Header{
				ID:            msg.Header.ID,
				Response:      true,
				Opcode:        dns.OpcodeNotify,
				Authoritative: true,
			})
			if msg.HasQuestion {
				_ = ack.AddQuestion(msg.Question)
			}
			if raw, aerr := ack.Finish(); aerr == nil {
				_, _ = notifyPC.WriteTo(raw, from)
			}
			select {
			case notifyCh <- notifyEvent{opcode: msg.Header.Opcode, qname: msg.Question.Name}:
			default:
			}
		}
	}()

	// Seed testZone with also_notify pointing to notifyPC and no direct "edge" A record.
	db, err := store.Open(t.Context(), shortDir)
	must(t, err)
	z := dnsName(t, testZone)
	zd := store.ZoneData{
		Kind: store.ZoneKindPrimary,
		Transfer: &store.ZoneTransferConfig{
			AlsoNotify: []store.NotifyTarget{{Address: "127.0.0.1", Port: notifyPort}},
		},
	}
	soa, err := dns.ParseRRset(z, dns.TypeSOA, 300, []string{"ns1.example.net. admin.example.net. 1 3600 600 86400 300"}, z)
	must(t, err)
	ns, err := dns.ParseRRset(z, dns.TypeNS, 300, []string{"ns1.example.net."}, z)
	must(t, err)
	_, err = db.Commit(t.Context(), store.Edit{
		Author: "test", Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}},
			{Key: store.RRsetKey(z, z, dns.TypeSOA), Value: store.Value{RRset: &soa}},
			{Key: store.RRsetKey(z, z, dns.TypeNS), Value: store.Value{RRset: &ns}},
		},
	})
	must(t, err)
	state, err := db.DNSSEC(store.ZoneKey(z))
	must(t, err)
	key, err := dnssec.GenerateKey()
	must(t, err)
	_, err = db.ChangeDNSSEC(t.Context(), store.DNSSECChange{
		Author: "test",
		Source: store.SourceCLI,
		Zone:   store.ZoneKey(z),
		Base:   state.Version,
		Action: store.EnableDNSSEC,
		NewKey: store.NewDNSSECKey{
			Algorithm: dnssec.Algorithm,
			PublicKey: key.Public().AppendData(nil),
			Private:   key.Secret(),
		},
	})
	must(t, err)
	must(t, db.Close())

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":       shortDir,
		"UDNS_LOG_SERVICE":    "stdout",
		"UDNS_DNS_RATE_LIMIT": "0",
	})
	e.dnsAddress = "127.0.0.1:0"
	dbPtr := keepStore(e)
	_, done := startServe(t, e)
	defer stopServe(t, e, done)

	cfgFile := filepath.Join(t.TempDir(), "udns.yaml")
	must(t, os.WriteFile(cfgFile, []byte("data_dir: "+shortDir+"\n"), 0o600))

	// Wait until signed answers include RRSIG.
	dnsAddr := e.dnsAddrs[0]
	waitFor(t, 10*time.Second, "initial DNSSEC signing", func() bool {
		resp := queryDNSSEC(t, dnsAddr, testZone, dns.TypeSOA)
		for rr := range resp.Records(dns.SectionAnswer) {
			if rr.Type == dns.TypeRRSIG {
				return true
			}
		}
		return false
	})

	// 1. Online CLI via udns.sock: create group "shared-edge" and attach to example.com.
	var out, errOut bytes.Buffer
	if code := run([]string{"group", "create", "--config", cfgFile, "--description", "Live edge", "shared-edge"}, &out, &errOut); code != exitOK {
		t.Fatalf("online group create exit=%d stderr=%q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "attach", "--config", cfgFile, "shared-edge", testZone}, &out, &errOut); code != exitOK {
		t.Fatalf("online group attach exit=%d stderr=%q", code, errOut.String())
	}

	// Drain any earlier NOTIFY packets before the group RRset edit.
	drainNotify := func() {
		for {
			select {
			case <-notifyCh:
			default:
				return
			}
		}
	}
	drainNotify()

	// 2. Add edge/A (192.0.2.41) and @/TXT ("v=spf1 a:{{zone}} ~all") to the group.
	br1, err := (*dbPtr).CommitGroupRRsets(context.Background(), store.GroupBatchRequest{
		Author: "admin", Source: store.SourceAPI, Group: "shared-edge",
		Edits: []store.GroupRRsetEdit{
			{Owner: "edge", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.41"}},
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"v=spf1 a:{{zone}} ~all"`}},
		},
	})
	must(t, err)

	// Verify live DNS answers 192.0.2.41 with RRSIG (DO=1) and expanded {{zone}} TXT!
	var sig1 []byte
	waitFor(t, 5*time.Second, "edge.example.com A 192.0.2.41 + RRSIG", func() bool {
		resp := queryDNSSEC(t, dnsAddr, "edge."+testZone, dns.TypeA)
		var sawIP, sawSig bool
		for rr := range resp.Records(dns.SectionAnswer) {
			if rr.Type == dns.TypeA && string(dns.AppendData(nil, dns.TypeA, rr.Data)) == "192.0.2.41" {
				sawIP = true
			}
			if rr.Type == dns.TypeRRSIG {
				sawSig = true
				sig1 = append([]byte(nil), rr.Data...)
			}
		}
		return resp.Header.RCode == dns.RCodeNoError && sawIP && sawSig
	})
	txtResp := queryDNSSEC(t, dnsAddr, testZone, dns.TypeTXT)
	sawExpanded := false
	for rr := range txtResp.Records(dns.SectionAnswer) {
		if rr.Type == dns.TypeTXT && strings.Contains(string(dns.AppendData(nil, dns.TypeTXT, rr.Data)), "v=spf1 a:example.com ~all") {
			sawExpanded = true
		}
	}
	if !sawExpanded {
		t.Fatalf("expected expanded {{zone}} TXT in live DNS answer")
	}

	// 3. Edit group edge/A -> 192.0.2.42 and verify live DNS + fresh RRSIG + outgoing DNS NOTIFY!
	drainNotify()
	_, err = (*dbPtr).CommitGroupRRsets(context.Background(), store.GroupBatchRequest{
		Author: "admin", Source: store.SourceMCP, Group: "shared-edge",
		Edits: []store.GroupRRsetEdit{
			{Owner: "edge", Type: dns.TypeA, Base: br1.Version, TTL: 300, Records: []string{"192.0.2.42"}},
		},
	})
	must(t, err)

	waitFor(t, 5*time.Second, "edge.example.com A 192.0.2.42 + updated RRSIG", func() bool {
		resp := queryDNSSEC(t, dnsAddr, "edge."+testZone, dns.TypeA)
		var sawIP, sawNewSig bool
		for rr := range resp.Records(dns.SectionAnswer) {
			if rr.Type == dns.TypeA && string(dns.AppendData(nil, dns.TypeA, rr.Data)) == "192.0.2.42" {
				sawIP = true
			}
			if rr.Type == dns.TypeRRSIG && !bytes.Equal(rr.Data, sig1) {
				sawNewSig = true
			}
		}
		return resp.Header.RCode == dns.RCodeNoError && sawIP && sawNewSig
	})

	// Wait for debounced outgoing DNS NOTIFY for example.com (debounce is 5s, allow up to 10s).
	select {
	case notifyMsg := <-notifyCh:
		if notifyMsg.opcode != dns.OpcodeNotify || !notifyMsg.qname.Equal(z) {
			t.Fatalf("unexpected NOTIFY message: opcode=%v qname=%s", notifyMsg.opcode, notifyMsg.qname)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for outgoing DNS NOTIFY after record group edit")
	}

	// 4. Online `group list` and `group show` via udns.sock.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "show", "--config", cfgFile, "--json", "shared-edge"}, &out, &errOut); code != exitOK {
		t.Fatalf("online group show exit=%d stderr=%q", code, errOut.String())
	}
	var sr groupShowResult
	must(t, json.Unmarshal(out.Bytes(), &sr))
	if sr.Group == nil || sr.Group.ZoneCount != 1 || sr.Group.RRsetCount != 2 {
		t.Fatalf("unexpected online group show: %+v", sr)
	}

	// 5. Online `group detach --materialize` and `group delete` via udns.sock; DNS keeps serving 192.0.2.42!
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "detach", "--config", cfgFile, "--materialize", "shared-edge", testZone}, &out, &errOut); code != exitOK {
		t.Fatalf("online group detach exit=%d stderr=%q", code, errOut.String())
	}
	if got := ask(t, "udp", dnsAddr, "edge."+testZone); got != "NOERROR 192.0.2.42" {
		t.Fatalf("after materialize detach, live DNS got %q, want NOERROR 192.0.2.42", got)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"group", "delete", "--config", cfgFile, "shared-edge"}, &out, &errOut); code != exitOK {
		t.Fatalf("online group delete exit=%d stderr=%q", code, errOut.String())
	}
}

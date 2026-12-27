package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
	usync "github.com/patrickbrandao/udns-server/internal/sync"
)

func TestF15ThreeNodeClusterSecondaryAndPartition(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Start an external Primary server hosting cluster-sec.example.
	extStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = extStore.Close() }()

	extZone, _ := dns.ParseName("cluster-sec.example.")
	soa, _ := dns.ParseRRset(extZone, dns.TypeSOA, 3600, []string{"ns1.cluster-sec.example. hostmaster.cluster-sec.example. 1 3600 600 86400 300"}, extZone)
	ns, _ := dns.ParseRRset(extZone, dns.TypeNS, 3600, []string{"ns1.cluster-sec.example."}, extZone)
	v1Name, _ := dns.ParseName("v1.cluster-sec.example.")
	v1A, _ := dns.ParseRRset(v1Name, dns.TypeA, 300, []string{"198.51.100.11"}, extZone)
	if _, err := extStore.Commit(ctx, store.Edit{
		Author: "ext", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(extZone), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{
				Kind: store.ZoneKindPrimary,
				Transfer: &store.ZoneTransferConfig{
					AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}, Transports: []string{"tcp"}}},
				},
			})}},
			{Key: store.RRsetKey(extZone, extZone, dns.TypeSOA), Value: store.Value{RRset: &soa}},
			{Key: store.RRsetKey(extZone, extZone, dns.TypeNS), Value: store.Value{RRset: &ns}},
			{Key: store.RRsetKey(extZone, v1Name, dns.TypeA), Value: store.Value{RRset: &v1A}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	extTM := dnsserver.NewTransferManager(dnsserver.TransferOptions{Store: extStore, Timeout: 5 * time.Second})
	extResp := dnsserver.NewResponderWithOptions(dnsserver.ResponderOptions{Source: extStore, Transfers: extTM})
	var extLn *dnsserver.Listener
	for range 8 {
		extLn, err = dnsserver.Listen(ctx, dnsserver.Options{
			Address:          "127.0.0.1:0",
			Handler:          extResp.Respond,
			TCPStreamHandler: extTM.HandleTCPTransfer,
		})
		if err == nil || !strings.Contains(err.Error(), "address already in use") {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = extLn.Shutdown(context.Background()) }()
	extPort := int(extLn.Addrs()[0].Port())

	// 2. Start a 3-node P2P cluster (node0, node1, node2).
	type clusterNode struct {
		store    *store.Store
		tm       *dnsserver.TransferManager
		syncEng  *usync.Engine
		syncAddr string
	}
	secret := config.NewSecret("f15-three-node-cluster-secret-key")
	nodes := make([]*clusterNode, 3)
	listeners := make([]net.Listener, 3)
	for i := range 3 {
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners[i] = ln
		tm := dnsserver.NewTransferManager(dnsserver.TransferOptions{Store: st, Timeout: 5 * time.Second})
		nodes[i] = &clusterNode{store: st, tm: tm, syncAddr: ln.Addr().String()}
	}
	for i := range 3 {
		var peers []string
		for j := range 3 {
			if i != j {
				peers = append(peers, nodes[j].syncAddr)
			}
		}
		eng, err := usync.New(usync.Options{
			Store:        nodes[i].store,
			ServerName:   fmt.Sprintf("node%d.test", i+1),
			Software:     "0.11.0",
			Listen:       nodes[i].syncAddr,
			Listener:     listeners[i],
			Peers:        peers,
			NewGroup:     i == 0,
			GroupSecret:  []byte(secret.Reveal()),
			PingInterval: 100 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		nodes[i].syncEng = eng
		if err := eng.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = eng.Stop(context.Background()) })
		nodes[i].tm.Start(ctx)
		t.Cleanup(func() { nodes[i].tm.Close() })
	}

	// 3. Create secondary zone ONLY on node 0 -> P2P replicates config to nodes 1 & 2,
	//    and ALL 3 nodes independently pull RRsets from external Primary!
	secZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries:      []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: extPort, Transport: "tcp"}},
			MinimumRefresh: 60,
		},
	}
	if _, err := nodes[0].store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(extZone), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
	}); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		allReady := true
		for _, n := range nodes {
			if z := n.store.Zones(); z == nil || z.Find(v1Name, dns.TypeA) == nil {
				allReady = false
				break
			}
		}
		if allReady {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for all 3 P2P nodes to independently pull secondary zone")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 4. Partition node 2 from the P2P cluster (shut down its sync engine) and update external Primary!
	if err := nodes[2].syncEng.Stop(context.Background()); err != nil {
		t.Fatalf("partition node 2: %v", err)
	}
	v2Name, _ := dns.ParseName("v2.cluster-sec.example.")
	v2A, _ := dns.ParseRRset(v2Name, dns.TypeA, 300, []string{"198.51.100.22"}, extZone)
	if _, err := extStore.Commit(ctx, store.Edit{
		Author: "ext", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(extZone, v2Name, dns.TypeA), Value: store.Value{RRset: &v2A}}},
	}); err != nil {
		t.Fatal(err)
	}

	// Even while partitioned from node 0 and node 1, node 2 pulls the update directly from external Primary!
	if err := nodes[2].tm.ResyncNow(ctx, extZone); err != nil {
		t.Fatalf("partitioned node 2 ResyncNow failed: %v", err)
	}
	if z := nodes[2].store.Zones(); z == nil || z.Find(v2Name, dns.TypeA) == nil {
		t.Fatal("partitioned node 2 did not serve v2.cluster-sec.example. after independent IXFR")
	}
}

func TestF15CLIZoneResyncAndNotify(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "udns-f15-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	cfgPath := filepath.Join(dir, "config.yaml")
	dataDir := filepath.Join(dir, "data")
	var lc net.ListenConfig
	var dnsPort int
	for range 32 {
		ln, lerr := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		ta, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			_ = ln.Close()
			t.Fatal("expected *net.TCPAddr")
		}
		pc, perr := lc.ListenPacket(t.Context(), "udp4", fmt.Sprintf("127.0.0.1:%d", ta.Port))
		_ = ln.Close()
		if perr == nil {
			dnsPort = ta.Port
			_ = pc.Close()
			break
		}
	}
	if dnsPort == 0 {
		t.Fatal("could not reserve free TCP+UDP port")
	}
	cfgYAML := fmt.Sprintf(`
server:
  name: ns1.example.net
data_dir: %q
sync:
  new_group: true
admin:
  username: admin
  password: "a very long test password"
dns:
  listen: "127.0.0.1:%d"
http:
  listen: ""
https:
  listen: ""
metrics:
  listen: ""
`, dataDir, dnsPort)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Start server in background via runServe with controlled stop signal.
	var serveOut, serveErr bytes.Buffer
	sys := newSystem(&serveOut, &serveErr)
	startedCh := make(chan struct{})
	sys.started = func(string) { close(startedCh) }

	sigCh := make(chan os.Signal, 2)
	sys.notify = func(c chan<- os.Signal, _ ...os.Signal) {
		go func() {
			for s := range sigCh {
				c <- s
			}
		}()
	}
	sys.stopNotify = func(chan<- os.Signal) {}

	doneCh := make(chan int, 1)
	go func() {
		doneCh <- runWith(sys, []string{"serve", "--config", cfgPath})
	}()
	select {
	case <-startedCh:
	case code := <-doneCh:
		t.Fatalf("serve exited early with code %d: stderr=%s", code, serveErr.String())
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not start in time")
	}
	t.Cleanup(func() {
		sigCh <- os.Interrupt
		select {
		case <-doneCh:
		case <-time.After(5 * time.Second):
		}
	})

	// Test CLI `zone notify` on missing zone -> returns exitFailure with JSON error.
	var out, errBuf bytes.Buffer
	code := run([]string{"zone", "notify", "--config", cfgPath, "--json", "missing.example"}, &out, &errBuf)
	if code != exitFailure {
		t.Fatalf("zone notify missing exit = %d, want %d (out=%s err=%s)", code, exitFailure, out.String(), errBuf.String())
	}
	var res zoneActionResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || !strings.Contains(res.Error, "not found") {
		t.Fatalf("unexpected zone notify missing JSON: %q (err=%v)", out.String(), err)
	}

	// Test CLI `zone resync` on missing zone -> returns exitFailure with JSON error.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"zone", "resync", "--config", cfgPath, "--json", "missing.example"}, &out, &errBuf)
	if code != exitFailure {
		t.Fatalf("zone resync missing exit = %d, want %d", code, exitFailure)
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res.Action != "resync" || res.Error == "" {
		t.Fatalf("unexpected zone resync missing JSON: %q (err=%v)", out.String(), err)
	}

	// Verify help output lists `zone resync` and `zone notify`.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"zone", "--help"}, &out, &errBuf); code != exitOK {
		t.Fatalf("zone --help exit = %d", code)
	}
	if !strings.Contains(out.String(), "resync") || !strings.Contains(out.String(), "notify") {
		t.Fatalf("zone --help missing subcommands: %s", out.String())
	}
}

func TestAudit053CLIImportRejectsCatalogZone(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cat, err := dns.ParseName("cat053.example.")
	if err != nil {
		t.Fatal(err)
	}
	catSets, err := store.BuildCatalogRRsets(cat, nil, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	items := []store.EditItem{{
		Key:   store.ZoneKey(cat),
		Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{Kind: store.ZoneKindCatalog})},
	}}
	for _, cs := range catSets {
		cp := cs
		items = append(items, store.EditItem{Key: store.RRsetKey(cat, cs.Name, cs.Type), Value: store.Value{RRset: &cp}})
	}
	if _, err := db.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceCLI, Items: items}); err != nil {
		t.Fatal(err)
	}

	res := importZoneIntoStore(ctx, db, zoneImportRequest{
		Zone:    "cat053.example",
		Format:  "bind",
		Content: "www 300 IN A 192.0.2.1\n",
	})
	if res.Error == "" || !strings.Contains(res.Error, "catalog") {
		t.Fatalf("CLI import into catalog zone = %+v, want error mentioning catalog", res)
	}
}

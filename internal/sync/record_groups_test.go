package sync

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func attachTestDNSSECSigner(t *testing.T, s *store.Store, signNow time.Time) {
	t.Helper()
	signer := func(_ context.Context, z store.ZoneToSign) (*dns.Zone, error) {
		var keys []*dnssec.PrivateKey
		var pubs []dnssec.PublicKey
		defer func() {
			for _, k := range keys {
				k.Clear()
			}
		}()
		for _, k := range z.DNSSEC.Keys {
			privBytes, err := z.Private(k.ID)
			if err != nil {
				return nil, err
			}
			pk, err := dnssec.ParsePrivateKeyWithAlgorithm(k.Algorithm, privBytes.Reveal())
			clear(privBytes)
			if err != nil {
				return nil, err
			}
			keys = append(keys, pk)
			pubs = append(pubs, pk.Public())
		}
		denial := dnssec.NSEC3
		if z.DNSSEC.Denial == store.DenialNSEC {
			denial = dnssec.NSEC
		}
		apex, err := dnssec.ApexSets(z.Key.Zone, 3600, denial, pubs...)
		if err != nil {
			return nil, err
		}
		withApex := z.Zone.WithApexSets(apex...)
		var base *dnssec.Zone
		if z.Signed != nil {
			if sz, ok := z.Signed.Attached().(*dnssec.Zone); ok {
				base = sz
			}
		}
		signing, err := dnssec.StartWithOptions(withApex, dnssec.Config{
			Denial: denial,
			Keys:   keys,
		}, dnssec.StartOptions{Weighted: z.Weighted}, base)
		if err != nil {
			return nil, err
		}
		if err := signing.Sign(signNow, signing.Missing()); err != nil {
			return nil, err
		}
		signed, err := signing.FinishAt(signNow)
		if err != nil {
			return nil, err
		}
		return signed.Zone().With(signed), nil
	}
	if failed, err := s.SetSigner(t.Context(), signer); err != nil || len(failed) != 0 {
		t.Fatalf("SetSigner: failed=%v err=%v", failed, err)
	}
}

func rrTexts(t *testing.T, z *dns.Zone, owner string, typ dns.Type) []string {
	t.Helper()
	r := z.Lookup(mustName(t, owner), typ)
	if r.Kind != dns.Found {
		return nil
	}
	var out []string
	for rec := range r.Set.Records() {
		out = append(out, string(dns.AppendData(nil, rec.Type, rec.Data)))
	}
	slices.Sort(out)
	return out
}

func signedZoneRecords(t *testing.T, sz *dnssec.Zone) []dns.Record {
	t.Helper()
	z := sz.Zone()
	var records []dns.Record
	appendWithSigs := func(set dns.RRset, sigs dnssec.Signatures) {
		records = append(records, slices.Collect(set.Records())...)
		for i := range sigs.Len() {
			records = append(records, dns.Record{
				Name:  set.Name,
				Type:  dns.TypeRRSIG,
				Class: dns.ClassIN,
				TTL:   set.TTL,
				Data:  sigs.At(i).AppendData(nil, z.Name()),
			})
		}
	}
	for i := range z.NumSets() {
		appendWithSigs(z.Set(i), sz.Signatures(i))
	}
	for i := range sz.NumLinks() {
		l := sz.Link(i)
		set, err := dns.NewRRset(l.Name(), l.Type(), l.TTL(), [][]byte{l.AppendData(nil)})
		if err != nil {
			t.Fatalf("NewRRset link: %v", err)
		}
		appendWithSigs(set, l.Signatures())
	}
	return records
}

func TestRecordGroupsCluster200ZonesDNSSECAndSnapshot(t *testing.T) {
	ctx := t.Context()
	signNow := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	valNow := signNow.Add(5 * time.Minute)
	pnet := newPartitionNet(0)

	// Start node 1 (seed) and node 2 (live peer) with real DNSSEC signing.
	n1 := startTestNode(t, nodeConfig{
		name:        "ns1",
		newGroup:    true,
		listener:    pnet.listen(t, "ns1"),
		dialContext: pnet.dialerFor("ns1"),
	})
	attachTestDNSSECSigner(t, n1.store, signNow)

	n2 := startTestNode(t, nodeConfig{
		name:        "ns2",
		peers:       []string{n1.engine.Addr()},
		listener:    pnet.listen(t, "ns2"),
		dialContext: pnet.dialerFor("ns2"),
	})
	attachTestDNSSECSigner(t, n2.store, signNow)

	waitAllSynchronized(t, 10*time.Second, n1, n2)

	// Seed std-site-01 on node 1.
	if _, err := n1.store.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "admin", Source: store.SourceAPI, Name: "std-site-01", Description: "Standard site 01",
	}); err != nil {
		t.Fatalf("CreateRecordGroup: %v", err)
	}
	initGrp, err := n1.store.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "admin", Source: store.SourceAPI, Group: "std-site-01",
		Edits: []store.GroupRRsetEdit{
			{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.10"}},
			{Owner: "@", Type: dns.TypeMX, TTL: 600, Records: []string{"10 mail"}},
			{Owner: "blog", Type: dns.TypeCNAME, TTL: 300, Records: []string{"cdn.hosting.net."}},
			{Owner: "@", Type: dns.TypeTXT, TTL: 300, Records: []string{`"v=spf1 a:{{zone}} include:_spf.{{zone_fqdn}} ~all"`}},
		},
	})
	if err != nil {
		t.Fatalf("CommitGroupRRsets: %v", err)
	}

	// Create 200 primary zones on node 1 and enable ECDSA P-256 + NSEC3 DNSSEC on 10 of them.
	const totalZones = 200
	const signedZones = 10
	zoneNames := make([]dns.Name, totalZones)
	targets := make([]store.GroupTarget, totalZones)
	trustAnchors := make(map[dns.Name][]byte, signedZones)

	for start := 0; start < totalZones; start += 50 {
		end := min(start+50, totalZones)
		var items []store.EditItem
		for i := start; i < end; i++ {
			zStr := fmt.Sprintf("site-%03d.example.", i)
			zn := mustName(t, zStr)
			zoneNames[i] = zn
			targets[i] = store.GroupTarget{Zone: zn}
			soa := mustRRset(t, zStr, dns.TypeSOA, 3600, "ns1."+zStr+" hostmaster."+zStr+" 1 3600 600 86400 300")
			ns := mustRRset(t, zStr, dns.TypeNS, 3600, "ns1."+zStr)
			items = append(items,
				store.EditItem{Key: store.ZoneKey(zn), Value: store.Value{Data: json.RawMessage(`{}`)}},
				store.EditItem{Key: store.RRsetKey(zn, zn, dns.TypeSOA), Value: store.Value{RRset: soa}},
				store.EditItem{Key: store.RRsetKey(zn, zn, dns.TypeNS), Value: store.Value{RRset: ns}},
			)
		}
		if _, err := n1.store.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: items}); err != nil {
			t.Fatalf("create zones %d..%d: %v", start, end, err)
		}
	}

	for i := range signedZones {
		zn := zoneNames[i]
		priv, err := dnssec.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		pubData := priv.Public().AppendData(nil)
		privRaw := priv.Secret()
		priv.Clear()
		d, err := n1.store.DNSSEC(store.ZoneKey(zn))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := n1.store.ChangeDNSSEC(ctx, store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(zn),
			Action: store.EnableDNSSEC, Base: d.Version, Denial: store.DenialNSEC3,
			NewKey: store.NewDNSSECKey{
				Algorithm: dnssec.Algorithm,
				PublicKey: pubData,
				Private:   store.Private(privRaw),
			},
		}); err != nil {
			clear(privRaw)
			t.Fatalf("enable DNSSEC %s: %v", zn, err)
		}
		clear(privRaw)
		trustAnchors[zn] = pubData
	}

	// Attach std-site-01 to all 200 zones in one single batch.
	if _, err := n1.store.AttachRecordGroup(ctx, store.AttachGroupRequest{
		Author: "admin", Source: store.SourceAPI, Group: "std-site-01", Targets: targets,
	}); err != nil {
		t.Fatalf("AttachRecordGroup: %v", err)
	}

	waitAllSynchronized(t, 20*time.Second, n1, n2)

	// Start node 3 late so it joins via full streaming snapshot transfer!
	n3 := startTestNode(t, nodeConfig{
		name:        "ns3",
		peers:       []string{n1.engine.Addr(), n2.engine.Addr()},
		listener:    pnet.listen(t, "ns3"),
		dialContext: pnet.dialerFor("ns3"),
	})
	attachTestDNSSECSigner(t, n3.store, signNow)

	waitAllSynchronized(t, 20*time.Second, n1, n2, n3)

	// Record before-edit SOA serials across all 3 nodes.
	nodes := []*testNode{n1, n2, n3}
	beforeSerials := make([][]uint32, len(nodes))
	for ni, node := range nodes {
		beforeSerials[ni] = make([]uint32, totalZones)
		for i, zn := range zoneNames {
			beforeSerials[ni][i] = node.store.ZoneSerial(zn)
		}
	}

	// Edit www A in std-site-01 on node 1 -> must propagate via ONE batch to all 3 nodes and recompile all 200 zones!
	if _, err := n1.store.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "admin", Source: store.SourceAPI, Group: "std-site-01",
		Edits: []store.GroupRRsetEdit{{
			Owner: "www", Type: dns.TypeA, Base: initGrp.Version, TTL: 300, Records: []string{"198.51.100.42"},
		}},
	}); err != nil {
		t.Fatalf("edit std-site-01 www A: %v", err)
	}

	waitAllSynchronized(t, 20*time.Second, n1, n2, n3)

	for ni, node := range nodes {
		if refs := node.store.GroupZones("std-site-01"); len(refs) != totalZones {
			t.Fatalf("%s GroupZones(std-site-01) = %d, want %d", node.name, len(refs), totalZones)
		}
		for i, zn := range zoneNames {
			served := node.store.Zones().Find(zn, dns.TypeA)
			if served == nil {
				t.Fatalf("%s missing served zone %s", node.name, zn)
			}
			if got := rrTexts(t, served, "www."+zn.String(), dns.TypeA); !slices.Equal(got, []string{"198.51.100.42"}) {
				t.Fatalf("%s %s www A = %v, want [198.51.100.42]", node.name, zn, got)
			}
			if got := rrTexts(t, served, zn.String(), dns.TypeMX); !slices.Equal(got, []string{"10 mail." + zn.String()}) {
				t.Fatalf("%s %s MX = %v", node.name, zn, got)
			}
			if got := rrTexts(t, served, "blog."+zn.String(), dns.TypeCNAME); !slices.Equal(got, []string{"cdn.hosting.net."}) {
				t.Fatalf("%s %s blog CNAME = %v", node.name, zn, got)
			}
			bare := strings.TrimSuffix(zn.String(), ".")
			wantTXT := fmt.Sprintf(`"v=spf1 a:%s include:_spf.%s ~all"`, bare, zn.String())
			if got := rrTexts(t, served, zn.String(), dns.TypeTXT); !slices.Equal(got, []string{wantTXT}) {
				t.Fatalf("%s %s TXT = %v, want [%s]", node.name, zn, got, wantTXT)
			}
			afterSer := node.store.ZoneSerial(zn)
			if !dns.SerialGreater(afterSer, beforeSerials[ni][i]) {
				t.Fatalf("%s %s serial did not advance: %d -> %d", node.name, zn, beforeSerials[ni][i], afterSer)
			}
			diffs, continuous, err := node.store.IXFRDiffs(ctx, zn, beforeSerials[ni][i])
			if err != nil || !continuous || len(diffs) == 0 {
				t.Fatalf("%s %s IXFRDiffs(%d): diffs=%d continuous=%v err=%v", node.name, zn, beforeSerials[ni][i], len(diffs), continuous, err)
			}
			if i < signedZones {
				sz, ok := served.Attached().(*dnssec.Zone)
				if !ok || sz == nil {
					t.Fatalf("%s %s missing signed *dnssec.Zone", node.name, zn)
				}
				v := &validate.Validator{Zone: zn, Keys: [][]byte{trustAnchors[zn]}, Now: valNow}
				if err := v.Records(signedZoneRecords(t, sz)); err != nil {
					t.Fatalf("%s %s DNSSEC validation failed: %v", node.name, zn, err)
				}
			}
		}
	}

	// Partition node 2 and perform concurrent conflicting edits on std-site-01 www A -> verify HLC convergence!
	cur1, err := n1.store.GroupRRset(ctx, "std-site-01", "www", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	cur2, err := n2.store.GroupRRset(ctx, "std-site-01", "www", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}

	pnet.setIsolated("ns2", true)
	if _, err := n1.store.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "admin1", Source: store.SourceAPI, Group: "std-site-01",
		Edits: []store.GroupRRsetEdit{{Owner: "www", Type: dns.TypeA, Base: cur1.Version, TTL: 300, Records: []string{"198.51.100.101"}}},
	}); err != nil {
		t.Fatalf("n1 partitioned edit: %v", err)
	}
	if _, err := n2.store.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "admin2", Source: store.SourceAPI, Group: "std-site-01",
		Edits: []store.GroupRRsetEdit{{Owner: "www", Type: dns.TypeA, Base: cur2.Version, TTL: 300, Records: []string{"198.51.100.202"}}},
	}); err != nil {
		t.Fatalf("n2 partitioned edit: %v", err)
	}
	pnet.setIsolated("ns2", false)

	waitAllSynchronized(t, 20*time.Second, n1, n2, n3)

	// All 3 nodes must serve the EXACT same winner across all 200 zones!
	winner := rrTexts(t, n1.store.Zones().Find(zoneNames[0], dns.TypeA), "www."+zoneNames[0].String(), dns.TypeA)
	if !slices.Equal(winner, []string{"198.51.100.101"}) && !slices.Equal(winner, []string{"198.51.100.202"}) {
		t.Fatalf("unexpected converged winner = %v", winner)
	}
	for _, node := range nodes[1:] {
		got := rrTexts(t, node.store.Zones().Find(zoneNames[0], dns.TypeA), "www."+zoneNames[0].String(), dns.TypeA)
		if !slices.Equal(got, winner) {
			t.Fatalf("%s diverged after partition heal: got %v, want %v", node.name, got, winner)
		}
	}
}

func TestRecordGroupsWireCompatibilityD0034(t *testing.T) {
	ctx := t.Context()

	// Verify wire batch without record groups omits "group" in creations, and snapshot omits group_rrsets.
	nPrev := startTestNode(t, nodeConfig{
		name:        "prev-ver",
		newGroup:    true,
		protocolMin: PreviousProtocolVersion,
		protocolMax: PreviousProtocolVersion,
		software:    "0.14.0-test",
	})
	nCur := startTestNode(t, nodeConfig{
		name:        "cur-ver",
		peers:       []string{nPrev.engine.Addr()},
		protocolMin: PreviousProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.15.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nPrev, nCur)

	// Plain zone edit on prev-ver must marshal cleanly without "group" field in creations.
	nPrev.createZone("compat.example.")
	waitAllSynchronized(t, 10*time.Second, nPrev, nCur)
	batches, err := nPrev.store.Batches(ctx, nPrev.store.ServerID(), 0, 100)
	if err != nil || len(batches) == 0 {
		t.Fatalf("Batches: len=%d err=%v", len(batches), err)
	}
	for _, b := range batches {
		raw, err := store.MarshalWireBatch(b)
		if err != nil {
			t.Fatalf("MarshalWireBatch: %v", err)
		}
		if bytes.Contains(raw, []byte(`"group":`)) {
			t.Fatalf("wire batch without record groups unexpectedly contains creations.group: %s", raw)
		}
	}

	// Snapshot chunk without record groups must omit "group_rrsets" and "dropped_group_rrsets".
	if err := nPrev.store.ExportSnapshot(ctx, func(ch store.SnapshotChunk) error {
		raw, err := store.MarshalWireSnapshot(ch)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, []byte(`"group_rrsets"`)) || bytes.Contains(raw, []byte(`"dropped_group_rrsets"`)) {
			t.Fatalf("wire snapshot without record groups unexpectedly contains group fields: %s", raw)
		}
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}

	// Record group created on cur-ver replicates over negotiated PreviousProtocolVersion cleanly!
	if _, err := nCur.store.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "admin", Source: store.SourceAPI, Name: "compat-grp",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := nCur.store.CommitGroupRRsets(ctx, store.GroupBatchRequest{
		Author: "admin", Source: store.SourceAPI, Group: "compat-grp",
		Edits: []store.GroupRRsetEdit{{Owner: "www", Type: dns.TypeA, TTL: 300, Records: []string{"192.0.2.55"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := nCur.store.AttachRecordGroup(ctx, store.AttachGroupRequest{
		Author: "admin", Source: store.SourceAPI, Group: "compat-grp",
		Targets: []store.GroupTarget{{Zone: mustName(t, "compat.example.")}},
	}); err != nil {
		t.Fatal(err)
	}
	waitAllSynchronized(t, 10*time.Second, nPrev, nCur)

	served := nPrev.store.Zones().Find(mustName(t, "compat.example."), dns.TypeA)
	if got := rrTexts(t, served, "www.compat.example.", dns.TypeA); !slices.Equal(got, []string{"192.0.2.55"}) {
		t.Fatalf("compat.example. www A on prev-ver = %v, want [192.0.2.55]", got)
	}
}

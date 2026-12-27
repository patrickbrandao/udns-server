package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"math/big"
	"net/netip"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestAudit021SignedPrimaryZONEMDAXFRToSecondaryEnforce(t *testing.T) {
	ctx := t.Context()
	primaryNode := startF15Node(t, nil, nil)
	secondaryNode := startF15Node(t, nil, nil)

	// Attach a real Signer to primaryNode!
	signer := NewSigner(SignerOptions{Store: primaryNode.store, Logger: &logs{}})
	if err := signer.Start(ctx); err != nil {
		t.Fatalf("signer.Start: %v", err)
	}
	t.Cleanup(func() { _ = signer.Shutdown(ctx) })

	zname := mustNameF15(t, "signed-zmd.example.")
	wwwName := mustNameF15(t, "www.signed-zmd.example.")
	disName := mustNameF15(t, "disabled.signed-zmd.example.")
	www, _ := dns.ParseRRset(wwwName, dns.TypeA, 300, []string{"192.0.2.10"}, zname)
	disA, _ := dns.ParseRRset(disName, dns.TypeA, 300, []string{"192.0.2.99"}, zname)
	// Deliberately stale placeholder ZONEMD (serial 1, all-zero SHA-384 digest).
	zmd, err := dns.ParseRRset(zname, dns.TypeZONEMD, 3600, []string{"1 1 1 " + strings.Repeat("00", 48)}, zname)
	if err != nil {
		t.Fatal(err)
	}
	createPrimaryZoneF15(t, primaryNode.store, "signed-zmd.example.", []store.EditItem{
		{Key: store.RRsetKey(zname, zname, dns.TypeZONEMD), Value: store.Value{RRset: &zmd}},
		{Key: store.RRsetKey(zname, wwwName, dns.TypeA), Value: store.Value{RRset: &www}},
	}, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
	})
	// Add a disabled RRset to verify it is excluded from DNS, DNSSEC NSEC3, ZONEMD, and AXFR.
	if _, err := primaryNode.store.CommitRRsets(ctx, "admin", store.SourceAPI, false, []store.RRsetEdit{
		{
			EditItem: store.EditItem{Key: store.RRsetKey(zname, disName, dns.TypeA), Value: store.Value{RRset: &disA}},
			Meta:     &store.RRsetMetaPatch{SetDisabled: true, Disabled: true, SetComment: true, Comment: "off"},
		},
	}, nil, nil); err != nil {
		t.Fatalf("add disabled RRset: %v", err)
	}

	// Enable DNSSEC (NSEC3) on primaryNode.
	key, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dState, err := primaryNode.store.DNSSEC(store.ZoneKey(zname))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.Change(ctx, store.DNSSECChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(zname), Base: dState.Version,
		Action: store.EnableDNSSEC, Denial: store.DenialNSEC3,
		NewKey: store.NewDNSSECKey{Algorithm: 13, PublicKey: key.Public().AppendData(nil), Private: store.Private(key.Secret())},
	}); err != nil {
		t.Fatalf("enable DNSSEC: %v", err)
	}

	// Configure Secondary with zonemd_validation: enforce!
	secZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries:        []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primaryNode.addr.Port()), Transport: "tcp"}},
			ZoneMDValidation: "enforce",
		},
	}
	if _, err := secondaryNode.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(zname), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Initial AXFR from signed NSEC3+ZONEMD Primary -> Secondary with enforce MUST succeed!
	if err := secondaryNode.tm.ResyncNow(ctx, zname); err != nil {
		t.Fatalf("Secondary ZONEMD enforce resync failed: %v", err)
	}
	st, ok, err := secondaryNode.store.SecondaryState(ctx, zname)
	if err != nil || !ok || st.State != "active" || st.ZoneMDStatus != "valid" {
		t.Fatalf("secondary state = %+v (ok=%v err=%v), want active + zonemd valid", st, ok, err)
	}
	// Disabled record must NOT be present on Secondary (not in AXFR) nor on Primary DNS!
	if secZone := secondaryNode.store.Zones().Find(zname, dns.TypeA); secZone.Lookup(disName, dns.TypeA).Kind != dns.NoName {
		t.Fatal("disabled RRset leaked over AXFR to secondary")
	}
	if secZone := secondaryNode.store.Zones().Find(zname, dns.TypeA); secZone.Lookup(wwwName, dns.TypeA).Kind != dns.Found {
		t.Fatal("active www A missing on secondary")
	}

	// 2. Edit Primary (add api A -> advances SOA serial, re-signs NSEC3, recomputes ZONEMD, re-signs ZONEMD).
	apiName := mustNameF15(t, "api.signed-zmd.example.")
	apiRR, _ := dns.ParseRRset(apiName, dns.TypeA, 300, []string{"192.0.2.20"}, zname)
	if _, err := primaryNode.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(zname, apiName, dns.TypeA), Value: store.Value{RRset: &apiRR}}},
	}); err != nil {
		t.Fatalf("add api A on primary: %v", err)
	}
	if err := secondaryNode.tm.ResyncNow(ctx, zname); err != nil {
		t.Fatalf("Secondary ZONEMD enforce resync after edit failed: %v", err)
	}
	st2, _, _ := secondaryNode.store.SecondaryState(ctx, zname)
	if st2.State != "active" || st2.ZoneMDStatus != "valid" || st2.Serial <= st.Serial {
		t.Fatalf("secondary state after edit = %+v (prev serial=%d)", st2, st.Serial)
	}
	if secZone := secondaryNode.store.Zones().Find(zname, dns.TypeA); secZone.Lookup(apiName, dns.TypeA).Kind != dns.Found {
		t.Fatal("new api A missing on secondary after resync")
	}
}

func TestAudit021WeightedRoundRobinAndAutoPTRResponses(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	signer := NewSigner(SignerOptions{Store: st, Logger: &logs{}})
	if err := signer.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signer.Shutdown(ctx) })

	// 1. Weighted Round Robin zone (signed with DNSSEC!).
	zname := mustNameF15(t, "wrr.example.")
	soa, _ := dns.ParseRRset(zname, dns.TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, zname)
	ns, _ := dns.ParseRRset(zname, dns.TypeNS, 3600, []string{"ns1.wrr.example."}, zname)
	lbName := mustNameF15(t, "lb.wrr.example.")
	lbRR, _ := dns.ParseRRset(lbName, dns.TypeA, 60, []string{"192.0.2.1", "192.0.2.2"}, zname)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(zname), Value: store.Value{Data: []byte(`{}`)}},
			{Key: store.RRsetKey(zname, zname, dns.TypeSOA), Value: store.Value{RRset: &soa}},
			{Key: store.RRsetKey(zname, zname, dns.TypeNS), Value: store.Value{RRset: &ns}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CommitRRsets(ctx, "admin", store.SourceAPI, false, []store.RRsetEdit{
		{
			EditItem: store.EditItem{Key: store.RRsetKey(zname, lbName, dns.TypeA), Value: store.Value{RRset: &lbRR}},
			Meta:     &store.RRsetMetaPatch{SetWeights: true, Weights: []uint32{1, 999}},
		},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}

	// Enable DNSSEC on wrr.example. so weighted candidates are pre-signed!
	dState, _ := st.DNSSEC(store.ZoneKey(zname))
	if _, err := signer.Change(ctx, store.DNSSECChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(zname), Base: dState.Version,
		Action: store.EnableDNSSEC, Denial: store.DenialNSEC3,
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Unsigned reverse zones with Auto-PTR (IPv4 /16 + IPv6 /32).
	rev4 := mustNameF15(t, "0.192.in-addr.arpa.")
	soa4, _ := dns.ParseRRset(rev4, dns.TypeSOA, 3600, []string{"ns1.isp.example.net. hostmaster.isp.example.net. 1 3600 600 86400 300"}, rev4)
	ns4, _ := dns.ParseRRset(rev4, dns.TypeNS, 3600, []string{"ns1.isp.example.net."}, rev4)
	staticPTRName := mustNameF15(t, "10.2.0.192.in-addr.arpa.")
	staticPTR, _ := dns.ParseRRset(staticPTRName, dns.TypePTR, 300, []string{"static.isp.example.net."}, rev4)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(rev4), Value: store.Value{Data: []byte(`{}`)}},
			{Key: store.RRsetKey(rev4, rev4, dns.TypeSOA), Value: store.Value{RRset: &soa4}},
			{Key: store.RRsetKey(rev4, rev4, dns.TypeNS), Value: store.Value{RRset: &ns4}},
			{Key: store.RRsetKey(rev4, staticPTRName, dns.TypePTR), Value: store.Value{RRset: &staticPTR}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	zi4, _ := st.ZoneInfo(store.ZoneKey(rev4))
	if _, err := st.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(rev4), Base: zi4.Version,
		SetAutoPTR: true,
		AutoPTR:    &store.AutoPTRConfig{Enabled: true, Prefix: "dyn-", Suffix: "isp.example.net", Separator: "-", TTL: 300},
	}); err != nil {
		t.Fatal(err)
	}

	rev6 := mustNameF15(t, "8.b.d.0.1.0.0.2.ip6.arpa.")
	soa6, _ := dns.ParseRRset(rev6, dns.TypeSOA, 3600, []string{"ns1.isp.example.net. hostmaster.isp.example.net. 1 3600 600 86400 300"}, rev6)
	ns6, _ := dns.ParseRRset(rev6, dns.TypeNS, 3600, []string{"ns1.isp.example.net."}, rev6)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(rev6), Value: store.Value{Data: []byte(`{}`)}},
			{Key: store.RRsetKey(rev6, rev6, dns.TypeSOA), Value: store.Value{RRset: &soa6}},
			{Key: store.RRsetKey(rev6, rev6, dns.TypeNS), Value: store.Value{RRset: &ns6}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	zi6, _ := st.ZoneInfo(store.ZoneKey(rev6))
	if _, err := st.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(rev6), Base: zi6.Version,
		SetAutoPTR: true,
		AutoPTR:    &store.AutoPTRConfig{Enabled: true, Prefix: "v6-", Suffix: "isp.example.net", Separator: ".", TTL: 300},
	}); err != nil {
		t.Fatal(err)
	}

	resp := NewResponder(st, &logs{})
	src := netip.MustParseAddr("198.51.100.1")

	query := func(qname string, qtype dns.Type, do bool) dns.Message {
		var b dns.Builder
		var buf [512]byte
		b.Reset(buf[:], dns.Header{ID: 42, Opcode: dns.OpcodeQuery})
		if do {
			_ = b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true})
		}
		_ = b.AddQuestion(dns.Question{Name: mustNameF15(t, qname), Type: qtype, Class: dns.ClassIN})
		wire, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 4096)
		rep := resp.Respond(out, Query{Message: wire, Source: src, Transport: TCP})
		var m dns.Message
		if err := m.Unpack(rep.Message); err != nil {
			t.Fatalf("Unpack(%s %s): %v", qname, qtype, err)
		}
		return m
	}

	countSection := func(m *dns.Message, sec dns.Section) int {
		n := 0
		for range m.Records(sec) {
			n++
		}
		return n
	}

	// Verify signed Weighted Round Robin returns 1 A record + cryptographically valid RRSIG for that single record!
	mDNSKEY := query("wrr.example.", dns.TypeDNSKEY, true)
	var keyWire []byte
	for r := range mDNSKEY.Records(dns.SectionAnswer) {
		if r.Type == dns.TypeDNSKEY {
			keyWire = r.Data
			break
		}
	}
	if len(keyWire) != 4+64 {
		t.Fatalf("unexpected apex DNSKEY len %d", len(keyWire))
	}
	ecPub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{0x04}, keyWire[4:68]...))
	if err != nil {
		t.Fatalf("ParseUncompressedPublicKey: %v", err)
	}
	signerWire := zname.Lower().AppendWire(nil)
	hits := map[string]int{}
	for range 30 {
		m := query("lb.wrr.example.", dns.TypeA, true)
		if m.Header.RCode != dns.RCodeNoError || !m.Header.Authoritative {
			t.Fatalf("lb.wrr.example A: rcode=%v aa=%v", m.Header.RCode, m.Header.Authoritative)
		}
		var aRecs []dns.Record
		var rrsigRecs []dns.Record
		for r := range m.Records(dns.SectionAnswer) {
			switch r.Type {
			case dns.TypeA:
				aRecs = append(aRecs, r)
			case dns.TypeRRSIG:
				rrsigRecs = append(rrsigRecs, r)
			}
		}
		if len(aRecs) != 1 || len(rrsigRecs) != 1 {
			t.Fatalf("weighted signed answer: got %d A and %d RRSIG, want 1 and 1", len(aRecs), len(rrsigRecs))
		}
		ipStr := string(dns.AppendData(nil, dns.TypeA, aRecs[0].Data))
		hits[ipStr]++
		// Verify RRSIG covers this exact single-record A RRset!
		singleSet, err := dns.NewRRset(lbName, dns.TypeA, aRecs[0].TTL, [][]byte{aRecs[0].Data})
		if err != nil {
			t.Fatal(err)
		}
		sigOff := 18 + len(signerWire)
		payload := append(append([]byte(nil), rrsigRecs[0].Data[:sigOff]...), singleSet.AppendCanonical(nil)...)
		sum := sha256.Sum256(payload)
		rInt := new(big.Int).SetBytes(rrsigRecs[0].Data[sigOff : sigOff+32])
		sInt := new(big.Int).SetBytes(rrsigRecs[0].Data[sigOff+32 : sigOff+64])
		if !ecdsa.Verify(ecPub, sum[:], rInt, sInt) {
			t.Fatalf("pre-signed weighted RRSIG failed verification for candidate %s", ipStr)
		}
	}
	if hits["192.0.2.2"] < 20 {
		t.Fatalf("weighted distribution skewed unexpectedly: %v", hits)
	}

	// Verify Auto-PTR IPv4:
	// (a) Explicit static PTR wins over Auto-PTR.
	mStatic := query("10.2.0.192.in-addr.arpa.", dns.TypePTR, false)
	if mStatic.Header.RCode != dns.RCodeNoError {
		t.Fatalf("static PTR rcode=%v", mStatic.Header.RCode)
	}
	var gotStatic string
	for r := range mStatic.Records(dns.SectionAnswer) {
		gotStatic = string(dns.AppendData(nil, dns.TypePTR, r.Data))
	}
	if gotStatic != "static.isp.example.net." {
		t.Fatalf("static PTR = %q, want static.isp.example.net.", gotStatic)
	}

	// (b) Dynamic PTR synthesized on NoName.
	mDyn := query("42.2.0.192.in-addr.arpa.", dns.TypePTR, false)
	if mDyn.Header.RCode != dns.RCodeNoError || !mDyn.Header.Authoritative {
		t.Fatalf("dynamic PTR rcode=%v aa=%v", mDyn.Header.RCode, mDyn.Header.Authoritative)
	}
	var gotDyn string
	for r := range mDyn.Records(dns.SectionAnswer) {
		gotDyn = string(dns.AppendData(nil, dns.TypePTR, r.Data))
	}
	if gotDyn != "dyn-192-0-2-42.isp.example.net." {
		t.Fatalf("dynamic PTR = %q, want dyn-192-0-2-42.isp.example.net.", gotDyn)
	}

	// (c) Non-PTR query for valid reverse host -> authoritative NODATA (NOERROR + SOA).
	mNoData := query("42.2.0.192.in-addr.arpa.", dns.TypeTXT, false)
	if mNoData.Header.RCode != dns.RCodeNoError || countSection(&mNoData, dns.SectionAnswer) != 0 || countSection(&mNoData, dns.SectionAuthority) == 0 {
		t.Fatalf("AutoPTR non-PTR query: rcode=%v an=%d ns=%d", mNoData.Header.RCode, countSection(&mNoData, dns.SectionAnswer), countSection(&mNoData, dns.SectionAuthority))
	}

	// (d) RFC 8020 Empty Non-Terminal -> authoritative NODATA (NOT NXDOMAIN!).
	mENT := query("2.0.192.in-addr.arpa.", dns.TypePTR, false)
	if mENT.Header.RCode != dns.RCodeNoError || countSection(&mENT, dns.SectionAnswer) != 0 || countSection(&mENT, dns.SectionAuthority) == 0 {
		t.Fatalf("AutoPTR ENT query: rcode=%v an=%d ns=%d", mENT.Header.RCode, countSection(&mENT, dns.SectionAnswer), countSection(&mENT, dns.SectionAuthority))
	}

	// (e) Invalid reverse label -> NXDOMAIN.
	mNX := query("bad.2.0.192.in-addr.arpa.", dns.TypePTR, false)
	if mNX.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("AutoPTR invalid label: rcode=%v, want NXDOMAIN", mNX.Header.RCode)
	}

	// (f) IPv6 Auto-PTR with dot separator -> valid 8-group target (no "..").
	v6Q, _ := dns.ReversePTRName(netip.MustParseAddr("2001:db8::1"))
	mV6 := query(v6Q.String(), dns.TypePTR, false)
	if mV6.Header.RCode != dns.RCodeNoError {
		t.Fatalf("AutoPTR v6 rcode=%v", mV6.Header.RCode)
	}
	var gotV6 string
	for r := range mV6.Records(dns.SectionAnswer) {
		gotV6 = string(dns.AppendData(nil, dns.TypePTR, r.Data))
	}
	if gotV6 != "v6-2001.0db8.0000.0000.0000.0000.0000.0001.isp.example.net." {
		t.Fatalf("AutoPTR v6 = %q", gotV6)
	}
}

func TestAudit026DisabledAliasTargetExcludedFromAXFR(t *testing.T) {
	ctx := t.Context()
	primaryNode := startF15Node(t, nil, nil)
	secondaryNode := startF15Node(t, nil, nil)

	target := mustNameF15(t, "target-axfr.example.")
	alias := mustNameF15(t, "alias-axfr.example.")
	secretName := mustNameF15(t, "secret.target-axfr.example.")
	ownName := mustNameF15(t, "own.alias-axfr.example.")
	secretA, _ := dns.ParseRRset(secretName, dns.TypeA, 300, []string{"192.0.2.99"}, target)
	ownA, _ := dns.ParseRRset(ownName, dns.TypeA, 300, []string{"192.0.2.10"}, alias)

	createPrimaryZoneF15(t, primaryNode.store, "target-axfr.example.", []store.EditItem{
		{Key: store.RRsetKey(target, secretName, dns.TypeA), Value: store.Value{RRset: &secretA}},
	}, nil)
	createPrimaryZoneF15(t, primaryNode.store, "alias-axfr.example.", []store.EditItem{
		{Key: store.RRsetKey(alias, ownName, dns.TypeA), Value: store.Value{RRset: &ownA}},
	}, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
	})

	aliasZI, _ := primaryNode.store.ZoneInfo(store.ZoneKey(alias))
	targetStr := "target-axfr.example"
	if _, err := primaryNode.store.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(alias), Base: aliasZI.Version,
		SetAliasOf: true, AliasOf: &targetStr,
	}); err != nil {
		t.Fatal(err)
	}

	secZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primaryNode.addr.Port()), Transport: "tcp"}},
		},
	}
	if _, err := secondaryNode.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(alias), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
	}); err != nil {
		t.Fatal(err)
	}

	// While target is active, AXFR transfers mirrored secret record.
	if err := secondaryNode.tm.ResyncNow(ctx, alias); err != nil {
		t.Fatalf("initial alias AXFR: %v", err)
	}
	if r := secondaryNode.store.Zones().Find(alias, dns.TypeA).Lookup(mustNameF15(t, "secret.alias-axfr.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("initial alias AXFR missing mirrored secret: %v", r.Kind)
	}

	// Disable target zone -> alias re-materializes without target records -> next AXFR excludes secret!
	targetZI, _ := primaryNode.store.ZoneInfo(store.ZoneKey(target))
	if _, err := primaryNode.store.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(target), Base: targetZI.Version,
		SetDisabled: true, Disabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := secondaryNode.tm.ResyncNow(ctx, alias); err != nil {
		t.Fatalf("post-disable alias AXFR: %v", err)
	}
	secAlias := secondaryNode.store.Zones().Find(alias, dns.TypeA)
	if r := secAlias.Lookup(mustNameF15(t, "secret.alias-axfr.example."), dns.TypeA); r.Kind != dns.NoName {
		t.Fatalf("disabled target record leaked over AXFR: %v", r.Kind)
	}
	if r := secAlias.Lookup(ownName, dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("alias own record missing after target disabled: %v", r.Kind)
	}
}

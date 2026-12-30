package server

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func f21Query(t *testing.T, r *Responder, src string, qname string, qtype dns.Type, doFlag bool, tr Transport) (Reply, dns.Message) {
	t.Helper()
	var buf [4096]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: 0x4242, Opcode: dns.OpcodeQuery})
	if err := b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize, DO: doFlag}); err != nil {
		t.Fatal(err)
	}
	if err := b.AddQuestion(dns.Question{Name: mustNameF15(t, qname), Type: qtype, Class: dns.ClassIN}); err != nil {
		t.Fatal(err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	outBuf := make([]byte, dns.MaxMessageLen)
	if tr == UDP {
		outBuf = make([]byte, MaxUDPSize)
	}
	rep := r.Respond(outBuf, Query{
		Message:   wire,
		Source:    netip.MustParseAddr(src),
		Transport: tr,
	})
	var msg dns.Message
	if err := msg.Unpack(rep.Message); err != nil {
		t.Fatalf("Unpack reply for %s %s: %v", qname, qtype, err)
	}
	return rep, msg
}

func f21AnswerStrings(msg *dns.Message, typ dns.Type) []string {
	var out []string
	for rec := range msg.Records(dns.SectionAnswer) {
		if rec.Type != typ {
			continue
		}
		out = append(out, string(dns.AppendData(nil, rec.Type, rec.Data)))
	}
	return out
}

func f21ValidateMsg(t *testing.T, st *store.Store, zname dns.Name, now time.Time, msg *dns.Message) validate.Kind {
	t.Helper()
	z := st.Zones().Find(zname, dns.TypeDNSKEY)
	if z == nil {
		t.Fatalf("zone %s not found in store", zname)
	}
	dk := z.Lookup(zname, dns.TypeDNSKEY)
	if dk.Kind != dns.Found {
		t.Fatalf("DNSKEY missing on %s", zname)
	}
	var keys [][]byte
	for rec := range dk.Set.Records() {
		keys = append(keys, rec.Data)
	}
	v := &validate.Validator{Zone: zname, Keys: keys, Now: now}
	kind, err := v.Message(msg)
	if err != nil {
		t.Fatalf("DNSSEC validate(%s %s rcode=%s) failed: %v", msg.Question.Name, msg.Question.Type, msg.Header.RCode, err)
	}
	return kind
}

func f21HasEDE(msg *dns.Message, wantCode uint16) bool {
	if !msg.HasEDNS {
		return false
	}
	for code, data := range msg.EDNS.Options.All() {
		if code == 15 && len(data) >= 2 {
			got := uint16(data[0])<<8 | uint16(data[1])
			if got == wantCode {
				return true
			}
		}
	}
	return false
}

func TestF21GeneratePrecedenceAndSuppressPairedOverride(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	fwd := mustNameF15(t, "clients.example.com.")
	rev := mustNameF15(t, "2.0.192.in-addr.arpa.")
	createPrimaryZoneF15(t, st, fwd.String(), nil, nil)
	createPrimaryZoneF15(t, st, rev.String(), nil, nil)

	// Add explicit delegation NS, explicit DNAME, explicit CNAME target, explicit TXT, explicit overrides.
	delegNS, _ := dns.ParseRRset(mustNameF15(t, "host-5.clients.example.com."), dns.TypeNS, 300, []string{"ns1.deleg.example."}, fwd)
	dnameRR, _ := dns.ParseRRset(mustNameF15(t, "dsub.clients.example.com."), dns.TypeDNAME, 300, []string{"target.other.example."}, fwd)
	targetA, _ := dns.ParseRRset(mustNameF15(t, "target.clients.example.com."), dns.TypeA, 300, []string{"198.51.100.1"}, fwd)
	cname80, _ := dns.ParseRRset(mustNameF15(t, "host-80.clients.example.com."), dns.TypeCNAME, 300, []string{"target.clients.example.com."}, fwd)
	txt70, _ := dns.ParseRRset(mustNameF15(t, "host-70.clients.example.com."), dns.TypeTXT, 300, []string{`"annotated"`}, fwd)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.RRsetKey(fwd, delegNS.Name, dns.TypeNS), Value: store.Value{RRset: &delegNS}},
			{Key: store.RRsetKey(fwd, dnameRR.Name, dns.TypeDNAME), Value: store.Value{RRset: &dnameRR}},
			{Key: store.RRsetKey(fwd, targetA.Name, dns.TypeA), Value: store.Value{RRset: &targetA}},
			{Key: store.RRsetKey(fwd, cname80.Name, dns.TypeCNAME), Value: store.Value{RRset: &cname80}},
			{Key: store.RRsetKey(fwd, txt70.Name, dns.TypeTXT), Value: store.Value{RRset: &txt70}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Create 1 bidirectional $GENERATE rule on reverse zone (paired with forward zone).
	ruleView, _, err := st.CreateGenerateRule(ctx, rev, "", store.GenerateRule{
		ID:                     "r-v4",
		Priority:               10,
		Mode:                   dns.GenerateModeRange,
		Start:                  1,
		Stop:                   254,
		Step:                   1,
		LHS:                    "$",
		TTL:                    3600,
		Type:                   "PTR",
		RHS:                    "host-$.clients.example.com.",
		LinkedPair:             true,
		LinkedZone:             fwd.String(),
		SuppressPairedOverride: store.BoolPtr(true),
		OverrideMode:           dns.GenerateOverrideRRType,
	}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI})
	if err != nil {
		t.Fatalf("CreateGenerateRule: %v", err)
	}

	resp := NewResponder(st, &logs{})

	// 1. Bidirectional synthesis works in O(1) without populating DB.
	_, mPTR := f21Query(t, resp, "192.0.2.1", "42.2.0.192.in-addr.arpa.", dns.TypePTR, false, UDP)
	if mPTR.Header.RCode != dns.RCodeNoError || !slices.Equal(f21AnswerStrings(&mPTR, dns.TypePTR), []string{"host-42.clients.example.com."}) {
		t.Fatalf("synthesized PTR = rcode=%s ans=%v", mPTR.Header.RCode, f21AnswerStrings(&mPTR, dns.TypePTR))
	}
	_, mA := f21Query(t, resp, "192.0.2.1", "host-42.clients.example.com.", dns.TypeA, false, UDP)
	if mA.Header.RCode != dns.RCodeNoError || !slices.Equal(f21AnswerStrings(&mA, dns.TypeA), []string{"192.0.2.42"}) {
		t.Fatalf("paired A = rcode=%s ans=%v", mA.Header.RCode, f21AnswerStrings(&mA, dns.TypeA))
	}
	// Wrong QTYPE on matched name -> NOERROR/NODATA with SOA.
	_, mND := f21Query(t, resp, "192.0.2.1", "host-42.clients.example.com.", dns.TypeAAAA, false, UDP)
	if mND.Header.RCode != dns.RCodeNoError || mND.Len(dns.SectionAnswer) != 0 || mND.Len(dns.SectionAuthority) == 0 {
		t.Fatalf("NODATA wrong type = rcode=%s an=%d ns=%d", mND.Header.RCode, mND.Len(dns.SectionAnswer), mND.Len(dns.SectionAuthority))
	}
	// Out of range -> NXDOMAIN.
	_, mNX := f21Query(t, resp, "192.0.2.1", "host-255.clients.example.com.", dns.TypeA, false, UDP)
	if mNX.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("out-of-range rcode = %s, want NXDOMAIN", mNX.Header.RCode)
	}

	// 2. Explicit delegation NS and explicit DNAME win integrally over $GENERATE.
	_, mDeleg := f21Query(t, resp, "192.0.2.1", "host-5.clients.example.com.", dns.TypeA, false, UDP)
	if mDeleg.Header.Authoritative || mDeleg.Header.RCode != dns.RCodeNoError || mDeleg.Len(dns.SectionAnswer) != 0 {
		t.Fatalf("explicit delegation failed: AA=%v rcode=%s an=%d", mDeleg.Header.Authoritative, mDeleg.Header.RCode, mDeleg.Len(dns.SectionAnswer))
	}
	// Paired PTR for host-5 is also suppressed because host-5 is explicitly delegated!
	_, mDelegPTR := f21Query(t, resp, "192.0.2.1", "5.2.0.192.in-addr.arpa.", dns.TypePTR, false, UDP)
	if mDelegPTR.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("delegated paired PTR rcode = %s, want NXDOMAIN", mDelegPTR.Header.RCode)
	}
	_, mDN := f21Query(t, resp, "192.0.2.1", "x.dsub.clients.example.com.", dns.TypeA, false, UDP)
	if len(f21AnswerStrings(&mDN, dns.TypeDNAME)) != 1 || len(f21AnswerStrings(&mDN, dns.TypeCNAME)) != 1 {
		t.Fatalf("explicit DNAME failed: %v %v", f21AnswerStrings(&mDN, dns.TypeDNAME), f21AnswerStrings(&mDN, dns.TypeCNAME))
	}

	// 3. Explicit CNAME suppresses ALL synthetic types AND suppresses paired PTR.
	_, mCN := f21Query(t, resp, "192.0.2.1", "host-80.clients.example.com.", dns.TypeA, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mCN, dns.TypeCNAME), []string{"target.clients.example.com."}) ||
		!slices.Equal(f21AnswerStrings(&mCN, dns.TypeA), []string{"198.51.100.1"}) {
		t.Fatalf("explicit CNAME resolution failed: cname=%v a=%v", f21AnswerStrings(&mCN, dns.TypeCNAME), f21AnswerStrings(&mCN, dns.TypeA))
	}
	_, mCNPTR := f21Query(t, resp, "192.0.2.1", "80.2.0.192.in-addr.arpa.", dns.TypePTR, false, UDP)
	if mCNPTR.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("CNAME paired PTR rcode = %s, want NXDOMAIN", mCNPTR.Header.RCode)
	}

	// 4. Explicit PTR override -> zero duplication AND suppress_paired_override suppresses host-42 A (and AAAA -> NXDOMAIN).
	ovPTR, _ := dns.ParseRRset(mustNameF15(t, "42.2.0.192.in-addr.arpa."), dns.TypePTR, 300, []string{"srv-especial.example.com."}, rev)
	ovRes, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(rev, ovPTR.Name, dns.TypePTR), Value: store.Value{RRset: &ovPTR}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, mPTR2 := f21Query(t, resp, "192.0.2.1", "42.2.0.192.in-addr.arpa.", dns.TypePTR, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mPTR2, dns.TypePTR), []string{"srv-especial.example.com."}) {
		t.Fatalf("explicit PTR override = %v, want only srv-especial.example.com.", f21AnswerStrings(&mPTR2, dns.TypePTR))
	}
	_, mA42 := f21Query(t, resp, "192.0.2.1", "host-42.clients.example.com.", dns.TypeA, false, UDP)
	if mA42.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("suppressed host-42 A rcode = %s, want NXDOMAIN", mA42.Header.RCode)
	}
	_, mAAAA42 := f21Query(t, resp, "192.0.2.1", "host-42.clients.example.com.", dns.TypeAAAA, false, UDP)
	if mAAAA42.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("suppressed host-42 AAAA rcode = %s, want NXDOMAIN", mAAAA42.Header.RCode)
	}
	// Neighbor host-43 unaffected.
	_, mA43 := f21Query(t, resp, "192.0.2.1", "host-43.clients.example.com.", dns.TypeA, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mA43, dns.TypeA), []string{"192.0.2.43"}) {
		t.Fatalf("neighbor host-43 A = %v", f21AnswerStrings(&mA43, dns.TypeA))
	}

	// Delete explicit PTR override -> both PTR and paired A resume automatically!
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(rev, ovPTR.Name, dns.TypePTR), Base: ovRes.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	_, mPTR3 := f21Query(t, resp, "192.0.2.1", "42.2.0.192.in-addr.arpa.", dns.TypePTR, false, UDP)
	_, mA42Restored := f21Query(t, resp, "192.0.2.1", "host-42.clients.example.com.", dns.TypeA, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mPTR3, dns.TypePTR), []string{"host-42.clients.example.com."}) ||
		!slices.Equal(f21AnswerStrings(&mA42Restored, dns.TypeA), []string{"192.0.2.42"}) {
		t.Fatalf("restored pair failed: ptr=%v a=%v", f21AnswerStrings(&mPTR3, dns.TypePTR), f21AnswerStrings(&mA42Restored, dns.TypeA))
	}

	// 5. Divergent forward A override suppresses paired PTR; identical-target A keeps FCrDNS PTR alive.
	divA, _ := dns.ParseRRset(mustNameF15(t, "host-60.clients.example.com."), dns.TypeA, 120, []string{"203.0.113.60"}, fwd)
	sameA, _ := dns.ParseRRset(mustNameF15(t, "host-61.clients.example.com."), dns.TypeA, 60, []string{"192.0.2.61"}, fwd)
	samePTR, _ := dns.ParseRRset(mustNameF15(t, "62.2.0.192.in-addr.arpa."), dns.TypePTR, 60, []string{"host-62.clients.example.com."}, rev)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.RRsetKey(fwd, divA.Name, dns.TypeA), Value: store.Value{RRset: &divA}},
			{Key: store.RRsetKey(fwd, sameA.Name, dns.TypeA), Value: store.Value{RRset: &sameA}},
			{Key: store.RRsetKey(rev, samePTR.Name, dns.TypePTR), Value: store.Value{RRset: &samePTR}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	_, mDivA := f21Query(t, resp, "192.0.2.1", "host-60.clients.example.com.", dns.TypeA, false, UDP)
	_, mDivPTR := f21Query(t, resp, "192.0.2.1", "60.2.0.192.in-addr.arpa.", dns.TypePTR, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mDivA, dns.TypeA), []string{"203.0.113.60"}) || mDivPTR.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("divergent forward override failed: a=%v ptrRcode=%s", f21AnswerStrings(&mDivA, dns.TypeA), mDivPTR.Header.RCode)
	}
	_, mSamePTR := f21Query(t, resp, "192.0.2.1", "61.2.0.192.in-addr.arpa.", dns.TypePTR, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mSamePTR, dns.TypePTR), []string{"host-61.clients.example.com."}) {
		t.Fatalf("matching-IP explicit A should keep paired PTR: got %v", f21AnswerStrings(&mSamePTR, dns.TypePTR))
	}
	_, mSameA := f21Query(t, resp, "192.0.2.1", "host-62.clients.example.com.", dns.TypeA, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mSameA, dns.TypeA), []string{"192.0.2.62"}) {
		t.Fatalf("matching-target explicit PTR should keep paired A: got %v", f21AnswerStrings(&mSameA, dns.TypeA))
	}

	// 6. override_mode "rrtype" vs "owner" on host-70 (which has explicit TXT "annotated").
	_, mTXT70 := f21Query(t, resp, "192.0.2.1", "host-70.clients.example.com.", dns.TypeTXT, false, UDP)
	_, mA70 := f21Query(t, resp, "192.0.2.1", "host-70.clients.example.com.", dns.TypeA, false, UDP)
	_, mPTR70 := f21Query(t, resp, "192.0.2.1", "70.2.0.192.in-addr.arpa.", dns.TypePTR, false, UDP)
	if len(f21AnswerStrings(&mTXT70, dns.TypeTXT)) != 1 ||
		!slices.Equal(f21AnswerStrings(&mA70, dns.TypeA), []string{"192.0.2.70"}) ||
		!slices.Equal(f21AnswerStrings(&mPTR70, dns.TypePTR), []string{"host-70.clients.example.com."}) {
		t.Fatalf("rrtype coexistence failed: txt=%v a=%v ptr=%v",
			f21AnswerStrings(&mTXT70, dns.TypeTXT), f21AnswerStrings(&mA70, dns.TypeA), f21AnswerStrings(&mPTR70, dns.TypePTR))
	}

	// Switch to override_mode: "owner" -> explicit TXT suppresses host-70 A AND paired 70 PTR!
	updRule := ruleView.Rule
	updRule.OverrideMode = dns.GenerateOverrideOwner
	ruleView, _, err = st.UpdateGenerateRule(ctx, rev, "", updRule.ID, updRule, ruleView.Version, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI})
	if err != nil {
		t.Fatal(err)
	}
	_, mA70Owner := f21Query(t, resp, "192.0.2.1", "host-70.clients.example.com.", dns.TypeA, false, UDP)
	_, mPTR70Owner := f21Query(t, resp, "192.0.2.1", "70.2.0.192.in-addr.arpa.", dns.TypePTR, false, UDP)
	if mA70Owner.Header.RCode != dns.RCodeNoError || mA70Owner.Len(dns.SectionAnswer) != 0 {
		t.Fatalf("override_mode=owner host-70 A = rcode=%s an=%d, want NODATA", mA70Owner.Header.RCode, mA70Owner.Len(dns.SectionAnswer))
	}
	if mPTR70Owner.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("override_mode=owner paired 70 PTR = %s, want NXDOMAIN", mPTR70Owner.Header.RCode)
	}

	// 7. suppress_paired_override: false -> divergent override no longer suppresses paired side!
	updRule.OverrideMode = dns.GenerateOverrideRRType
	updRule.SuppressPairedOverride = store.BoolPtr(false)
	if _, _, err := st.UpdateGenerateRule(ctx, rev, "", updRule.ID, updRule, ruleView.Version, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
		t.Fatal(err)
	}
	_, mDivPTRNoSuppress := f21Query(t, resp, "192.0.2.1", "60.2.0.192.in-addr.arpa.", dns.TypePTR, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mDivPTRNoSuppress, dns.TypePTR), []string{"host-60.clients.example.com."}) {
		t.Fatalf("suppress_paired_override=false 60 PTR = %v, want host-60.clients.example.com.", f21AnswerStrings(&mDivPTRNoSuppress, dns.TypePTR))
	}
}

func TestF21GeneratePriorityWildcardENTIPv6AndViews(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	fwd := mustNameF15(t, "dyn.example.com.")
	rev6 := mustNameF15(t, "1.0.0.0.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa.")
	rev4 := mustNameF15(t, "2.0.192.in-addr.arpa.")
	createPrimaryZoneF15(t, st, fwd.String(), nil, nil)
	createPrimaryZoneF15(t, st, rev6.String(), nil, nil)
	createPrimaryZoneF15(t, st, rev4.String(), nil, nil)

	// Add explicit wildcard (*.dyn.example.com. A + TXT), explicit lb target, and named view "corp".
	wildA, _ := dns.ParseRRset(mustNameF15(t, "*.dyn.example.com."), dns.TypeA, 300, []string{"198.51.100.99"}, fwd)
	wildTXT, _ := dns.ParseRRset(mustNameF15(t, "*.dyn.example.com."), dns.TypeTXT, 300, []string{`"from-wildcard"`}, fwd)
	lbA, _ := dns.ParseRRset(mustNameF15(t, "lb.dyn.example.com."), dns.TypeA, 300, []string{"203.0.113.10"}, fwd)
	vd, _ := store.EncodeViewData(store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.RRsetKey(fwd, wildA.Name, dns.TypeA), Value: store.Value{RRset: &wildA}},
			{Key: store.RRsetKey(fwd, wildTXT.Name, dns.TypeTXT), Value: store.Value{RRset: &wildTXT}},
			{Key: store.RRsetKey(fwd, lbA.Name, dns.TypeA), Value: store.Value{RRset: &lbA}},
			{Key: store.ZoneViewKey(fwd, "corp"), Value: store.Value{Data: vd}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Enable legacy AutoPTR on rev4 AND a higher-precedence $GENERATE PTR rule covering 1..10 on rev4.
	ziRev4, _ := st.ZoneInfo(store.ZoneKey(rev4))
	if _, err := st.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(rev4), Base: ziRev4.Version,
		SetAutoPTR: true,
		AutoPTR:    &store.AutoPTRConfig{Enabled: true, Prefix: "auto-", Suffix: "legacy.example.", Separator: "-", TTL: 300},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateGenerateRule(ctx, rev4, "", store.GenerateRule{
		ID: "rev4-gen", Priority: 10, Mode: dns.GenerateModeRange,
		Start: 1, Stop: 10, Step: 1, LHS: "$", TTL: 300, Type: "PTR", RHS: "gen-$.example.",
	}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
		t.Fatal(err)
	}

	// Overlapping rules on fwd: priority 10 (1..5 -> 192.0.2.$) beats priority 20 (1..20 -> 198.51.100.$).
	// Dual-stack rule on fwd: AAAA for 1..5 -> 2001:db8:1::${0,1,x}.
	// Multi-label ENT rule: a.ent-$ -> A 192.0.2.$.
	// Synthesized CNAME rule: app-1..5 -> CNAME lb.dyn.example.com.
	// Synthesized DNAME rule: redir-1..3 -> DNAME target.other.example.
	// Synthesized NS rule: subdeleg-1..2 -> NS ns1.ext.example.
	for _, r := range []store.GenerateRule{
		{ID: "p10-a", Priority: 10, Mode: dns.GenerateModeRange, Start: 1, Stop: 5, Step: 1, LHS: "host-$", TTL: 300, Type: "A", RHS: "192.0.2.$"},
		{ID: "p20-a", Priority: 20, Mode: dns.GenerateModeRange, Start: 1, Stop: 20, Step: 1, LHS: "host-$", TTL: 300, Type: "A", RHS: "198.51.100.$"},
		{ID: "p15-aaaa", Priority: 15, Mode: dns.GenerateModeRange, Start: 1, Stop: 5, Step: 1, LHS: "host-$", TTL: 300, Type: "AAAA", RHS: "2001:db8:1::${0,1,x}"},
		{ID: "ent-rule", Priority: 30, Mode: dns.GenerateModeRange, Start: 1, Stop: 5, Step: 1, LHS: "a.ent-$", TTL: 300, Type: "A", RHS: "192.0.2.$"},
		{ID: "cname-rule", Priority: 40, Mode: dns.GenerateModeRange, Start: 1, Stop: 5, Step: 1, LHS: "app-$", TTL: 300, Type: "CNAME", RHS: "lb.dyn.example.com."},
		{ID: "dname-rule", Priority: 50, Mode: dns.GenerateModeRange, Start: 1, Stop: 3, Step: 1, LHS: "redir-$", TTL: 300, Type: "DNAME", RHS: "target.other.example."},
		{ID: "ns-rule", Priority: 60, Mode: dns.GenerateModeRange, Start: 1, Stop: 2, Step: 1, LHS: "subdeleg-$", TTL: 300, Type: "NS", RHS: "ns1.ext.example."},
	} {
		if _, _, err := st.CreateGenerateRule(ctx, fwd, "", r, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
			t.Fatalf("create rule %s: %v", r.ID, err)
		}
	}
	// View-specific $GENERATE rule in "corp" view.
	if _, _, err := st.CreateGenerateRule(ctx, fwd, "corp", store.GenerateRule{
		ID: "corp-a", Priority: 1, Mode: dns.GenerateModeRange, Start: 1, Stop: 10, Step: 1, LHS: "host-$", TTL: 60, Type: "A", RHS: "10.99.0.$",
	}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
		t.Fatal(err)
	}
	// Linked IPv6 /64 CIDR rule on rev6 paired to fwd!
	if _, _, err := st.CreateGenerateRule(ctx, rev6, "", store.GenerateRule{
		ID: "v6-64", Priority: 10, Mode: dns.GenerateModeCIDR,
		CIDR: "2001:db8:abcd:1::/64", TTL: 600, Type: "PTR",
		Template: "v6-{ip-hex}.dyn.example.com.", Separator: "-",
		LinkedPair: true, LinkedZone: fwd.String(), SuppressPairedOverride: store.BoolPtr(true),
	}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
		t.Fatalf("create IPv6 /64 rule: %v", err)
	}

	resp := NewResponder(st, &logs{})

	// Priority: host-3 A hits priority 10 only (no accumulation with priority 20).
	_, mH3 := f21Query(t, resp, "192.0.2.1", "host-3.dyn.example.com.", dns.TypeA, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mH3, dns.TypeA), []string{"192.0.2.3"}) {
		t.Fatalf("priority 10 host-3 A = %v, want [192.0.2.3]", f21AnswerStrings(&mH3, dns.TypeA))
	}
	// Dual-stack: host-3 AAAA resolves from p15-aaaa.
	_, mH3V6 := f21Query(t, resp, "192.0.2.1", "host-3.dyn.example.com.", dns.TypeAAAA, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mH3V6, dns.TypeAAAA), []string{"2001:db8:1::3"}) {
		t.Fatalf("dual-stack host-3 AAAA = %v, want [2001:db8:1::3]", f21AnswerStrings(&mH3V6, dns.TypeAAAA))
	}
	// host-12 hits priority 20.
	_, mH12 := f21Query(t, resp, "192.0.2.1", "host-12.dyn.example.com.", dns.TypeA, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mH12, dns.TypeA), []string{"198.51.100.12"}) {
		t.Fatalf("priority 20 host-12 A = %v", f21AnswerStrings(&mH12, dns.TypeA))
	}

	// Wildcard precedence (specs/023 §3.4):
	// host-3 TXT must be NODATA (concrete generated name blocks *.dyn.example.com. TXT!).
	_, mH3TXT := f21Query(t, resp, "192.0.2.1", "host-3.dyn.example.com.", dns.TypeTXT, false, UDP)
	if mH3TXT.Header.RCode != dns.RCodeNoError || mH3TXT.Len(dns.SectionAnswer) != 0 {
		t.Fatalf("concrete generated name must block wildcard TXT: rcode=%s an=%d", mH3TXT.Header.RCode, mH3TXT.Len(dns.SectionAnswer))
	}
	// sub.host-3.dyn.example.com. must be NXDOMAIN (host-3 is a closer encloser blocking *.dyn.example.com. per RFC 4592 §3.3.2!).
	_, mSubH3 := f21Query(t, resp, "192.0.2.1", "sub.host-3.dyn.example.com.", dns.TypeA, false, UDP)
	if mSubH3.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("child of generated name must block wildcard: rcode=%s, want NXDOMAIN", mSubH3.Header.RCode)
	}
	// Unmatched name falls through to explicit wildcard *.dyn.example.com.!
	_, mWild := f21Query(t, resp, "192.0.2.1", "unmatched.dyn.example.com.", dns.TypeA, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mWild, dns.TypeA), []string{"198.51.100.99"}) {
		t.Fatalf("unmatched wildcard fallback = %v, want [198.51.100.99]", f21AnswerStrings(&mWild, dns.TypeA))
	}

	// RFC 8020 ENT overrides wildcard and returns NOERROR/NODATA (never NXDOMAIN).
	_, mENT := f21Query(t, resp, "192.0.2.1", "ent-2.dyn.example.com.", dns.TypeA, false, UDP)
	if mENT.Header.RCode != dns.RCodeNoError || mENT.Len(dns.SectionAnswer) != 0 {
		t.Fatalf("RFC 8020 ENT = rcode=%s an=%d, want NODATA", mENT.Header.RCode, mENT.Len(dns.SectionAnswer))
	}
	// RFC 4592 §3.3.2: child of synthetic ENT (other.ent-2.dyn.example.com.) has closest encloser
	// ent-2.dyn.example.com., blocking *.dyn.example.com. wildcard -> NXDOMAIN!
	_, mENTChild := f21Query(t, resp, "192.0.2.1", "other.ent-2.dyn.example.com.", dns.TypeA, false, UDP)
	if mENTChild.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("RFC 4592 ENT child = rcode=%s an=%d, want NXDOMAIN", mENTChild.Header.RCode, mENTChild.Len(dns.SectionAnswer))
	}
	// QTYPE=ANY on unsigned synthesized leaf returns the synthesized RRset (RFC 8482).
	_, mANY := f21Query(t, resp, "192.0.2.1", "host-3.dyn.example.com.", dns.TypeANY, false, UDP)
	if mANY.Header.RCode != dns.RCodeNoError || !slices.Equal(f21AnswerStrings(&mANY, dns.TypeA), []string{"192.0.2.3"}) {
		t.Fatalf("unsigned QTYPE=ANY = rcode=%s a=%v", mANY.Header.RCode, f21AnswerStrings(&mANY, dns.TypeA))
	}

	// $GENERATE beats legacy AutoPTR on rev4 (1..10 -> gen-$, 11..254 -> auto-).
	_, mRevGen := f21Query(t, resp, "192.0.2.1", "5.2.0.192.in-addr.arpa.", dns.TypePTR, false, UDP)
	_, mRevAuto := f21Query(t, resp, "192.0.2.1", "55.2.0.192.in-addr.arpa.", dns.TypePTR, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mRevGen, dns.TypePTR), []string{"gen-5.example."}) ||
		!slices.Equal(f21AnswerStrings(&mRevAuto, dns.TypePTR), []string{"auto-192-0-2-55.legacy.example."}) {
		t.Fatalf("$GENERATE vs AutoPTR = %v / %v", f21AnswerStrings(&mRevGen, dns.TypePTR), f21AnswerStrings(&mRevAuto, dns.TypePTR))
	}

	// Synthesized CNAME chases to explicit lb.dyn.example.com. A!
	_, mApp := f21Query(t, resp, "192.0.2.1", "app-2.dyn.example.com.", dns.TypeA, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mApp, dns.TypeCNAME), []string{"lb.dyn.example.com."}) ||
		!slices.Equal(f21AnswerStrings(&mApp, dns.TypeA), []string{"203.0.113.10"}) {
		t.Fatalf("synthesized CNAME chase = cname=%v a=%v", f21AnswerStrings(&mApp, dns.TypeCNAME), f21AnswerStrings(&mApp, dns.TypeA))
	}
	// Synthesized DNAME redirects strict descendant!
	_, mRedir := f21Query(t, resp, "192.0.2.1", "foo.redir-1.dyn.example.com.", dns.TypeA, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mRedir, dns.TypeDNAME), []string{"target.other.example."}) ||
		!slices.Equal(f21AnswerStrings(&mRedir, dns.TypeCNAME), []string{"foo.target.other.example."}) {
		t.Fatalf("synthesized DNAME = dname=%v cname=%v", f21AnswerStrings(&mRedir, dns.TypeDNAME), f21AnswerStrings(&mRedir, dns.TypeCNAME))
	}
	// Synthesized NS returns unsigned referral (AA=0) for cut and below cut!
	_, mSubNS := f21Query(t, resp, "192.0.2.1", "www.subdeleg-1.dyn.example.com.", dns.TypeA, false, UDP)
	if mSubNS.Header.Authoritative || mSubNS.Header.RCode != dns.RCodeNoError || mSubNS.Len(dns.SectionAuthority) == 0 {
		t.Fatalf("synthesized NS referral = AA=%v rcode=%s ns=%d", mSubNS.Header.Authoritative, mSubNS.Header.RCode, mSubNS.Len(dns.SectionAuthority))
	}

	// Named view "corp" matches 10.0.0.0/8 client and serves corp-specific $GENERATE rule!
	repCorp, mCorp := f21Query(t, resp, "10.1.2.3", "host-3.dyn.example.com.", dns.TypeA, false, UDP)
	if repCorp.View != "corp" || !slices.Equal(f21AnswerStrings(&mCorp, dns.TypeA), []string{"10.99.0.3"}) {
		t.Fatalf("corp view = view=%q ans=%v", repCorp.View, f21AnswerStrings(&mCorp, dns.TypeA))
	}

	// IPv6 /64 linked CIDR synthesis in O(1) (both PTR and AAAA + IPv6 ENT + paired override suppression).
	ip6 := netip.MustParseAddr("2001:db8:abcd:1::cafe:1234")
	ptr6Name, err := dns.ReversePTRName(ip6)
	if err != nil {
		t.Fatal(err)
	}
	wantHost6 := "v6-20010db8abcd000100000000cafe1234.dyn.example.com."
	_, mPTR6 := f21Query(t, resp, "192.0.2.1", ptr6Name.String(), dns.TypePTR, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mPTR6, dns.TypePTR), []string{wantHost6}) {
		t.Fatalf("IPv6 /64 PTR = %v, want [%s]", f21AnswerStrings(&mPTR6, dns.TypePTR), wantHost6)
	}
	_, mAAAA6 := f21Query(t, resp, "192.0.2.1", wantHost6, dns.TypeAAAA, false, UDP)
	if !slices.Equal(f21AnswerStrings(&mAAAA6, dns.TypeAAAA), []string{"2001:db8:abcd:1::cafe:1234"}) {
		t.Fatalf("IPv6 /64 paired AAAA = %v", f21AnswerStrings(&mAAAA6, dns.TypeAAAA))
	}
	// IPv6 intermediate nibble ENT -> NOERROR/NODATA.
	_, mENT6 := f21Query(t, resp, "192.0.2.1", "0.0.1.0.0.0.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa.", dns.TypePTR, false, UDP)
	if mENT6.Header.RCode != dns.RCodeNoError || mENT6.Len(dns.SectionAnswer) != 0 {
		t.Fatalf("IPv6 ENT = rcode=%s an=%d, want NODATA", mENT6.Header.RCode, mENT6.Len(dns.SectionAnswer))
	}
	// Divergent explicit AAAA override suppresses paired IPv6 PTR!
	ovAAAA6, _ := dns.ParseRRset(mustNameF15(t, wantHost6), dns.TypeAAAA, 300, []string{"2001:db8:9999::1"}, fwd)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(fwd, ovAAAA6.Name, dns.TypeAAAA), Value: store.Value{RRset: &ovAAAA6}}},
	}); err != nil {
		t.Fatal(err)
	}
	_, mPTR6Supp := f21Query(t, resp, "192.0.2.1", ptr6Name.String(), dns.TypePTR, false, UDP)
	if mPTR6Supp.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("IPv6 suppressed PTR = %s, want NXDOMAIN", mPTR6Supp.Header.RCode)
	}
}

func TestF21DynamicDNSSECRFC4470ValidateAndLifecycle(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	fwd := mustNameF15(t, "clients.example.com.")
	rev := mustNameF15(t, "2.0.192.in-addr.arpa.")
	autoZone := mustNameF15(t, "100.51.198.in-addr.arpa.")
	createPrimaryZoneF15(t, st, fwd.String(), nil, nil)
	createPrimaryZoneF15(t, st, rev.String(), nil, nil)
	createPrimaryZoneF15(t, st, autoZone.String(), nil, nil)

	// Populate explicit records on fwd: static A, explicit TXT on host-7, wildcard *, signed & unsigned delegations, DNAME, CNAME -> $GENERATE.
	staticA, _ := dns.ParseRRset(mustNameF15(t, "static.clients.example.com."), dns.TypeA, 300, []string{"198.51.100.5"}, fwd)
	txt7, _ := dns.ParseRRset(mustNameF15(t, "host-7.clients.example.com."), dns.TypeTXT, 300, []string{`"hello"`}, fwd)
	wildA, _ := dns.ParseRRset(mustNameF15(t, "*.clients.example.com."), dns.TypeA, 300, []string{"198.51.100.99"}, fwd)
	unsigNS, _ := dns.ParseRRset(mustNameF15(t, "unsigned-sub.clients.example.com."), dns.TypeNS, 300, []string{"ns1.unsigned-sub.example."}, fwd)
	sigNS, _ := dns.ParseRRset(mustNameF15(t, "signed-sub.clients.example.com."), dns.TypeNS, 300, []string{"ns1.signed-sub.example."}, fwd)
	sigDS, _ := dns.ParseRRset(mustNameF15(t, "signed-sub.clients.example.com."), dns.TypeDS, 300, []string{"12345 13 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, fwd)
	aliasToGen, _ := dns.ParseRRset(mustNameF15(t, "alias.clients.example.com."), dns.TypeCNAME, 300, []string{"host-10.clients.example.com."}, fwd)
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.RRsetKey(fwd, staticA.Name, dns.TypeA), Value: store.Value{RRset: &staticA}},
			{Key: store.RRsetKey(fwd, txt7.Name, dns.TypeTXT), Value: store.Value{RRset: &txt7}},
			{Key: store.RRsetKey(fwd, wildA.Name, dns.TypeA), Value: store.Value{RRset: &wildA}},
			{Key: store.RRsetKey(fwd, unsigNS.Name, dns.TypeNS), Value: store.Value{RRset: &unsigNS}},
			{Key: store.RRsetKey(fwd, sigNS.Name, dns.TypeNS), Value: store.Value{RRset: &sigNS}},
			{Key: store.RRsetKey(fwd, sigDS.Name, dns.TypeDS), Value: store.Value{RRset: &sigDS}},
			{Key: store.RRsetKey(fwd, aliasToGen.Name, dns.TypeCNAME), Value: store.Value{RRset: &aliasToGen}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Add bidirectional $GENERATE rule on rev -> fwd, ENT rule on fwd, and AutoPTR on autoZone.
	genRuleView, _, err := st.CreateGenerateRule(ctx, rev, "", store.GenerateRule{
		ID: "pair-1", Priority: 10, Mode: dns.GenerateModeRange,
		Start: 1, Stop: 254, Step: 1, LHS: "$", TTL: 3600, Type: "PTR", RHS: "host-$.clients.example.com.",
		LinkedPair: true, LinkedZone: fwd.String(), SuppressPairedOverride: store.BoolPtr(true),
		OverrideMode: dns.GenerateOverrideRRType,
	}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI})
	if err != nil {
		t.Fatal(err)
	}
	entRuleView, _, err := st.CreateGenerateRule(ctx, fwd, "", store.GenerateRule{
		ID: "ent-1", Priority: 20, Mode: dns.GenerateModeRange,
		Start: 1, Stop: 5, Step: 1, LHS: "leaf.ent-$", TTL: 300, Type: "A", RHS: "203.0.113.$",
	}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI})
	if err != nil {
		t.Fatal(err)
	}
	ziAuto, _ := st.ZoneInfo(store.ZoneKey(autoZone))
	if _, err := st.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(autoZone), Base: ziAuto.Version,
		SetAutoPTR: true,
		AutoPTR:    &store.AutoPTRConfig{Enabled: true, Prefix: "dyn-", Suffix: "isp.example.", Separator: "-", TTL: 300},
	}); err != nil {
		t.Fatal(err)
	}

	// Start real Signer with deterministic clock and custom DynamicDNSSECConfig.
	tun := defaultSignerTuning()
	var ran time.Duration
	tun.now = func() time.Time { return now }
	tun.running = func() time.Duration { return ran }
	signer := newSigner(SignerOptions{
		Store:  st,
		Logger: &logs{},
		Dynamic: DynamicDNSSECConfig{
			CacheSize:      256,
			SigTTL:         4 * time.Hour,
			GlobalSignRate: 500,
			PerNetSignRate: 200,
		},
	}, tun)
	if err := signer.Start(ctx); err != nil {
		t.Fatalf("signer.Start: %v", err)
	}
	t.Cleanup(func() { _ = signer.Shutdown(ctx) })

	// Enable DNSSEC with NSEC3 configured on all 3 zones -> hybrid zones must auto-use RFC 4470 NSEC (no NSEC3PARAM)!
	for _, z := range []dns.Name{fwd, rev, autoZone} {
		d, err := st.DNSSEC(store.ZoneKey(z))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signer.Change(ctx, store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(z), Base: d.Version,
			Action: store.EnableDNSSEC, Denial: store.DenialNSEC3, Algorithm: dnssec.AlgECDSAP256SHA256,
		}); err != nil {
			t.Fatalf("EnableDNSSEC(%s): %v", z, err)
		}
		status, err := signer.Status(store.ZoneKey(z))
		if err != nil {
			t.Fatal(err)
		}
		if status.Answers != StateSigned || status.Denial != store.DenialNSEC || status.NextDenial != "" {
			t.Fatalf("hybrid status(%s) = answers=%s denial=%s next=%s, want signed/nsec/empty",
				z, status.Answers, status.Denial, status.NextDenial)
		}
		served := st.Zones().Find(z, dns.TypeSOA)
		if _, hasN3P := served.FindSet(z, dns.TypeNSEC3PARAM); hasN3P {
			t.Fatalf("hybrid zone %s unexpectedly published NSEC3PARAM", z)
		}
		if sz := signedZone(served); sz == nil || sz.DynamicSigner() == nil {
			t.Fatalf("hybrid zone %s missing DynamicSigner", z)
		}
	}

	resp := NewResponderWithOptions(ResponderOptions{Source: st, Logger: &logs{}, Now: func() time.Time { return now }})

	// 1. Pre-signed explicit record consumes 0 dynamic signatures!
	stBefore := signer.Stats()
	_, mStatic := f21Query(t, resp, "192.0.2.1", "static.clients.example.com.", dns.TypeA, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mStatic); kind != validate.Positive {
		t.Fatalf("static A validate = %s", kind)
	}
	if after := signer.Stats(); after.DynamicSignatures != stBefore.DynamicSignatures {
		t.Fatalf("pre-signed explicit record consumed dynamic sigs: %d -> %d", stBefore.DynamicSignatures, after.DynamicSignatures)
	}

	// 2. Synthesized positive answers (paired A with mixed-case QNAME, PTR, AutoPTR + DNSSEC) validate!
	fwdServed := st.Zones().Find(fwd, dns.TypeSOA)
	memBefore := dnssec.ZoneMemoryBytes(fwdServed)
	_, mGenA := f21Query(t, resp, "192.0.2.1", "HoSt-10.ClIeNtS.ExAmPlE.CoM.", dns.TypeA, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mGenA); kind != validate.Positive {
		t.Fatalf("synthesized A validate = %s", kind)
	}
	if !slices.Equal(f21AnswerStrings(&mGenA, dns.TypeA), []string{"192.0.2.10"}) {
		t.Fatalf("synthesized A data = %v", f21AnswerStrings(&mGenA, dns.TypeA))
	}
	if memAfter := dnssec.ZoneMemoryBytes(fwdServed); memAfter <= memBefore {
		t.Fatalf("ZoneMemoryBytes did not increase with dynamic cache: before=%d after=%d", memBefore, memAfter)
	}

	// Repeat identical query -> must hit LRU cache without generating new signatures!
	stAfter1 := signer.Stats()
	_, mGenACached := f21Query(t, resp, "192.0.2.1", "host-10.clients.example.com.", dns.TypeA, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mGenACached); kind != validate.Positive {
		t.Fatalf("cached A validate = %s", kind)
	}
	stAfter2 := signer.Stats()
	if stAfter2.DynamicCacheHits <= stAfter1.DynamicCacheHits || stAfter2.DynamicSignatures != stAfter1.DynamicSignatures {
		t.Fatalf("expected LRU cache hit: before=%+v after=%+v", stAfter1, stAfter2)
	}

	// Reverse PTR & AutoPTR+DNSSEC positive + ENT + NXDOMAIN validation!
	_, mRevPTR := f21Query(t, resp, "192.0.2.1", "10.2.0.192.in-addr.arpa.", dns.TypePTR, true, TCP)
	if kind := f21ValidateMsg(t, st, rev, now, &mRevPTR); kind != validate.Positive {
		t.Fatalf("rev PTR validate = %s", kind)
	}
	_, mAutoPTR := f21Query(t, resp, "192.0.2.1", "42.100.51.198.in-addr.arpa.", dns.TypePTR, true, TCP)
	if kind := f21ValidateMsg(t, st, autoZone, now, &mAutoPTR); kind != validate.Positive {
		t.Fatalf("AutoPTR+DNSSEC validate = %s", kind)
	}
	if !slices.Equal(f21AnswerStrings(&mAutoPTR, dns.TypePTR), []string{"dyn-198-51-100-42.isp.example."}) {
		t.Fatalf("AutoPTR+DNSSEC data = %v", f21AnswerStrings(&mAutoPTR, dns.TypePTR))
	}
	_, mAutoND := f21Query(t, resp, "192.0.2.1", "42.100.51.198.in-addr.arpa.", dns.TypeTXT, true, TCP)
	if kind := f21ValidateMsg(t, st, autoZone, now, &mAutoND); kind != validate.NoData {
		t.Fatalf("AutoPTR+DNSSEC NODATA validate = %s", kind)
	}
	_, mAutoNX := f21Query(t, resp, "192.0.2.1", "invalid.100.51.198.in-addr.arpa.", dns.TypePTR, true, TCP)
	if kind := f21ValidateMsg(t, st, autoZone, now, &mAutoNX); kind != validate.NoName {
		t.Fatalf("AutoPTR+DNSSEC NXDOMAIN validate = %s", kind)
	}

	// 3. Explicit CNAME -> $GENERATE target validates (pre-signed CNAME + on-the-fly A)!
	_, mAlias := f21Query(t, resp, "192.0.2.1", "alias.clients.example.com.", dns.TypeA, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mAlias); kind != validate.Positive {
		t.Fatalf("explicit CNAME -> $GENERATE validate = %s", kind)
	}

	// 4. Explicit TXT + synthesized A coexistence + NODATA bitmap validation on host-7!
	_, mH7A := f21Query(t, resp, "192.0.2.1", "host-7.clients.example.com.", dns.TypeA, true, TCP)
	_, mH7TXT := f21Query(t, resp, "192.0.2.1", "host-7.clients.example.com.", dns.TypeTXT, true, TCP)
	_, mH7MX := f21Query(t, resp, "192.0.2.1", "host-7.clients.example.com.", dns.TypeMX, true, TCP)
	if f21ValidateMsg(t, st, fwd, now, &mH7A) != validate.Positive ||
		f21ValidateMsg(t, st, fwd, now, &mH7TXT) != validate.Positive ||
		f21ValidateMsg(t, st, fwd, now, &mH7MX) != validate.NoData {
		t.Fatal("host-7 coexistence/NODATA validation failed")
	}

	// 5. Wildcard positive, wildcard NODATA, generated child NXDOMAIN, normal NXDOMAIN, ENT NODATA!
	_, mWildPos := f21Query(t, resp, "192.0.2.1", "other.clients.example.com.", dns.TypeA, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mWildPos); kind != validate.Positive {
		t.Fatalf("hybrid wildcard positive validate = %s", kind)
	}
	_, mWildND := f21Query(t, resp, "192.0.2.1", "other.clients.example.com.", dns.TypeMX, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mWildND); kind != validate.NoData {
		t.Fatalf("hybrid wildcard NODATA validate = %s", kind)
	}
	_, mChildNX := f21Query(t, resp, "192.0.2.1", "sub.host-10.clients.example.com.", dns.TypeA, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mChildNX); kind != validate.NoName {
		t.Fatalf("child of generated name NXDOMAIN validate = %s", kind)
	}
	_, mENTND := f21Query(t, resp, "192.0.2.1", "ent-2.clients.example.com.", dns.TypeA, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mENTND); kind != validate.NoData {
		t.Fatalf("hybrid ENT NODATA validate = %s", kind)
	}
	// RFC 4592 §3.3.2 under DNSSEC: child of synthetic ENT blocks *.clients.example.com. -> validated NXDOMAIN!
	_, mENTChildNX := f21Query(t, resp, "192.0.2.1", "other.ent-2.clients.example.com.", dns.TypeA, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mENTChildNX); kind != validate.NoName {
		t.Fatalf("hybrid RFC 4592 ENT child NXDOMAIN validate = %s", kind)
	}
	// QTYPE=ANY on signed synthesized leaf returns validated Positive answer!
	_, mANYDO := f21Query(t, resp, "192.0.2.1", "host-10.clients.example.com.", dns.TypeANY, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mANYDO); kind != validate.Positive {
		t.Fatalf("hybrid QTYPE=ANY DO=1 validate = %s", kind)
	}
	_, mApexND := f21Query(t, resp, "192.0.2.1", "clients.example.com.", dns.TypeMX, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mApexND); kind != validate.NoData {
		t.Fatalf("hybrid apex NODATA validate = %s", kind)
	}

	// 6. Signed and unsigned delegations!
	_, mSigDel := f21Query(t, resp, "192.0.2.1", "www.signed-sub.clients.example.com.", dns.TypeA, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mSigDel); kind != validate.SignedDelegation {
		t.Fatalf("signed delegation validate = %s", kind)
	}
	_, mUnsigDel := f21Query(t, resp, "192.0.2.1", "www.unsigned-sub.clients.example.com.", dns.TypeA, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mUnsigDel); kind != validate.UnsignedDelegation {
		t.Fatalf("unsigned delegation validate = %s", kind)
	}
	_, mUnsigDS := f21Query(t, resp, "192.0.2.1", "unsigned-sub.clients.example.com.", dns.TypeDS, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mUnsigDS); kind != validate.NoData {
		t.Fatalf("unsigned delegation DS query validate = %s", kind)
	}

	// 7. Direct QTYPE=NSEC and QTYPE=RRSIG in hybrid zone (DO=1 validates; DO=0 emits unsigned NSEC)!
	for _, qn := range []string{"clients.example.com.", "host-10.clients.example.com.", "ent-2.clients.example.com.", "other.clients.example.com."} {
		_, mNSEC := f21Query(t, resp, "192.0.2.1", qn, dns.TypeNSEC, true, TCP)
		if kind := f21ValidateMsg(t, st, fwd, now, &mNSEC); kind != validate.Positive {
			t.Fatalf("QTYPE=NSEC DO=1 (%s) validate = %s", qn, kind)
		}
		_, mNSEC0 := f21Query(t, resp, "192.0.2.1", qn, dns.TypeNSEC, false, TCP)
		if mNSEC0.Header.RCode != dns.RCodeNoError || len(f21AnswerStrings(&mNSEC0, dns.TypeNSEC)) != 1 {
			t.Fatalf("QTYPE=NSEC DO=0 (%s) rcode=%s nsec=%d", qn, mNSEC0.Header.RCode, len(f21AnswerStrings(&mNSEC0, dns.TypeNSEC)))
		}
		_, mRRSIG := f21Query(t, resp, "192.0.2.1", qn, dns.TypeRRSIG, true, TCP)
		if mRRSIG.Header.RCode != dns.RCodeNoError || len(f21AnswerStrings(&mRRSIG, dns.TypeRRSIG)) == 0 {
			t.Fatalf("QTYPE=RRSIG (%s) rcode=%s rrsig=%d", qn, mRRSIG.Header.RCode, len(f21AnswerStrings(&mRRSIG, dns.TypeRRSIG)))
		}
	}

	// 8. Mandatory cache invalidation on paired override (task 136 note B-3)!
	// host-10.clients.example.com. is warm in fwd's LRU cache. Now add divergent PTR on rev!
	ov10, _ := dns.ParseRRset(mustNameF15(t, "10.2.0.192.in-addr.arpa."), dns.TypePTR, 300, []string{"custom.other.example."}, rev)
	ov10Res, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(rev, ov10.Name, dns.TypePTR), Value: store.Value{RRset: &ov10}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// host-10 is now suppressed -> falls through to *.clients.example.com. (198.51.100.99), NOT stale cached 192.0.2.10!
	_, mHost10AfterOv := f21Query(t, resp, "192.0.2.1", "host-10.clients.example.com.", dns.TypeA, true, TCP)
	if kind := f21ValidateMsg(t, st, fwd, now, &mHost10AfterOv); kind != validate.Positive {
		t.Fatalf("host-10 after paired override validate = %s", kind)
	}
	if !slices.Equal(f21AnswerStrings(&mHost10AfterOv, dns.TypeA), []string{"198.51.100.99"}) {
		t.Fatalf("stale cache served after paired override: got %v, want [198.51.100.99]", f21AnswerStrings(&mHost10AfterOv, dns.TypeA))
	}
	// Delete paired override -> host-10 immediately returns 192.0.2.10 again!
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(rev, ov10.Name, dns.TypePTR), Base: ov10Res.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	_, mHost10Restored := f21Query(t, resp, "192.0.2.1", "host-10.clients.example.com.", dns.TypeA, true, TCP)
	if f21ValidateMsg(t, st, fwd, now, &mHost10Restored) != validate.Positive ||
		!slices.Equal(f21AnswerStrings(&mHost10Restored, dns.TypeA), []string{"192.0.2.10"}) {
		t.Fatalf("host-10 restored = %v", f21AnswerStrings(&mHost10Restored, dns.TypeA))
	}

	// 9. D-0064 Clear() hygiene when removing last dynamic rule -> static NSEC3 restored + counters stay monotonic!
	dynFwd := signedZone(st.Zones().Find(fwd, dns.TypeSOA)).DynamicSigner()
	statsBeforeClear := signer.Stats()
	if _, err := st.DeleteGenerateRule(ctx, rev, "", genRuleView.Rule.ID, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DeleteGenerateRule(ctx, fwd, "", entRuleView.Rule.ID, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
		t.Fatal(err)
	}
	// Trigger post-swap reconciliation (and also verify monotonic counters at the same time!).
	statsAfterClear := signer.Stats()
	if statsAfterClear.DynamicSignatures < statsBeforeClear.DynamicSignatures ||
		statsAfterClear.DynamicCacheHits < statsBeforeClear.DynamicCacheHits {
		t.Fatalf("dynamic counters regressed after Clear(): before=%+v after=%+v", statsBeforeClear, statsAfterClear)
	}
	// dynFwd MUST be cleared post-swap (returns ErrSignerCleared)!
	testRR, _ := dns.ParseRRset(mustNameF15(t, "x.clients.example.com."), dns.TypeA, 300, []string{"192.0.2.1"}, fwd)
	if _, _, err := dynFwd.SignRRset(testRR, netip.MustParseAddr("192.0.2.1")); !errors.Is(err, dnssec.ErrSignerCleared) {
		t.Fatalf("dynFwd after removing last dynamic rule: err = %v, want ErrSignerCleared", err)
	}
	// fwd MUST have automatically returned to static NSEC3 with NSEC3PARAM!
	fwdStatic := st.Zones().Find(fwd, dns.TypeSOA)
	if sz := signedZone(fwdStatic); sz == nil || sz.DynamicSigner() != nil || sz.Denial() != dnssec.NSEC3 {
		t.Fatalf("fwd after removing dynamic rules: sz=%v denial=%v", sz, sz.Denial())
	}
	if _, hasN3P := fwdStatic.FindSet(fwd, dns.TypeNSEC3PARAM); !hasN3P {
		t.Fatal("fwd missing NSEC3PARAM after returning to static NSEC3")
	}

	// 10. D-0064 Clear() hygiene when completing full DNSSEC disable on autoZone!
	dynAuto := signedZone(st.Zones().Find(autoZone, dns.TypeSOA)).DynamicSigner()
	dAuto, _ := st.DNSSEC(store.ZoneKey(autoZone))
	if _, err := signer.Change(ctx, store.DNSSECChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(autoZone), Base: dAuto.Version, Action: store.DisableDNSSEC,
	}); err != nil {
		t.Fatalf("DisableDNSSEC(autoZone): %v", err)
	}
	dAuto, _ = st.DNSSEC(store.ZoneKey(autoZone))
	if _, err := signer.Change(ctx, store.DNSSECChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(autoZone), Base: dAuto.Version, Action: store.ConfirmDSRemoved,
		DSTTL: 60,
	}); err != nil {
		t.Fatalf("ConfirmDSRemoved(autoZone): %v", err)
	}
	// Advance clock past wait_ds_ttl (DS TTL + DNSKEY/SOA TTL + D_prop) and run tend() to execute FinishDNSSEC.
	ran += 48 * time.Hour
	now = now.Add(48 * time.Hour)
	signer.tend(ctx)
	if stAuto, err := signer.Status(store.ZoneKey(autoZone)); err != nil || stAuto.DNSSEC.State != store.DNSSECUnsigned {
		t.Fatalf("autoZone after FinishDNSSEC: status=%+v err=%v, want unsigned", stAuto, err)
	}
	testPTR, _ := dns.ParseRRset(mustNameF15(t, "1.100.51.198.in-addr.arpa."), dns.TypePTR, 300, []string{"a.example."}, autoZone)
	if _, _, err := dynAuto.SignRRset(testPTR, netip.MustParseAddr("192.0.2.1")); !errors.Is(err, dnssec.ErrSignerCleared) {
		t.Fatalf("dynAuto after DisableDNSSEC+FinishDNSSEC: err = %v, want ErrSignerCleared", err)
	}

	// 11. D-0064 Clear() hygiene on Signer.Shutdown()!
	if _, _, err := st.CreateGenerateRule(ctx, fwd, "", store.GenerateRule{
		ID: "shutdown-rule", Priority: 1, Mode: dns.GenerateModeRange,
		Start: 1, Stop: 10, Step: 1, LHS: "s-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
	}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
		t.Fatal(err)
	}
	dynShutdown := signedZone(st.Zones().Find(fwd, dns.TypeSOA)).DynamicSigner()
	if dynShutdown == nil {
		t.Fatal("expected DynamicSigner before Shutdown")
	}
	if err := signer.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if _, _, err := dynShutdown.SignRRset(testRR, netip.MustParseAddr("192.0.2.1")); !errors.Is(err, dnssec.ErrSignerCleared) {
		t.Fatalf("dynShutdown after Shutdown: err = %v, want ErrSignerCleared", err)
	}
}

func TestF21DynamicDNSSECRolloverCSKAndAlgorithm(t *testing.T) {
	ctx := t.Context()
	const zoneTTL, soaTTLVal, dsTTL = 2 * time.Hour, time.Hour, 3 * time.Hour
	s := newSigning(t)
	s.zone("example", 4)
	items := s.items("example", map[string][]string{"static": {"192.0.2.99"}}, dns.TypeA)
	items[0].Value.RRset.TTL = uint32(zoneTTL / time.Second)
	soaItem := s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 60"}}, dns.TypeSOA)
	soaItem[0].Value.RRset.TTL = uint32(soaTTLVal / time.Second)
	s.commit(append(items, soaItem...)...)

	zname := name(t, "example")
	if _, _, err := s.CreateGenerateRule(ctx, zname, "", store.GenerateRule{
		ID: "roll-gen", Priority: 10, Mode: dns.GenerateModeRange,
		Start: 1, Stop: 50, Step: 1, LHS: "host-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
	}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
		t.Fatal(err)
	}

	tun := s.tuning()
	s.start(tun)
	resp := NewResponderWithOptions(ResponderOptions{Source: s.Store, Logger: &logs{}, Now: tun.now})

	validateDynamicQueries := func(label string, anchors ...[]byte) {
		t.Helper()
		for _, q := range []struct {
			qname string
			qtype dns.Type
			want  validate.Kind
		}{
			{"host-12.example.", dns.TypeA, validate.Positive},
			{"host-12.example.", dns.TypeAAAA, validate.NoData},
			{"missing-roll.example.", dns.TypeA, validate.NoName},
			{"static.example.", dns.TypeA, validate.Positive},
		} {
			_, msg := f21Query(t, resp, "192.0.2.1", q.qname, q.qtype, true, TCP)
			kind := f21ValidateMsg(t, s.Store, zname, tun.now(), &msg)
			if kind != q.want {
				t.Fatalf("[%s] %s %s validate = %s, want %s", label, q.qname, q.qtype, kind, q.want)
			}
			// Also validate via DS trust anchor when provided (verifies DNSKEY RRset matches DS!).
			if len(anchors) > 0 {
				_, dkMsg := f21Query(t, resp, "192.0.2.1", "example.", dns.TypeDNSKEY, true, TCP)
				v := &validate.Validator{Zone: zname, Now: tun.now()}
				var allKeys [][]byte
				for rec := range dkMsg.Records(dns.SectionAnswer) {
					if rec.Type != dns.TypeDNSKEY {
						continue
					}
					allKeys = append(allKeys, rec.Data)
					pub, err := dnssec.ParsePublicKey(rec.Data)
					if err != nil {
						t.Fatal(err)
					}
					if slices.ContainsFunc(anchors, func(d []byte) bool {
						return bytes.Equal(d, pub.DS(zname)) || bytes.Equal(d, pub.DS384(zname))
					}) {
						v.Keys = append(v.Keys, rec.Data)
					}
				}
				if len(v.Keys) == 0 {
					t.Fatalf("[%s] no DNSKEY matches DS anchor", label)
				}
				if _, err := v.Message(&dkMsg); err != nil {
					t.Fatalf("[%s] DNSKEY RRset failed DS anchor validation: %v", label, err)
				}
				v.Keys = allKeys
				if got, err := v.Message(&msg); err != nil || got != q.want {
					t.Fatalf("[%s] DS-anchored validate(%s %s) = (%s, %v), want %s", label, q.qname, q.qtype, got, err, q.want)
				}
			}
		}
	}

	// Enable DNSSEC with ECDSA P-256 (13).
	must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
		ch.Algorithm = dnssec.AlgECDSAP256SHA256
	}))
	c := newCaches(s, "example", dsTTL, "static.example", "missing.example")
	c.follow(StepWaitZone)
	c.registrar()
	must(t, s.take("example", store.ConfirmDS, nil))
	validateDynamicQueries("active-alg13", c.ds...)

	dynBeforeCSK := signedZone(s.Zones().Find(zname, dns.TypeSOA)).DynamicSigner()

	// 1. Same-algorithm CSK Rollover (13 -> 13).
	must(t, s.take("example", store.RollDNSSECKey, nil))
	validateDynamicQueries("csk-rolling-2keys", c.ds...)
	// Old 1-key DynamicSigner must already be cleared upon key set change!
	rrTest, _ := dns.ParseRRset(mustNameF15(t, "host-1.example."), dns.TypeA, 300, []string{"192.0.2.1"}, zname)
	if _, _, err := dynBeforeCSK.SignRRset(rrTest, netip.MustParseAddr("192.0.2.1")); !errors.Is(err, dnssec.ErrSignerCleared) {
		t.Fatalf("old DynamicSigner not cleared on CSK rollover start: err=%v", err)
	}
	c.follow(StepWaitZone)
	c.registrar()
	must(t, s.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) {
		ch.DSTTL = uint32(dsTTL / time.Second)
	}))
	validateDynamicQueries("csk-wait-ds", c.ds...)
	c.follow(StepWaitDS)
	validateDynamicQueries("csk-complete", c.ds...)

	// 2. Conservative 5-step Algorithm Rollover (13 -> 15 Ed25519).
	oldDS := slices.Clone(c.ds)
	must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
		ch.Algorithm = dnssec.AlgED25519
	}))
	validateDynamicQueries("alg-step1-presign", oldDS...)
	c.follow(StepWaitAlgSig)
	validateDynamicQueries("alg-step2-publish-both", oldDS...)
	c.follow(StepWaitZone)
	c.registrar()
	newDS := slices.Clone(c.ds)
	must(t, s.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) {
		ch.DSTTL = uint32(dsTTL / time.Second)
	}))
	validateDynamicQueries("alg-step3-wait-ds-old-anchor", oldDS...)
	validateDynamicQueries("alg-step3-wait-ds-new-anchor", newDS...)
	c.follow(StepWaitDS)
	validateDynamicQueries("alg-step4-retire-old-dnskey", newDS...)
	c.follow(StepWaitAlgRetire)
	validateDynamicQueries("alg-step5-complete-ed25519", newDS...)

	if st := s.status("example"); st.DNSSEC.State != store.DNSSECActive || len(st.Keys) != 1 || st.Keys[0].Algorithm != dnssec.AlgED25519 {
		t.Fatalf("final alg rollover state = %+v, want active Ed25519", st)
	}
}

func TestF21DynamicDNSSECWaterTortureRateLimit(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	zname := mustNameF15(t, "wt.example.com.")
	staticA, _ := dns.ParseRRset(mustNameF15(t, "static.wt.example.com."), dns.TypeA, 300, []string{"192.0.2.200"}, zname)
	createPrimaryZoneF15(t, st, zname.String(), []store.EditItem{
		{Key: store.RRsetKey(zname, staticA.Name, dns.TypeA), Value: store.Value{RRset: &staticA}},
	}, nil)
	if _, _, err := st.CreateGenerateRule(ctx, zname, "", store.GenerateRule{
		ID: "wt-gen", Priority: 1, Mode: dns.GenerateModeRange,
		Start: 1, Stop: 100, Step: 1, LHS: "host-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
	}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
		t.Fatal(err)
	}

	tun := defaultSignerTuning()
	tun.now = func() time.Time { return now }
	signer := newSigner(SignerOptions{
		Store:  st,
		Logger: &logs{},
		Dynamic: DynamicDNSSECConfig{
			CacheSize:      128,
			SigTTL:         2 * time.Hour,
			GlobalSignRate: 12,
			PerNetSignRate: 3,
		},
	}, tun)
	if err := signer.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signer.Shutdown(ctx) })

	d, _ := st.DNSSEC(store.ZoneKey(zname))
	if _, err := signer.Change(ctx, store.DNSSECChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(zname), Base: d.Version,
		Action: store.EnableDNSSEC, Denial: store.DenialNSEC3, Algorithm: dnssec.AlgECDSAP256SHA256,
	}); err != nil {
		t.Fatal(err)
	}

	resp := NewResponderWithOptions(ResponderOptions{Source: st, Logger: &logs{}, Now: func() time.Time { return now }})

	// Warm host-1 into LRU cache from legitimate caller.
	_, mWarm := f21Query(t, resp, "203.0.113.10", "host-1.wt.example.com.", dns.TypeA, true, TCP)
	if f21ValidateMsg(t, st, zname, now, &mWarm) != validate.Positive {
		t.Fatal("warm host-1 failed")
	}

	// Attacker floods random non-existent subdomains from 198.51.100.7 (PerNetSignRate = 3).
	limitedCount := 0
	for i := range 15 {
		_, m := f21Query(t, resp, "198.51.100.7", fmt.Sprintf("rand-%d.wt.example.com.", i), dns.TypeA, true, TCP)
		if m.Header.RCode == dns.RCodeServFail {
			if !f21HasEDE(&m, dns.EDEOther) {
				t.Fatalf("rate-limited SERVFAIL missing EDE Other on iteration %d", i)
			}
			limitedCount++
		} else if m.Header.RCode != dns.RCodeNXDomain {
			t.Fatalf("unexpected rcode %s on iteration %d", m.Header.RCode, i)
		}
	}
	if limitedCount == 0 {
		t.Fatal("expected water-torture attacker to hit per-net dynamic sign rate limit")
	}

	// Even while attacker is rate-limited:
	// 1. Pre-signed static record STILL responds validated NOERROR!
	_, mStatic := f21Query(t, resp, "198.51.100.7", "static.wt.example.com.", dns.TypeA, true, TCP)
	if f21ValidateMsg(t, st, zname, now, &mStatic) != validate.Positive {
		t.Fatal("pre-signed static record degraded under water torture")
	}
	// 2. Warm LRU-cached synthetic record STILL responds validated NOERROR!
	_, mCached := f21Query(t, resp, "198.51.100.7", "host-1.wt.example.com.", dns.TypeA, true, TCP)
	if f21ValidateMsg(t, st, zname, now, &mCached) != validate.Positive {
		t.Fatal("LRU-cached synthetic record degraded under water torture")
	}
	// 3. Different legitimate /24 still has quota and succeeds!
	_, mLegit := f21Query(t, resp, "192.0.2.55", "host-2.wt.example.com.", dns.TypeA, true, TCP)
	if f21ValidateMsg(t, st, zname, now, &mLegit) != validate.Positive {
		t.Fatal("legitimate /24 blocked by another /24 attacker")
	}

	// Verify Signer.Stats().DynamicLimited counted all rate-limit events!
	stats := signer.Stats()
	if stats.DynamicLimited < uint64(limitedCount) {
		t.Fatalf("DynamicLimited = %d, want >= %d", stats.DynamicLimited, limitedCount)
	}
}

func f21PullAXFR(t *testing.T, tm *TransferManager, qname dns.Name, qtype dns.Type, clientSerial uint32) []dns.Record {
	t.Helper()
	var reqBuf [1024]byte
	var b dns.Builder
	b.Reset(reqBuf[:], dns.Header{ID: 0x7777, Opcode: dns.OpcodeQuery})
	_ = b.AddQuestion(dns.Question{Name: qname, Type: qtype, Class: dns.ClassIN})
	if qtype == dns.TypeIXFR {
		soaData, _ := dns.ParseData(dns.TypeSOA, fmt.Sprintf("ns1.%s hostmaster.%s %d 3600 600 86400 300", qname, qname, clientSerial), qname)
		_ = b.AddRecord(dns.SectionAuthority, dns.Record{Name: qname, Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 300, Data: soaData})
	}
	rawReq, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	tm.HandleStreamTransfer(t.Context(), &out, rawReq, netip.MustParseAddr("127.0.0.1"), TCP)

	var recs []dns.Record
	r := bytes.NewReader(out.Bytes())
	for r.Len() > 0 {
		frame, err := readFramedDNS(r)
		if err != nil {
			t.Fatalf("readFramedDNS: %v", err)
		}
		var msg dns.Message
		if err := msg.Unpack(frame); err != nil {
			t.Fatalf("Unpack XFR frame: %v", err)
		}
		if msg.Header.RCode != dns.RCodeNoError {
			t.Fatalf("XFR rcode = %s, want NOERROR", msg.Header.RCode)
		}
		for rec := range msg.Records(dns.SectionAnswer) {
			recs = append(recs, rec)
		}
	}
	return recs
}

func TestF21ExpandInXFRUnsignedAndDNSSEC(t *testing.T) {
	t.Run("unsigned_overrides_limits_and_ixfr_fallback", func(t *testing.T) {
		ctx := t.Context()
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		fwd := mustNameF15(t, "xfr.example.")
		rev := mustNameF15(t, "2.0.192.in-addr.arpa.")
		acl := &store.ZoneTransferConfig{AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}}}
		createPrimaryZoneF15(t, st, fwd.String(), nil, acl)
		createPrimaryZoneF15(t, st, rev.String(), nil, acl)

		// Overrides on fwd: host-3 A override, host-4 CNAME, host-5 TXT (coexists under rrtype).
		// Paired override on rev: 6.2.0.192.in-addr.arpa. PTR custom.other. (suppresses host-6 A!).
		ov3, _ := dns.ParseRRset(mustNameF15(t, "host-3.xfr.example."), dns.TypeA, 300, []string{"203.0.113.3"}, fwd)
		ov4, _ := dns.ParseRRset(mustNameF15(t, "host-4.xfr.example."), dns.TypeCNAME, 300, []string{"target.other."}, fwd)
		ov5, _ := dns.ParseRRset(mustNameF15(t, "host-5.xfr.example."), dns.TypeTXT, 300, []string{`"keep"`}, fwd)
		ov6PTR, _ := dns.ParseRRset(mustNameF15(t, "6.2.0.192.in-addr.arpa."), dns.TypePTR, 300, []string{"custom.other."}, rev)
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{
				{Key: store.RRsetKey(fwd, ov3.Name, dns.TypeA), Value: store.Value{RRset: &ov3}},
				{Key: store.RRsetKey(fwd, ov4.Name, dns.TypeCNAME), Value: store.Value{RRset: &ov4}},
				{Key: store.RRsetKey(fwd, ov5.Name, dns.TypeTXT), Value: store.Value{RRset: &ov5}},
				{Key: store.RRsetKey(rev, ov6PTR.Name, dns.TypePTR), Value: store.Value{RRset: &ov6PTR}},
			},
		}); err != nil {
			t.Fatal(err)
		}

		// Rule 1: linked PTR on rev -> paired A on fwd with expand_in_xfr: true (1..8).
		if _, _, err := st.CreateGenerateRule(ctx, rev, "", store.GenerateRule{
			ID: "exp-pair", Priority: 10, Mode: dns.GenerateModeRange,
			Start: 1, Stop: 8, Step: 1, LHS: "$", TTL: 300, Type: "PTR", RHS: "host-$.xfr.example.",
			LinkedPair: true, LinkedZone: fwd.String(), SuppressPairedOverride: store.BoolPtr(true),
			OverrideMode: dns.GenerateOverrideRRType, ExpandInXFR: true,
		}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
			t.Fatal(err)
		}
		// Rule 2: expand_in_xfr: false -> MUST NOT be expanded.
		if _, _, err := st.CreateGenerateRule(ctx, fwd, "", store.GenerateRule{
			ID: "no-exp", Priority: 20, Mode: dns.GenerateModeRange,
			Start: 1, Stop: 5, Step: 1, LHS: "noexp-$", TTL: 300, Type: "A", RHS: "198.51.100.$",
			ExpandInXFR: false,
		}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
			t.Fatal(err)
		}
		// Rule 3: expand_in_xfr: true, range 1..100 > MaxXFRExpand (20) -> MUST NOT be expanded.
		if _, _, err := st.CreateGenerateRule(ctx, fwd, "", store.GenerateRule{
			ID: "too-big", Priority: 30, Mode: dns.GenerateModeRange,
			Start: 1, Stop: 100, Step: 1, LHS: "huge-$", TTL: 300, Type: "A", RHS: "198.51.100.$",
			ExpandInXFR: true,
		}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
			t.Fatal(err)
		}

		tm := NewTransferManager(TransferOptions{Store: st, MaxXFRExpand: 20})
		for _, qtype := range []dns.Type{dns.TypeAXFR, dns.TypeIXFR} {
			recs := f21PullAXFR(t, tm, fwd, qtype, 1)
			byNameA := map[string][]string{}
			var hasHost5TXT bool
			for _, rec := range recs {
				low := rec.Name.Lower().String()
				if strings.HasPrefix(low, "noexp-") || strings.HasPrefix(low, "huge-") {
					t.Fatalf("[%s] unexpected non-expanded rule record in XFR: %s %s", qtype, low, rec.Type)
				}
				if rec.Type == dns.TypeA {
					byNameA[low] = append(byNameA[low], string(dns.AppendData(nil, rec.Type, rec.Data)))
				}
				if low == "host-5.xfr.example." && rec.Type == dns.TypeTXT {
					hasHost5TXT = true
				}
			}
			// host-1, 2, 5, 7, 8 expanded; host-3 has ONLY explicit 203.0.113.3; host-4 (CNAME) and host-6 (paired override) omitted!
			if !slices.Equal(byNameA["host-1.xfr.example."], []string{"192.0.2.1"}) ||
				!slices.Equal(byNameA["host-3.xfr.example."], []string{"203.0.113.3"}) ||
				len(byNameA["host-4.xfr.example."]) != 0 ||
				!slices.Equal(byNameA["host-5.xfr.example."], []string{"192.0.2.5"}) || !hasHost5TXT ||
				len(byNameA["host-6.xfr.example."]) != 0 ||
				!slices.Equal(byNameA["host-8.xfr.example."], []string{"192.0.2.8"}) {
				t.Fatalf("[%s] expanded AXFR mismatch: A=%v host5TXT=%v", qtype, byNameA, hasHost5TXT)
			}
		}

		// Explicit MaxXFRExpand=0 with MaxXFRExpandSet=true (matching config.yaml transfer.max_xfr_expand: 0)
		// AND negative MaxXFRExpand both disable AXFR expansion completely.
		for _, tmDisabled := range []*TransferManager{
			NewTransferManager(TransferOptions{Store: st, MaxXFRExpand: 0, MaxXFRExpandSet: true}),
			NewTransferManager(TransferOptions{Store: st, MaxXFRExpand: -1}),
		} {
			recsDisabled := f21PullAXFR(t, tmDisabled, fwd, dns.TypeAXFR, 0)
			for _, rec := range recsDisabled {
				if rec.Name.Lower().String() == "host-1.xfr.example." {
					t.Fatal("disabled MaxXFRExpand still expanded host-1")
				}
			}
		}
	})

	t.Run("dnssec_signed_expand_in_xfr_to_secondary", func(t *testing.T) {
		ctx := t.Context()
		now := time.Now().UTC()
		primaryNode := startF15Node(t, nil, nil)
		secondaryNode := startF15Node(t, nil, nil)

		tun := defaultSignerTuning()
		tun.now = func() time.Time { return now }
		signer := newSigner(SignerOptions{Store: primaryNode.store, Logger: &logs{}}, tun)
		if err := signer.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = signer.Shutdown(ctx) })

		zname := mustNameF15(t, "signed-xfr.example.")
		ov3, _ := dns.ParseRRset(mustNameF15(t, "host-3.signed-xfr.example."), dns.TypeA, 300, []string{"203.0.113.3"}, zname)
		createPrimaryZoneF15(t, primaryNode.store, zname.String(), []store.EditItem{
			{Key: store.RRsetKey(zname, ov3.Name, dns.TypeA), Value: store.Value{RRset: &ov3}},
		}, &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}},
		})
		if _, _, err := primaryNode.store.CreateGenerateRule(ctx, zname, "", store.GenerateRule{
			ID: "xfr-gen", Priority: 10, Mode: dns.GenerateModeRange,
			Start: 1, Stop: 10, Step: 1, LHS: "host-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
			ExpandInXFR: true,
		}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
			t.Fatal(err)
		}

		// Enable DNSSEC on primaryNode.
		d, _ := primaryNode.store.DNSSEC(store.ZoneKey(zname))
		if _, err := signer.Change(ctx, store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(zname), Base: d.Version,
			Action: store.EnableDNSSEC, Denial: store.DenialNSEC3, Algorithm: dnssec.AlgECDSAP256SHA256,
		}); err != nil {
			t.Fatal(err)
		}

		// Validate the raw AXFR stream directly with validate.Zone (verifies EVERY RRSIG + closed NSEC chain)!
		axfrRecs := f21PullAXFR(t, primaryNode.tm, zname, dns.TypeAXFR, 0)
		if len(axfrRecs) < 4 {
			t.Fatalf("AXFR returned too few records: %d", len(axfrRecs))
		}
		// Strip closing duplicate SOA for validate.Zone.
		zoneRecs := axfrRecs[:len(axfrRecs)-1]
		priServed := primaryNode.store.Zones().Find(zname, dns.TypeDNSKEY)
		dkRes := priServed.Lookup(zname, dns.TypeDNSKEY)
		var keys [][]byte
		for rec := range dkRes.Set.Records() {
			keys = append(keys, rec.Data)
		}
		v := &validate.Validator{Zone: zname, Keys: keys, Now: now}
		if err := v.Records(zoneRecs); err != nil {
			t.Fatalf("DNSSEC validate.Records on expanded AXFR failed: %v", err)
		}

		// Configure Secondary to pull AXFR from primaryNode and verify real DNSSEC queries on Secondary!
		secZD := store.ZoneData{
			Kind: store.ZoneKindSecondary,
			Transfer: &store.ZoneTransferConfig{
				Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primaryNode.addr.Port()), Transport: "tcp"}},
			},
		}
		if _, err := secondaryNode.store.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.ZoneKey(zname), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := secondaryNode.tm.ResyncNow(ctx, zname); err != nil {
			t.Fatalf("Secondary ResyncNow failed: %v", err)
		}

		secResp := NewResponderWithOptions(ResponderOptions{Source: secondaryNode.store, Logger: &logs{}, Now: func() time.Time { return now }})
		_, mSec1 := f21Query(t, secResp, "127.0.0.1", "host-1.signed-xfr.example.", dns.TypeA, true, TCP)
		if kind, err := v.Message(&mSec1); err != nil || kind != validate.Positive || !slices.Equal(f21AnswerStrings(&mSec1, dns.TypeA), []string{"192.0.2.1"}) {
			t.Fatalf("Secondary expanded host-1 = kind=%s err=%v ans=%v", kind, err, f21AnswerStrings(&mSec1, dns.TypeA))
		}
		_, mSec3 := f21Query(t, secResp, "127.0.0.1", "host-3.signed-xfr.example.", dns.TypeA, true, TCP)
		if kind, err := v.Message(&mSec3); err != nil || kind != validate.Positive || !slices.Equal(f21AnswerStrings(&mSec3, dns.TypeA), []string{"203.0.113.3"}) {
			t.Fatalf("Secondary override host-3 = kind=%s err=%v ans=%v", kind, err, f21AnswerStrings(&mSec3, dns.TypeA))
		}
		_, mSecND := f21Query(t, secResp, "127.0.0.1", "host-5.signed-xfr.example.", dns.TypeAAAA, true, TCP)
		if kind, err := v.Message(&mSecND); err != nil || kind != validate.NoData {
			t.Fatalf("Secondary expanded NODATA = kind=%s err=%v", kind, err)
		}
		_, mSecNX := f21Query(t, secResp, "127.0.0.1", "host-99.signed-xfr.example.", dns.TypeA, true, TCP)
		if kind, err := v.Message(&mSecNX); err != nil || kind != validate.NoName {
			t.Fatalf("Secondary expanded NXDOMAIN = kind=%s err=%v", kind, err)
		}
	})

	t.Run("xfr_max_zone_size_and_overlapping_rules", func(t *testing.T) {
		ctx := t.Context()
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		zname := mustNameF15(t, "cap.example.")
		acl := &store.ZoneTransferConfig{AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}}}
		txt1, _ := dns.ParseRRset(mustNameF15(t, "h-1.cap.example."), dns.TypeTXT, 300, []string{`"owner-block"`}, zname)
		createPrimaryZoneF15(t, st, zname.String(), []store.EditItem{
			{Key: store.RRsetKey(zname, txt1.Name, dns.TypeTXT), Value: store.Value{RRset: &txt1}},
		}, acl)

		// Overlapping rules: p10 (override_mode=owner) h-1..5 A, p20 h-1..5 A (must not duplicate h-2..5), p30 h-2..5 CNAME (must not collide with A).
		for _, r := range []store.GenerateRule{
			{ID: "p10", Priority: 10, Mode: dns.GenerateModeRange, Start: 1, Stop: 5, Step: 1, LHS: "h-$", TTL: 604800, Type: "A", RHS: "192.0.2.$", OverrideMode: dns.GenerateOverrideOwner, ExpandInXFR: true},
			{ID: "p20", Priority: 20, Mode: dns.GenerateModeRange, Start: 1, Stop: 5, Step: 1, LHS: "h-$", TTL: 300, Type: "A", RHS: "198.51.100.$", OverrideMode: dns.GenerateOverrideOwner, ExpandInXFR: true},
			{ID: "p30", Priority: 30, Mode: dns.GenerateModeRange, Start: 2, Stop: 5, Step: 1, LHS: "h-$", TTL: 300, Type: "CNAME", RHS: "other.example.", ExpandInXFR: true},
			{ID: "p40", Priority: 40, Mode: dns.GenerateModeRange, Start: 1, Stop: 2, Step: 1, LHS: "cn-$", TTL: 300, Type: "CNAME", RHS: "other.example.", ExpandInXFR: true},
			{ID: "p50", Priority: 50, Mode: dns.GenerateModeRange, Start: 1, Stop: 2, Step: 1, LHS: "cn-$", TTL: 300, Type: "A", RHS: "203.0.113.$", ExpandInXFR: true},
		} {
			if _, _, err := st.CreateGenerateRule(ctx, zname, "", r, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
				t.Fatalf("create %s: %v", r.ID, err)
			}
		}

		tm := NewTransferManager(TransferOptions{Store: st, MaxXFRExpand: 50})
		recs := f21PullAXFR(t, tm, zname, dns.TypeAXFR, 0)
		byOwner := map[string][]dns.Type{}
		for _, rec := range recs {
			low := rec.Name.Lower().String()
			byOwner[low] = append(byOwner[low], rec.Type)
		}
		// h-1 has explicit TXT + override_mode=owner -> NO A expanded!
		if slices.Contains(byOwner["h-1.cap.example."], dns.TypeA) {
			t.Fatalf("override_mode=owner expanded h-1 A unexpectedly: %v", byOwner["h-1.cap.example."])
		}
		// h-2 has ONLY 1 A (no duplicate from p20, no CNAME from p30).
		if !slices.Equal(byOwner["h-2.cap.example."], []dns.Type{dns.TypeA}) {
			t.Fatalf("h-2 types = %v, want [A]", byOwner["h-2.cap.example."])
		}
		// cn-1 has ONLY CNAME (p40 blocks p50 A).
		if !slices.Equal(byOwner["cn-1.cap.example."], []dns.Type{dns.TypeCNAME}) {
			t.Fatalf("cn-1 types = %v, want [CNAME]", byOwner["cn-1.cap.example."])
		}

		// Tiny MaxZoneSize refuses expanded AXFR with SERVFAIL!
		tmSmall := NewTransferManager(TransferOptions{Store: st, MaxXFRExpand: 50, MaxZoneSize: 64})
		var reqBuf [512]byte
		var b dns.Builder
		b.Reset(reqBuf[:], dns.Header{ID: 0x8888, Opcode: dns.OpcodeQuery})
		_ = b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize})
		_ = b.AddQuestion(dns.Question{Name: zname, Type: dns.TypeAXFR, Class: dns.ClassIN})
		rawReq, _ := b.Finish()
		var out bytes.Buffer
		tmSmall.HandleStreamTransfer(ctx, &out, rawReq, netip.MustParseAddr("127.0.0.1"), TCP)
		frame, err := readFramedDNS(bytes.NewReader(out.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		var reply dns.Message
		if err := reply.Unpack(frame); err != nil {
			t.Fatal(err)
		}
		if reply.Header.RCode != dns.RCodeServFail {
			t.Fatalf("MaxZoneSize refusal = rcode=%s, want SERVFAIL", reply.Header.RCode)
		}
	})
}

func TestF21EdgeCasesDynamicDNSSECAndHelpers(t *testing.T) {
	ctx := t.Context()

	// 1. parseReverseHostIP unit edge cases (malformed IPv4/IPv6 reverse names).
	for _, bad := range []string{
		"example.com.",
		"01.2.0.192.in-addr.arpa.",
		"256.2.0.192.in-addr.arpa.",
		"abc.2.0.192.in-addr.arpa.",
		"2.0.192.in-addr.arpa.",
		"1.2.3.4.5.in-addr.arpa.",
		"z.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.ip6.arpa.",
		"00.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.ip6.arpa.",
		"1.2.ip6.arpa.",
	} {
		if _, _, ok := parseReverseHostIP(mustNameF15(t, bad)); ok {
			t.Errorf("parseReverseHostIP(%q) = ok, want false", bad)
		}
	}

	// 2. Hybrid DNSSEC: synthesized CNAME/DNAME/NS + TTL capping + \000 apex OwnerTypes +
	//    named view + UDP TC=1 + ErrSignerCleared + direct zone deletion reconcileDynamics.
	now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	zname := mustNameF15(t, "edge.example.")
	lbA, _ := dns.ParseRRset(mustNameF15(t, "lb.edge.example."), dns.TypeA, 300, []string{"192.0.2.50"}, zname)
	wildSub, _ := dns.ParseRRset(mustNameF15(t, "sub.*.entw.edge.example."), dns.TypeA, 300, []string{"192.0.2.88"}, zname)
	vd, _ := store.EncodeViewData(store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	createPrimaryZoneF15(t, st, zname.String(), []store.EditItem{
		{Key: store.RRsetKey(zname, lbA.Name, dns.TypeA), Value: store.Value{RRset: &lbA}},
		{Key: store.RRsetKey(zname, wildSub.Name, dns.TypeA), Value: store.Value{RRset: &wildSub}},
		{Key: store.ZoneViewKey(zname, "corp"), Value: store.Value{Data: vd}},
	}, nil)

	// Synthesized rules: high-TTL A (capped to dnssec.MaxTTL), CNAME, DNAME, NS, plus corp view rule.
	for _, r := range []store.GenerateRule{
		{ID: "bigttl", Priority: 10, Mode: dns.GenerateModeRange, Start: 1, Stop: 5, Step: 1, LHS: "h-$", TTL: 604800, Type: "A", RHS: "192.0.2.$"},
		{ID: "cn", Priority: 20, Mode: dns.GenerateModeRange, Start: 1, Stop: 5, Step: 1, LHS: "c-$", TTL: 300, Type: "CNAME", RHS: "lb.edge.example."},
		{ID: "dn", Priority: 30, Mode: dns.GenerateModeRange, Start: 1, Stop: 3, Step: 1, LHS: "d-$", TTL: 300, Type: "DNAME", RHS: "h-1.edge.example."},
		{ID: "ns", Priority: 40, Mode: dns.GenerateModeRange, Start: 1, Stop: 2, Step: 1, LHS: "del-$", TTL: 300, Type: "NS", RHS: "ns1.ext.example."},
	} {
		if _, _, err := st.CreateGenerateRule(ctx, zname, "", r, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := st.CreateGenerateRule(ctx, zname, "corp", store.GenerateRule{
		ID: "corp-a", Priority: 1, Mode: dns.GenerateModeRange, Start: 1, Stop: 5, Step: 1, LHS: "h-$", TTL: 120, Type: "A", RHS: "10.0.0.$",
	}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
		t.Fatal(err)
	}

	tun := defaultSignerTuning()
	tun.now = func() time.Time { return now }
	signer := newSigner(SignerOptions{Store: st, Logger: &logs{}}, tun)
	if err := signer.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signer.Shutdown(ctx) })

	d, _ := st.DNSSEC(store.ZoneKey(zname))
	if _, err := signer.Change(ctx, store.DNSSECChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(zname), Base: d.Version,
		Action: store.EnableDNSSEC, Denial: store.DenialNSEC, Algorithm: dnssec.AlgECDSAP256SHA256,
	}); err != nil {
		t.Fatal(err)
	}

	resp := NewResponderWithOptions(ResponderOptions{Source: st, Logger: &logs{}, Now: func() time.Time { return now }})

	// High TTL (604800s) is capped to dnssec.MaxTTL (345600s) on signed synthesized RRset!
	_, mBigTTL := f21Query(t, resp, "192.0.2.1", "h-1.edge.example.", dns.TypeA, true, TCP)
	if f21ValidateMsg(t, st, zname, now, &mBigTTL) != validate.Positive {
		t.Fatal("h-1 A failed validation")
	}
	for rec := range mBigTTL.Records(dns.SectionAnswer) {
		if rec.Type == dns.TypeA && rec.TTL != dnssec.MaxTTL {
			t.Fatalf("synthesized A TTL = %d, want capped %d", rec.TTL, dnssec.MaxTTL)
		}
	}

	// Synthesized CNAME -> explicit lb.edge.example. validates!
	_, mCN := f21Query(t, resp, "192.0.2.1", "c-1.edge.example.", dns.TypeA, true, TCP)
	if f21ValidateMsg(t, st, zname, now, &mCN) != validate.Positive {
		t.Fatal("synthesized CNAME + target failed validation")
	}
	// Synthesized DNAME -> cryptographically validate BOTH DNAME RRSIG AND RFC 4470 NXDOMAIN proof!
	_, mDN := f21Query(t, resp, "192.0.2.1", "x.d-1.edge.example.", dns.TypeA, true, TCP)
	if mDN.Header.RCode != dns.RCodeNXDomain || len(f21AnswerStrings(&mDN, dns.TypeDNAME)) != 1 || len(f21AnswerStrings(&mDN, dns.TypeCNAME)) != 1 {
		t.Fatalf("synthesized DNAME in signed zone: rcode=%s dname=%v cname=%v", mDN.Header.RCode, f21AnswerStrings(&mDN, dns.TypeDNAME), f21AnswerStrings(&mDN, dns.TypeCNAME))
	}
	{
		zServed := st.Zones().Find(zname, dns.TypeDNSKEY)
		dkRes := zServed.Lookup(zname, dns.TypeDNSKEY)
		var keys [][]byte
		for rec := range dkRes.Set.Records() {
			keys = append(keys, rec.Data)
		}
		v := &validate.Validator{Zone: zname, Keys: keys, Now: now}
		var dnameRecs, authRecs []dns.Record
		for rec := range mDN.Records(dns.SectionAnswer) {
			if rec.Type == dns.TypeDNAME || (rec.Type == dns.TypeRRSIG && rec.Name.Equal(mustNameF15(t, "d-1.edge.example."))) {
				dnameRecs = append(dnameRecs, rec)
			}
		}
		for rec := range mDN.Records(dns.SectionAuthority) {
			authRecs = append(authRecs, rec)
		}
		if kind, err := v.Response(dns.Question{Name: mustNameF15(t, "d-1.edge.example."), Type: dns.TypeDNAME, Class: dns.ClassIN}, dns.RCodeNoError, dnameRecs, nil, nil); err != nil || kind != validate.Positive {
			t.Fatalf("synthesized DNAME RRSIG validation = (%s, %v)", kind, err)
		}
		if kind, err := v.Response(dns.Question{Name: mustNameF15(t, "x.h-1.edge.example."), Type: dns.TypeA, Class: dns.ClassIN}, dns.RCodeNXDomain, nil, authRecs, nil); err != nil || kind != validate.NoName {
			t.Fatalf("synthesized DNAME target NXDOMAIN validation = (%s, %v)", kind, err)
		}
	}
	// Synthesized NS delegation -> unsigned referral + RFC 4470 SignNODATA(cut, [NS]) validates!
	_, mDel := f21Query(t, resp, "192.0.2.1", "www.del-1.edge.example.", dns.TypeA, true, TCP)
	if kind := f21ValidateMsg(t, st, zname, now, &mDel); kind != validate.UnsignedDelegation {
		t.Fatalf("synthesized NS delegation validate = %s, want UnsignedDelegation", kind)
	}
	_, mDelDS := f21Query(t, resp, "192.0.2.1", "del-1.edge.example.", dns.TypeDS, true, TCP)
	if kind := f21ValidateMsg(t, st, zname, now, &mDelDS); kind != validate.NoData {
		t.Fatalf("synthesized NS delegation DS query validate = %s, want NoData", kind)
	}

	// RFC 8198 OwnerTypes callback check: query "\000.edge.example." so PrevCanonicalName falls back to apex "edge.example."!
	nulChild, err := zname.Child("\x00")
	if err != nil {
		t.Fatal(err)
	}
	var nulReqBuf [512]byte
	var nb dns.Builder
	nb.Reset(nulReqBuf[:], dns.Header{ID: 0x5555, Opcode: dns.OpcodeQuery})
	_ = nb.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize, DO: true})
	_ = nb.AddQuestion(dns.Question{Name: nulChild, Type: dns.TypeA, Class: dns.ClassIN})
	nulWire, _ := nb.Finish()
	nulRep := resp.Respond(make([]byte, dns.MaxMessageLen), Query{Message: nulWire, Source: netip.MustParseAddr("192.0.2.1"), Transport: TCP})
	var mNul dns.Message
	if err := mNul.Unpack(nulRep.Message); err != nil {
		t.Fatal(err)
	}
	if kind := f21ValidateMsg(t, st, zname, now, &mNul); kind != validate.NoName {
		t.Fatalf("\\000.<zone> NXDOMAIN validate = %s, want NoName", kind)
	}

	// Wildcard ENT (entw.edge.example.): query foo.entw.edge.example. RRSIG and NSEC!
	_, mWENT := f21Query(t, resp, "192.0.2.1", "foo.entw.edge.example.", dns.TypeRRSIG, true, TCP)
	if mWENT.Header.RCode != dns.RCodeNoError || len(f21AnswerStrings(&mWENT, dns.TypeRRSIG)) == 0 {
		t.Fatalf("wildcard ENT RRSIG: rcode=%s an=%d", mWENT.Header.RCode, mWENT.Len(dns.SectionAnswer))
	}

	// Named view "corp" on DNSSEC-signed zone serves validated view-specific $GENERATE A record!
	repCorp, mCorp := f21Query(t, resp, "10.1.2.3", "h-2.edge.example.", dns.TypeA, true, TCP)
	if repCorp.View != "corp" || !slices.Equal(f21AnswerStrings(&mCorp, dns.TypeA), []string{"10.0.0.2"}) {
		t.Fatalf("signed corp view = view=%q ans=%v", repCorp.View, f21AnswerStrings(&mCorp, dns.TypeA))
	}
	if kind := f21ValidateMsg(t, st, zname, now, &mCorp); kind != validate.Positive {
		t.Fatalf("signed corp view validate = %s", kind)
	}

	// UDP truncation (TC=1) when hybrid DNSSEC response exceeds 512-byte UDP buffer!
	var smallReqBuf [512]byte
	var sb dns.Builder
	sb.Reset(smallReqBuf[:], dns.Header{ID: 0x6666, Opcode: dns.OpcodeQuery})
	_ = sb.SetEDNS(dns.EDNS{UDPSize: dns.MinUDPSize, DO: true})
	_ = sb.AddQuestion(dns.Question{Name: mustNameF15(t, "nonexistent-very-long-label-for-truncation-test.edge.example."), Type: dns.TypeA, Class: dns.ClassIN})
	smallWire, _ := sb.Finish()
	smallRep := resp.Respond(make([]byte, dns.MinUDPSize), Query{Message: smallWire, Source: netip.MustParseAddr("192.0.2.1"), Transport: UDP})
	var mSmall dns.Message
	if err := mSmall.Unpack(smallRep.Message); err != nil {
		t.Fatal(err)
	}
	if !mSmall.Header.Truncated {
		t.Fatalf("expected TC=1 on small 512B UDP buffer with RFC 4470 NXDOMAIN proof (len=%d)", len(smallRep.Message))
	}

	// Simulate ErrSignerCleared on a stale snapshot -> Responder returns SERVFAIL + EDE Not Ready (never panics!).
	dynLive := signedZone(st.Zones().Find(zname, dns.TypeSOA)).DynamicSigner()
	// Mark seenLive via Stats(), then delete the zone directly from store and invoke signer.report().
	_ = signer.Stats()
	dynLive.Clear()
	_, mCleared := f21Query(t, resp, "192.0.2.1", "h-5.edge.example.", dns.TypeA, true, TCP)
	if mCleared.Header.RCode != dns.RCodeServFail || !f21HasEDE(&mCleared, dns.EDENotReady) {
		t.Fatalf("cleared signer reply = rcode=%s edeNotReady=%v, want SERVFAIL+EDENotReady",
			mCleared.Header.RCode, f21HasEDE(&mCleared, dns.EDENotReady))
	}

	// Delete zone directly in store -> signer.report() reconciles and removes dynamic entry cleanly!
	ziEdge, _ := st.ZoneInfo(store.ZoneKey(zname))
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(zname), Base: ziEdge.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	signer.report()
	signer.mu.Lock()
	leftDyn := len(signer.dynamics)
	signer.mu.Unlock()
	if leftDyn != 0 {
		t.Fatalf("reconcileDynamics left %d stale dynamic signers after zone deletion", leftDyn)
	}
}

func TestF21DynamicRateLimitAndBranchCoverage(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC)

	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	zname := mustNameF15(t, "cov.example.")
	rev := mustNameF15(t, "2.0.192.in-addr.arpa.")
	acl := &store.ZoneTransferConfig{AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}}}}

	// Explicit records: glue below delegation, explicit CNAME, wildcard, wildcard ENT, explicit TXT on rev AutoPTR, ZONEMD.
	delNS, _ := dns.ParseRRset(mustNameF15(t, "sub.cov.example."), dns.TypeNS, 300, []string{"ns1.sub.cov.example."}, zname)
	delGlue, _ := dns.ParseRRset(mustNameF15(t, "ns1.sub.cov.example."), dns.TypeA, 300, []string{"192.0.2.250"}, zname)
	expCN, _ := dns.ParseRRset(mustNameF15(t, "cn.cov.example."), dns.TypeCNAME, 300, []string{"target.other."}, zname)
	wildA, _ := dns.ParseRRset(mustNameF15(t, "*.cov.example."), dns.TypeA, 300, []string{"198.51.100.1"}, zname)
	wildENTSub, _ := dns.ParseRRset(mustNameF15(t, "leaf.*.we.cov.example."), dns.TypeA, 300, []string{"198.51.100.2"}, zname)
	ancBlock, _ := dns.ParseRRset(mustNameF15(t, "d-2.cov.example."), dns.TypeCNAME, 300, []string{"target.other."}, zname)
	zmd, _ := dns.ParseRRset(zname, dns.TypeZONEMD, 3600, []string{"1 1 1 " + strings.Repeat("00", 48)}, zname)

	createPrimaryZoneF15(t, st, zname.String(), []store.EditItem{
		{Key: store.RRsetKey(zname, delNS.Name, dns.TypeNS), Value: store.Value{RRset: &delNS}},
		{Key: store.RRsetKey(zname, delGlue.Name, dns.TypeA), Value: store.Value{RRset: &delGlue}},
		{Key: store.RRsetKey(zname, expCN.Name, dns.TypeCNAME), Value: store.Value{RRset: &expCN}},
		{Key: store.RRsetKey(zname, wildA.Name, dns.TypeA), Value: store.Value{RRset: &wildA}},
		{Key: store.RRsetKey(zname, wildENTSub.Name, dns.TypeA), Value: store.Value{RRset: &wildENTSub}},
		{Key: store.RRsetKey(zname, ancBlock.Name, dns.TypeCNAME), Value: store.Value{RRset: &ancBlock}},
		{Key: store.RRsetKey(zname, zname, dns.TypeZONEMD), Value: store.Value{RRset: &zmd}},
	}, acl)

	revTXT, _ := dns.ParseRRset(mustNameF15(t, "9.2.0.192.in-addr.arpa."), dns.TypeTXT, 300, []string{`"note"`}, rev)
	createPrimaryZoneF15(t, st, rev.String(), []store.EditItem{
		{Key: store.RRsetKey(rev, revTXT.Name, dns.TypeTXT), Value: store.Value{RRset: &revTXT}},
	}, acl)
	ziRev, _ := st.ZoneInfo(store.ZoneKey(rev))
	if _, err := st.SetZoneOptions(ctx, store.ZoneOptionsChange{
		Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(rev), Base: ziRev.Version,
		SetAutoPTR: true,
		AutoPTR:    &store.AutoPTRConfig{Enabled: true, Prefix: "dyn-", Suffix: "isp.example.", Separator: "-", TTL: 300},
	}); err != nil {
		t.Fatal(err)
	}

	// Add $GENERATE rules on cov.example.: A (1..3, expand_in_xfr), CNAME (1..3), DNAME (1..3 with long RHS for YXDOMAIN), ENT (1..3).
	longTarget := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + ".other."
	for _, r := range []store.GenerateRule{
		{ID: "a-1", Priority: 10, Mode: dns.GenerateModeRange, Start: 1, Stop: 3, Step: 1, LHS: "h-$", TTL: 300, Type: "A", RHS: "192.0.2.$", ExpandInXFR: true},
		{ID: "a-2", Priority: 15, Mode: dns.GenerateModeRange, Start: 1, Stop: 3, Step: 1, LHS: "k-$", TTL: 300, Type: "A", RHS: "192.0.2.$", ExpandInXFR: true},
		{ID: "cn-1", Priority: 20, Mode: dns.GenerateModeRange, Start: 1, Stop: 3, Step: 1, LHS: "c-$", TTL: 300, Type: "CNAME", RHS: "target.other."},
		{ID: "dn-1", Priority: 30, Mode: dns.GenerateModeRange, Start: 1, Stop: 3, Step: 1, LHS: "d-$", TTL: 300, Type: "DNAME", RHS: longTarget},
		{ID: "ent-1", Priority: 40, Mode: dns.GenerateModeRange, Start: 1, Stop: 3, Step: 1, LHS: "leaf.e-$", TTL: 300, Type: "A", RHS: "192.0.2.$"},
	} {
		if _, _, err := st.CreateGenerateRule(ctx, zname, "", r, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
			t.Fatalf("create %s: %v", r.ID, err)
		}
	}

	// Test unsigned AXFR with ZONEMD recomputation and remaining=0 budget (MaxXFRExpand=3 consumes a-1, skips a-2).
	tmUnsigned := NewTransferManager(TransferOptions{Store: st, MaxXFRExpand: 3})
	recsU := f21PullAXFR(t, tmUnsigned, zname, dns.TypeAXFR, 0)
	hasH1, hasK1 := false, false
	for _, rec := range recsU {
		low := rec.Name.Lower().String()
		if low == "h-1.cov.example." {
			hasH1 = true
		}
		if low == "k-1.cov.example." {
			hasK1 = true
		}
	}
	if !hasH1 || hasK1 {
		t.Fatalf("remaining=0 budget failed: hasH1=%v hasK1=%v", hasH1, hasK1)
	}

	// Start Signer with tight PerNetSignRate=1 so we can deterministically hit rate limits on every dynamic proof path!
	tun := defaultSignerTuning()
	tun.now = func() time.Time { return now }
	signer := newSigner(SignerOptions{
		Store:  st,
		Logger: &logs{},
		Dynamic: DynamicDNSSECConfig{
			CacheSize:      128,
			SigTTL:         2 * time.Hour,
			GlobalSignRate: 500,
			PerNetSignRate: 1,
		},
	}, tun)
	if err := signer.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signer.Shutdown(ctx) })

	for _, z := range []dns.Name{zname, rev} {
		d, _ := st.DNSSEC(store.ZoneKey(z))
		if _, err := signer.Change(ctx, store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(z), Base: d.Version,
			Action: store.EnableDNSSEC, Denial: store.DenialNSEC3, Algorithm: dnssec.AlgECDSAP256SHA256,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Run signer.report() while zones are live so reconcileDynamics exercises the live[entry.dyn] branch!
	signer.report()

	resp := NewResponderWithOptions(ResponderOptions{Source: st, Logger: &logs{}, Now: func() time.Time { return now }})

	// Verify explicit CNAME QTYPE=NSEC, synthetic CNAME QTYPE=NSEC, AutoPTR+TXT NODATA, AutoPTR child NXDOMAIN, and DNAME YXDOMAIN!
	_, mExpCNNSEC := f21Query(t, resp, "10.1.0.1", "cn.cov.example.", dns.TypeNSEC, true, TCP)
	if f21ValidateMsg(t, st, zname, now, &mExpCNNSEC) != validate.Positive {
		t.Fatal("explicit CNAME NSEC failed")
	}
	_, mSynCNNSEC := f21Query(t, resp, "10.2.0.1", "c-1.cov.example.", dns.TypeNSEC, true, TCP)
	if f21ValidateMsg(t, st, zname, now, &mSynCNNSEC) != validate.Positive {
		t.Fatal("synthetic CNAME NSEC failed")
	}
	_, mAutoTXTND := f21Query(t, resp, "10.3.0.1", "9.2.0.192.in-addr.arpa.", dns.TypeMX, true, TCP)
	if f21ValidateMsg(t, st, rev, now, &mAutoTXTND) != validate.NoData {
		t.Fatal("AutoPTR+TXT NODATA failed")
	}
	_, mAutoChildNX := f21Query(t, resp, "10.4.0.1", "sub.9.2.0.192.in-addr.arpa.", dns.TypePTR, true, TCP)
	if f21ValidateMsg(t, st, rev, now, &mAutoChildNX) != validate.NoName {
		t.Fatal("AutoPTR child NXDOMAIN failed")
	}
	// DNAME YXDOMAIN (qname prefix + longTarget > 255 bytes).
	longPrefix := strings.Repeat("x", 60) + "." + strings.Repeat("y", 60) + ".d-1.cov.example."
	_, mYX := f21Query(t, resp, "10.5.0.1", longPrefix, dns.TypeA, true, TCP)
	if mYX.Header.RCode != dns.RCodeYXDomain {
		t.Fatalf("synthesized DNAME overflow rcode = %s, want YXDOMAIN", mYX.Header.RCode)
	}
	// d-2 has explicit CNAME override on ancestor -> synthetic DNAME skipped, falls through to wildcard!
	_, mAncBlocked := f21Query(t, resp, "10.6.0.1", "foo.d-2.cov.example.", dns.TypeA, false, TCP)
	if mAncBlocked.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("overridden DNAME ancestor child = %s, want NXDOMAIN", mAncBlocked.Header.RCode)
	}

	// Exhaust PerNetSignRate=1 from attacker 198.51.100.9, then test rate-limit handling on EVERY proof path!
	attacker := "198.51.100.9"
	_, _ = f21Query(t, resp, attacker, "h-1.cov.example.", dns.TypeA, true, TCP) // consumes the 1 token
	for _, tc := range []struct {
		label string
		qname string
		qtype dns.Type
	}{
		{"synth-A", "h-2.cov.example.", dns.TypeA},
		{"synth-CNAME", "c-2.cov.example.", dns.TypeA},
		{"synth-DNAME", "z.d-3.cov.example.", dns.TypeA},
		{"nodata-synth", "h-3.cov.example.", dns.TypeMX},
		{"wild-pos", "wild-lim.cov.example.", dns.TypeA},
		{"wild-nodata", "wild-lim2.cov.example.", dns.TypeMX},
		{"deleg-unsigned", "www.sub.cov.example.", dns.TypeA},
		{"nsec-concrete", "h-3.cov.example.", dns.TypeNSEC},
		{"nsec-wild", "wild-lim3.cov.example.", dns.TypeNSEC},
		{"rrsig-synth", "h-3.cov.example.", dns.TypeRRSIG},
		{"rrsig-ent", "e-2.cov.example.", dns.TypeRRSIG},
		{"rrsig-wild-ent", "q.we.cov.example.", dns.TypeRRSIG},
	} {
		_, m := f21Query(t, resp, attacker, tc.qname, tc.qtype, true, TCP)
		if m.Header.RCode != dns.RCodeServFail || !f21HasEDE(&m, dns.EDEOther) {
			t.Errorf("rate-limit path %s: rcode=%s edeOther=%v, want SERVFAIL+EDEOther", tc.label, m.Header.RCode, f21HasEDE(&m, dns.EDEOther))
		}
	}

	// Verify signed AXFR expansion MaxZoneSize cap refuses cleanly with SERVFAIL.
	tmSignedSmall := NewTransferManager(TransferOptions{Store: st, MaxXFRExpand: 50, MaxZoneSize: 256, Now: func() time.Time { return now }})
	var reqBuf [512]byte
	var b dns.Builder
	b.Reset(reqBuf[:], dns.Header{ID: 0x9999, Opcode: dns.OpcodeQuery})
	_ = b.AddQuestion(dns.Question{Name: zname, Type: dns.TypeAXFR, Class: dns.ClassIN})
	rawReq, _ := b.Finish()
	var out bytes.Buffer
	tmSignedSmall.HandleStreamTransfer(ctx, &out, rawReq, netip.MustParseAddr("127.0.0.1"), TCP)
	frame, err := readFramedDNS(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	var xfrMsg dns.Message
	if err := xfrMsg.Unpack(frame); err != nil {
		t.Fatal(err)
	}
	if xfrMsg.Header.RCode != dns.RCodeServFail {
		t.Fatalf("signed AXFR MaxZoneSize refusal = %s, want SERVFAIL", xfrMsg.Header.RCode)
	}

	// Direct helper checks: collectAuthoritativeTypes on delegated glue returns nil; zoneExplicitNode(nil) returns false.
	snap := st.ServedSnapshot()
	served := snap.ZoneForView(zname, "")
	if types := collectAuthoritativeTypes(snap, served, snap.LookupGenerate(zname, ""), nil, mustNameF15(t, "ns1.sub.cov.example.")); len(types) != 0 {
		t.Fatalf("delegated glue types = %v, want empty", types)
	}
	if types := collectAuthoritativeTypes(snap, served, snap.LookupGenerate(zname, ""), nil, mustNameF15(t, "deep.sub.cov.example.")); len(types) != 0 {
		t.Fatalf("below-delegation types = %v, want empty", types)
	}
	if _, ok := zoneExplicitNode(nil, zname); ok {
		t.Fatal("zoneExplicitNode(nil) = true, want false")
	}
	if hasExpandInXFR(nil) {
		t.Fatal("hasExpandInXFR(nil) = true, want false")
	}
	// makeOwnerTypesFn fallback when entry.zone is loaded directly (non-ViewSource store).
	mockSigner := newSigner(SignerOptions{Store: nil}, tun)
	ent := &dynamicEntry{}
	ent.zone.Store(served)
	fn := mockSigner.makeOwnerTypesFn(store.ZoneKey(zname), ent)
	if apexTypes := fn(zname); !slices.Contains(apexTypes, dns.TypeSOA) || !slices.Contains(apexTypes, dns.TypeDNSKEY) {
		t.Fatalf("fallback makeOwnerTypesFn(apex) = %v, want SOA+DNSKEY", apexTypes)
	}
}

func TestF21ReviewFixesConcurrencyConfineLoopsAndDeferredClear(t *testing.T) {
	t.Run("synthesized_cname_confine_to_zone_and_max_aliases_loop", func(t *testing.T) {
		ctx := t.Context()
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		z1 := mustNameF15(t, "one.example.")
		z2 := mustNameF15(t, "two.example.")
		createPrimaryZoneF15(t, st, z1.String(), nil, nil)
		createPrimaryZoneF15(t, st, z2.String(), nil, nil)
		z2A, _ := dns.ParseRRset(mustNameF15(t, "target.two.example."), dns.TypeA, 300, []string{"192.0.2.77"}, z2)
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin", Source: store.SourceAPI,
			Items: []store.EditItem{{Key: store.RRsetKey(z2, z2A.Name, dns.TypeA), Value: store.Value{RRset: &z2A}}},
		}); err != nil {
			t.Fatal(err)
		}

		// Synthesized CNAME cross-zone (ext-1 -> target.two.example.), loop (loop-1 -> loop-1),
		// and deep chain > MaxAliases (chain-1 -> chain-2 -> ... -> chain-20).
		for _, r := range []store.GenerateRule{
			{ID: "ext", Priority: 1, Mode: dns.GenerateModeRange, Start: 1, Stop: 2, Step: 1, LHS: "ext-$", TTL: 300, Type: "CNAME", RHS: "target.two.example."},
			{ID: "loop", Priority: 2, Mode: dns.GenerateModeRange, Start: 1, Stop: 2, Step: 1, LHS: "loop-$", TTL: 300, Type: "CNAME", RHS: "loop-$.one.example."},
			{ID: "chain", Priority: 3, Mode: dns.GenerateModeRange, Start: 1, Stop: 20, Step: 1, LHS: "chain-$", TTL: 300, Type: "CNAME", RHS: "chain-${1,0,d}.one.example."},
		} {
			if _, _, err := st.CreateGenerateRule(ctx, z1, "", r, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
				t.Fatalf("create %s: %v", r.ID, err)
			}
		}

		respConfined := NewResponderWithOptions(ResponderOptions{Source: st, Logger: &logs{}, ConfineToZone: true})
		_, mExt := f21Query(t, respConfined, "192.0.2.1", "ext-1.one.example.", dns.TypeA, false, UDP)
		if mExt.Header.RCode != dns.RCodeNoError ||
			!slices.Equal(f21AnswerStrings(&mExt, dns.TypeCNAME), []string{"target.two.example."}) ||
			len(f21AnswerStrings(&mExt, dns.TypeA)) != 0 {
			t.Fatalf("ConfineToZone synthesized CNAME leaked cross-zone A: rcode=%s cn=%v a=%v",
				mExt.Header.RCode, f21AnswerStrings(&mExt, dns.TypeCNAME), f21AnswerStrings(&mExt, dns.TypeA))
		}

		// Self-loop terminates immediately after 1 CNAME without infinite recursion.
		_, mLoop := f21Query(t, respConfined, "192.0.2.1", "loop-1.one.example.", dns.TypeA, false, UDP)
		if mLoop.Header.RCode != dns.RCodeNoError || len(f21AnswerStrings(&mLoop, dns.TypeCNAME)) != 1 {
			t.Fatalf("synthesized CNAME self-loop = rcode=%s cnames=%v", mLoop.Header.RCode, f21AnswerStrings(&mLoop, dns.TypeCNAME))
		}

		// Chain > MaxAliases caps strictly at dns.MaxAliases hops.
		_, mChain := f21Query(t, respConfined, "192.0.2.1", "chain-1.one.example.", dns.TypeA, false, TCP)
		if mChain.Header.RCode != dns.RCodeNoError || len(f21AnswerStrings(&mChain, dns.TypeCNAME)) != dns.MaxAliases {
			t.Fatalf("synthesized CNAME chain count = %d, want %d", len(f21AnswerStrings(&mChain, dns.TypeCNAME)), dns.MaxAliases)
		}
	})

	t.Run("zero_servfail_during_hybrid_rollover_and_shutdown_guard", func(t *testing.T) {
		ctx := t.Context()
		now := time.Date(2026, 12, 30, 17, 0, 0, 0, time.UTC)
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		zname := mustNameF15(t, "swap.example.")
		createPrimaryZoneF15(t, st, zname.String(), nil, nil)
		if _, _, err := st.CreateGenerateRule(ctx, zname, "", store.GenerateRule{
			ID: "r1", Priority: 1, Mode: dns.GenerateModeRange,
			Start: 1, Stop: 100, Step: 1, LHS: "h-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
		}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
			t.Fatal(err)
		}

		tun := defaultSignerTuning()
		tun.now = func() time.Time { return now }
		signer := newSigner(SignerOptions{
			Store:  st,
			Logger: &logs{},
			Dynamic: DynamicDNSSECConfig{
				CacheSize:      256,
				SigTTL:         2 * time.Hour,
				GlobalSignRate: 100000,
				PerNetSignRate: 100000,
			},
		}, tun)
		if err := signer.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = signer.Shutdown(ctx) })

		d, _ := st.DNSSEC(store.ZoneKey(zname))
		if _, err := signer.Change(ctx, store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(zname), Base: d.Version,
			Action: store.EnableDNSSEC, Denial: store.DenialNSEC, Algorithm: dnssec.AlgECDSAP256SHA256,
		}); err != nil {
			t.Fatal(err)
		}
		// Force ConfirmDS via store directly to move zone to active so RollDNSSECKey can swap keys.
		d, _ = st.DNSSEC(store.ZoneKey(zname))
		if _, err := st.ChangeDNSSEC(ctx, store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(zname), Base: d.Version, Action: store.ConfirmDS,
		}); err != nil {
			t.Fatal(err)
		}

		oldDyn := signedZone(st.Zones().Find(zname, dns.TypeSOA)).DynamicSigner()
		resp := NewResponderWithOptions(ResponderOptions{Source: st, Logger: &logs{}, Now: func() time.Time { return now }})

		// Hammer queries concurrently while RollDNSSECKey replaces the DynamicSigner!
		stop := make(chan struct{})
		errCh := make(chan error, 1)
		go func() {
			var qBuf [512]byte
			var b dns.Builder
			for i := 1; ; i++ {
				select {
				case <-stop:
					errCh <- nil
					return
				default:
				}
				qn, err := dns.ParseName(fmt.Sprintf("h-%d.swap.example.", (i%100)+1))
				if err != nil {
					errCh <- err
					return
				}
				b.Reset(qBuf[:], dns.Header{ID: uint16(i & 0xffff), Opcode: dns.OpcodeQuery})
				_ = b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize, DO: true})
				_ = b.AddQuestion(dns.Question{Name: qn, Type: dns.TypeA, Class: dns.ClassIN})
				wire, _ := b.Finish()
				rep := resp.Respond(make([]byte, dns.MaxMessageLen), Query{
					Message: wire, Source: netip.MustParseAddr("192.0.2.1"), Transport: TCP,
				})
				if rep.RCode != dns.RCodeNoError {
					errCh <- fmt.Errorf("query %d got rcode=%s during rollover key swap, want NOERROR", i, rep.RCode)
					return
				}
			}
		}()

		// Perform key swap via RollDNSSECKey while concurrent DO=1 queries run.
		time.Sleep(10 * time.Millisecond)
		d, _ = st.DNSSEC(store.ZoneKey(zname))
		if _, err := signer.Change(ctx, store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(zname), Base: d.Version, Action: store.RollDNSSECKey,
		}); err != nil {
			close(stop)
			t.Fatalf("RollDNSSECKey: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
		close(stop)
		if qerr := <-errCh; qerr != nil {
			t.Fatal(qerr)
		}

		// After rollover swap committed, oldDyn MUST have been cleared post-swap by reconcileZoneDynamics!
		testRR, _ := dns.ParseRRset(mustNameF15(t, "h-1.swap.example."), dns.TypeA, 300, []string{"192.0.2.1"}, zname)
		if _, _, err := oldDyn.SignRRset(testRR, netip.MustParseAddr("192.0.2.1")); !errors.Is(err, dnssec.ErrSignerCleared) {
			t.Fatalf("oldDyn after rollover swap: err = %v, want ErrSignerCleared", err)
		}

		// Verify Shutdown sets s.stopped so any concurrent ensureDynamicSigner returns ErrSignerCleared without leaking!
		if err := signer.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
		k, _ := dnssec.GenerateKey()
		defer k.Clear()
		if _, err := signer.ensureDynamicSigner(store.ZoneKey(zname), st.Zones().Find(zname, dns.TypeSOA), []*dnssec.PrivateKey{k}); !errors.Is(err, dnssec.ErrSignerCleared) {
			t.Fatalf("ensureDynamicSigner after Shutdown = %v, want ErrSignerCleared", err)
		}
	})

	t.Run("apart_invalidation_and_proof_dedup_by_owner_and_next", func(t *testing.T) {
		ctx := t.Context()
		now := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		zname := mustNameF15(t, "apart.example.")
		createPrimaryZoneF15(t, st, zname.String(), nil, nil)
		if _, _, err := st.CreateGenerateRule(ctx, zname, "", store.GenerateRule{
			ID: "r1", Priority: 1, Mode: dns.GenerateModeRange,
			Start: 1, Stop: 10, Step: 1, LHS: "h-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
		}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
			t.Fatal(err)
		}

		tun := defaultSignerTuning()
		tun.now = func() time.Time { return now }
		signer := newSigner(SignerOptions{
			Store:  st,
			Logger: &logs{},
			Dynamic: DynamicDNSSECConfig{
				CacheSize:      256,
				SigTTL:         2 * time.Hour,
				GlobalSignRate: 100000,
				PerNetSignRate: 100000,
			},
		}, tun)
		if err := signer.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = signer.Shutdown(ctx) })

		d, _ := st.DNSSEC(store.ZoneKey(zname))
		if _, err := signer.Change(ctx, store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(zname), Base: d.Version,
			Action: store.EnableDNSSEC, Denial: store.DenialNSEC, Algorithm: dnssec.AlgECDSAP256SHA256,
		}); err != nil {
			t.Fatal(err)
		}

		// Warm cache on apart.example.
		resp := NewResponderWithOptions(ResponderOptions{Source: st, Logger: &logs{}, Now: func() time.Time { return now }})
		_, _ = f21Query(t, resp, "192.0.2.1", "h-1.apart.example.", dns.TypeA, true, TCP)
		served := st.Zones().Find(zname, dns.TypeSOA)
		dyn := signedZone(served).DynamicSigner()
		if dyn.MemoryBytes() == 0 {
			t.Fatal("expected warm dynamic cache before apart test")
		}

		// Simulate an in-flight background signing entry in s.apart[zKey] and invoke s.sign directly:
		// s.sign MUST invalidate dyn's LRU cache even when returning ErrSigningApart!
		zKey := store.ZoneKey(zname)
		signer.mu.Lock()
		signer.apart[zKey] = &apart{key: zKey, left: 100}
		signer.mu.Unlock()
		secZ, _ := st.SecureZone(zKey)
		_, serr := signer.sign(ctx, store.ZoneToSign{
			Key:                 zKey,
			Zone:                secZ.Zone,
			DNSSEC:              secZ.DNSSEC,
			Signed:              served,
			Before:              secZ.DNSSEC,
			HasDynamicSynthesis: true,
		})
		signer.mu.Lock()
		delete(signer.apart, zKey)
		signer.mu.Unlock()
		_ = serr
		if dyn.MemoryBytes() != 0 {
			t.Fatalf("dynamic cache not invalidated while s.apart active: MemoryBytes = %d", dyn.MemoryBytes())
		}

		// Verify addDynamicProof deduplicates identical (owner, next) while keeping distinct next names for the same owner.
		nsec1, err := dnssec.BuildMinimalNSEC(mustNameF15(t, "a.apart.example."), mustNameF15(t, "b.apart.example."), nil, 300)
		if err != nil {
			t.Fatal(err)
		}
		nsec2, err := dnssec.BuildMinimalNSEC(mustNameF15(t, "a.apart.example."), mustNameF15(t, "c.apart.example."), nil, 300)
		if err != nil {
			t.Fatal(err)
		}
		sig1, _, err := dyn.SignRRset(nsec1, netip.MustParseAddr("192.0.2.1"))
		if err != nil {
			t.Fatal(err)
		}
		sig2, _, err := dyn.SignRRset(nsec2, netip.MustParseAddr("192.0.2.1"))
		if err != nil {
			t.Fatal(err)
		}
		var a answer
		a.buf = make([]byte, dns.MaxMessageLen)
		a.b.Reset(a.buf, dns.Header{ID: 1, Response: true})
		if st := a.addDynamicProof(dnssec.SignedRRset{RRset: nsec1, RRSIG: sig1}); st != proofOK {
			t.Fatalf("addDynamicProof(1) = %v", st)
		}
		// Duplicate (owner, next) must be ignored.
		if st := a.addDynamicProof(dnssec.SignedRRset{RRset: nsec1, RRSIG: sig1}); st != proofOK {
			t.Fatalf("addDynamicProof(1 dup) = %v", st)
		}
		// Same owner with DIFFERENT next must be kept!
		if st := a.addDynamicProof(dnssec.SignedRRset{RRset: nsec2, RRSIG: sig2}); st != proofOK {
			t.Fatalf("addDynamicProof(2) = %v", st)
		}
		if a.proof.dynCount != 2 {
			t.Fatalf("dynCount = %d, want 2 distinct (owner, next) entries", a.proof.dynCount)
		}
	})

	t.Run("hybrid_to_static_retry_clears_stale_genset", func(t *testing.T) {
		ctx := t.Context()
		now := time.Date(2026, 12, 30, 19, 0, 0, 0, time.UTC)
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		zname := mustNameF15(t, "trans.example.")
		createPrimaryZoneF15(t, st, zname.String(), nil, nil)
		ruleV, _, err := st.CreateGenerateRule(ctx, zname, "", store.GenerateRule{
			ID: "r1", Priority: 1, Mode: dns.GenerateModeRange,
			Start: 1, Stop: 10, Step: 1, LHS: "h-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
		}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI})
		if err != nil {
			t.Fatal(err)
		}

		tun := defaultSignerTuning()
		tun.now = func() time.Time { return now }
		signer := newSigner(SignerOptions{Store: st, Logger: &logs{}}, tun)
		if err := signer.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = signer.Shutdown(ctx) })

		d, _ := st.DNSSEC(store.ZoneKey(zname))
		if _, err := signer.Change(ctx, store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: store.ZoneKey(zname), Base: d.Version,
			Action: store.EnableDNSSEC, Denial: store.DenialNSEC3, Algorithm: dnssec.AlgECDSAP256SHA256,
		}); err != nil {
			t.Fatal(err)
		}

		// Snapshot 1: hybrid zone with active $GENERATE rule and DynamicSigner.
		hybridSnap := st.ServedSnapshot()

		// Remove the last $GENERATE rule -> zone transitions back to static NSEC3 and old dyn is cleared.
		if _, err := st.DeleteGenerateRule(ctx, zname, "", ruleV.Rule.ID, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
			t.Fatal(err)
		}
		_ = signer.Stats()
		staticSnap := st.ServedSnapshot()
		if sz := signedZone(staticSnap.ZoneForView(zname, "")); sz == nil || sz.DynamicSigner() != nil || sz.Denial() != dnssec.NSEC3 {
			t.Fatalf("expected static NSEC3 zone after deleting last rule, got %+v", sz)
		}

		// Deterministic swap source: attempt 1 returns hybridSnap (whose DynamicSigner is now cleared),
		// attempt 2 (the single clearedSigner retry) returns staticSnap.
		src := &f21SwapViewSource{first: hybridSnap, next: staticSnap}
		resp := NewResponderWithOptions(ResponderOptions{Source: src, Logger: &logs{}, Now: func() time.Time { return now }})

		_, msg := f21Query(t, resp, "192.0.2.1", "h-1.trans.example.", dns.TypeA, true, TCP)
		if src.calls.Load() != 2 {
			t.Fatalf("expected exactly 2 ServedSnapshot loads (initial + 1 retry), got %d", src.calls.Load())
		}
		if msg.Header.RCode != dns.RCodeNXDomain || msg.Len(dns.SectionAnswer) != 0 {
			t.Fatalf("hybrid->static retry leaked synthetic answer: rcode=%s an=%d ans=%v",
				msg.Header.RCode, msg.Len(dns.SectionAnswer), f21AnswerStrings(&msg, dns.TypeA))
		}
		if kind := f21ValidateMsg(t, st, zname, now, &msg); kind != validate.NoName {
			t.Fatalf("hybrid->static retry static NSEC3 validation = %s, want NoName", kind)
		}
	})
}

type f21SwapViewSource struct {
	calls atomic.Int32
	first store.ServedSnapshot
	next  store.ServedSnapshot
}

func (s *f21SwapViewSource) Zones() *dns.Zones { return s.ServedSnapshot().Zones }

func (s *f21SwapViewSource) ServedSnapshot() store.ServedSnapshot {
	if s.calls.Add(1) == 1 {
		return s.first
	}
	return s.next
}

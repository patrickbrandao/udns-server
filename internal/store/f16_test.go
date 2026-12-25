package store

import (
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestF16ZoneOptionsAndSOABounds(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	zone, err := dns.ParseName("f16.example")
	if err != nil {
		t.Fatal(err)
	}
	soa, err := dns.ParseRRset(zone, dns.TypeSOA, 300, []string{"ns1.f16.example. hostmaster.f16.example. 1 3600 600 86400 60"}, zone)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := dns.ParseRRset(zone, dns.TypeNS, 300, []string{"ns1.f16.example."}, zone)
	if err != nil {
		t.Fatal(err)
	}
	res, err := st.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(zone), Value: Value{Data: []byte(`{}`)}},
			{Key: RRsetKey(zone, zone, dns.TypeSOA), Value: Value{RRset: &soa}},
			{Key: RRsetKey(zone, zone, dns.TypeNS), Value: Value{RRset: &ns}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Initially no per-zone overrides -> inherit global.
	snap := st.ServedSnapshot()
	if _, ok := snap.ConfineToZone(zone); ok {
		t.Fatal("expected no confine_to_zone override initially")
	}
	if _, ok := snap.ReportChannel(zone); ok {
		t.Fatal("expected no report_channel override initially")
	}

	// Set confine_to_zone=true and report_channel="agent.f16.example."
	tr := true
	rc := "agent.f16.example."
	res, err = st.SetZoneOptions(ctx, ZoneOptionsChange{
		Author:           "admin",
		Source:           SourceAPI,
		Zone:             ZoneKey(zone),
		Base:             res.Version,
		SetConfine:       true,
		ConfineToZone:    &tr,
		SetReportChannel: true,
		ReportChannel:    &rc,
	})
	if err != nil {
		t.Fatalf("SetZoneOptions: %v", err)
	}
	snap = st.ServedSnapshot()
	if val, ok := snap.ConfineToZone(zone); !ok || !val {
		t.Fatalf("ConfineToZone = (%v, %v), want (true, true)", val, ok)
	}
	wantAgent, _ := dns.ParseName("agent.f16.example")
	if agent, ok := snap.ReportChannel(zone); !ok || !agent.Equal(wantAgent) {
		t.Fatalf("ReportChannel = (%v, %v), want agent.f16.example.", agent, ok)
	}
	zi, ok := st.ZoneInfo(ZoneKey(zone))
	if !ok || zi.ConfineToZone == nil || !*zi.ConfineToZone || zi.ReportChannel == nil || *zi.ReportChannel != "agent.f16.example" {
		t.Fatalf("ZoneInfo overrides unexpected: %+v", zi)
	}

	// Explicitly disable report_channel ("") and set confine_to_zone=false.
	fl := false
	empty := ""
	res, err = st.SetZoneOptions(ctx, ZoneOptionsChange{
		Author:           "admin",
		Source:           SourceAPI,
		Zone:             ZoneKey(zone),
		Base:             res.Version,
		SetConfine:       true,
		ConfineToZone:    &fl,
		SetReportChannel: true,
		ReportChannel:    &empty,
	})
	if err != nil {
		t.Fatalf("SetZoneOptions disable: %v", err)
	}
	snap = st.ServedSnapshot()
	if val, ok := snap.ConfineToZone(zone); !ok || val {
		t.Fatalf("ConfineToZone = (%v, %v), want (false, true)", val, ok)
	}
	if agent, ok := snap.ReportChannel(zone); !ok || !agent.IsRoot() {
		t.Fatalf("ReportChannel = (%v, %v), want (root/disabled, true)", agent, ok)
	}

	// Clear both overrides (nil -> inherit global again).
	_, err = st.SetZoneOptions(ctx, ZoneOptionsChange{
		Author:           "admin",
		Source:           SourceAPI,
		Zone:             ZoneKey(zone),
		Base:             res.Version,
		SetConfine:       true,
		ConfineToZone:    nil,
		SetReportChannel: true,
		ReportChannel:    nil,
	})
	if err != nil {
		t.Fatalf("SetZoneOptions clear: %v", err)
	}
	snap = st.ServedSnapshot()
	if _, ok := snap.ConfineToZone(zone); ok {
		t.Fatal("expected confine_to_zone override cleared")
	}
	if _, ok := snap.ReportChannel(zone); ok {
		t.Fatal("expected report_channel override cleared")
	}

	// Invalid report_channel rejected.
	bad := "."
	if _, err := st.SetZoneOptions(ctx, ZoneOptionsChange{
		Author:           "admin",
		Source:           SourceAPI,
		Zone:             ZoneKey(zone),
		SetReportChannel: true,
		ReportChannel:    &bad,
	}); err == nil {
		t.Fatal("expected root report_channel to fail")
	}

	// ValidateTransferConfig SOA timer bounds.
	if err := ValidateTransferConfig(ZoneKindSecondary, &ZoneTransferConfig{
		MinRefresh: 300, MaxRefresh: 100,
	}); err == nil {
		t.Fatal("expected min_refresh > max_refresh error")
	}
	if err := ValidateTransferConfig(ZoneKindSecondary, &ZoneTransferConfig{
		MinRetry: 300, MaxRetry: 100,
	}); err == nil {
		t.Fatal("expected min_retry > max_retry error")
	}
	if err := ValidateTransferConfig(ZoneKindSecondary, &ZoneTransferConfig{
		MinExpire: 7200, MaxExpire: 3600,
	}); err == nil {
		t.Fatal("expected min_expire > max_expire error")
	}
	if err := ValidateTransferConfig(ZoneKindSecondary, &ZoneTransferConfig{
		MinRefresh: 60, MaxRefresh: 3600, MinRetry: 30, MaxRetry: 600, MinExpire: 3600, MaxExpire: 86400,
	}); err != nil {
		t.Fatalf("valid SOA bounds rejected: %v", err)
	}
}

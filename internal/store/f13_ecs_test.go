package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestF13ViewPrivateAndMatchPrefix(t *testing.T) {
	// Parse and encode private: true and default private: false.
	vdPriv, err := ParseViewData(json.RawMessage(`{"priority":10,"networks":["192.0.2.0/24","192.0.2.128/25"],"private":true}`))
	if err != nil {
		t.Fatalf("ParseViewData(private): %v", err)
	}
	if !vdPriv.Private {
		t.Fatal("expected Private=true")
	}
	encPriv, err := EncodeViewData(vdPriv)
	if err != nil {
		t.Fatalf("EncodeViewData(private): %v", err)
	}
	vdRound, err := ParseViewData(encPriv)
	if err != nil || !vdRound.Private {
		t.Fatalf("round-trip Private = %+v, %v", vdRound, err)
	}

	vdPub, err := ParseViewData(json.RawMessage(`{"priority":20,"networks":["198.51.100.0/24"]}`))
	if err != nil {
		t.Fatalf("ParseViewData(public): %v", err)
	}
	if vdPub.Private {
		t.Fatal("expected default Private=false")
	}

	// MatchPrefix returns longest matching prefix length.
	rule := ViewRule{
		Name: "internal",
		Networks: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.0/24"),
			netip.MustParsePrefix("192.0.2.128/25"),
			netip.MustParsePrefix("2001:db8::/32"),
		},
		Private: true,
	}
	if bits, ok := rule.MatchPrefix(netip.MustParseAddr("192.0.2.10")); !ok || bits != 24 {
		t.Errorf("MatchPrefix(192.0.2.10) = (%d, %v), want (24, true)", bits, ok)
	}
	if bits, ok := rule.MatchPrefix(netip.MustParseAddr("192.0.2.200")); !ok || bits != 25 {
		t.Errorf("MatchPrefix(192.0.2.200) = (%d, %v), want (25, true)", bits, ok)
	}
	if bits, ok := rule.MatchPrefix(netip.MustParseAddr("2001:db8::1")); !ok || bits != 32 {
		t.Errorf("MatchPrefix(2001:db8::1) = (%d, %v), want (32, true)", bits, ok)
	}
	if bits, ok := rule.MatchPrefix(netip.MustParseAddr("203.0.113.1")); ok || bits != 0 {
		t.Errorf("MatchPrefix(203.0.113.1) = (%d, %v), want (0, false)", bits, ok)
	}
	if _, ok := rule.MatchPrefix(netip.Addr{}); ok {
		t.Error("invalid Addr should not match")
	}
	var nilRule *ViewRule
	if _, ok := nilRule.MatchPrefix(netip.MustParseAddr("192.0.2.1")); ok {
		t.Error("nil ViewRule should not match")
	}
	// MatchECSPrefix skips CIDRs narrower than maxBits and returns the shortest eligible match.
	ecsRule := ViewRule{
		Name: "pub",
		Networks: []netip.Prefix{
			netip.MustParsePrefix("198.51.100.0/25"),
			netip.MustParsePrefix("198.51.100.0/24"),
			netip.MustParsePrefix("198.51.0.0/16"),
			netip.MustParsePrefix("2001:db8:abcd:1200::/64"),
			netip.MustParsePrefix("2001:db8:abcd::/48"),
		},
	}
	if bits, ok := ecsRule.MatchECSPrefix(netip.MustParseAddr("198.51.100.0"), 24); !ok || bits != 16 {
		t.Errorf("MatchECSPrefix(198.51.100.0, 24) = (%d, %v), want (16, true)", bits, ok)
	}
	narrowOnly := ViewRule{
		Name:     "narrow",
		Networks: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/25"), netip.MustParsePrefix("2001:db8:abcd:1200::/64")},
	}
	if bits, ok := narrowOnly.MatchECSPrefix(netip.MustParseAddr("198.51.100.0"), 24); ok || bits != 0 {
		t.Errorf("MatchECSPrefix(/25 with max 24) = (%d, %v), want (0, false)", bits, ok)
	}
	if bits, ok := narrowOnly.MatchECSPrefix(netip.MustParseAddr("2001:db8:abcd:1200::"), 56); ok || bits != 0 {
		t.Errorf("MatchECSPrefix(/64 with max 56) = (%d, %v), want (0, false)", bits, ok)
	}
	if bits, ok := ecsRule.MatchECSPrefix(netip.MustParseAddr("::ffff:198.51.100.0"), 24); !ok || bits != 16 {
		t.Errorf("MatchECSPrefix(4in6, 24) = (%d, %v), want (16, true)", bits, ok)
	}
	if _, ok := ecsRule.MatchECSPrefix(netip.Addr{}, 24); ok {
		t.Error("invalid Addr should not match MatchECSPrefix")
	}
	if _, ok := nilRule.MatchECSPrefix(netip.MustParseAddr("198.51.100.0"), 24); ok {
		t.Error("nil ViewRule should not match MatchECSPrefix")
	}
	if (ServedSnapshot{}).ECSEnabled(name("example.com.")) {
		t.Error("zero ServedSnapshot should report ECSEnabled=false")
	}
}

func TestF13SetZoneECSAndPersistence(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	z := name("example.com.")

	// Create zone example.com and a private view.
	if _, err := s.Commit(ctx, Edit{
		Source: SourceAPI, Author: "admin",
		Items: append(
			newZone("example.com.", rr("example.com.", "www", dns.TypeA, "203.0.113.10")),
			EditItem{
				Key:   ZoneViewKey(z, "corp"),
				Value: mustEncodeView(t, ViewData{Priority: 5, Networks: []string{"192.0.2.0/24"}, Private: true}),
			},
		),
	}); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	zi, ok := s.ZoneInfo(ZoneKey(z))
	if !ok {
		t.Fatal("ZoneInfo missing")
	}
	if zi.ECSEnabled {
		t.Fatal("ECSEnabled should default to false")
	}
	if s.ServedSnapshot().ECSEnabled(z) {
		t.Fatal("ServedSnapshot.ECSEnabled should default to false")
	}
	vi, ok := s.ViewInfo(z, "corp")
	if !ok || !vi.Private {
		t.Fatalf("ViewInfo(corp) = (%+v, %v), want Private=true", vi, ok)
	}
	views := s.ServedSnapshot().Views(z)
	if len(views) != 1 || !views[0].Private {
		t.Fatalf("ServedSnapshot.Views = %+v, want Private=true", views)
	}

	// Error paths: wrong key kind, named view key, Allowed callback failure.
	if _, err := s.SetZoneECS(ctx, ZoneECSChange{
		Zone:   RRsetKey(z, z, dns.TypeA),
		Author: "admin", Source: SourceAPI,
	}); !errors.Is(err, ErrKind) {
		t.Fatalf("wrong key kind err = %v, want ErrKind", err)
	}
	if _, err := s.SetZoneECS(ctx, ZoneECSChange{
		Zone:   ZoneViewKey(z, "corp"),
		Author: "admin", Source: SourceAPI,
	}); !errors.Is(err, ErrKind) {
		t.Fatalf("named view key err = %v, want ErrKind", err)
	}
	deniedErr := errors.New("denied")
	if _, err := s.SetZoneECS(ctx, ZoneECSChange{
		Zone:    ZoneKey(z),
		Base:    zi.Version,
		Enabled: true,
		Author:  "admin",
		Source:  SourceAPI,
		Allowed: func(context.Context) error { return deniedErr },
	}); !errors.Is(err, deniedErr) {
		t.Fatalf("Allowed error = %v, want deniedErr", err)
	}

	// Enable ECS on zone.
	res, err := s.SetZoneECS(ctx, ZoneECSChange{
		Zone:    ZoneKey(z),
		Base:    zi.Version,
		Enabled: true,
		Author:  "admin",
		Source:  SourceAPI,
	})
	if err != nil {
		t.Fatalf("SetZoneECS(true): %v", err)
	}
	zi2, _ := s.ZoneInfo(ZoneKey(z))
	if !zi2.ECSEnabled {
		t.Fatal("ZoneInfo.ECSEnabled = false, want true")
	}
	if !s.ServedSnapshot().ECSEnabled(z) {
		t.Fatal("ServedSnapshot.ECSEnabled = false, want true")
	}

	// Stale base fails with ConflictError.
	if _, err := s.SetZoneECS(ctx, ZoneECSChange{
		Zone:    ZoneKey(z),
		Base:    zi.Version,
		Enabled: false,
		Author:  "admin",
		Source:  SourceAPI,
	}); err == nil {
		t.Fatal("expected ConflictError on stale base")
	} else if _, ok := errors.AsType[*ConflictError](err); !ok {
		t.Fatalf("stale SetZoneECS err = %v, want ConflictError", err)
	}

	// Non-existent zone returns ErrNotFound.
	if _, err := s.SetZoneECS(ctx, ZoneECSChange{
		Zone:    ZoneKey(name("missing.example.")),
		Base:    res.Version,
		Enabled: true,
		Author:  "admin",
		Source:  SourceAPI,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing zone SetZoneECS err = %v, want ErrNotFound", err)
	}

	// Reopen DB and verify ECSEnabled & View.Private persist.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = s2.Close() }()
	ziReopen, ok := s2.ZoneInfo(ZoneKey(z))
	if !ok || !ziReopen.ECSEnabled {
		t.Fatalf("reopened ZoneInfo = (%+v, %v), want ECSEnabled=true", ziReopen, ok)
	}
	if !s2.ServedSnapshot().ECSEnabled(z) {
		t.Fatal("reopened ServedSnapshot.ECSEnabled = false, want true")
	}
	if vi2, ok := s2.ViewInfo(z, "corp"); !ok || !vi2.Private {
		t.Fatalf("reopened ViewInfo = (%+v, %v), want Private=true", vi2, ok)
	}

	// Disable ECS again.
	if _, err := s2.SetZoneECS(ctx, ZoneECSChange{
		Zone:    ZoneKey(z),
		Base:    ziReopen.Version,
		Enabled: false,
		Author:  "admin",
		Source:  SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneECS(false): %v", err)
	}
	if s2.ServedSnapshot().ECSEnabled(z) {
		t.Fatal("ServedSnapshot.ECSEnabled should be false after disable")
	}
}

package dns

import (
	"errors"
	"net/netip"
	"testing"
)

func TestECSRoundTripAndTruncation(t *testing.T) {
	cases := []struct {
		name     string
		in       ECS
		wantPref string
		wantEff  uint8
	}{
		{
			name:     "IPv4 /32 truncated to /24",
			in:       ECS{Family: ECSFamIPv4, SourcePrefix: 32, ScopePrefix: 0, Addr: netip.MustParseAddr("198.51.100.42")},
			wantPref: "198.51.100.0/24",
			wantEff:  24,
		},
		{
			name:     "IPv4 /16 preserved",
			in:       ECS{Family: ECSFamIPv4, SourcePrefix: 16, ScopePrefix: 0, Addr: netip.MustParseAddr("198.51.0.0")},
			wantPref: "198.51.0.0/16",
			wantEff:  16,
		},
		{
			name:     "IPv4 /0 source",
			in:       ECS{Family: ECSFamIPv4, SourcePrefix: 0, ScopePrefix: 0, Addr: netip.MustParseAddr("0.0.0.0")},
			wantPref: "0.0.0.0/0",
			wantEff:  0,
		},
		{
			name:     "IPv6 /128 truncated to /56",
			in:       ECS{Family: ECSFamIPv6, SourcePrefix: 128, ScopePrefix: 0, Addr: netip.MustParseAddr("2001:db8:1234:5678::1")},
			wantPref: "2001:db8:1234:5600::/56",
			wantEff:  56,
		},
		{
			name:     "IPv6 /48 preserved",
			in:       ECS{Family: ECSFamIPv6, SourcePrefix: 48, ScopePrefix: 0, Addr: netip.MustParseAddr("2001:db8:abcd::")},
			wantPref: "2001:db8:abcd::/48",
			wantEff:  48,
		},
		{
			name:     "IPv4 /21 partial byte mask",
			in:       ECS{Family: ECSFamIPv4, SourcePrefix: 21, ScopePrefix: 21, Addr: netip.MustParseAddr("198.51.103.255")},
			wantPref: "198.51.96.0/21",
			wantEff:  21,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts, err := Options(nil).AppendECS(tc.in)
			if err != nil {
				t.Fatalf("AppendECS: %v", err)
			}
			got, found, err := opts.FirstECS()
			if err != nil || !found {
				t.Fatalf("FirstECS = (%+v, %v, %v)", got, found, err)
			}
			pref, eff := got.Truncated()
			if pref.String() != tc.wantPref || eff != tc.wantEff {
				t.Errorf("Truncated = (%s, %d), want (%s, %d)", pref, eff, tc.wantPref, tc.wantEff)
			}
		})
	}
}

func TestECSMalformedReturnsErrFormat(t *testing.T) {
	badPayloads := [][]byte{
		{},                        // too short
		{0, 1, 24},                // 3 bytes
		{0, 3, 24, 0, 1, 2, 3},    // unknown family 3
		{0, 0, 0, 0},              // unknown family 0
		{0, 1, 33, 0, 1, 2, 3, 4}, // IPv4 source > 32
		{0, 1, 24, 33, 1, 2, 3},   // IPv4 scope > 32
		{0, 2, 129, 0},            // IPv6 source > 128
		{0, 2, 56, 129, 1, 2, 3, 4, 5, 6, 7},
		{0, 1, 24, 0, 198, 51},          // too few address bytes for /24
		{0, 1, 24, 0, 198, 51, 100, 1},  // too many address bytes for /24
		{0, 1, 0, 0, 198},               // extra byte for /0
		{0, 2, 56, 0, 0x20, 0x01, 0x0d}, // truncated IPv6 /56
	}
	for i, payload := range badPayloads {
		if _, err := ParseECS(payload); !errors.Is(err, ErrFormat) {
			t.Errorf("case %d (%x): ParseECS err = %v, want ErrFormat", i, payload, err)
		}
		opts, err := Options(nil).Append(OptionECS, payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, found, err := opts.FirstECS(); !found || !errors.Is(err, ErrFormat) {
			t.Errorf("case %d: FirstECS = (found=%v, err=%v), want (true, ErrFormat)", i, found, err)
		}
	}
	// Absent ECS returns (zero, false, nil).
	opts, _ := Options(nil).AppendEDE(EDEOther, "x")
	if _, found, err := opts.FirstECS(); found || err != nil {
		t.Errorf("absent ECS: found=%v err=%v", found, err)
	}
	// Invalid family on AppendECS / AppendWire.
	if _, err := Options(nil).AppendECS(ECS{Family: 99}); !errors.Is(err, ErrOptions) {
		t.Errorf("AppendECS invalid family = %v, want ErrOptions", err)
	}
	if len((ECS{Family: 99}).AppendWire(nil)) != 0 {
		t.Error("AppendWire invalid family wrote bytes")
	}
	if pref, eff := (ECS{Family: ECSFamIPv4, SourcePrefix: 24}).Truncated(); pref.IsValid() || eff != 0 {
		t.Errorf("invalid addr Truncated = (%v, %d)", pref, eff)
	}
}

func TestECSZeroAlloc(t *testing.T) {
	in := ECS{Family: ECSFamIPv4, SourcePrefix: 28, ScopePrefix: 0, Addr: netip.MustParseAddr("198.51.100.17")}
	opts, err := Options(nil).AppendECS(in)
	if err != nil {
		t.Fatal(err)
	}
	var buf [MaxECSOptionLen]byte
	allocs := testing.AllocsPerRun(100, func() {
		ecs, found, err := opts.FirstECS()
		if !found || err != nil {
			t.Fatal("FirstECS failed")
		}
		_, eff := ecs.Truncated()
		ecs.ScopePrefix = eff
		_ = ecs.AppendWire(buf[:0])
	})
	if allocs > 0 {
		t.Errorf("ECS parse/truncate/serialize allocated %.1f allocs/op, want 0", allocs)
	}
}

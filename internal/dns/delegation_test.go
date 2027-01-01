package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func mustRData(t *testing.T, typ Type, text string) []byte {
	t.Helper()
	d, err := ParseData(typ, text, Name{})
	if err != nil {
		t.Fatalf("ParseData(%s, %q): %v", typ, text, err)
	}
	return d
}

// buildMockResponse packs a DNS wire response matching the query's ID and question.
func buildMockResponse(
	t *testing.T,
	query []byte,
	rcode RCode,
	aa, tc bool,
	answer, authority, additional []Record,
) []byte {
	t.Helper()
	var req Message
	if err := req.Unpack(query); err != nil {
		t.Fatalf("mock server failed to unpack query: %v", err)
	}
	var (
		b   Builder
		buf [4096]byte
	)
	b.Reset(buf[:], Header{
		ID:                 req.Header.ID,
		Response:           true,
		Opcode:             req.Header.Opcode,
		Authoritative:      aa,
		RecursionDesired:   req.Header.RecursionDesired,
		RecursionAvailable: req.Header.RecursionDesired,
		RCode:              rcode,
	})
	if req.HasEDNS {
		if err := b.SetEDNS(EDNS{UDPSize: delegationEDNSUDPSize}); err != nil {
			t.Fatalf("SetEDNS: %v", err)
		}
	}
	if req.HasQuestion {
		if err := b.AddQuestion(req.Question); err != nil {
			t.Fatalf("AddQuestion: %v", err)
		}
	}
	for _, r := range answer {
		if err := b.AddRecord(SectionAnswer, r); err != nil {
			t.Fatalf("AddRecord answer: %v", err)
		}
	}
	for _, r := range authority {
		if err := b.AddRecord(SectionAuthority, r); err != nil {
			t.Fatalf("AddRecord authority: %v", err)
		}
	}
	for _, r := range additional {
		if err := b.AddRecord(SectionAdditional, r); err != nil {
			t.Fatalf("AddRecord additional: %v", err)
		}
	}
	if tc {
		b.Header.Truncated = true
	}
	raw, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return slices.Clone(raw)
}

func rrNS(t *testing.T, owner, target string) Record {
	t.Helper()
	return Record{Name: mustName(t, owner), Type: TypeNS, Class: ClassIN, TTL: 3600, Data: mustRData(t, TypeNS, target)}
}

func rrA(t *testing.T, owner, ip string) Record {
	t.Helper()
	return Record{Name: mustName(t, owner), Type: TypeA, Class: ClassIN, TTL: 3600, Data: mustRData(t, TypeA, ip)}
}

func rrAAAA(t *testing.T, owner, ip string) Record {
	t.Helper()
	return Record{Name: mustName(t, owner), Type: TypeAAAA, Class: ClassIN, TTL: 3600, Data: mustRData(t, TypeAAAA, ip)}
}

func rrSOA(t *testing.T, owner string, serial uint32) Record {
	t.Helper()
	soa := SOA{
		MName:   mustName(t, "ns1."+owner),
		RName:   mustName(t, "hostmaster."+owner),
		Serial:  serial,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minimum: 300,
	}
	return Record{Name: mustName(t, owner), Type: TypeSOA, Class: ClassIN, TTL: 3600, Data: soa.AppendData(nil)}
}

func rrTXT(t *testing.T, owner string, quotedStrings string) Record {
	t.Helper()
	return Record{Name: mustName(t, owner), Type: TypeTXT, Class: ClassIN, TTL: 60, Data: mustRData(t, TypeTXT, quotedStrings)}
}

func rrCNAME(t *testing.T, owner, target string) Record {
	t.Helper()
	return Record{Name: mustName(t, owner), Type: TypeCNAME, Class: ClassIN, TTL: 300, Data: mustRData(t, TypeCNAME, target)}
}

// --- Root Hints Tests ---

func TestDefaultRootHints(t *testing.T) {
	hints := DefaultRootHints()
	if len(hints) != 13 {
		t.Fatalf("got %d root hints, want 13", len(hints))
	}
	wantA := netip.MustParseAddr("198.41.0.4")
	wantB4 := netip.MustParseAddr("170.247.170.2")
	wantB6 := netip.MustParseAddr("2801:1b8:10::b")
	if !hints[0].Name.Equal(mustName(t, "a.root-servers.net.")) || !slices.Contains(hints[0].Addrs, wantA) {
		t.Fatalf("unexpected a.root-servers.net hint: %+v", hints[0])
	}
	if !hints[1].Name.Equal(mustName(t, "b.root-servers.net.")) ||
		!slices.Contains(hints[1].Addrs, wantB4) || !slices.Contains(hints[1].Addrs, wantB6) {
		t.Fatalf("unexpected b.root-servers.net hint: %+v", hints[1])
	}
	for i, h := range hints {
		if len(h.Addrs) != 2 || !h.Addrs[0].Is4() || !h.Addrs[1].Is6() {
			t.Fatalf("hint[%d] (%s) expected 1 IPv4 + 1 IPv6, got %v", i, h.Name, h.Addrs)
		}
	}
	// Mutating returned copy must not affect embedded defaults.
	hints[0].Addrs[0] = netip.MustParseAddr("127.0.0.1")
	fresh := DefaultRootHints()
	if fresh[0].Addrs[0] != wantA {
		t.Fatalf("DefaultRootHints returned aliased slice")
	}
}

func TestParseRootHintsAndFile(t *testing.T) {
	const sample = `
; IANA named.root style sample
$TTL 3600000
.                        3600000      NS    A.ROOT-SERVERS.NET.
                         3600000  IN  NS    B.ROOT-SERVERS.NET.
A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4 ; IPv4 comment
                         IN 3600000   AAAA  2001:503:ba3e::2:30
A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4 ; duplicate ignored
B.ROOT-SERVERS.NET.                   A     170.247.170.2
B.ROOT-SERVERS.NET.      IN           AAAA  2801:1b8:10::b
other.example.           3600         NS    ns1.other.example.
`
	hints, err := ParseRootHints(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("ParseRootHints: %v", err)
	}
	if len(hints) != 2 {
		t.Fatalf("got %d hints, want 2", len(hints))
	}
	if len(hints[0].Addrs) != 2 || len(hints[1].Addrs) != 2 {
		t.Fatalf("unexpected addresses: %+v", hints)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "named.root")
	if err := os.WriteFile(path, []byte(sample), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	fileHints, err := ParseRootHintsFile(path)
	if err != nil {
		t.Fatalf("ParseRootHintsFile: %v", err)
	}
	if len(fileHints) != 2 {
		t.Fatalf("got %d hints from file, want 2", len(fileHints))
	}

	if _, err := ParseRootHintsFile(filepath.Join(dir, "missing.root")); err == nil {
		t.Fatalf("expected error for missing file")
	}
}

func TestParseRootHintsErrors(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantErr error
	}{
		{"empty", "; only comment\n\n", ErrNoRootHints},
		{"ns without glue", ". 3600 NS a.root-servers.net.\n", ErrNoRootHints},
		{"indented first line", "  3600 NS a.root-servers.net.\n", ErrRootHintsInvalid},
		{"bad owner", ".. 3600 NS a.root-servers.net.\n", ErrRootHintsInvalid},
		{"bad ttl overflow", ". 999999999999 NS a.root-servers.net.\n", ErrRootHintsInvalid},
		{"missing type", ". 3600 IN\n", ErrRootHintsInvalid},
		{"invalid type", ". 3600 NOTATYPE a.root-servers.net.\n", ErrRootHintsInvalid},
		{"missing rdata", ". 3600 NS\n", ErrRootHintsInvalid},
		{"trailing tokens", ". 3600 NS a.root-servers.net. extra\n", ErrRootHintsInvalid},
		{"invalid ns target", ". 3600 NS ..\n", ErrRootHintsInvalid},
		{"invalid ip", ". 3600 NS a.root.\na.root. 3600 A not-an-ip\n", ErrRootHintsInvalid},
		{"ipv6 in A", ". 3600 NS a.root.\na.root. 3600 A 2001:db8::1\n", ErrRootHintsInvalid},
		{"ipv4 in AAAA", ". 3600 NS a.root.\na.root. 3600 AAAA 192.0.2.1\n", ErrRootHintsInvalid},
		{"ipv4-mapped in AAAA", ". 3600 NS a.root.\na.root. 3600 AAAA ::ffff:192.0.2.1\n", ErrRootHintsInvalid},
		{"unspecified ip", ". 3600 NS a.root.\na.root. 3600 A 0.0.0.0\n", ErrRootHintsInvalid},
		{"multicast ip", ". 3600 NS a.root.\na.root. 3600 A 224.0.0.1\n", ErrRootHintsInvalid},
		{"broadcast ip", ". 3600 NS a.root.\na.root. 3600 A 255.255.255.255\n", ErrRootHintsInvalid},
		{"zoned ipv6", ". 3600 NS a.root.\na.root. 3600 AAAA fe80::1%eth0\n", ErrRootHintsInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseRootHints(strings.NewReader(tc.content))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseRootHints(%s): got err=%v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}

	// Oversized file protection.
	oversized := strings.Repeat("; padding\n", (maxRootHintsBytes/10)+5)
	if _, err := ParseRootHints(strings.NewReader(oversized)); !errors.Is(err, ErrRootHintsTooLarge) {
		t.Fatalf("oversized hints: got err=%v, want %v", err, ErrRootHintsTooLarge)
	}

	// Too many root servers.
	var manyNS strings.Builder
	for i := range maxRootHintServers + 1 {
		manyNS.WriteString(". 3600 NS r")
		manyNS.WriteString(strings.Repeat("a", 1))
		manyNS.WriteByte(byte('0' + (i / 10)))
		manyNS.WriteByte(byte('0' + (i % 10)))
		manyNS.WriteString(".root.test.\n")
	}
	if _, err := ParseRootHints(strings.NewReader(manyNS.String())); !errors.Is(err, ErrRootHintsInvalid) {
		t.Fatalf("too many servers: got err=%v, want %v", err, ErrRootHintsInvalid)
	}

	// Too many addresses per server.
	var manyAddrs strings.Builder
	manyAddrs.WriteString(". 3600 NS r1.root.test.\n")
	for i := range maxRootHintAddrs + 1 {
		manyAddrs.WriteString("r1.root.test. 3600 A 192.0.2.")
		manyAddrs.WriteString(string(rune('0' + (i+1)/10)))
		manyAddrs.WriteString(string(rune('0' + (i+1)%10)))
		manyAddrs.WriteByte('\n')
	}
	if _, err := ParseRootHints(strings.NewReader(manyAddrs.String())); !errors.Is(err, ErrRootHintsInvalid) {
		t.Fatalf("too many addrs: got err=%v, want %v", err, ErrRootHintsInvalid)
	}
}

// --- Delegation Mode & Config Tests ---

func TestDelegationConfigValidation(t *testing.T) {
	mode, err := ParseDelegationMode("")
	if err != nil || mode != DelegationModeIterative {
		t.Fatalf("empty mode: got (%q, %v)", mode, err)
	}
	if _, err := ParseDelegationMode("bogus"); !errors.Is(err, ErrInvalidDelegationMode) {
		t.Fatalf("invalid mode: got %v", err)
	}
	if _, err := NewDelegationChecker(DelegationConfig{Mode: "bogus"}); !errors.Is(err, ErrInvalidDelegationMode) {
		t.Fatalf("NewDelegationChecker bogus: got %v", err)
	}
	if _, err := NewDelegationChecker(DelegationConfig{Mode: DelegationModeResolvers}); !errors.Is(err, ErrNoResolvers) {
		t.Fatalf("resolvers empty: got %v", err)
	}
	if _, err := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeResolvers,
		Resolvers: []string{"not-an-ip"},
	}); err == nil {
		t.Fatalf("expected error for invalid resolver addr")
	}
	if _, err := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeResolvers,
		Resolvers: []string{"0.0.0.0:53"},
	}); err == nil {
		t.Fatalf("expected error for unspecified resolver addr")
	}
	if _, err := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeResolvers,
		Resolvers: []string{"0.0.0.0"},
	}); err == nil {
		t.Fatalf("expected error for unspecified bare resolver IP")
	}
	if _, err := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeResolvers,
		Resolvers: []string{"   "},
	}); !errors.Is(err, ErrNoResolvers) {
		t.Fatalf("expected ErrNoResolvers for blank resolver, got %v", err)
	}
	if _, err := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: []RootHint{{Name: mustName(t, "bad.root."), Addrs: []netip.Addr{netip.MustParseAddr("0.0.0.0")}}},
	}); !errors.Is(err, ErrNoRootHints) {
		t.Fatalf("expected ErrNoRootHints, got %v", err)
	}
	if _, err := NewDelegationChecker(DelegationConfig{
		Mode:          DelegationModeIterative,
		RootHintsFile: filepath.Join(t.TempDir(), "nonexistent.root"),
	}); err == nil {
		t.Fatalf("expected error for missing RootHintsFile")
	}

	// Valid clamping of MaxHops > 16, MaxQueries > cap, PerQueryTimeout > Timeout, and RootHintsFile loading.
	hintsFile := filepath.Join(t.TempDir(), "hints.root")
	if err := os.WriteFile(hintsFile, []byte(". 3600 NS a.root.\na.root. 3600 A 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	chk, err := NewDelegationChecker(DelegationConfig{
		Mode:            DelegationModeIterative,
		RootHintsFile:   hintsFile,
		Timeout:         1 * time.Second,
		PerQueryTimeout: 5 * time.Second,
		MaxHops:         99,
		MaxQueries:      999,
	})
	if err != nil {
		t.Fatalf("NewDelegationChecker valid: %v", err)
	}
	if chk.Mode() != DelegationModeIterative || chk.maxHops != MaxDelegationHops ||
		chk.maxQueries != maxDelegationQueriesCap || chk.perQueryTimeout != 1*time.Second {
		t.Fatalf("unexpected clamped config: hops=%d queries=%d perQuery=%v", chk.maxHops, chk.maxQueries, chk.perQueryTimeout)
	}
}

func TestDelegationModeDisabled(t *testing.T) {
	chk, err := NewDelegationChecker(DelegationConfig{Mode: DelegationModeDisabled})
	if err != nil {
		t.Fatalf("NewDelegationChecker: %v", err)
	}
	res, err := chk.CheckDelegation(context.Background(), mustName(t, "example.com."), []Name{mustName(t, "ns1.example.com.")})
	if err != nil {
		t.Fatalf("CheckDelegation disabled: %v", err)
	}
	if !res.Delegated || res.Mode != DelegationModeDisabled {
		t.Fatalf("unexpected disabled result: %+v", res)
	}
	if _, err := chk.LookupTXT(context.Background(), mustName(t, "_acme-challenge.example.com.")); !errors.Is(err, ErrDelegationDisabled) {
		t.Fatalf("LookupTXT disabled: got err=%v, want %v", err, ErrDelegationDisabled)
	}
}

// --- Iterative Mode Tests ---

func testSingleRootHints(t *testing.T) []RootHint {
	t.Helper()
	return []RootHint{{
		Name:  mustName(t, "a.root-servers.net."),
		Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
	}}
}

func TestDelegationIterativeRootToTLDToAuthWithGlueAndSOA(t *testing.T) {
	const (
		rootV4 = "192.0.2.1:53"
		tldV4  = "192.0.2.10:53"
		authV6 = "[2001:db8::53]:53"
	)

	exchange := func(_ context.Context, addr string, query []byte, useTCP bool) ([]byte, error) {
		var req Message
		if err := req.Unpack(query); err != nil {
			t.Fatalf("unpack query: %v", err)
		}
		if req.Header.RecursionDesired {
			t.Errorf("iterative mode must set RD=0")
		}
		if !req.HasEDNS || req.EDNS.UDPSize != 1232 {
			t.Errorf("iterative mode must set EDNS0 1232B, got HasEDNS=%v UDPSize=%d", req.HasEDNS, req.EDNS.UDPSize)
		}
		if useTCP {
			t.Errorf("unexpected TCP fallback without TC=1")
		}

		switch addr {
		case rootV4:
			return buildMockResponse(t, query, RCodeNoError, false, false, nil,
				[]Record{rrNS(t, "com.", "a.gtld-servers.net.")},
				[]Record{rrA(t, "a.gtld-servers.net.", "192.0.2.10")},
			), nil
		case tldV4:
			return buildMockResponse(t, query, RCodeNoError, false, false, nil,
				[]Record{
					rrNS(t, "example.com.", "ns1.example.com."),
					rrNS(t, "example.com.", "ns2.example.com."),
				},
				// IPv6-only glue for child NS + out-of-bailiwick poison that must be ignored.
				[]Record{
					rrAAAA(t, "ns1.example.com.", "2001:db8::53"),
					rrA(t, "poison.other.org.", "198.51.100.99"),
				},
			), nil
		case authV6:
			switch req.Question.Type {
			case TypeNS:
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{
						rrNS(t, "example.com.", "ns1.example.com."),
						rrNS(t, "example.com.", "ns2.example.com."),
					}, nil, nil,
				), nil
			case TypeSOA:
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{rrSOA(t, "example.com.", 2026123101)}, nil, nil,
				), nil
			}
		}
		return nil, errors.New("unexpected server " + addr)
	}

	chk, err := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange:  exchange,
	})
	if err != nil {
		t.Fatalf("NewDelegationChecker: %v", err)
	}

	// 1. Expected NS matches completely (case-insensitive).
	res, err := chk.CheckDelegation(context.Background(), mustName(t, "EXAMPLE.COM."), []Name{
		mustName(t, "NS1.EXAMPLE.COM."),
		mustName(t, "ns2.example.com."),
	})
	if err != nil {
		t.Fatalf("CheckDelegation NS: %v", err)
	}
	if !res.Delegated || len(res.MatchedNS) != 2 || len(res.MissingNS) != 0 || res.Hops != 3 {
		t.Fatalf("unexpected NS delegation result: %+v", res)
	}

	// 2. Expected NS partially missing -> Delegated=false with diagnostic.
	resMiss, err := chk.CheckDelegation(context.Background(), mustName(t, "example.com."), []Name{
		mustName(t, "ns1.example.com."),
		mustName(t, "ns3.example.com."),
	})
	if err != nil {
		t.Fatalf("CheckDelegation missing NS: %v", err)
	}
	if resMiss.Delegated || len(resMiss.MissingNS) != 1 || !strings.Contains(resMiss.Reason, "ns3.example.com.") {
		t.Fatalf("unexpected missing NS result: %+v", resMiss)
	}

	// 3. Empty expectedNS -> falls back to authoritative SOA verification.
	resSOA, err := chk.CheckDelegation(context.Background(), mustName(t, "example.com."), nil)
	if err != nil {
		t.Fatalf("CheckDelegation SOA: %v", err)
	}
	if !resSOA.Delegated || !resSOA.HasSOA || resSOA.SOASerial != 2026123101 {
		t.Fatalf("unexpected SOA result: %+v", resSOA)
	}
}

func TestDelegationIterativeOutOfBailiwickNSAndTCPFallback(t *testing.T) {
	const (
		rootV4       = "192.0.2.1:53"
		orgTLD       = "192.0.2.20:53"
		netTLD       = "192.0.2.30:53"
		providerAuth = "192.0.2.40:53"
		targetAuthV6 = "[2001:db8:cafe::1]:53"
	)

	var tcpCalls atomic.Int32
	exchange := func(_ context.Context, addr string, query []byte, useTCP bool) ([]byte, error) {
		var req Message
		if err := req.Unpack(query); err != nil {
			t.Fatal(err)
		}
		if useTCP {
			tcpCalls.Add(1)
		}

		switch addr {
		case rootV4:
			if req.Question.Name.IsSubdomainOf(mustName(t, "org.")) {
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "org.", "a0.org.afilias-nst.info.")},
					[]Record{rrA(t, "a0.org.afilias-nst.info.", "192.0.2.20")},
				), nil
			}
			if req.Question.Name.IsSubdomainOf(mustName(t, "net.")) {
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "net.", "a.gtld-servers.net.")},
					[]Record{rrA(t, "a.gtld-servers.net.", "192.0.2.30")},
				), nil
			}
		case orgTLD:
			// Referral to out-of-bailiwick NS (no glue provided!).
			return buildMockResponse(t, query, RCodeNoError, false, false, nil,
				[]Record{rrNS(t, "example.org.", "ns1.udns-provider.net.")},
				nil,
			), nil
		case netTLD:
			return buildMockResponse(t, query, RCodeNoError, false, false, nil,
				[]Record{rrNS(t, "udns-provider.net.", "ns0.udns-provider.net.")},
				[]Record{rrA(t, "ns0.udns-provider.net.", "192.0.2.40")},
			), nil
		case providerAuth:
			// IPv6-only NS: NODATA on A, AAAA returns 2001:db8:cafe::1!
			if req.Question.Type == TypeA {
				return buildMockResponse(t, query, RCodeNoError, true, false, nil,
					[]Record{rrSOA(t, "udns-provider.net.", 1)}, nil,
				), nil
			}
			if req.Question.Type == TypeAAAA {
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{rrAAAA(t, "ns1.udns-provider.net.", "2001:db8:cafe::1")}, nil, nil,
				), nil
			}
		case targetAuthV6:
			// Simulate UDP truncation (TC=1) -> must retry over TCP!
			if !useTCP {
				return buildMockResponse(t, query, RCodeNoError, true, true, nil, nil, nil), nil
			}
			if req.Question.Type == TypeNS {
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{rrNS(t, "example.org.", "ns1.udns-provider.net.")}, nil, nil,
				), nil
			}
			if req.Question.Type == TypeTXT {
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{
						rrTXT(t, "_acme-challenge.example.org.", `"token-apex-1"`),
						rrTXT(t, "_acme-challenge.example.org.", `"token-wild-" "part2"`),
					}, nil, nil,
				), nil
			}
		}
		return nil, errors.New("unexpected query to " + addr)
	}

	chk, err := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange:  exchange,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := chk.CheckDelegation(context.Background(), mustName(t, "example.org."), []Name{mustName(t, "ns1.udns-provider.net.")})
	if err != nil {
		t.Fatalf("CheckDelegation out-of-bailiwick: %v", err)
	}
	if !res.Delegated {
		t.Fatalf("expected Delegated=true, got %+v", res)
	}
	if tcpCalls.Load() != 1 {
		t.Fatalf("expected 1 TCP fallback call, got %d", tcpCalls.Load())
	}

	// LookupTXT with multiple TXT records (including multi-string TXT concatenation) + TCP fallback.
	txts, err := chk.LookupTXT(context.Background(), mustName(t, "_acme-challenge.example.org."))
	if err != nil {
		t.Fatalf("LookupTXT: %v", err)
	}
	want := []string{"token-apex-1", "token-wild-part2"}
	if !slices.Equal(txts, want) {
		t.Fatalf("LookupTXT got %v, want %v", txts, want)
	}
	if tcpCalls.Load() != 2 {
		t.Fatalf("expected 2 total TCP fallback calls, got %d", tcpCalls.Load())
	}
}

func TestDelegationIterativeCNAMEDelegationAndLoop(t *testing.T) {
	const (
		rootV4 = "192.0.2.1:53"
		authA  = "192.0.2.50:53"
		authB  = "192.0.2.60:53"
	)

	// 1. Valid cross-zone CNAME delegation for _acme-challenge.
	exchange := func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
		var req Message
		_ = req.Unpack(query)
		switch addr {
		case rootV4:
			if req.Question.Name.IsSubdomainOf(mustName(t, "a.test.")) {
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "a.test.", "ns1.a.test.")},
					[]Record{rrA(t, "ns1.a.test.", "192.0.2.50")},
				), nil
			}
			return buildMockResponse(t, query, RCodeNoError, false, false, nil,
				[]Record{rrNS(t, "b.test.", "ns1.b.test.")},
				[]Record{rrA(t, "ns1.b.test.", "192.0.2.60")},
			), nil
		case authA:
			return buildMockResponse(t, query, RCodeNoError, true, false,
				[]Record{rrCNAME(t, "_acme-challenge.a.test.", "_acme.b.test.")}, nil, nil,
			), nil
		case authB:
			return buildMockResponse(t, query, RCodeNoError, true, false,
				[]Record{rrTXT(t, "_acme.b.test.", `"delegated-txt-token"`)}, nil, nil,
			), nil
		}
		return nil, errors.New("unexpected")
	}

	chk, err := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange:  exchange,
	})
	if err != nil {
		t.Fatal(err)
	}
	txts, err := chk.LookupTXT(context.Background(), mustName(t, "_acme-challenge.a.test."))
	if err != nil {
		t.Fatalf("LookupTXT CNAME: %v", err)
	}
	if !slices.Equal(txts, []string{"delegated-txt-token"}) {
		t.Fatalf("got %v", txts)
	}

	// 2. CNAME loop detected!
	loopExchange := func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
		var req Message
		_ = req.Unpack(query)
		if addr == rootV4 {
			return buildMockResponse(t, query, RCodeNoError, false, false, nil,
				[]Record{rrNS(t, "loop.test.", "ns1.loop.test.")},
				[]Record{rrA(t, "ns1.loop.test.", "192.0.2.50")},
			), nil
		}
		if req.Question.Name.Equal(mustName(t, "c1.loop.test.")) {
			return buildMockResponse(t, query, RCodeNoError, true, false,
				[]Record{rrCNAME(t, "c1.loop.test.", "c2.loop.test.")}, nil, nil,
			), nil
		}
		return buildMockResponse(t, query, RCodeNoError, true, false,
			[]Record{rrCNAME(t, "c2.loop.test.", "c1.loop.test.")}, nil, nil,
		), nil
	}
	chkLoop, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange:  loopExchange,
	})
	if _, err := chkLoop.LookupTXT(context.Background(), mustName(t, "c1.loop.test.")); !errors.Is(err, ErrDelegationLoop) {
		t.Fatalf("expected ErrDelegationLoop for CNAME cycle, got %v", err)
	}
}

func TestDelegationIterativeFailuresServFailLoopMaxHopsNXDomain(t *testing.T) {
	// 1. SERVFAIL from all servers.
	chkSF, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
			return buildMockResponse(t, query, RCodeServFail, false, false, nil, nil, nil), nil
		},
	})
	res, err := chkSF.CheckDelegation(context.Background(), mustName(t, "broken.example."), []Name{mustName(t, "ns1.broken.example.")})
	if !errors.Is(err, ErrServFail) || res.Delegated {
		t.Fatalf("SERVFAIL: got res=%+v err=%v", res, err)
	}

	// 2. Referral loop (child refers back to same zone without AA).
	chkRefLoop, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			if addr == "192.0.2.1:53" {
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "com.", "ns1.com.")},
					[]Record{rrA(t, "ns1.com.", "192.0.2.10")},
				), nil
			}
			// Lame referral back to com.
			return buildMockResponse(t, query, RCodeNoError, false, false, nil,
				[]Record{rrNS(t, "com.", "ns1.com.")},
				[]Record{rrA(t, "ns1.com.", "192.0.2.10")},
			), nil
		},
	})
	if _, err := chkRefLoop.CheckDelegation(context.Background(), mustName(t, "example.com."), []Name{mustName(t, "ns1.example.com.")}); !errors.Is(err, ErrDelegationLoop) {
		t.Fatalf("referral loop: got err=%v, want %v", err, ErrDelegationLoop)
	}

	// 3. Exceeding MaxDelegationHops (16 hops deep delegation chain).
	labels := make([]string, 20)
	for i := range labels {
		labels[i] = string(rune('a' + i))
	}
	deepZone := strings.Join(labels, ".") + "."
	chkHops, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			// Each IP 192.0.2.<k> delegates one label deeper.
			ap := netip.MustParseAddrPort(addr)
			b := ap.Addr().As4()
			level := int(b[3]) // 1 -> 1 label, 2 -> 2 labels, ...
			sub := strings.Join(labels[len(labels)-level:], ".") + "."
			nextIP := netip.AddrFrom4([4]byte{192, 0, 2, byte((level + 1) & 0xff)}).String()
			ns := "ns." + sub
			return buildMockResponse(t, query, RCodeNoError, false, false, nil,
				[]Record{rrNS(t, sub, ns)},
				[]Record{rrA(t, ns, nextIP)},
			), nil
		},
	})
	if _, err := chkHops.CheckDelegation(context.Background(), mustName(t, deepZone), []Name{mustName(t, "ns."+deepZone)}); !errors.Is(err, ErrMaxHops) {
		t.Fatalf("max hops: got err=%v, want %v", err, ErrMaxHops)
	}

	// 4. MaxQueries exceeded.
	chkMaxQ, _ := NewDelegationChecker(DelegationConfig{
		Mode:       DelegationModeIterative,
		RootHints:  testSingleRootHints(t),
		MaxQueries: 1,
		Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
			return buildMockResponse(t, query, RCodeRefused, false, false, nil, nil, nil), nil
		},
	})
	if _, err := chkMaxQ.CheckDelegation(context.Background(), mustName(t, "example.com."), []Name{mustName(t, "ns1.example.com.")}); !errors.Is(err, ErrMaxQueries) {
		t.Fatalf("max queries: got err=%v, want %v", err, ErrMaxQueries)
	}

	// 5. NXDOMAIN on CheckDelegation and LookupTXT.
	chkNX, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
			return buildMockResponse(t, query, RCodeNXDomain, true, false, nil, nil, nil), nil
		},
	})
	resNX, err := chkNX.CheckDelegation(context.Background(), mustName(t, "missing.test."), []Name{mustName(t, "ns1.missing.test.")})
	if err != nil || resNX.Delegated || !strings.Contains(resNX.Reason, "NXDOMAIN") {
		t.Fatalf("NXDOMAIN delegation: res=%+v err=%v", resNX, err)
	}
	txtsNX, err := chkNX.LookupTXT(context.Background(), mustName(t, "_acme-challenge.missing.test."))
	if err != nil || len(txtsNX) != 0 {
		t.Fatalf("NXDOMAIN LookupTXT: txts=%v err=%v", txtsNX, err)
	}

	// 6. Malformed response / ID mismatch rejected.
	chkBadID, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
			resp := buildMockResponse(t, query, RCodeNoError, true, false, nil, nil, nil)
			resp[0] ^= 0xff // corrupt ID
			return resp, nil
		},
	})
	if _, err := chkBadID.CheckDelegation(context.Background(), mustName(t, "example.com."), nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("ID mismatch: got err=%v, want %v", err, ErrFormat)
	}
}

// --- Resolvers Mode Tests ---

func TestDelegationResolversModeConsensusAndDivergence(t *testing.T) {
	resolvers := []string{"1.1.1.1", "8.8.8.8:53", "9.9.9.9:53"}

	// 1. 2/3 consensus passes (1 returns SERVFAIL, 2 agree).
	chk, err := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeResolvers,
		Resolvers: resolvers,
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			var req Message
			_ = req.Unpack(query)
			if !req.Header.RecursionDesired {
				t.Errorf("resolvers mode must set RD=1")
			}
			if addr == "9.9.9.9:53" {
				return buildMockResponse(t, query, RCodeServFail, false, false, nil, nil, nil), nil
			}
			switch req.Question.Type {
			case TypeNS:
				return buildMockResponse(t, query, RCodeNoError, false, false,
					[]Record{
						rrNS(t, "example.com.", "ns1.udns.test."),
						rrNS(t, "example.com.", "ns2.udns.test."),
					}, nil, nil,
				), nil
			case TypeSOA:
				return buildMockResponse(t, query, RCodeNoError, false, false,
					[]Record{rrSOA(t, "example.com.", 42)}, nil, nil,
				), nil
			case TypeTXT:
				if addr == "1.1.1.1:53" {
					return buildMockResponse(t, query, RCodeNoError, false, false,
						[]Record{
							rrTXT(t, "_acme-challenge.example.com.", `"tok-a"`),
							rrTXT(t, "_acme-challenge.example.com.", `"tok-b"`),
							rrTXT(t, "_acme-challenge.example.com.", `"tok-only-1"`),
						}, nil, nil,
					), nil
				}
				return buildMockResponse(t, query, RCodeNoError, false, false,
					[]Record{
						rrTXT(t, "_acme-challenge.example.com.", `"tok-a"`),
						rrTXT(t, "_acme-challenge.example.com.", `"tok-b"`),
					}, nil, nil,
				), nil
			}
			return nil, errors.New("unexpected type")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	resNS, err := chk.CheckDelegation(context.Background(), mustName(t, "example.com."), []Name{
		mustName(t, "ns1.udns.test."),
		mustName(t, "ns2.udns.test."),
	})
	if err != nil || !resNS.Delegated || resNS.Queries != 3 {
		t.Fatalf("resolvers NS consensus: res=%+v err=%v", resNS, err)
	}

	resSOA, err := chk.CheckDelegation(context.Background(), mustName(t, "example.com."), nil)
	if err != nil || !resSOA.Delegated || !resSOA.HasSOA || resSOA.SOASerial != 42 {
		t.Fatalf("resolvers SOA consensus: res=%+v err=%v", resSOA, err)
	}

	txts, err := chk.LookupTXT(context.Background(), mustName(t, "_acme-challenge.example.com."))
	if err != nil {
		t.Fatalf("resolvers LookupTXT: %v", err)
	}
	if !slices.Equal(txts, []string{"tok-a", "tok-b"}) {
		t.Fatalf("resolvers LookupTXT consensus got %v, want [tok-a tok-b]", txts)
	}

	// 2. Divergence: only 1/3 matches expected NS -> Delegated=false.
	chkDiv, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeResolvers,
		Resolvers: resolvers,
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			if addr == "1.1.1.1:53" {
				return buildMockResponse(t, query, RCodeNoError, false, false,
					[]Record{rrNS(t, "example.com.", "ns1.udns.test.")}, nil, nil,
				), nil
			}
			return buildMockResponse(t, query, RCodeNoError, false, false,
				[]Record{rrNS(t, "example.com.", "ns1.old-provider.test.")}, nil, nil,
			), nil
		},
	})
	resDiv, err := chkDiv.CheckDelegation(context.Background(), mustName(t, "example.com."), []Name{mustName(t, "ns1.udns.test.")})
	if err != nil || resDiv.Delegated || !strings.Contains(resDiv.Reason, "consensus not met") {
		t.Fatalf("resolvers divergence: res=%+v err=%v", resDiv, err)
	}

	// 3. All resolvers return SERVFAIL -> ErrServFail.
	chkAllSF, _ := NewDelegationChecker(DelegationConfig{
		Mode:         DelegationModeResolvers,
		Resolvers:    []string{"1.1.1.1:53", "8.8.8.8:53"},
		MinConsensus: 5, // clamped to 2
		Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
			return buildMockResponse(t, query, RCodeServFail, false, false, nil, nil, nil), nil
		},
	})
	if _, err := chkAllSF.CheckDelegation(context.Background(), mustName(t, "example.com."), nil); !errors.Is(err, ErrServFail) {
		t.Fatalf("all SERVFAIL CheckDelegation: got %v", err)
	}
	if _, err := chkAllSF.LookupTXT(context.Background(), mustName(t, "_acme-challenge.example.com.")); !errors.Is(err, ErrServFail) {
		t.Fatalf("all SERVFAIL LookupTXT: got %v", err)
	}
}

// --- Real Loopback UDP + TCP Transport Tests (zero external network) ---

func TestDefaultExchangeLoopbackUDPAndTCPFallback(t *testing.T) {
	// Start a local UDP socket and TCP listener on loopback.
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer func() { _ = pc.Close() }()

	udpAddr, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("expected *net.UDPAddr, got %T", pc.LocalAddr())
	}
	ln, err := lc.Listen(context.Background(), "tcp4", udpAddr.String())
	if err != nil {
		// If the exact port is busy on TCP, open another port and test TCP directly.
		ln, err = lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen tcp4: %v", err)
		}
	}
	defer func() { _ = ln.Close() }()

	samePort := ln.Addr().String() == udpAddr.String()

	// Serve one UDP packet: if samePort, return TC=1 to trigger TCP fallback; else return full answer.
	go func() {
		buf := make([]byte, 2048)
		n, remote, rerr := pc.ReadFrom(buf)
		if rerr != nil {
			return
		}
		var resp []byte
		if samePort {
			resp = buildMockResponse(t, buf[:n], RCodeNoError, true, true, nil, nil, nil)
		} else {
			resp = buildMockResponse(t, buf[:n], RCodeNoError, true, false,
				[]Record{rrTXT(t, "_acme-challenge.loopback.test.", `"udp-ok"`)}, nil, nil,
			)
		}
		_, _ = pc.WriteTo(resp, remote)
	}()

	// Serve one TCP connection with 2-byte length framing.
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		var lenBuf [2]byte
		if _, rerr := io.ReadFull(conn, lenBuf[:]); rerr != nil {
			return
		}
		qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		q := make([]byte, qLen)
		if _, rerr := io.ReadFull(conn, q); rerr != nil {
			return
		}
		resp := buildMockResponse(t, q, RCodeNoError, true, false,
			[]Record{rrTXT(t, "_acme-challenge.loopback.test.", `"tcp-ok"`)}, nil, nil,
		)
		frame := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)&0xffff))
		copy(frame[2:], resp)
		_, _ = conn.Write(frame)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if samePort {
		chk, err := NewDelegationChecker(DelegationConfig{
			Mode:            DelegationModeResolvers,
			Resolvers:       []string{udpAddr.String()},
			Timeout:         3 * time.Second,
			PerQueryTimeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		txts, err := chk.LookupTXT(ctx, mustName(t, "_acme-challenge.loopback.test."))
		if err != nil {
			t.Fatalf("LookupTXT loopback UDP->TCP: %v", err)
		}
		if !slices.Equal(txts, []string{"tcp-ok"}) {
			t.Fatalf("got %v, want [tcp-ok]", txts)
		}
	} else {
		// Exercise UDP and TCP paths independently on their respective loopback ports.
		wire, err := buildQueryMessage(0x1234, mustName(t, "_acme-challenge.loopback.test."), TypeTXT, true)
		if err != nil {
			t.Fatal(err)
		}
		udpResp, err := defaultExchange(ctx, udpAddr.String(), wire, false)
		if err != nil {
			t.Fatalf("defaultExchange UDP: %v", err)
		}
		if _, err := unpackAndVerifyResponse(udpResp, 0x1234, mustName(t, "_acme-challenge.loopback.test."), TypeTXT); err != nil {
			t.Fatalf("unpack UDP: %v", err)
		}
		tcpResp, err := defaultExchange(ctx, ln.Addr().String(), wire, true)
		if err != nil {
			t.Fatalf("defaultExchange TCP: %v", err)
		}
		if _, err := unpackAndVerifyResponse(tcpResp, 0x1234, mustName(t, "_acme-challenge.loopback.test."), TypeTXT); err != nil {
			t.Fatalf("unpack TCP: %v", err)
		}
	}

	// Reject oversized wire query in defaultExchange.
	if _, err := defaultExchange(ctx, udpAddr.String(), make([]byte, MaxMessageLen+1), false); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("oversized query: got %v, want ErrNoSpace", err)
	}
}

func TestDecodeTXTRDataAndVerifyErrors(t *testing.T) {
	if _, err := decodeTXTRData(nil); !errors.Is(err, ErrData) {
		t.Fatalf("empty TXT RDATA: got %v", err)
	}
	if _, err := decodeTXTRData([]byte{5, 'a', 'b'}); !errors.Is(err, ErrData) {
		t.Fatalf("truncated TXT RDATA: got %v", err)
	}
	got, err := decodeTXTRData([]byte{3, 'f', 'o', 'o', 3, 'b', 'a', 'r'})
	if err != nil || got != "foobar" {
		t.Fatalf("concat TXT RDATA: got (%q, %v)", got, err)
	}

	// QR=0 response rejected.
	q, err := buildQueryMessage(0x4242, mustName(t, "example.com."), TypeNS, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unpackAndVerifyResponse(q, 0x4242, mustName(t, "example.com."), TypeNS); !errors.Is(err, ErrFormat) {
		t.Fatalf("QR=0 response: got %v, want ErrFormat", err)
	}
	// Question mismatch rejected.
	resp := buildMockResponse(t, q, RCodeNoError, true, false, nil, nil, nil)
	if _, err := unpackAndVerifyResponse(resp, 0x4242, mustName(t, "other.com."), TypeNS); !errors.Is(err, ErrFormat) {
		t.Fatalf("question mismatch: got %v, want ErrFormat", err)
	}
}

func TestDelegationEdgeCasesForHighCoverage(t *testing.T) {
	// 1. In-answer CNAME + TXT in same authoritative response (no extra hop needed).
	chkInAnswer, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
			return buildMockResponse(t, query, RCodeNoError, true, false,
				[]Record{
					rrCNAME(t, "_acme-challenge.example.com.", "target.example.com."),
					rrTXT(t, "target.example.com.", `"inline-cname-txt"`),
				}, nil, nil,
			), nil
		},
	})
	txts, err := chkInAnswer.LookupTXT(context.Background(), mustName(t, "_acme-challenge.example.com."))
	if err != nil || !slices.Equal(txts, []string{"inline-cname-txt"}) {
		t.Fatalf("in-answer CNAME+TXT: got (%v, %v)", txts, err)
	}

	// 2. Authoritative NODATA for SOA (empty expectedNS) and for NS (non-empty expectedNS).
	chkNoData, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
			return buildMockResponse(t, query, RCodeNoError, true, false, nil,
				[]Record{rrNS(t, ".", "a.root-servers.net.")}, nil,
			), nil
		},
	})
	resNoSOA, err := chkNoData.CheckDelegation(context.Background(), mustName(t, "example.com."), nil)
	if err != nil || resNoSOA.Delegated || !strings.Contains(resNoSOA.Reason, "no authoritative SOA") {
		t.Fatalf("NODATA SOA: got (%+v, %v)", resNoSOA, err)
	}
	resNoNS, err := chkNoData.CheckDelegation(context.Background(), mustName(t, "example.com."), []Name{mustName(t, "ns1.example.com.")})
	if err != nil || resNoNS.Delegated || !strings.Contains(resNoNS.Reason, "no NS records found") {
		t.Fatalf("NODATA NS: got (%+v, %v)", resNoNS, err)
	}

	// 3. Mutual out-of-bailiwick NS cycle (ns1.a.test needs ns1.b.test and vice versa).
	chkMutual, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
			var req Message
			_ = req.Unpack(query)
			if req.Question.Name.IsSubdomainOf(mustName(t, "a.test.")) {
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "a.test.", "ns1.b.test.")}, nil,
				), nil
			}
			return buildMockResponse(t, query, RCodeNoError, false, false, nil,
				[]Record{rrNS(t, "b.test.", "ns1.a.test.")}, nil,
			), nil
		},
	})
	if _, err := chkMutual.CheckDelegation(context.Background(), mustName(t, "a.test."), []Name{mustName(t, "ns1.b.test.")}); !errors.Is(err, ErrNoReachableNS) {
		t.Fatalf("mutual out-of-bailiwick NS: got err=%v, want %v", err, ErrNoReachableNS)
	}

	// 4. Resolvers mode edge cases: transport error, NXDOMAIN, REFUSED, missing SOA, duplicate TXT + in-answer CNAME.
	chkResEdge, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeResolvers,
		Resolvers: []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"},
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			var req Message
			_ = req.Unpack(query)
			switch req.Question.Type {
			case TypeSOA:
				switch addr {
				case "1.1.1.1:53":
					return nil, errors.New("udp timeout")
				case "8.8.8.8:53":
					return buildMockResponse(t, query, RCodeNXDomain, false, false, nil, nil, nil), nil
				default:
					return buildMockResponse(t, query, RCodeNoError, false, false, nil, nil, nil), nil // missing SOA
				}
			case TypeTXT:
				switch addr {
				case "1.1.1.1:53":
					return buildMockResponse(t, query, RCodeNoError, false, false,
						[]Record{
							rrCNAME(t, "_acme-challenge.example.com.", "real.example.com."),
							rrTXT(t, "real.example.com.", `"dup-tok"`),
							rrTXT(t, "real.example.com.", `"dup-tok"`),
						}, nil, nil,
					), nil
				case "8.8.8.8:53":
					return buildMockResponse(t, query, RCodeNXDomain, false, false, nil, nil, nil), nil
				default:
					return buildMockResponse(t, query, RCodeRefused, false, false, nil, nil, nil), nil
				}
			}
			return nil, errors.New("unexpected")
		},
	})
	resEdgeSOA, err := chkResEdge.CheckDelegation(context.Background(), mustName(t, "example.com."), nil)
	if err != nil || resEdgeSOA.Delegated {
		t.Fatalf("resolvers edge SOA: got (%+v, %v)", resEdgeSOA, err)
	}
	// 2 valid responses (1 NOERROR with dup-tok, 1 NXDOMAIN), 1 REFUSED -> validResponses=2 >= minConsensus=2,
	// but dup-tok only appeared on 1 resolver (< 2) -> empty slice, no error.
	resEdgeTXT, err := chkResEdge.LookupTXT(context.Background(), mustName(t, "_acme-challenge.example.com."))
	if err != nil || len(resEdgeTXT) != 0 {
		t.Fatalf("resolvers edge TXT: got (%v, %v)", resEdgeTXT, err)
	}

	// Resolvers LookupTXT failing consensus without SERVFAIL (all REFUSED / transport error).
	chkResFail, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeResolvers,
		Resolvers: []string{"1.1.1.1:53", "8.8.8.8:53"},
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			if addr == "1.1.1.1:53" {
				return nil, errors.New("network unreachable")
			}
			return buildMockResponse(t, query, RCodeRefused, false, false, nil, nil, nil), nil
		},
	})
	if _, err := chkResFail.LookupTXT(context.Background(), mustName(t, "_acme-challenge.example.com.")); err == nil || errors.Is(err, ErrServFail) {
		t.Fatalf("expected non-SERVFAIL consensus error, got %v", err)
	}

	// 5. TCP fallback failure when TCP transport returns an error or invalid response.
	chkTCPFail, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, _ string, query []byte, useTCP bool) ([]byte, error) {
			if !useTCP {
				return buildMockResponse(t, query, RCodeNoError, true, true, nil, nil, nil), nil
			}
			return nil, errors.New("tcp reset")
		},
	})
	if _, err := chkTCPFail.LookupTXT(context.Background(), mustName(t, "_acme-challenge.example.com.")); err == nil {
		t.Fatalf("expected TCP fallback error")
	}

	// 6. defaultExchange short TCP response frame (< headerLen -> ErrHeader).
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		var lenBuf [2]byte
		_, _ = io.ReadFull(conn, lenBuf[:])
		q := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
		_, _ = io.ReadFull(conn, q)
		// Send frame declaring length 4 (< headerLen=12).
		_, _ = conn.Write([]byte{0x00, 0x04, 0x01, 0x02, 0x03, 0x04})
	}()
	qWire, _ := buildQueryMessage(0x1111, mustName(t, "example.com."), TypeNS, false)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := defaultExchange(ctx, ln.Addr().String(), qWire, true); !errors.Is(err, ErrHeader) {
		t.Fatalf("short TCP frame: got err=%v, want ErrHeader", err)
	}

	// 7. parseWireAddr edge cases.
	if _, ok := parseWireAddr(TypeA, []byte{1, 2, 3}); ok {
		t.Fatalf("short A must fail")
	}
	if _, ok := parseWireAddr(TypeAAAA, []byte{1, 2, 3}); ok {
		t.Fatalf("short AAAA must fail")
	}
	if _, ok := parseWireAddr(TypeTXT, []byte{1, 2, 3, 4}); ok {
		t.Fatalf("non-addr type must fail")
	}
	if _, ok := parseWireAddr(TypeA, []byte{0, 0, 0, 0}); ok {
		t.Fatalf("unspecified A must fail")
	}
	if _, ok := parseWireAddr(TypeA, []byte{255, 255, 255, 255}); ok {
		t.Fatalf("broadcast A must fail")
	}
	if _, ok := parseWireAddr(TypeAAAA, netip.MustParseAddr("::ffff:192.0.2.1").AsSlice()); ok {
		t.Fatalf("ipv4-mapped AAAA must fail")
	}
}

func TestDelegationReviewFix1_InlineCNAMEBailiwickAndAuthoritative(t *testing.T) {
	const (
		rootV4   = "192.0.2.1:53"
		authA    = "192.0.2.50:53"
		authEvil = "192.0.2.60:53"
	)

	// 1a. Out-of-bailiwick inline CNAME + TXT answer MUST NOT be trusted; must restart from root.
	var queriedEvil atomic.Int32
	exchange := func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
		var req Message
		_ = req.Unpack(query)
		switch addr {
		case rootV4:
			if req.Question.Name.IsSubdomainOf(mustName(t, "a.test.")) {
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "a.test.", "ns1.a.test.")},
					[]Record{rrA(t, "ns1.a.test.", "192.0.2.50")},
				), nil
			}
			return buildMockResponse(t, query, RCodeNoError, false, false, nil,
				[]Record{rrNS(t, "evil.test.", "ns1.evil.test.")},
				[]Record{rrA(t, "ns1.evil.test.", "192.0.2.60")},
			), nil
		case authA:
			// Poisoned answer: authA claims TXT for target.evil.test. inline!
			return buildMockResponse(t, query, RCodeNoError, true, false,
				[]Record{
					rrCNAME(t, "_acme-challenge.a.test.", "target.evil.test."),
					rrTXT(t, "target.evil.test.", `"poisoned-inline"`),
				}, nil, nil,
			), nil
		case authEvil:
			queriedEvil.Add(1)
			return buildMockResponse(t, query, RCodeNoError, true, false,
				[]Record{rrTXT(t, "target.evil.test.", `"legit-from-evil-auth"`)}, nil, nil,
			), nil
		}
		return nil, errors.New("unexpected " + addr)
	}
	chk, err := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange:  exchange,
	})
	if err != nil {
		t.Fatal(err)
	}
	txts, err := chk.LookupTXT(context.Background(), mustName(t, "_acme-challenge.a.test."))
	if err != nil {
		t.Fatalf("LookupTXT out-of-bailiwick inline CNAME: %v", err)
	}
	if !slices.Equal(txts, []string{"legit-from-evil-auth"}) || queriedEvil.Load() != 1 {
		t.Fatalf("must ignore poisoned inline TXT and query authEvil, got txts=%v evilCalls=%d", txts, queriedEvil.Load())
	}

	// 1b. Two-hop CNAME bounce out-of-zone and back (a.test -> bounce.evil.test -> back.a.test)
	// MUST NOT trust the second CNAME or inline TXT from authA.
	var bounceQueried atomic.Int32
	chkBounce, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			var req Message
			_ = req.Unpack(query)
			switch addr {
			case rootV4:
				if req.Question.Name.IsSubdomainOf(mustName(t, "a.test.")) {
					return buildMockResponse(t, query, RCodeNoError, false, false, nil,
						[]Record{rrNS(t, "a.test.", "ns1.a.test.")},
						[]Record{rrA(t, "ns1.a.test.", "192.0.2.50")},
					), nil
				}
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "evil.test.", "ns1.evil.test.")},
					[]Record{rrA(t, "ns1.evil.test.", "192.0.2.60")},
				), nil
			case authA:
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{
						rrCNAME(t, "_acme-challenge.a.test.", "bounce.evil.test."),
						rrCNAME(t, "bounce.evil.test.", "back.a.test."),
						rrTXT(t, "back.a.test.", `"forged-bounce"`),
					}, nil, nil,
				), nil
			case authEvil:
				bounceQueried.Add(1)
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{rrTXT(t, "bounce.evil.test.", `"real-bounce-txt"`)}, nil, nil,
				), nil
			}
			return nil, errors.New("unexpected")
		},
	})
	txtsBounce, err := chkBounce.LookupTXT(context.Background(), mustName(t, "_acme-challenge.a.test."))
	if err != nil || !slices.Equal(txtsBounce, []string{"real-bounce-txt"}) || bounceQueried.Load() != 1 {
		t.Fatalf("bounce CNAME must restart from root for bounce.evil.test, got txts=%v err=%v calls=%d", txtsBounce, err, bounceQueried.Load())
	}

	// 1c. Non-authoritative (AA=0) inline CNAME + TXT in same zone MUST NOT use inline shortcut.
	var secondPass atomic.Int32
	chkNonAuth, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			var req Message
			_ = req.Unpack(query)
			if addr == rootV4 {
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "a.test.", "ns1.a.test.")},
					[]Record{rrA(t, "ns1.a.test.", "192.0.2.50")},
				), nil
			}
			if req.Question.Name.Equal(mustName(t, "_acme-challenge.a.test.")) {
				return buildMockResponse(t, query, RCodeNoError, false, false,
					[]Record{
						rrCNAME(t, "_acme-challenge.a.test.", "inline.a.test."),
						rrTXT(t, "inline.a.test.", `"non-auth-shortcut"`),
					}, nil, nil,
				), nil
			}
			secondPass.Add(1)
			return buildMockResponse(t, query, RCodeNoError, true, false,
				[]Record{rrTXT(t, "inline.a.test.", `"auth-restarted-txt"`)}, nil, nil,
			), nil
		},
	})
	txtsNonAuth, err := chkNonAuth.LookupTXT(context.Background(), mustName(t, "_acme-challenge.a.test."))
	if err != nil || !slices.Equal(txtsNonAuth, []string{"auth-restarted-txt"}) || secondPass.Load() != 1 {
		t.Fatalf("AA=0 inline CNAME must restart from root, got txts=%v err=%v pass=%d", txtsNonAuth, err, secondPass.Load())
	}
}

func TestDelegationReviewFix2_OpcodeQuestionClassAndQDCOUNT(t *testing.T) {
	qname := mustName(t, "example.com.")
	const qid uint16 = 0x5151

	buildCustom := func(h Header, includeQ bool, q Question) []byte {
		var (
			b   Builder
			buf [512]byte
		)
		b.Reset(buf[:], h)
		if includeQ {
			if err := b.AddQuestion(q); err != nil {
				t.Fatalf("AddQuestion: %v", err)
			}
		}
		raw, err := b.Finish()
		if err != nil {
			t.Fatalf("Finish: %v", err)
		}
		return slices.Clone(raw)
	}

	// 1. Opcode != OpcodeQuery rejected.
	badOpcode := buildCustom(Header{ID: qid, Response: true, Opcode: OpcodeUpdate, RCode: RCodeNoError}, true, Question{
		Name: qname, Type: TypeNS, Class: ClassIN,
	})
	if _, err := unpackAndVerifyResponse(badOpcode, qid, qname, TypeNS); !errors.Is(err, ErrFormat) {
		t.Fatalf("non-QUERY opcode must fail with ErrFormat, got %v", err)
	}

	// 2. Question Class != ClassIN rejected.
	badClass := buildCustom(Header{ID: qid, Response: true, Opcode: OpcodeQuery, RCode: RCodeNoError}, true, Question{
		Name: qname, Type: TypeNS, Class: ClassCH,
	})
	if _, err := unpackAndVerifyResponse(badClass, qid, qname, TypeNS); !errors.Is(err, ErrFormat) {
		t.Fatalf("non-IN class must fail with ErrFormat, got %v", err)
	}

	// 3. QDCOUNT == 0 rejected for RCodeNoError and RCodeNXDomain.
	for _, rc := range []RCode{RCodeNoError, RCodeNXDomain} {
		noQ := buildCustom(Header{ID: qid, Response: true, Opcode: OpcodeQuery, RCode: rc}, false, Question{})
		if _, err := unpackAndVerifyResponse(noQ, qid, qname, TypeNS); !errors.Is(err, ErrFormat) {
			t.Fatalf("QDCOUNT=0 with %s must fail with ErrFormat, got %v", rc, err)
		}
	}

	// 4. QDCOUNT == 0 allowed for error codes like FORMERR/NOTIMP/REFUSED.
	for _, rc := range []RCode{RCodeFormErr, RCodeNotImp, RCodeRefused} {
		errResp := buildCustom(Header{ID: qid, Response: true, Opcode: OpcodeQuery, RCode: rc}, false, Question{})
		msg, err := unpackAndVerifyResponse(errResp, qid, qname, TypeNS)
		if err != nil || msg.Header.RCode != rc {
			t.Fatalf("QDCOUNT=0 with %s should be accepted, got rcode=%v err=%v", rc, msg.Header.RCode, err)
		}
	}
}

func TestDelegationReviewFix3_RefuseCNAMEForNSAndSOA(t *testing.T) {
	const (
		rootV4   = "192.0.2.1:53"
		authEx   = "192.0.2.50:53"
		authReal = "192.0.2.60:53"
	)

	var queriedReal atomic.Int32
	chk, err := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			var req Message
			_ = req.Unpack(query)
			switch addr {
			case rootV4:
				if req.Question.Name.IsSubdomainOf(mustName(t, "example.com.")) {
					return buildMockResponse(t, query, RCodeNoError, false, false, nil,
						[]Record{rrNS(t, "example.com.", "ns1.example.com.")},
						[]Record{rrA(t, "ns1.example.com.", "192.0.2.50")},
					), nil
				}
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "real.org.", "ns1.real.org.")},
					[]Record{rrA(t, "ns1.real.org.", "192.0.2.60")},
				), nil
			case authEx:
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{rrCNAME(t, "alias.example.com.", "real.org.")}, nil, nil,
				), nil
			case authReal:
				queriedReal.Add(1)
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{
						rrNS(t, "real.org.", "ns1.real.org."),
						rrSOA(t, "real.org.", 10),
					}, nil, nil,
				), nil
			}
			return nil, errors.New("unexpected")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// TypeNS query must refuse CNAME.
	resNS, errNS := chk.CheckDelegation(context.Background(), mustName(t, "alias.example.com."), []Name{mustName(t, "ns1.real.org.")})
	if errNS == nil || resNS.Delegated || !strings.Contains(resNS.Reason, "CNAME") {
		t.Fatalf("TypeNS CNAME must be refused, got res=%+v err=%v", resNS, errNS)
	}

	// TypeSOA query must refuse CNAME.
	resSOA, errSOA := chk.CheckDelegation(context.Background(), mustName(t, "alias.example.com."), nil)
	if errSOA == nil || resSOA.Delegated || !strings.Contains(resSOA.Reason, "CNAME") {
		t.Fatalf("TypeSOA CNAME must be refused, got res=%+v err=%v", resSOA, errSOA)
	}
	if queriedReal.Load() != 0 {
		t.Fatalf("must not follow CNAME to real.org., got %d queries", queriedReal.Load())
	}
}

func TestDelegationReviewFix4_InterleavedGlueDualStackOutOfBailiwickAndNSFallback(t *testing.T) {
	// 4a. extractBailiwickGlue interleaves IPv4 and IPv6 so maxServersPerHop=6 tries IPv6 even with 6+ IPv4 glues.
	const (
		rootV4 = "192.0.2.1:53"
		authV6 = "[2001:db8::99]:53"
	)
	chkGlue, err := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			switch addr {
			case rootV4:
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{
						rrNS(t, "v6glue.test.", "ns1.v6glue.test."),
						rrNS(t, "v6glue.test.", "ns2.v6glue.test."),
						rrNS(t, "v6glue.test.", "ns3.v6glue.test."),
						rrNS(t, "v6glue.test.", "ns4.v6glue.test."),
						rrNS(t, "v6glue.test.", "ns5.v6glue.test."),
						rrNS(t, "v6glue.test.", "ns6.v6glue.test."),
					},
					[]Record{
						rrA(t, "ns1.v6glue.test.", "192.0.2.101"),
						rrA(t, "ns2.v6glue.test.", "192.0.2.102"),
						rrA(t, "ns3.v6glue.test.", "192.0.2.103"),
						rrA(t, "ns4.v6glue.test.", "192.0.2.104"),
						rrA(t, "ns5.v6glue.test.", "192.0.2.105"),
						rrA(t, "ns6.v6glue.test.", "192.0.2.106"),
						rrAAAA(t, "ns1.v6glue.test.", "2001:db8::99"),
					},
				), nil
			case authV6:
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{rrNS(t, "v6glue.test.", "ns1.v6glue.test.")}, nil, nil,
				), nil
			default:
				// All IPv4 glues fail.
				return nil, errors.New("ipv4 unreachable")
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	resGlue, err := chkGlue.CheckDelegation(context.Background(), mustName(t, "v6glue.test."), []Name{mustName(t, "ns1.v6glue.test.")})
	if err != nil || !resGlue.Delegated {
		t.Fatalf("interleaved glue must reach IPv6 within maxServersPerHop, got res=%+v err=%v", resGlue, err)
	}

	// 4b. Out-of-bailiwick NS with both A (unreachable) and AAAA (reachable): dual-stack resolves both and succeeds via IPv6.
	const (
		orgTLD    = "192.0.2.20:53"
		netTLD    = "192.0.2.30:53"
		provAuth  = "192.0.2.40:53"
		ns1BadV4  = "192.0.2.111:53"
		ns1GoodV6 = "[2001:db8:111::1]:53"
	)
	chkDual, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			var req Message
			_ = req.Unpack(query)
			switch addr {
			case rootV4:
				if req.Question.Name.IsSubdomainOf(mustName(t, "org.")) {
					return buildMockResponse(t, query, RCodeNoError, false, false, nil,
						[]Record{rrNS(t, "org.", "a.org.")},
						[]Record{rrA(t, "a.org.", "192.0.2.20")},
					), nil
				}
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "net.", "a.net.")},
					[]Record{rrA(t, "a.net.", "192.0.2.30")},
				), nil
			case orgTLD:
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "dual.org.", "ns1.prov.net.")}, nil,
				), nil
			case netTLD:
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "prov.net.", "ns0.prov.net.")},
					[]Record{rrA(t, "ns0.prov.net.", "192.0.2.40")},
				), nil
			case provAuth:
				if req.Question.Type == TypeA {
					return buildMockResponse(t, query, RCodeNoError, true, false,
						[]Record{rrA(t, "ns1.prov.net.", "192.0.2.111")}, nil, nil,
					), nil
				}
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{rrAAAA(t, "ns1.prov.net.", "2001:db8:111::1")}, nil, nil,
				), nil
			case ns1BadV4:
				return nil, errors.New("v4 timeout")
			case ns1GoodV6:
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{rrNS(t, "dual.org.", "ns1.prov.net.")}, nil, nil,
				), nil
			}
			return nil, errors.New("unexpected " + addr)
		},
	})
	resDual, err := chkDual.CheckDelegation(context.Background(), mustName(t, "dual.org."), []Name{mustName(t, "ns1.prov.net.")})
	if err != nil || !resDual.Delegated {
		t.Fatalf("dual-stack out-of-bailiwick NS must failover to AAAA, got res=%+v err=%v", resDual, err)
	}

	// 4c. Out-of-bailiwick multi-NS fallback: ns1 returns NOTAUTH / lame, ns2 succeeds!
	const (
		ns1Lame = "192.0.2.121:53"
		ns2Good = "192.0.2.122:53"
	)
	chkMultiNS, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			var req Message
			_ = req.Unpack(query)
			switch addr {
			case rootV4:
				if req.Question.Name.IsSubdomainOf(mustName(t, "org.")) {
					return buildMockResponse(t, query, RCodeNoError, false, false, nil,
						[]Record{rrNS(t, "org.", "a.org.")},
						[]Record{rrA(t, "a.org.", "192.0.2.20")},
					), nil
				}
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "net.", "a.net.")},
					[]Record{rrA(t, "a.net.", "192.0.2.30")},
				), nil
			case orgTLD:
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{
						rrNS(t, "fallback.org.", "ns1.prov.net."),
						rrNS(t, "fallback.org.", "ns2.prov.net."),
					}, nil,
				), nil
			case netTLD:
				return buildMockResponse(t, query, RCodeNoError, false, false, nil,
					[]Record{rrNS(t, "prov.net.", "ns0.prov.net.")},
					[]Record{rrA(t, "ns0.prov.net.", "192.0.2.40")},
				), nil
			case provAuth:
				if req.Question.Type == TypeAAAA {
					return buildMockResponse(t, query, RCodeNoError, true, false, nil,
						[]Record{rrSOA(t, "prov.net.", 1)}, nil,
					), nil
				}
				if req.Question.Name.Equal(mustName(t, "ns1.prov.net.")) {
					return buildMockResponse(t, query, RCodeNoError, true, false,
						[]Record{rrA(t, "ns1.prov.net.", "192.0.2.121")}, nil, nil,
					), nil
				}
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{rrA(t, "ns2.prov.net.", "192.0.2.122")}, nil, nil,
				), nil
			case ns1Lame:
				// NOTAUTH from ns1 triggers failover to ns2!
				return buildMockResponse(t, query, RCodeNotAuth, false, false, nil, nil, nil), nil
			case ns2Good:
				return buildMockResponse(t, query, RCodeNoError, true, false,
					[]Record{
						rrNS(t, "fallback.org.", "ns1.prov.net."),
						rrNS(t, "fallback.org.", "ns2.prov.net."),
					}, nil, nil,
				), nil
			}
			return nil, errors.New("unexpected " + addr)
		},
	})
	resMulti, err := chkMultiNS.CheckDelegation(context.Background(), mustName(t, "fallback.org."), []Name{
		mustName(t, "ns1.prov.net."),
		mustName(t, "ns2.prov.net."),
	})
	if err != nil || !resMulti.Delegated {
		t.Fatalf("multi-NS fallback must succeed via ns2 when ns1 returns NOTAUTH, got res=%+v err=%v", resMulti, err)
	}
}

func TestDelegationReviewPolish_AAFlagsNotAuthIs4In6ConsensusAndCNAMELoop(t *testing.T) {
	// 1. flattenRootHintAddrs filters Is4In6() and 255.255.255.255 and interleaves v4/v6.
	flat := flattenRootHintAddrs([]RootHint{{
		Name: mustName(t, "a.root."),
		Addrs: []netip.Addr{
			netip.MustParseAddr("::ffff:192.0.2.1"),
			netip.MustParseAddr("255.255.255.255"),
			netip.MustParseAddr("192.0.2.10"),
			netip.MustParseAddr("192.0.2.11"),
			netip.MustParseAddr("2001:db8::10"),
		},
	}})
	wantFlat := []netip.Addr{
		netip.MustParseAddr("192.0.2.10"),
		netip.MustParseAddr("2001:db8::10"),
		netip.MustParseAddr("192.0.2.11"),
	}
	if !slices.Equal(flat, wantFlat) {
		t.Fatalf("flattenRootHintAddrs got %v, want %v", flat, wantFlat)
	}

	// 2. AA=1 required for authoritative SOA; AA=0 SOA reports Delegated=false.
	chkNonAuthSOA, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
			return buildMockResponse(t, query, RCodeNoError, false, false,
				[]Record{rrSOA(t, "example.com.", 77)}, nil, nil,
			), nil
		},
	})
	resNonAuthSOA, err := chkNonAuthSOA.CheckDelegation(context.Background(), mustName(t, "example.com."), nil)
	if err != nil || resNonAuthSOA.Delegated || !strings.Contains(resNonAuthSOA.Reason, "non-authoritative") {
		t.Fatalf("AA=0 SOA must not claim authoritative SOA reached, got res=%+v err=%v", resNonAuthSOA, err)
	}

	// 3. Empty NODATA with AA=0 fails over to next server (which returns AA=1 SOA).
	chkEmptyFailover, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			if addr == "192.0.2.1:53" {
				// Non-authoritative empty response -> must try next server [2001:db8::1]:53.
				return buildMockResponse(t, query, RCodeNoError, false, false, nil, nil, nil), nil
			}
			return buildMockResponse(t, query, RCodeNoError, true, false,
				[]Record{rrSOA(t, "example.com.", 88)}, nil, nil,
			), nil
		},
	})
	resEmptyFO, err := chkEmptyFailover.CheckDelegation(context.Background(), mustName(t, "example.com."), nil)
	if err != nil || !resEmptyFO.Delegated || resEmptyFO.SOASerial != 88 {
		t.Fatalf("AA=0 empty NODATA must failover to second server, got res=%+v err=%v", resEmptyFO, err)
	}

	// 4. checkDelegationResolvers never reports empty MissingNS when Delegated=false
	// (even when the union across resolvers covers all expected NS).
	resolvers := []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	expected := []Name{mustName(t, "ns1.example.com."), mustName(t, "ns2.example.com.")}

	// 4a. R1=[ns1], R2=[ns2], R3=[ns3] -> union has both ns1 and ns2, agreed=0 -> MissingNS must list both!
	chkSplit, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeResolvers,
		Resolvers: resolvers,
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			switch addr {
			case "1.1.1.1:53":
				return buildMockResponse(t, query, RCodeNoError, false, false,
					[]Record{rrNS(t, "example.com.", "ns1.example.com.")}, nil, nil,
				), nil
			case "8.8.8.8:53":
				return buildMockResponse(t, query, RCodeNoError, false, false,
					[]Record{rrNS(t, "example.com.", "ns2.example.com.")}, nil, nil,
				), nil
			default:
				return buildMockResponse(t, query, RCodeNoError, false, false,
					[]Record{rrNS(t, "example.com.", "ns3.example.com.")}, nil, nil,
				), nil
			}
		},
	})
	resSplit, err := chkSplit.CheckDelegation(context.Background(), mustName(t, "example.com."), expected)
	if err != nil || resSplit.Delegated || len(resSplit.MissingNS) != 2 {
		t.Fatalf("split resolvers must report MissingNS non-empty, got res=%+v err=%v", resSplit, err)
	}

	// 4b. Subtle split: R1=[ns1,ns2], R2=[ns1], R3=[ns2] -> each NS seen by 2/3, but agreed=1 < 2 -> MissingNS must still be non-empty!
	chkSubtle, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeResolvers,
		Resolvers: resolvers,
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			switch addr {
			case "1.1.1.1:53":
				return buildMockResponse(t, query, RCodeNoError, false, false,
					[]Record{rrNS(t, "example.com.", "ns1.example.com."), rrNS(t, "example.com.", "ns2.example.com.")}, nil, nil,
				), nil
			case "8.8.8.8:53":
				return buildMockResponse(t, query, RCodeNoError, false, false,
					[]Record{rrNS(t, "example.com.", "ns1.example.com.")}, nil, nil,
				), nil
			default:
				return buildMockResponse(t, query, RCodeNoError, false, false,
					[]Record{rrNS(t, "example.com.", "ns2.example.com.")}, nil, nil,
				), nil
			}
		},
	})
	resSubtle, err := chkSubtle.CheckDelegation(context.Background(), mustName(t, "example.com."), expected)
	if err != nil || resSubtle.Delegated || len(resSubtle.MissingNS) == 0 {
		t.Fatalf("subtle split resolvers must report MissingNS non-empty, got res=%+v err=%v", resSubtle, err)
	}

	// 5. lookupTXTResolvers MUST NOT count CNAME loop responses as valid.
	chkLoopRes, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeResolvers,
		Resolvers: []string{"1.1.1.1:53", "8.8.8.8:53"},
		Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
			return buildMockResponse(t, query, RCodeNoError, false, false,
				[]Record{
					rrCNAME(t, "_acme-challenge.example.com.", "b.example.com."),
					rrCNAME(t, "b.example.com.", "_acme-challenge.example.com."),
				}, nil, nil,
			), nil
		},
	})
	if _, err := chkLoopRes.LookupTXT(context.Background(), mustName(t, "_acme-challenge.example.com.")); err == nil || !strings.Contains(err.Error(), "CNAME loop") {
		t.Fatalf("lookupTXTResolvers with CNAME loop must fail consensus, got %v", err)
	}
}

func TestTask174DelegationNXDomainAAFailoverAndAuthNS(t *testing.T) {
	expected := []Name{mustName(t, "ns1.example.com.")}

	// 1. [BAIXO-5] RCodeNXDomain with AA=0 on first server MUST try remaining servers
	// and succeed when a subsequent server answers authoritatively.
	chkNXFailover, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, addr string, query []byte, _ bool) ([]byte, error) {
			if addr == "192.0.2.1:53" {
				return buildMockResponse(t, query, RCodeNXDomain, false, false, nil, nil, nil), nil
			}
			return buildMockResponse(t, query, RCodeNoError, true, false,
				[]Record{rrNS(t, "example.com.", "ns1.example.com.")}, nil, nil,
			), nil
		},
	})
	resFO, err := chkNXFailover.CheckDelegation(context.Background(), mustName(t, "example.com."), expected)
	if err != nil || !resFO.Delegated {
		t.Fatalf("AA=0 NXDOMAIN must failover to next server, got res=%+v err=%v", resFO, err)
	}

	// 2. [BAIXO-5] When ALL servers return RCodeNXDomain with AA=0, fall back to NXDOMAIN.
	chkNXAll, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
			return buildMockResponse(t, query, RCodeNXDomain, false, false, nil, nil, nil), nil
		},
	})
	resAllNX, err := chkNXAll.CheckDelegation(context.Background(), mustName(t, "example.com."), expected)
	if err != nil || resAllNX.Delegated || !strings.Contains(resAllNX.Reason, "NXDOMAIN") {
		t.Fatalf("all AA=0 NXDOMAIN must fall back to NXDOMAIN, got res=%+v err=%v", resAllNX, err)
	}

	// 3. [BAIXO-5] Non-authoritative (AA=0) final TypeNS response MUST NOT report Delegated=true.
	chkNonAuthNS, _ := NewDelegationChecker(DelegationConfig{
		Mode:      DelegationModeIterative,
		RootHints: testSingleRootHints(t),
		Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
			return buildMockResponse(t, query, RCodeNoError, false, false,
				[]Record{rrNS(t, "example.com.", "ns1.example.com.")}, nil, nil,
			), nil
		},
	})
	resNonAuthNS, err := chkNonAuthNS.CheckDelegation(context.Background(), mustName(t, "example.com."), expected)
	if err != nil || resNonAuthNS.Delegated || !strings.Contains(resNonAuthNS.Reason, "non-authoritative") {
		t.Fatalf("AA=0 final NS response must report Delegated=false non-authoritative, got res=%+v err=%v", resNonAuthNS, err)
	}
}

package server

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// TestAlgorithmRolloverConservative proves the full 5-step conservative Algorithm Rollover
// (RFC 6781 §4.1.4; specs/006; D-0059) with validating caches across all 5 steps and restarts:
//  1. Pre-sign with new algorithm WITHOUT publishing new DNSKEY (wait_alg_sig = TTL_max + D_prop).
//  2. Publish new DNSKEY alongside old DNSKEY (wait_zone_ttl = TTL_DNSKEY + D_prop).
//  3. Replace DS at registrar and confirm (replace_ds -> confirm-ds -> wait_ds_ttl = TTL_DS + D_prop).
//  4. Withdraw old DNSKEY while keeping old-algorithm RRSIGs (wait_alg_retire = TTL_DNSKEY + D_prop).
//  5. Final cleanup removing old signatures and deleting old key.
func TestAlgorithmRolloverConservative(t *testing.T) {
	for _, restarts := range []bool{false, true} {
		t.Run(map[bool]string{false: "continuous", true: "with_restarts"}[restarts], func(t *testing.T) {
			const zoneTTL, soaTTLVal, dsTTL = 2 * time.Hour, time.Hour, 3 * time.Hour
			s := newSigning(t)
			s.zone("example", 10)
			items := s.items("example", map[string][]string{"long": {"192.0.2.7"}}, dns.TypeA)
			items[0].Value.RRset.TTL = uint32(zoneTTL / time.Second)
			soaItem := s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 60"}}, dns.TypeSOA)
			soaItem[0].Value.RRset.TTL = uint32(soaTTLVal / time.Second)
			s.commit(append(items, soaItem...)...)
			tun := s.tuning()
			s.start(tun)

			c := newCaches(s, "example", dsTTL, "long.example", "h0.example", "missing.example")
			c.look()
			restart := func() {
				if restarts {
					s.restart(tun)
					c.look()
				}
			}

			// Start with ECDSA P-256 (13).
			must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
				ch.Algorithm = dnssec.AlgECDSAP256SHA256
			}))
			c.follow(StepWaitZone)
			c.registrar()
			if len(c.ds) != 2 {
				t.Fatalf("expected 2 DS records (SHA-256 + SHA-384), got %d", len(c.ds))
			}
			must(t, s.take("example", store.ConfirmDS, nil))
			c.pass(time.Hour)

			// Helper to inspect currently published DNSKEY algorithms in served zone.
			servedDNSKEYAlgs := func() []uint8 {
				z := s.Zones().Find(name(t, "example"), dns.TypeDNSKEY)
				if z == nil {
					return nil
				}
				r := z.Lookup(name(t, "example"), dns.TypeDNSKEY)
				var algs []uint8
				for rec := range r.Set.Records() {
					algs = append(algs, rec.Data[3])
				}
				slices.Sort(algs)
				return algs
			}

			// Roll from algorithm 13 (ECDSA P-256) to algorithm 15 (Ed25519).
			must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
				ch.Algorithm = dnssec.AlgED25519
			}))
			c.look()

			// Step 1: wait_alg_sig — new key signs, but ONLY old DNSKEY (alg 13) is published.
			st := s.status("example")
			if st.Step != StepWaitAlgSig {
				t.Fatalf("step 1 = %q, want %q", st.Step, StepWaitAlgSig)
			}
			if algs := servedDNSKEYAlgs(); !slices.Equal(algs, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("step 1 published DNSKEY algorithms = %v, want [13]", algs)
			}
			// ConfirmDS must be refused during step 1.
			var waitErr *WaitError
			if err := s.take("example", store.ConfirmDS, nil); !errors.As(err, &waitErr) {
				t.Fatalf("ConfirmDS during step 1 = %v, want WaitError", err)
			}
			// Wait past I_sig = TTL_max + D_prop.
			c.pass(zoneTTL / 2)
			restart()
			passed1 := c.follow(StepWaitAlgSig)
			if passed1+zoneTTL/2 < zoneTTL+dnssec.PropagationDelay {
				t.Fatalf("step 1 ended too early: %v", passed1+zoneTTL/2)
			}

			// Step 2: wait_zone_ttl — BOTH DNSKEYs (13 and 15) are now published; wait I_pub = TTL_DNSKEY + D_prop.
			st = s.status("example")
			if st.Step != StepWaitZone {
				t.Fatalf("step 2 = %q, want %q", st.Step, StepWaitZone)
			}
			if algs := servedDNSKEYAlgs(); !slices.Equal(algs, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("step 2 published DNSKEY algorithms = %v, want [13 15]", algs)
			}
			if slices.ContainsFunc(st.DS, func(d DSStatus) bool { return d.New }) {
				t.Fatal("step 2 exposed new DS before I_pub finished")
			}
			c.pass(soaTTLVal / 2)
			restart()
			c.follow(StepWaitZone)

			// Step 3: replace_ds — new DS (alg 15, SHA-256 + SHA-384) shown, admin updates registrar and confirms.
			st = s.status("example")
			if st.Step != StepReplaceDS {
				t.Fatalf("step 3 = %q, want %q", st.Step, StepReplaceDS)
			}
			c.registrar()
			if len(c.ds) != 2 || c.ds[0][2] != dnssec.AlgED25519 || c.ds[1][2] != dnssec.AlgED25519 {
				t.Fatalf("step 3 registrar DS = %x, want 2 alg-15 DS records", c.ds)
			}
			must(t, s.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) {
				ch.DSTTL = uint32(dsTTL / time.Second)
			}))
			c.look()
			if st := s.status("example"); st.Step != StepWaitDS {
				t.Fatalf("after confirm-ds step = %q, want %q", st.Step, StepWaitDS)
			}
			c.pass(dsTTL / 2)
			restart()
			c.follow(StepWaitDS)

			// Step 4: wait_alg_retire — old DNSKEY (13) is withdrawn, only alg 15 DNSKEY published,
			// while old alg 13 RRSIGs are retained for TTL_DNSKEY + D_prop.
			st = s.status("example")
			if st.Step != StepWaitAlgRetire {
				t.Fatalf("step 4 = %q, want %q", st.Step, StepWaitAlgRetire)
			}
			if algs := servedDNSKEYAlgs(); !slices.Equal(algs, []uint8{dnssec.AlgED25519}) {
				t.Fatalf("step 4 published DNSKEY algorithms = %v, want [15]", algs)
			}
			// Both keys still sign the zone during step 4.
			if sz := signedZone(s.Zones().Find(name(t, "example"), dns.TypeSOA)); len(sz.Keys()) != 2 {
				t.Fatalf("step 4 signing keys = %d, want 2", len(sz.Keys()))
			}
			c.pass(soaTTLVal / 2)
			restart()
			c.follow(StepWaitAlgRetire)

			// Step 5: complete — active with only Ed25519 (15).
			st = s.status("example")
			if st.DNSSEC.State != store.DNSSECActive || len(st.Keys) != 1 || st.Keys[0].Algorithm != dnssec.AlgED25519 {
				t.Fatalf("final state = %+v, want active with single alg 15 key", st)
			}
			if sz := signedZone(s.Zones().Find(name(t, "example"), dns.TypeSOA)); len(sz.Keys()) != 1 {
				t.Fatalf("final signing keys = %d, want 1", len(sz.Keys()))
			}
			c.pass(zoneTTL + time.Hour)
			if s.logged("error") || s.logged("warn") {
				t.Errorf("unexpected log warnings/errors: %s", s.log.lines)
			}
		})
	}
}

func TestSignerAllSupportedAlgorithms(t *testing.T) {
	cases := []struct {
		alg  uint8
		bits int
	}{
		{dnssec.AlgRSASHA256, 2048},
		{dnssec.AlgRSASHA512, 2048},
		{dnssec.AlgECDSAP256SHA256, 0},
		{dnssec.AlgECDSAP384SHA384, 0},
		{dnssec.AlgED25519, 0},
		{dnssec.AlgED448, 0},
	}
	for _, tc := range cases {
		t.Run(dnssec.AlgorithmName(tc.alg), func(t *testing.T) {
			s := newSigning(t)
			s.zone("example", 2)
			s.start(s.tuning())
			must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
				ch.Algorithm = tc.alg
				ch.KeyBits = tc.bits
			}))
			st := s.status("example")
			if len(st.Keys) != 1 || st.Keys[0].Algorithm != tc.alg {
				t.Fatalf("keys = %+v, want algorithm %d", st.Keys, tc.alg)
			}
			if tc.bits > 0 && st.Keys[0].KeyBits != tc.bits {
				t.Fatalf("key bits = %d, want %d", st.Keys[0].KeyBits, tc.bits)
			}
			s.pass(6 * time.Minute)
			st = s.status("example")
			if len(st.DS) != 2 || st.DS[0].Data[2] != tc.alg || st.DS[0].Data[3] != dnssec.DigestSHA256 || st.DS[1].Data[3] != dnssec.DigestSHA384 {
				t.Fatalf("DS = %+v, want SHA-256 and SHA-384 for alg %d", st.DS, tc.alg)
			}
		})
	}
}

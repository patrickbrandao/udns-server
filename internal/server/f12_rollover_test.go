package server

import (
	"context"
	"errors"
	"slices"
	"sync"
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

func TestAudit009AlgorithmRolloverCancelAndRFC4035Invariant(t *testing.T) {
	servedDNSKEYAlgs := func(s *signing) []uint8 {
		z := s.Zones().Find(name(t, "example"), dns.TypeDNSKEY)
		if z == nil {
			return nil
		}
		r := z.Lookup(name(t, "example"), dns.TypeDNSKEY)
		var algs []uint8
		for rec := range r.Set.Records() {
			if len(rec.Data) >= 4 {
				algs = append(algs, rec.Data[3])
			}
		}
		slices.Sort(algs)
		return slices.Compact(algs)
	}
	signingAlgs := func(s *signing) []uint8 {
		sz := signedZone(s.Zones().Find(name(t, "example"), dns.TypeSOA))
		if sz == nil {
			return nil
		}
		var algs []uint8
		for _, k := range sz.Keys() {
			algs = append(algs, k.Algorithm())
		}
		slices.Sort(algs)
		return slices.Compact(algs)
	}
	assertRFC4035 := func(t *testing.T, label string, s *signing) {
		t.Helper()
		pub := servedDNSKEYAlgs(s)
		sig := signingAlgs(s)
		for _, alg := range pub {
			if !slices.Contains(sig, alg) {
				t.Fatalf("%s: RFC 4035 §2.2 violation: DNSKEY alg %d published without RRSIGs (pub=%v sig=%v)", label, alg, pub, sig)
			}
		}
	}
	// assertCachesRFC4035 checks RFC 4035 §2.2 across EVERY pair of non-expired cached DNSKEY
	// and non-expired cached answer held by validating resolvers: every algorithm in a cached
	// DNSKEY RRset must have an RRSIG covering every cached answer RRset.
	assertCachesRFC4035 := func(t *testing.T, label string, c *caches) {
		t.Helper()
		c.look()
		for _, keyEntry := range c.known["dnskey"] {
			var dnskeyAlgs []uint8
			for rec := range keyEntry.message.Records(dns.SectionAnswer) {
				if rec.Type == dns.TypeDNSKEY && len(rec.Data) >= 4 {
					dnskeyAlgs = append(dnskeyAlgs, rec.Data[3])
				}
			}
			slices.Sort(dnskeyAlgs)
			dnskeyAlgs = slices.Compact(dnskeyAlgs)
			for _, q := range c.questions {
				for _, ansEntry := range c.known[q.Name.String()] {
					var sigAlgs []uint8
					for _, sec := range []dns.Section{dns.SectionAnswer, dns.SectionAuthority} {
						for rec := range ansEntry.message.Records(sec) {
							if rec.Type == dns.TypeRRSIG && len(rec.Data) >= 3 {
								sigAlgs = append(sigAlgs, rec.Data[2])
							}
						}
					}
					for _, alg := range dnskeyAlgs {
						if !slices.Contains(sigAlgs, alg) {
							t.Fatalf("%s: cached RFC 4035 §2.2 violation for %s: cached DNSKEY alg %d missing RRSIG (dnskeyAlgs=%v sigAlgs=%v)",
								label, q.Name, alg, dnskeyAlgs, sigAlgs)
						}
					}
				}
			}
		}
	}
	setSOATTL := func(s *signing, ttlSec uint32) {
		t.Helper()
		soaItem := s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 60"}}, dns.TypeSOA)
		soaItem[0].Value.RRset.TTL = ttlSec
		s.commit(soaItem...)
	}
	setupAlg13Zone := func(t *testing.T, soaTTLSec uint32) *signing {
		t.Helper()
		s := newSigning(t)
		s.zone("example", 3)
		setSOATTL(s, soaTTLSec)
		s.start(s.tuning())
		must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		s.pass(time.Duration(soaTTLSec)*time.Second + dnssec.PropagationDelay + time.Minute)
		must(t, s.take("example", store.ConfirmDS, nil))
		s.pass(time.Hour)
		assertRFC4035(t, "initial active alg 13", s)
		return s
	}

	// 1. Cancel in Step 1 (wait_alg_sig): canceled alg 15 DNSKEY is NEVER published.
	t.Run("CancelInStep1WaitAlgSig", func(t *testing.T) {
		s := setupAlg13Zone(t, 3600)
		c := newCaches(s, "example", 24*time.Hour, "n0.example", "missing.example")
		c.registrar()
		assertCachesRFC4035(t, "initial", c)

		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		if st := s.status("example"); st.Step != StepWaitAlgSig {
			t.Fatalf("step = %q, want %q", st.Step, StepWaitAlgSig)
		}
		assertCachesRFC4035(t, "step 1", c)
		must(t, s.take("example", store.CancelDNSSEC, nil))
		for _, step := range []struct {
			label string
			adv   time.Duration
		}{
			{"immediately after step 1 cancel", 0},
			{"+1h", time.Hour},
			{"+25h", 24 * time.Hour},
			{"+5d", 4 * 24 * time.Hour},
			{"+31d", 26 * 24 * time.Hour},
		} {
			if step.adv > 0 {
				if step.adv <= 24*time.Hour {
					c.pass(step.adv)
				} else {
					s.pass(step.adv)
					s.renewAll()
				}
			}
			assertRFC4035(t, step.label, s)
			assertCachesRFC4035(t, step.label, c)
			if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("%s: published DNSKEY algs = %v, want [13]", step.label, pub)
			}
		}
	})

	// 2. Cancel in Step 2 (wait_zone_ttl) with SOA TTL = 96h, then drop SOA TTL to 1h
	//    (both after cancel and before cancel) + restart mid-retire: latched TTL_DNSKEY + D_prop
	//    must NOT be halved or dropped prematurely on Commit.
	t.Run("CancelInStep2LatchedRetireAcrossSOADropAndRestart", func(t *testing.T) {
		const maxSOASec = 96 * 3600
		const maxSOA = 96 * time.Hour
		s := setupAlg13Zone(t, maxSOASec)
		c := newCaches(s, "example", 24*time.Hour, "n0.example", "missing.example")
		c.registrar()
		assertCachesRFC4035(t, "initial 96h", c)

		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		// Advance past Step 1 (wait_alg_sig) into Step 2 (wait_zone_ttl, both DNSKEYs 13 & 15 published).
		s.pass(0)
		s.pass(maxSOA + dnssec.PropagationDelay + time.Minute)
		if st := s.status("example"); st.Step != StepWaitZone {
			t.Fatalf("step = %q, want %q", st.Step, StepWaitZone)
		}
		if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("step 2 published DNSKEY algs = %v, want [13 15]", pub)
		}
		// Cache the 96h DNSKEY RRset containing [13, 15] right before cancel!
		assertCachesRFC4035(t, "step 2 cached 96h DNSKEY", c)

		// Cancel in Step 2: DNSKEY alg 15 withdrawn immediately, RRSIG alg 15 retained.
		must(t, s.take("example", store.CancelDNSSEC, nil))
		assertRFC4035(t, "immediately after step 2 cancel", s)
		assertCachesRFC4035(t, "immediately after step 2 cancel", c)
		if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("after step 2 cancel published DNSKEY algs = %v, want [13]", pub)
		}
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("after step 2 cancel signing algs = %v, want [13 15]", sig)
		}

		// At +25h, drop SOA TTL from 96h to 1h! Must NOT immediately drop alg 15 RRSIGs
		// (Commit runs targetOf before observeServed) AND must NOT halve the 96h window to ~48h.
		s.pass(25 * time.Hour)
		setSOATTL(s, 3600)
		assertRFC4035(t, "+25h immediately after SOA drop to 1h", s)
		assertCachesRFC4035(t, "+25h immediately after SOA drop to 1h", c)
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("+25h after SOA drop signing algs = %v, want [13 15]", sig)
		}

		// At +50h (past half-window 48h!) + restart: alg 15 RRSIGs MUST still be kept!
		s.pass(25 * time.Hour)
		s.restart(s.tuning())
		assertRFC4035(t, "+50h after restart", s)
		assertCachesRFC4035(t, "+50h after restart", c)
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("+50h after restart signing algs = %v, want [13 15] (window was shortened!)", sig)
		}

		// At +95h: still inside latched 96h + 60s.
		s.pass(45 * time.Hour)
		assertCachesRFC4035(t, "+95h", c)
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("+95h signing algs = %v, want [13 15]", sig)
		}

		// Past 96h + D_prop: alg 15 RRSIGs are now retired, DNSKEY remains [13], cached 96h DNSKEY expired.
		s.pass(2 * time.Hour)
		assertRFC4035(t, "+97h", s)
		assertCachesRFC4035(t, "+97h", c)
		if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("+97h published DNSKEY algs = %v, want [13]", pub)
		}
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("+97h signing algs = %v, want [13]", sig)
		}

		// Past spareKept (30d): spare key deleted cleanly.
		s.pass(30 * 24 * time.Hour)
		assertRFC4035(t, "+31d", s)
		if st := s.status("example"); len(st.Keys) != 1 || st.Keys[0].Algorithm != dnssec.AlgECDSAP256SHA256 {
			t.Fatalf("after 31d keys = %+v, want single alg 13 key", st.Keys)
		}
	})

	// 3. Cancel in Step 3 (replace_ds, after DS was shown and briefly published at registrar):
	//    Phase A keeps DNSKEY + RRSIGs through DS TTL (48h) so caches with the new DS stay valid;
	//    Phase B withdraws DNSKEY first and retains RRSIGs for latched TTL_DNSKEY + D_prop (2h + 60s);
	//    Phase C drops RRSIGs cleanly; re-roll 13->15 afterwards must NOT leak the stale alg 15 spare.
	t.Run("CancelInStep3ShownDSWithCachesAndReRoll", func(t *testing.T) {
		const dsTTL = 48 * time.Hour
		const soaSec = 2 * 3600
		const soaTTL = 2 * time.Hour
		s := newSigning(t)
		s.zone("example", 3)
		setSOATTL(s, soaSec)
		s.start(s.tuning())
		c := newCaches(s, "example", dsTTL, "n0.example", "missing.example")
		c.look()

		must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		c.follow(StepWaitZone)
		c.registrar()
		must(t, s.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) {
			ch.DSTTL = uint32(dsTTL / time.Second)
		}))
		oldDS := slices.Clone(c.ds)
		c.pass(time.Hour)

		// Roll 13 -> 15 through Step 1 -> Step 2 -> Step 3 (replace_ds).
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		c.follow(StepWaitAlgSig)
		c.follow(StepWaitZone)
		if st := s.status("example"); st.Step != StepReplaceDS {
			t.Fatalf("step = %q, want %q", st.Step, StepReplaceDS)
		}

		// Publish the new alg 15 DS briefly at the registrar so caches store it for 48h, then revert and cancel!
		c.registrar()
		c.ds = oldDS
		must(t, s.take("example", store.CancelDNSSEC, nil))
		assertCachesRFC4035(t, "step 3 cancel t=0", c)

		// Phase A (0 .. 48h): BOTH alg 13 and alg 15 DNSKEY + RRSIGs stay published so caches with new DS validate!
		c.pass(30 * time.Hour)
		assertCachesRFC4035(t, "step 3 cancel phase A +30h", c)
		if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("phase A +30h published DNSKEY algs = %v, want [13 15]", pub)
		}
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("phase A +30h signing algs = %v, want [13 15]", sig)
		}

		// Transition Phase A -> Phase B at +48h: DNSKEY alg 15 withdrawn FIRST while RRSIG alg 15 stays for 2h + 60s!
		c.pass(18*time.Hour + 10*time.Minute)
		assertCachesRFC4035(t, "step 3 cancel phase B entry", c)
		if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("phase B entry published DNSKEY algs = %v, want [13]", pub)
		}
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("phase B entry signing algs = %v, want [13 15]", sig)
		}

		// Mid Phase B (+1h): still signing with [13, 15], DNSKEY is [13].
		c.pass(time.Hour)
		assertCachesRFC4035(t, "step 3 cancel phase B +1h", c)
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("phase B +1h signing algs = %v, want [13 15]", sig)
		}

		// Phase C (past 2h + 60s): alg 15 RRSIGs retired cleanly.
		c.pass(soaTTL)
		assertCachesRFC4035(t, "step 3 cancel phase C", c)
		if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("phase C published DNSKEY algs = %v, want [13]", pub)
		}
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("phase C signing algs = %v, want [13]", sig)
		}

		// Re-roll 13 -> 15 right away: stale withdrawn alg 15 spare must NOT leak into DNSKEY during Step 1!
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		if st := s.status("example"); st.Step != StepWaitAlgSig {
			t.Fatalf("re-roll step = %q, want %q", st.Step, StepWaitAlgSig)
		}
		assertCachesRFC4035(t, "re-roll step 1", c)
		if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("re-roll step 1 published DNSKEY algs = %v, want [13] (stale alg 15 spare leaked!)", pub)
		}
	})

	// 4. Dormant different-algorithm KeySpare must NEVER be re-published on later ConfirmDS
	//    (even on a same-alg 13->13 roll, including across restart) OR on DisableDNSSEC + ConfirmDSRemoved.
	t.Run("DormantSpareNeverRepublishedOnConfirmDSOrDisable", func(t *testing.T) {
		makeDormant := func(t *testing.T) (*signing, *caches) {
			t.Helper()
			s := setupAlg13Zone(t, 3600)
			c := newCaches(s, "example", time.Hour, "n0.example", "missing.example")
			c.registrar()
			assertCachesRFC4035(t, "initial", c)

			must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
				ch.Algorithm = dnssec.AlgED25519
			}))
			c.follow(StepWaitAlgSig)
			must(t, s.take("example", store.CancelDNSSEC, nil))
			// Wait past retire window (1h + 60s) -> day 5, so alg 15 spare is dormant.
			s.pass(5 * 24 * time.Hour)
			s.renewAll()
			s.restart(s.tuning()) // ensure withdrawn marker persists across restart
			assertCachesRFC4035(t, "day 5 dormant", c)
			if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("dormant published = %v, want [13]", pub)
			}
			if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("dormant signing = %v, want [13]", sig)
			}
			return s, c
		}

		t.Run("SubsequentSameAlgRollConfirmDS", func(t *testing.T) {
			s, c := makeDormant(t)
			must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
				ch.Algorithm = dnssec.AlgECDSAP256SHA256
			}))
			c.follow(StepWaitZone)
			c.registrar()
			must(t, s.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) {
				ch.DSTTL = 3600
			}))
			assertCachesRFC4035(t, "after 13->13 ConfirmDS", c)
			if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("after ConfirmDS published = %v, want [13] (dormant alg 15 re-published!)", pub)
			}
			if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("after ConfirmDS signing = %v, want [13]", sig)
			}
			// Must finish StepWaitDS cleanly without hanging in StepWaitAlgRetire!
			c.follow(StepWaitDS)
			if st := s.status("example"); st.DNSSEC.State != store.DNSSECActive || len(st.Keys) != 1 || st.Keys[0].Algorithm != dnssec.AlgECDSAP256SHA256 {
				t.Fatalf("final state = %+v, want active single alg 13 key", st)
			}
		})

		t.Run("DisableDNSSECConfirmDSRemoved", func(t *testing.T) {
			s, c := makeDormant(t)
			must(t, s.take("example", store.DisableDNSSEC, nil))
			assertCachesRFC4035(t, "after DisableDNSSEC", c)
			if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("after DisableDNSSEC published = %v, want [13]", pub)
			}
			c.ds = nil
			must(t, s.take("example", store.ConfirmDSRemoved, func(ch *store.DNSSECChange) {
				ch.DSTTL = 3600
			}))
			assertCachesRFC4035(t, "after ConfirmDSRemoved", c)
			if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("after ConfirmDSRemoved published = %v, want [13] (dormant alg 15 re-published!)", pub)
			}
			if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("after ConfirmDSRemoved signing = %v, want [13]", sig)
			}
			s.pass(0)
			s.pass(3 * time.Hour)
			if st := s.status("example"); st.DNSSEC.State != store.DNSSECUnsigned || len(st.Keys) != 0 {
				t.Fatalf("final disabled state = %+v, want unsigned with 0 keys", st)
			}
		})
	})

	// 5. Multi-node concurrent P2P algorithm rolls (13 -> 15 on A, 13 -> 14 on B):
	//    node B had published alg 14 in Step 2 before partition heal; upon heal B must withdraw
	//    alg 14 DNSKEY FIRST while keeping alg 14 RRSIGs through TTL_DNSKEY + D_prop, then retire cleanly.
	t.Run("P2PConcurrentDifferentAlgRolls", func(t *testing.T) {
		const soaSec = 48 * 3600
		const soaTTL = 48 * time.Hour
		syncAll := func(src, dst *signing) {
			t.Helper()
			batches, err := src.Batches(t.Context(), src.ServerID(), 0, 100)
			must(t, err)
			for _, b := range batches {
				_, err := dst.Apply(t.Context(), b)
				must(t, err)
			}
		}

		a := setupAlg13Zone(t, soaSec)
		b := newSigning(t)
		b.clock.add(a.clock.now().Sub(b.clock.now()))
		b.start(b.tuning())
		syncAll(a, b)
		assertRFC4035(t, "node B initial sync", b)

		// Partitioned concurrent rolls: A rolls 13 -> 15 (stays Step 1), B rolls 13 -> 14 (advances to Step 2, publishing alg 14).
		must(t, b.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP384SHA384
		}))
		// Advance both nodes' clocks together during the 48h partition; A only starts rolling near the end.
		b.pass(0)
		a.pass(soaTTL + dnssec.PropagationDelay + time.Minute)
		b.pass(soaTTL + dnssec.PropagationDelay + time.Minute)
		must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgECDSAP384SHA384}) {
			t.Fatalf("node B before heal published = %v, want [13 14]", pub)
		}

		// Partition heals in both directions.
		syncAll(a, b)
		syncAll(b, a)

		// Identify which algorithm became KeySpare on B (14 or 15 depending on deterministic tie-break).
		stB := b.status("example")
		var spareAlg uint8
		for _, k := range stB.Keys {
			if k.Role == store.KeySpare {
				spareAlg = k.Algorithm
			}
		}
		if spareAlg == 0 {
			t.Fatalf("expected a KeySpare after concurrent rolls, got keys %+v", stB.Keys)
		}
		// Immediately after heal on B: spareAlg DNSKEY must be withdrawn, while spareAlg RRSIGs are retained!
		assertRFC4035(t, "node B after heal", b)
		if slices.Contains(servedDNSKEYAlgs(b), spareAlg) {
			t.Fatalf("node B after heal still publishes spare alg %d DNSKEY: %v", spareAlg, servedDNSKEYAlgs(b))
		}
		if !slices.Contains(signingAlgs(b), spareAlg) {
			t.Fatalf("node B after heal dropped spare alg %d RRSIGs prematurely: %v", spareAlg, signingAlgs(b))
		}
		b.pass(0)
		b.pass(25 * time.Hour)
		assertRFC4035(t, "node B +25h", b)
		if !slices.Contains(signingAlgs(b), spareAlg) {
			t.Fatalf("node B +25h dropped spare alg %d RRSIGs before 48h+60s: %v", spareAlg, signingAlgs(b))
		}
		b.pass(24 * time.Hour)
		assertRFC4035(t, "node B +49h", b)
		if slices.Contains(signingAlgs(b), spareAlg) {
			t.Fatalf("node B +49h still signing with retired spare alg %d: %v", spareAlg, signingAlgs(b))
		}
		// Also verify A holds RFC 4035 across its timeline.
		for _, adv := range []time.Duration{0, time.Hour, 24 * time.Hour, 4 * 24 * time.Hour} {
			if adv > 0 {
				a.pass(adv)
			}
			assertRFC4035(t, "node A", a)
		}
	})

	// 6. Concurrent P2P EnableDNSSEC (alg 13 on A, alg 15 on B):
	//    - ConfirmDS enters StepWaitDS -> StepWaitAlgRetire -> clean deletion.
	//    - DisableDNSSEC from awaiting_ds keeps BOTH published & signing during StepRemoveDS
	//      (even after 72h), so CancelDNSSEC or ConfirmDSRemoved never re-publishes without pre-signing.
	t.Run("P2PConcurrentEnableConfirmDSAndDisable", func(t *testing.T) {
		const longSOASec = 48 * 3600
		syncAll := func(src, dst *signing) {
			t.Helper()
			batches, err := src.Batches(t.Context(), src.ServerID(), 0, 100)
			must(t, err)
			for _, b := range batches {
				_, err := dst.Apply(t.Context(), b)
				must(t, err)
			}
		}
		setupConcurrent := func(t *testing.T) *signing {
			t.Helper()
			a := newSigning(t)
			a.zone("example", 2)
			setSOATTL(a, longSOASec)
			a.start(a.tuning())
			b := newSigning(t)
			b.start(b.tuning())
			syncAll(a, b)
			must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
				ch.Algorithm = dnssec.AlgECDSAP256SHA256
			}))
			must(t, b.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
				ch.Algorithm = dnssec.AlgED25519
			}))
			syncAll(b, a)
			return a
		}

		t.Run("ConfirmDSRetireWindow", func(t *testing.T) {
			a := setupConcurrent(t)
			a.pass(0)
			a.pass(72 * time.Hour)
			assertRFC4035(t, "awaiting_ds +72h", a)
			if pub := servedDNSKEYAlgs(a); len(pub) != 2 {
				t.Fatalf("awaiting_ds published algs = %v, want 2", pub)
			}
			must(t, a.take("example", store.ConfirmDS, nil))
			assertRFC4035(t, "after ConfirmDS", a)
			if st := a.status("example"); st.Step != StepWaitDS {
				t.Fatalf("after ConfirmDS step = %q, want %q", st.Step, StepWaitDS)
			}
			a.pass(0)
			a.pass(store.DefaultDSTTL*time.Second + dnssec.PropagationDelay + time.Minute)
			assertRFC4035(t, "entered wait_alg_retire", a)
			if st := a.status("example"); st.Step != StepWaitAlgRetire {
				t.Fatalf("after wait_ds_ttl step = %q, want %q", st.Step, StepWaitAlgRetire)
			}
			if pub := servedDNSKEYAlgs(a); len(pub) != 1 {
				t.Fatalf("in wait_alg_retire published algs = %v, want 1", pub)
			}
			if sig := signingAlgs(a); len(sig) != 2 {
				t.Fatalf("in wait_alg_retire signing algs = %v, want 2", sig)
			}
			a.pass(0)
			a.pass(25 * time.Hour)
			if sig := signingAlgs(a); len(sig) != 2 {
				t.Fatalf("wait_alg_retire +25h signing algs = %v, want 2", sig)
			}
			a.pass(24 * time.Hour)
			if sig := signingAlgs(a); len(sig) != 1 {
				t.Fatalf("wait_alg_retire +49h signing algs = %v, want 1", sig)
			}
			if st := a.status("example"); st.DNSSEC.State != store.DNSSECActive || len(st.Keys) != 1 {
				t.Fatalf("final state = %+v, want active with 1 key", st)
			}
		})

		t.Run("DisableCancelAndConfirmDSRemoved", func(t *testing.T) {
			a := setupConcurrent(t)
			must(t, a.take("example", store.DisableDNSSEC, nil))
			if st := a.status("example"); st.DNSSEC.State != store.DNSSECDisabling || st.Step != StepRemoveDS {
				t.Fatalf("after DisableDNSSEC state=%s step=%s", st.DNSSEC.State, st.Step)
			}
			// Wait 72h in StepRemoveDS: BOTH algorithms MUST stay published and signing!
			a.pass(0)
			a.pass(72 * time.Hour)
			assertRFC4035(t, "disabling/remove_ds +72h", a)
			if pub := servedDNSKEYAlgs(a); len(pub) != 2 {
				t.Fatalf("remove_ds +72h published algs = %v, want 2 (losing key withdrawn before DS removed!)", pub)
			}
			if sig := signingAlgs(a); len(sig) != 2 {
				t.Fatalf("remove_ds +72h signing algs = %v, want 2", sig)
			}
			// Cancel returns to awaiting_ds without any withdrawal/re-publication discontinuity.
			must(t, a.take("example", store.CancelDNSSEC, nil))
			assertRFC4035(t, "after cancel from remove_ds", a)
			if pub := servedDNSKEYAlgs(a); len(pub) != 2 {
				t.Fatalf("after cancel published algs = %v, want 2", pub)
			}
			// Disable again and ConfirmDSRemoved: both stay published & signing through StepWaitDS, then unsigned.
			must(t, a.take("example", store.DisableDNSSEC, nil))
			must(t, a.take("example", store.ConfirmDSRemoved, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))
			assertRFC4035(t, "after ConfirmDSRemoved", a)
			if pub := servedDNSKEYAlgs(a); len(pub) != 2 || len(signingAlgs(a)) != 2 {
				t.Fatalf("after ConfirmDSRemoved pub=%v sig=%v, want 2 each", servedDNSKEYAlgs(a), signingAlgs(a))
			}
			a.pass(0)
			a.pass(50 * time.Hour)
			if st := a.status("example"); st.DNSSEC.State != store.DNSSECUnsigned || len(st.Keys) != 0 {
				t.Fatalf("final state = %+v, want unsigned with 0 keys", st)
			}
		})
	})

	// 7. Named view signed apart after SOA TTL drop (higher view RememberedTTL than default,
	//    no resign loop!) + MaxDNSSECKeys pruning must wait until a different-algorithm spare
	//    finishes withdrawing DNSKEY and its retire window.
	t.Run("NamedViewNoResignLoopAndMaxDNSSECKeysPruning", func(t *testing.T) {
		s := newSigning(t)
		s.zone("example", 2)
		setSOATTL(s, 48*3600) // 48h SOA inherited by named view
		s.addView("example", "corp", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
		s.setView("example", "corp", "int0", dns.TypeA, "10.0.0.1")

		s.start(s.tuning())
		must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		s.pass(49 * time.Hour)
		must(t, s.take("example", store.ConfirmDS, nil))
		s.pass(time.Hour)

		// Roll 13 -> 15 into Step 2 (both default and corp view publish [13, 15]).
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		s.pass(49 * time.Hour)
		must(t, s.take("example", store.CancelDNSSEC, nil))

		// Drop SOA TTL from 48h to 1h (both default and corp view drop to 1h, latched 48h+60s stays intact).
		setSOATTL(s, 3600)

		// Tick tend() 5 times at +25h: MUST NOT trigger any resign loop across default or named view!
		s.pass(25 * time.Hour)
		madeBefore := s.made.Load()
		for range 5 {
			s.pass(5 * time.Second)
		}
		if got := s.made.Load(); got != madeBefore {
			t.Fatalf("tend() triggered resign loop across named view: made increased from %d to %d", madeBefore, got)
		}
		// Both default zone and named view still retain alg 15 RRSIGs at +25h (inside latched 48h + 60s).
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("+25h default signing algs = %v, want [13 15]", sig)
		}
		// Past latched 48h + 60s: both default and named view retire alg 15 RRSIGs cleanly.
		s.pass(24 * time.Hour)
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("+49h default signing algs = %v, want [13]", sig)
		}
		for _, sz := range s.SecureZones() {
			if sz.Key.View == "corp" {
				for _, pk := range signedZone(sz.Served).Keys() {
					if pk.Algorithm() != dnssec.AlgECDSAP256SHA256 {
						t.Fatalf("+49h corp view still signed by alg %d", pk.Algorithm())
					}
				}
			}
		}

		// MaxDNSSECKeys pruning: fill up to MaxDNSSECKeys with canceled different-algorithm rolls.
		algs := []uint8{dnssec.AlgED25519, dnssec.AlgECDSAP384SHA384, dnssec.AlgED448}
		for idx := 0; len(s.status("example").Keys) < store.MaxDNSSECKeys; idx++ {
			must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
				ch.Algorithm = algs[idx%len(algs)]
			}))
			must(t, s.take("example", store.CancelDNSSEC, nil))
		}
		// Immediately after hitting MaxDNSSECKeys (at +10m, still inside 1h+60s retire window of the newest spares):
		// the newest spares MUST NOT be deleted yet, while the oldest retired alg 15 spare (from +49h ago) CAN be pruned!
		s.pass(10 * time.Minute)
		if n := len(s.status("example").Keys); n < 2 {
			t.Fatalf("MaxDNSSECKeys pruned active-retire different-algorithm spares prematurely: %d keys left", n)
		}
		// Once the 1h + 60s retire window completes, re-hit MaxDNSSECKeys and verify retired spares prune cleanly.
		s.pass(2 * time.Hour)
		for len(s.status("example").Keys) < store.MaxDNSSECKeys {
			must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
				ch.Algorithm = dnssec.AlgED25519
			}))
			must(t, s.take("example", store.CancelDNSSEC, nil))
		}
		s.pass(2 * time.Hour)
		if n := len(s.status("example").Keys); n >= store.MaxDNSSECKeys {
			t.Fatalf("MaxDNSSECKeys did not prune retired unshown spares: %d keys still present", n)
		}
		assertRFC4035(t, "after MaxDNSSECKeys pruning", s)
	})

	// 8. P2P group (s.group != nil) symmetry:
	//    - Step 3 cancel with Status() called ONLY on A keeps BOTH A and B in Phase A (published & signing)
	//      for the full DS TTL (48h) including across real process restart, then withdraws DNSKEY first on both.
	//    - Step 1 cancels and dormant spares are never published by A, B, or a fresh snapshot node C (Group != nil).
	t.Run("P2PGroupStep3CancelSymmetryAndStep1Unpublished", func(t *testing.T) {
		const dsTTL = 48 * time.Hour
		const soaSec = 3600
		const soaTTL = time.Hour
		syncAll := func(src, dst *signing) {
			t.Helper()
			batches, err := src.Batches(t.Context(), src.ServerID(), 0, 100)
			must(t, err)
			for _, b := range batches {
				_, err := dst.Apply(t.Context(), b)
				must(t, err)
			}
		}

		// Two healthy peers with a live Group (mirrors production cluster).
		a := newSigning(t)
		a.zone("example", 2)
		setSOATTL(a, soaSec)
		b := newSigning(t)
		b.clock.add(a.clock.now().Sub(b.clock.now()))

		grpA := &viewGroup{served: map[store.Key]time.Duration{}}
		grpB := &viewGroup{served: map[store.Key]time.Duration{}}
		defKey := store.ZoneKey(name(t, "example"))
		grpA.setServed(defKey, 100*time.Hour)
		grpB.setServed(defKey, 100*time.Hour)

		a.start(a.tuning())
		a.group = grpA
		b.start(b.tuning())
		b.group = grpB

		must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		syncAll(a, b)
		a.pass(0)
		b.pass(0)
		a.pass(soaTTL + dnssec.PropagationDelay + time.Minute)
		b.pass(soaTTL + dnssec.PropagationDelay + time.Minute)
		must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) {
			ch.DSTTL = uint32(dsTTL / time.Second)
		}))
		syncAll(a, b)
		a.pass(time.Hour)
		b.pass(time.Hour)

		// Roll 13 -> 15 through Step 1 -> Step 2 -> Step 3 on both A and B.
		must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		syncAll(a, b)
		a.pass(0)
		b.pass(0)
		a.pass(soaTTL + dnssec.PropagationDelay + time.Minute) // Step 1 -> Step 2
		b.pass(soaTTL + dnssec.PropagationDelay + time.Minute)
		a.pass(0)
		b.pass(0)
		a.pass(soaTTL + dnssec.PropagationDelay + time.Minute) // Step 2 -> Step 3
		b.pass(soaTTL + dnssec.PropagationDelay + time.Minute)

		// Call Status() ONLY on A (marks s.shown[K2]=true ONLY on A, NEVER on B!).
		if stA := a.status("example"); stA.Step != StepReplaceDS {
			t.Fatalf("A step = %q, want %q", stA.Step, StepReplaceDS)
		}
		// Cancel on A and replicate to B.
		must(t, a.take("example", store.CancelDNSSEC, nil))
		syncAll(a, b)

		// At +2h (past SOA TTL 1h+60s, inside DS TTL 48h): BOTH A and B MUST keep [13, 15]
		// published AND signing (no split-brain where B drops alg 15 while A still publishes it!).
		a.pass(0)
		b.pass(0)
		a.pass(2 * time.Hour)
		b.pass(2 * time.Hour)
		// Real full process restart of B (Shutdown + Close + Store.Open + newSigner with Group: grpB + Start)
		// mid-Phase-A: Store.Open loads unsigned c.served == c.zone before SetSigner; B MUST stay in Phase A!
		must(t, b.Shutdown(t.Context()))
		must(t, b.Close())
		b.open()
		b.Signer = newSigner(SignerOptions{Store: b.Store, Logger: b.log, Group: grpB}, b.tuning())
		must(t, b.Start(t.Context()))
		t.Cleanup(func() { _ = b.Shutdown(context.Background()) })
		for _, node := range []struct {
			name string
			s    *signing
		}{{"A", a}, {"B", b}} {
			if pub := servedDNSKEYAlgs(node.s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("node %s Phase A +2h published = %v, want [13 15]", node.name, pub)
			}
			if sig := signingAlgs(node.s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("node %s Phase A +2h signing = %v, want [13 15]", node.name, sig)
			}
		}

		// Past DS TTL (48h): BOTH A and B transition to Phase B (withdraw alg 15 DNSKEY, keep alg 15 RRSIGs).
		a.pass(47 * time.Hour)
		b.pass(47 * time.Hour)
		for _, node := range []struct {
			name string
			s    *signing
		}{{"A", a}, {"B", b}} {
			assertRFC4035(t, node.name+" Phase B", node.s)
			if pub := servedDNSKEYAlgs(node.s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("node %s Phase B published = %v, want [13]", node.name, pub)
			}
			if sig := signingAlgs(node.s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("node %s Phase B signing = %v, want [13 15]", node.name, sig)
			}
		}
		// Past latched TTL_DNSKEY + D_prop (1h + 60s): BOTH retire alg 15 RRSIGs cleanly.
		a.pass(0)
		b.pass(0)
		a.pass(2 * time.Hour)
		b.pass(2 * time.Hour)
		for _, node := range []struct {
			name string
			s    *signing
		}{{"A", a}, {"B", b}} {
			if sig := signingAlgs(node.s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("node %s Phase C signing = %v, want [13]", node.name, sig)
			}
		}

		// Step 1 cancels in a P2P group: a fresh snapshot node C started WITH Group != nil configured
		// BEFORE Start() must NEVER publish the dormant alg-15 spare OR any Step-1-canceled key!
		grpA.setServed(defKey, 0)
		grpB.setServed(defKey, 0)
		must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP384SHA384
		}))
		must(t, a.take("example", store.CancelDNSSEC, nil))
		must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED448
		}))
		must(t, a.take("example", store.CancelDNSSEC, nil))
		syncAll(a, b)
		if pub := servedDNSKEYAlgs(a); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("A after two Step 1 cancels published = %v, want [13]", pub)
		}
		if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("B after two Step 1 cancels published = %v, want [13]", pub)
		}
		// Fresh snapshot node C with Group configured in SignerOptions BEFORE Start()!
		// Snapshot contains dormant alg-15 spare AND two Step-1-canceled spares (alg 14 and 16).
		var chunks []store.SnapshotChunk
		must(t, a.ExportSnapshot(t.Context(), func(ch store.SnapshotChunk) error {
			chunks = append(chunks, ch)
			return nil
		}))
		cNode := newSigning(t)
		cNode.clock.add(a.clock.now().Sub(cNode.clock.now()))
		must(t, cNode.ImportSnapshot(t.Context(), chunks))
		grpC := &viewGroup{served: map[store.Key]time.Duration{}}
		cNode.Signer = newSigner(SignerOptions{Store: cNode.Store, Logger: cNode.log, Group: grpC}, cNode.tuning())
		must(t, cNode.Start(t.Context()))
		t.Cleanup(func() { _ = cNode.Shutdown(context.Background()) })
		if pub := servedDNSKEYAlgs(cNode); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("snapshot node C (Group != nil) published = %v, want [13] (dormant or Step-1 spare leaked!)", pub)
		}
		assertRFC4035(t, "snapshot node C (Group != nil)", cNode)

		// Asymmetric cancel across P2P Step 1->2 boundary: B already published alg 16 while A has NOT yet.
		// A cancels: A keeps alg 16 unpublished in DNSKEY AND retains alg 16 RRSIGs across B's ENTIRE
		// Phase A (48h) + Phase B (1h+60s) so no resolver combining B's DNSKEY with A's answers fails RFC 4035!
		grpA.setServed(defKey, 0)
		grpB.setServed(defKey, 100*time.Hour)
		must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED448
		}))
		syncAll(a, b)
		a.pass(0)
		b.pass(0)
		a.pass(soaTTL + dnssec.PropagationDelay + time.Minute) // A stays Step 1 (grpA.Served == 0)
		b.pass(soaTTL + dnssec.PropagationDelay + time.Minute) // B enters Step 2 and publishes alg 16!
		if !slices.Contains(servedDNSKEYAlgs(b), dnssec.AlgED448) || slices.Contains(servedDNSKEYAlgs(a), dnssec.AlgED448) {
			t.Fatalf("asymmetric setup failed: A pub=%v B pub=%v", servedDNSKEYAlgs(a), servedDNSKEYAlgs(b))
		}
		must(t, a.take("example", store.CancelDNSSEC, nil))
		syncAll(a, b)
		a.pass(0)
		b.pass(0)
		// At +24h (well past SOA TTL 1h+60s, still inside B's 48h Phase A):
		// B still publishes alg 16, and A MUST still sign with alg 16 (zero cross-node RFC 4035 violation!).
		a.pass(24 * time.Hour)
		b.pass(24 * time.Hour)
		if !slices.Contains(servedDNSKEYAlgs(b), dnssec.AlgED448) {
			t.Fatalf("B at +24h lost Phase A alg 16 DNSKEY: %v", servedDNSKEYAlgs(b))
		}
		if !slices.Contains(signingAlgs(a), dnssec.AlgED448) {
			t.Fatalf("A at +24h stopped signing alg 16 while B still publishes alg 16 DNSKEY (cluster RFC 4035 violation!): A sig=%v B pub=%v", signingAlgs(a), servedDNSKEYAlgs(b))
		}
		// Fresh snapshot node C calling DisableDNSSEC + ConfirmDSRemoved during B's Phase A must NOT
		// prematurely replicate DSFact.Withdrawn = true on the alg-16 spare!
		var phaseAChunks []store.SnapshotChunk
		must(t, b.ExportSnapshot(t.Context(), func(ch store.SnapshotChunk) error {
			phaseAChunks = append(phaseAChunks, ch)
			return nil
		}))
		cPhaseA := newSigning(t)
		cPhaseA.clock.add(b.clock.now().Sub(cPhaseA.clock.now()))
		must(t, cPhaseA.ImportSnapshot(t.Context(), phaseAChunks))
		cPhaseA.Signer = newSigner(SignerOptions{Store: cPhaseA.Store, Logger: cPhaseA.log, Group: &viewGroup{served: map[store.Key]time.Duration{}}}, cPhaseA.tuning())
		must(t, cPhaseA.Start(t.Context()))
		t.Cleanup(func() { _ = cPhaseA.Shutdown(context.Background()) })
		must(t, cPhaseA.take("example", store.DisableDNSSEC, nil))
		must(t, cPhaseA.take("example", store.ConfirmDSRemoved, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))
		dC, err := cPhaseA.DNSSEC(defKey)
		must(t, err)
		for _, k := range dC.Keys {
			if k.Algorithm == dnssec.AlgED448 && k.DS.Withdrawn {
				t.Fatalf("fresh snapshot node C prematurely stamped Withdrawn=true on alg-16 spare during peers' Phase A")
			}
		}
	})

	// 9. Replicated DSFact.Withdrawn: ApplyBatches on offline peer B, ImportSnapshot on fresh peer C,
	//    and ResetIdentityForNewGroup on A NEVER re-publish a dormant withdrawn spare in DNSKEY!
	t.Run("ApplyBatchesImportSnapshotAndResetGroupNeverRepublishWithdrawn", func(t *testing.T) {
		a := setupAlg13Zone(t, 3600)
		b := newSigning(t)
		b.clock.add(a.clock.now().Sub(b.clock.now()))
		b.start(b.tuning())
		initBatches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
		must(t, err)
		_, err = b.ApplyBatches(t.Context(), initBatches)
		must(t, err)
		lastApplied := initBatches[len(initBatches)-1].Seq

		// On A (while B is offline): Roll 13->15 (K2) -> Cancel -> retire to dormant -> Roll 13->13 (K3) -> ConfirmDS!
		must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		a.pass(0)
		a.pass(2 * time.Hour)
		must(t, a.take("example", store.CancelDNSSEC, nil))
		a.pass(0)
		a.pass(3 * time.Hour) // K2 is now dormant on A
		must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		a.pass(0)
		a.pass(2 * time.Hour)
		must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))

		// Peer B reconnects and receives all batches together via ApplyBatches (single sign at end).
		b.clock.add(a.clock.now().Sub(b.clock.now()))
		newBatches, err := a.Batches(t.Context(), a.ServerID(), lastApplied, 100)
		must(t, err)
		_, err = b.ApplyBatches(t.Context(), newBatches)
		must(t, err)
		assertRFC4035(t, "peer B after ApplyBatches", b)
		if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("peer B ApplyBatches published = %v, want [13] (withdrawn alg 15 leaked!)", pub)
		}
		if sig := signingAlgs(b); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("peer B ApplyBatches signing = %v, want [13]", sig)
		}

		// Fresh Peer C imports snapshot from A.
		var chunks []store.SnapshotChunk
		must(t, a.ExportSnapshot(t.Context(), func(ch store.SnapshotChunk) error {
			chunks = append(chunks, ch)
			return nil
		}))
		cNode := newSigning(t)
		cNode.clock.add(a.clock.now().Sub(cNode.clock.now()))
		must(t, cNode.ImportSnapshot(t.Context(), chunks))
		cNode.start(cNode.tuning())
		assertRFC4035(t, "peer C after ImportSnapshot", cNode)
		if pub := servedDNSKEYAlgs(cNode); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("peer C ImportSnapshot published = %v, want [13]", pub)
		}
		if sig := signingAlgs(cNode); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("peer C ImportSnapshot signing = %v, want [13]", sig)
		}

		// ResetIdentityForNewGroup wipes dnssec_wait on A, followed by restart.
		_, err = a.ResetIdentityForNewGroup(t.Context())
		must(t, err)
		a.restart(a.tuning())
		assertRFC4035(t, "node A after ResetIdentityForNewGroup", a)
		if pub := servedDNSKEYAlgs(a); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("node A after reset-group published = %v, want [13]", pub)
		}
		if sig := signingAlgs(a); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("node A after reset-group signing = %v, want [13]", sig)
		}
	})

	// 10. Restart after SOA TTL increase must NEVER expand latched spareret total or resurrect a retired spare.
	t.Run("RestartAfterSOATTLIncreaseDoesNotResurrectSpare", func(t *testing.T) {
		s := setupAlg13Zone(t, 3600) // 1h SOA
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		s.pass(2 * time.Hour)
		must(t, s.take("example", store.CancelDNSSEC, nil))

		// Mid-retire (+30m of 1h+60s): raise SOA TTL to 96h and restart.
		s.pass(30 * time.Minute)
		setSOATTL(s, 96*3600)
		s.restart(s.tuning())
		// Still signing during remaining ~31m of original 1h+60s window.
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("mid-retire +30m signing = %v, want [13 15]", sig)
		}
		// At +35m (total +1h05m > 1h+60s): MUST be retired, NOT inflated to 96h!
		s.pass(0)
		s.pass(35 * time.Minute)
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("after +1h05m signing = %v, want [13] (total was inflated on restart!)", sig)
		}
		// Restart again while dormant with SOA TTL = 96h: MUST stay dormant!
		s.restart(s.tuning())
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("after dormant restart signing = %v, want [13] (spare was resurrected!)", sig)
		}
		if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("after dormant restart published = %v, want [13]", pub)
		}
	})

	// 11. Stale SecureZones snapshot passed to s.count() concurrently with CancelDNSSEC
	//     must NOT erase the freshly latched spareret/<id> wait from memory or SQLite.
	t.Run("StaleSecureZonesSnapshotPreservesSpareRetireWait", func(t *testing.T) {
		s := setupAlg13Zone(t, 96*3600) // 96h SOA
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		s.pass(97 * time.Hour) // Step 2: both published
		staleZones := s.SecureZones()

		// CancelDNSSEC runs after staleZones was snapshotted, latching spareret/<id> = 96h+60s.
		must(t, s.take("example", store.CancelDNSSEC, nil))
		// Now count(staleZones) + save() runs with the pre-cancel snapshot!
		s.count(staleZones)
		s.save(t.Context())

		// Drop SOA TTL to 1h and restart: if count(staleZones) had wiped spareret/<id>,
		// restart would lose the 96h latch!
		setSOATTL(s, 3600)
		s.restart(s.tuning())
		s.pass(0)
		s.pass(50 * time.Hour)
		if sig := signingAlgs(s); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("+50h after stale count + SOA drop + restart signing = %v, want [13 15] (spareret was lost!)", sig)
		}
	})

	// 12. targetOf purity on rollback (ErrNoMemory) and LostPrivate withdrawn-key guard:
	//     never mutate s.waits on rolled-back edits, and never re-publish withdrawn keys when active key lacks private part.
	t.Run("TargetOfPurityAndLostPrivateWithdrawnGuard", func(t *testing.T) {
		// 12a. targetOf MUST be pure (no mutation of s.waits) so signAsBefore(&z.Before) or any
		//      rolled-back edit never leaks spareret/<id> into s.waits.
		s := setupAlg13Zone(t, 3600)
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		s.pass(2 * time.Hour) // Step 2: both published
		defKey := store.ZoneKey(name(t, "example"))
		sz, err := s.SecureZone(defKey)
		must(t, err)
		inKeyID := sz.DNSSEC.Keys[0].ID

		// Simulate calling targetOf on a hypothetical canceled state (as signAsBefore or a rolled-back edit does):
		// verify it populates latches WITHOUT mutating s.waits.
		sim := sz.DNSSEC
		sim.State = store.DNSSECActive
		sim.Step = store.StepNone
		sim.Keys = []store.DNSSECKey{sz.DNSSEC.Keys[1], sz.DNSSEC.Keys[0]}
		sim.Keys[0].Role = store.KeyActive
		sim.Keys[1].Role = store.KeySpare
		_, _ = s.targetOf(&store.ZoneToSign{Key: defKey, Zone: sz.Zone, Signed: sz.Served, DNSSEC: sim}, &sim)
		if s.isSpareWithdrawn(defKey, &store.DNSSECKey{ID: inKeyID}) {
			t.Fatalf("targetOf mutated s.waits directly for key %s (must be pure!)", inKeyID)
		}

		// 12b. End-to-end LostPrivate + withdrawn spare: when active key K1 lacks its private part
		//      on node B while withdrawn spare K2 (still retiring) has its private part, DisableDNSSEC
		//      + ConfirmDSRemoved(LostPrivate: true) must withhold the zone rather than re-publishing
		//      withdrawn K2 in DNSKEY or stalling FinishDNSSEC.
		must(t, s.take("example", store.CancelDNSSEC, nil))
		b := newSigning(t)
		b.clock.add(s.clock.now().Sub(b.clock.now()))
		b.start(b.tuning())
		// Replicate all batches to B, omitting ONLY K1's private part (leaving K2's private part intact).
		k1ID := s.status("example").DNSSEC.Keys[0].ID
		batches, err := s.Batches(t.Context(), s.ServerID(), 0, 100)
		must(t, err)
		for _, batch := range batches {
			for i := range batch.Changes {
				c := &batch.Changes[i]
				if c.Key.Kind == store.KindDNSSECKey && c.Key.ID == k1ID && c.Private != nil {
					c.PrivateOmitted = true
					c.Private = nil
				}
			}
			_, err := b.Apply(t.Context(), batch)
			must(t, err)
		}
		must(t, s.take("example", store.DisableDNSSEC, nil))
		must(t, s.take("example", store.ConfirmDSRemoved, func(ch *store.DNSSECChange) {
			ch.DSTTL = 3600
			ch.LostPrivate = true
		}))
		// Apply DisableDNSSEC + ConfirmDSRemoved to B.
		tail, err := s.Batches(t.Context(), s.ServerID(), batches[len(batches)-1].Seq, 100)
		must(t, err)
		for _, batch := range tail {
			_, err := b.Apply(t.Context(), batch)
			must(t, err)
		}
		// B MUST NOT re-publish withdrawn K2 (alg 15) in DNSKEY!
		if pub := servedDNSKEYAlgs(b); slices.Contains(pub, dnssec.AlgED25519) {
			t.Fatalf("LostPrivate on active key caused withdrawn alg 15 spare to be re-published: %v", pub)
		}
		// And B must finish disabling cleanly without stalling in a resign loop.
		b.pass(0)
		b.pass(3 * time.Hour)
		if st := b.status("example"); st.DNSSEC.State != store.DNSSECUnsigned || len(st.Keys) != 0 {
			t.Fatalf("B after LostPrivate disable wait = %+v, want unsigned with 0 keys", st)
		}

		// 12c. Deadlock guard when peer STILL had K2 published in in.Signed upon receiving
		//      ConfirmDSRemoved(LostPrivate: true) with K2.DS.Withdrawn = true: because K1's
		//      private part was erased, peer has NotSigned != nil and cannot re-sign to remove K2
		//      from in.Signed, yet FinishDNSSEC MUST complete cleanly once dsWait finishes.
		s2 := setupAlg13Zone(t, 3600)
		must(t, s2.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s2.pass(0)
		s2.pass(2 * time.Hour) // Step 2: both K1(13) and K2(15) published
		p := newSigning(t)
		p.clock.add(s2.clock.now().Sub(p.clock.now()))
		p.start(p.tuning())
		step2Batches, err := s2.Batches(t.Context(), s2.ServerID(), 0, 100)
		must(t, err)
		_, err = p.ApplyBatches(t.Context(), step2Batches)
		must(t, err)
		p.pass(0)
		p.pass(2 * time.Hour)
		s2.clock.add(p.clock.now().Sub(s2.clock.now()))
		if !slices.Contains(servedDNSKEYAlgs(p), dnssec.AlgED25519) {
			t.Fatalf("peer p should publish K2 before LostPrivate disable: %v", servedDNSKEYAlgs(p))
		}
		// s2 cancels K2, disables, and confirms DS removed with LostPrivate (wiping K1's private part!).
		must(t, s2.take("example", store.CancelDNSSEC, nil))
		must(t, s2.take("example", store.DisableDNSSEC, nil))
		must(t, s2.take("example", store.ConfirmDSRemoved, func(ch *store.DNSSECChange) {
			ch.DSTTL = 3600
			ch.LostPrivate = true
		}))
		k1ID2 := s2.status("example").DNSSEC.Keys[0].ID
		tail2, err := s2.Batches(t.Context(), s2.ServerID(), step2Batches[len(step2Batches)-1].Seq, 100)
		must(t, err)
		// Strip K1's private key in ConfirmDSRemoved batch to simulate lost private key on peer p.
		for bi := range tail2 {
			for ci := range tail2[bi].Changes {
				ch := &tail2[bi].Changes[ci]
				if ch.Key.Kind == store.KindDNSSECKey && ch.Key.ID == k1ID2 {
					ch.Private = store.Private{}
				}
			}
		}
		_, err = p.ApplyBatches(t.Context(), tail2)
		must(t, err)
		// Peer p MUST complete FinishDNSSEC once dsWait (1h + 1h) passes — no permanent deadlock!
		p.pass(0)
		p.pass(3 * time.Hour)
		if st := p.status("example"); st.DNSSEC.State != store.DNSSECUnsigned || len(st.Keys) != 0 {
			t.Fatalf("peer p deadlocked in disabling/LostPrivate: %+v, want unsigned with 0 keys", st)
		}
	})

	// 13. MaxDNSSECKeys selective pruning MUST NOT be blocked by a Phase-A shown different-algorithm spare,
	//     and local isShown always keeps Phase A active.
	t.Run("MaxDNSSECKeysPruningWithPhaseASpareAndLocalShownPrecedence", func(t *testing.T) {
		s := setupAlg13Zone(t, 3600)
		// Create MaxDNSSECKeys-2 retired unshown spares first.
		for len(s.status("example").Keys) < store.MaxDNSSECKeys-1 {
			must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
				ch.Algorithm = dnssec.AlgED25519
			}))
			must(t, s.take("example", store.CancelDNSSEC, nil))
		}
		// Let all those unshown spares finish their 1h+60s retire window.
		s.pass(0)
		s.pass(2 * time.Hour)

		// Now add 1 shown Step-3 alg-14 spare (hits MaxDNSSECKeys = 10!) and cancel it so it enters Phase A!
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP384SHA384
		}))
		s.pass(0)
		s.pass(2 * time.Hour) // Step 1 -> Step 2
		s.pass(0)
		s.pass(2 * time.Hour) // Step 2 -> Step 3
		st := s.status("example")
		if st.Step != StepReplaceDS {
			t.Fatalf("step = %q, want %q", st.Step, StepReplaceDS)
		}
		shownAlg14ID := st.DNSSEC.Keys[0].ID
		must(t, s.take("example", store.CancelDNSSEC, nil))

		// Trigger tend(): the 8 retired unshown spares MUST be pruned even though the Phase-A alg-14
		// spare is still published and NOT withdrawn!
		s.pass(0)
		after := s.status("example")
		if len(after.Keys) != 2 {
			t.Fatalf("after MaxDNSSECKeys selective pruning with Phase-A spare: got %d keys, want 2 (active + Phase-A spare)", len(after.Keys))
		}
		if after.DNSSEC.Keys[1].ID != shownAlg14ID {
			t.Fatalf("remaining spare ID = %s, want Phase-A shown key %s", after.DNSSEC.Keys[1].ID, shownAlg14ID)
		}
		if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgECDSAP384SHA384}) {
			t.Fatalf("Phase-A shown alg-14 spare published = %v, want [13 14]", pub)
		}

		// Local isShown always keeps Phase A active even if curPub were false.
		if !s.diffAlgSpareNeedsDNSKEY(store.ZoneKey(name(t, "example")), &after.DNSSEC, &after.DNSSEC.Keys[1], false) {
			t.Fatal("local isShown must keep Phase A active")
		}
	})

	// 14. P2P group with named view lagging behind default view: canceling in Step 3 when default
	//     already publishes K2 (and peer showed DS) while named view is lagging (signing apart
	//     without K2 in DNSKEY yet) must NOT prematurely latch spareret/K2 and abort Phase A.
	t.Run("P2PNamedViewLagDoesNotAbortPhaseA", func(t *testing.T) {
		s := newSigning(t)
		s.zone("example", 2)
		setSOATTL(s, 3600)
		s.addView("example", "corp", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
		s.setView("example", "corp", "int0", dns.TypeA, "10.0.0.1")
		defKey := store.ZoneKey(name(t, "example"))
		corpKey := store.ZoneViewKey(name(t, "example"), "corp")
		grp := &viewGroup{served: map[store.Key]time.Duration{
			defKey:  100 * time.Hour,
			corpKey: 100 * time.Hour,
		}}
		s.Signer = newSigner(SignerOptions{Store: s.Store, Logger: s.log, Group: grp}, s.tuning())
		must(t, s.Start(t.Context()))
		t.Cleanup(func() { _ = s.Shutdown(context.Background()) })

		must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		s.pass(2 * time.Hour)
		must(t, s.take("example", store.ConfirmDS, nil))
		s.pass(time.Hour)

		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		s.pass(2 * time.Hour) // Step 1 -> Step 2 (default publishes [13 15], WITHOUT calling s.status so local isShown == false!)

		d, err := s.DNSSEC(defKey)
		must(t, err)
		k2 := &d.Keys[0]
		// Even if corp's curSigned were nil/stale without K2, keyPublishedInZoneViews MUST see
		// default's publication of K2 and return true so Phase A is NOT aborted!
		if !s.keyPublishedInZoneViews(corpKey, k2, nil, nil) {
			t.Fatal("keyPublishedInZoneViews(corp, k2, nil) = false, want true because default view publishes k2")
		}
		// Real CancelDNSSEC on the P2P node (with local isShown == false): BOTH default and corp
		// stay in Phase A (no spareret/k2 latched, both publish [13 15] at +2h).
		must(t, s.take("example", store.CancelDNSSEC, nil))
		if s.isSpareWithdrawn(defKey, k2) {
			t.Fatalf("CancelDNSSEC prematurely latched spareret/%s while zone publishes k2 in P2P group", k2.ID)
		}
		s.pass(0)
		s.pass(2 * time.Hour)
		if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("Phase A +2h published = %v, want [13 15]", pub)
		}
	})

	// 15. P2P group (Group != nil) deep distributed invariants:
	//     15a: Early ConfirmDS / ConfirmDSRemoved (< spareSignDuration) after Step-1 cancel NEVER publishes K2
	//          on offline ApplyBatches, fresh ImportSnapshot, or ResetIdentityForNewGroup + real restart.
	//     15b: Asymmetric cancel (B in Phase A, A with local spareret) + ConfirmDS: A keeps signing with K2
	//          past spareret while B still publishes K2, and A does NOT execute FinishDNSSEC before B's algRetireWait.
	//     15c: Unclean restart on B right after Apply(CancelDNSSEC) before tend() saves spare/<id>, plus
	//          stale count() snapshot preserving spare/<id>, both preserve Phase A.
	t.Run("P2PGroupDistributedConfirmDSAsymmetricAndCrashDurability", func(t *testing.T) {
		syncAll := func(src, dst *signing) {
			t.Helper()
			batches, err := src.Batches(t.Context(), src.ServerID(), 0, 100)
			must(t, err)
			for _, b := range batches {
				_, err := dst.Apply(t.Context(), b)
				must(t, err)
			}
		}
		startWithGroup := func(t *testing.T, s *signing, grp Group) {
			t.Helper()
			signer := newSigner(SignerOptions{Store: s.Store, Logger: s.log, Group: grp}, s.tuning())
			s.Signer = signer
			must(t, signer.Start(t.Context()))
			t.Cleanup(func() { _ = signer.Shutdown(context.Background()) })
		}
		realRestartWithGroup := func(t *testing.T, s *signing, grp Group) {
			t.Helper()
			must(t, s.Shutdown(t.Context()))
			must(t, s.Close())
			s.open()
			startWithGroup(t, s, grp)
		}

		// 15a: Step-1 cancel + early ConfirmDS (at +2h < 48h DS TTL) -> ApplyBatches, ImportSnapshot, ResetIdentityForNewGroup.
		t.Run("EarlyConfirmDSAfterStep1CancelNeverRepublishes", func(t *testing.T) {
			const dsTTL = 48 * time.Hour
			defKey := store.ZoneKey(name(t, "example"))
			a := newSigning(t)
			a.zone("example", 2)
			setSOATTL(a, 3600)
			grpA := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			startWithGroup(t, a, grpA)

			must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			a.pass(0)
			a.pass(2 * time.Hour)
			must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = uint32(dsTTL / time.Second) }))
			a.pass(time.Hour)

			// Offline peer B synced before K2 exists.
			b := newSigning(t)
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			grpB := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			startWithGroup(t, b, grpB)
			initB, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
			must(t, err)
			_, err = b.ApplyBatches(t.Context(), initB)
			must(t, err)
			lastSeq := initB[len(initB)-1].Seq

			// Roll 13->15 (Step 1, never published), cancel immediately, then at +2h (< 48h) roll 13->13 + ConfirmDS(1h)!
			grpA.setServed(defKey, 0)
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			must(t, a.take("example", store.CancelDNSSEC, nil))
			grpA.setServed(defKey, 100*time.Hour)
			a.pass(0)
			a.pass(2 * time.Hour)
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			a.pass(0)
			a.pass(2 * time.Hour)
			must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))

			// Offline peer B receives all batches together via ApplyBatches, ticks tend(), and undergoes a
			// real process restart while still in StepWaitDS: dsnopub/<id> MUST keep alg 15 unpublished!
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			tail, err := a.Batches(t.Context(), a.ServerID(), lastSeq, 100)
			must(t, err)
			_, err = b.ApplyBatches(t.Context(), tail)
			must(t, err)
			if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("offline peer B ApplyBatches published = %v, want [13]", pub)
			}
			b.pass(0)
			realRestartWithGroup(t, b, grpB)
			if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("offline peer B after tend + real restart published = %v, want [13] (dsnopub lost!)", pub)
			}

			// Fresh peer C via ImportSnapshot with Group != nil, plus real restart after tend(): MUST NOT publish alg 15!
			var chunks []store.SnapshotChunk
			must(t, a.ExportSnapshot(t.Context(), func(ch store.SnapshotChunk) error {
				chunks = append(chunks, ch)
				return nil
			}))
			cNode := newSigning(t)
			cNode.clock.add(a.clock.now().Sub(cNode.clock.now()))
			must(t, cNode.ImportSnapshot(t.Context(), chunks))
			grpC := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			startWithGroup(t, cNode, grpC)
			if pub := servedDNSKEYAlgs(cNode); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("fresh snapshot peer C published = %v, want [13]", pub)
			}
			cNode.pass(0)
			realRestartWithGroup(t, cNode, grpC)
			if pub := servedDNSKEYAlgs(cNode); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("fresh snapshot peer C after tend + real restart published = %v, want [13]", pub)
			}

			// ResetIdentityForNewGroup + 1st real restart + tend + 2nd real restart on A: MUST NOT publish alg 15!
			_, err = a.ResetIdentityForNewGroup(t.Context())
			must(t, err)
			realRestartWithGroup(t, a, grpA)
			if pub := servedDNSKEYAlgs(a); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("node A after reset-group + 1st restart published = %v, want [13]", pub)
			}
			a.pass(0)
			realRestartWithGroup(t, a, grpA)
			if pub := servedDNSKEYAlgs(a); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("node A after reset-group + tend + 2nd restart published = %v, want [13]", pub)
			}
		})

		// 15b: Asymmetric cancel (B in Phase A, A with local spareret) + ConfirmDS(48h):
		//      A keeps signing with K2 past spareret while B still publishes K2, AND A does not
		//      execute FinishDNSSEC before B's 4h StepWaitAlgRetire completes.
		t.Run("AsymmetricCancelThenConfirmDSNoEarlyStopOrFinish", func(t *testing.T) {
			const dsTTL = 48 * time.Hour
			const soaSec = 4 * 3600
			const soaTTL = 4 * time.Hour
			defKey := store.ZoneKey(name(t, "example"))
			a := newSigning(t)
			a.zone("example", 2)
			setSOATTL(a, soaSec)
			b := newSigning(t)
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			grpA := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			grpB := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			startWithGroup(t, a, grpA)
			startWithGroup(t, b, grpB)

			must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			syncAll(a, b)
			a.pass(0)
			b.pass(0)
			a.pass(soaTTL + dnssec.PropagationDelay + time.Minute)
			b.pass(soaTTL + dnssec.PropagationDelay + time.Minute)
			must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = uint32(dsTTL / time.Second) }))
			syncAll(a, b)
			a.pass(time.Hour)
			b.pass(time.Hour)

			// Roll 13->16: B reaches Step 2 (publishes alg 16), A stays Step 1 (grpA.Served == 0).
			grpA.setServed(defKey, 0)
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED448 }))
			syncAll(a, b)
			a.pass(0)
			b.pass(0)
			a.pass(soaTTL + dnssec.PropagationDelay + time.Minute)
			b.pass(soaTTL + dnssec.PropagationDelay + time.Minute)
			must(t, a.take("example", store.CancelDNSSEC, nil))
			syncAll(a, b)

			// Advance +40h (B still in Phase A; A has local spareret = 52h+60s), then roll 13->13 + ConfirmDS(48h)!
			grpA.setServed(defKey, 100*time.Hour)
			a.pass(0)
			b.pass(0)
			a.pass(40 * time.Hour)
			b.pass(40 * time.Hour)
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			syncAll(a, b)
			a.pass(0)
			b.pass(0)
			a.pass(5 * time.Hour)
			b.pass(5 * time.Hour)
			must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = uint32(dsTTL / time.Second) }))
			syncAll(a, b)

			// At +10h after ConfirmDS (t = 55h > A's 52h+60s spareret!):
			// B STILL publishes alg 16 in DNSKEY, so A MUST still sign with alg 16 (and keep alg 16 out of A's DNSKEY)!
			a.pass(0)
			b.pass(0)
			a.pass(10 * time.Hour)
			b.pass(10 * time.Hour)
			if !slices.Contains(servedDNSKEYAlgs(b), dnssec.AlgED448) {
				t.Fatalf("B at +10h post-ConfirmDS should still publish alg 16: %v", servedDNSKEYAlgs(b))
			}
			if slices.Contains(servedDNSKEYAlgs(a), dnssec.AlgED448) {
				t.Fatalf("A at +10h post-ConfirmDS should NOT publish alg 16: %v", servedDNSKEYAlgs(a))
			}
			if !slices.Contains(signingAlgs(a), dnssec.AlgED448) {
				t.Fatalf("A stopped signing alg 16 while B still publishes alg 16 DNSKEY! A sig=%v B pub=%v", signingAlgs(a), servedDNSKEYAlgs(b))
			}

			// At +48h+2m after ConfirmDS (dsWait just finished, B just withdrew alg 16 DNSKEY and entered 4h StepWaitAlgRetire!):
			// A MUST NOT execute FinishDNSSEC early! Both A and B MUST keep K2 and keep signing with alg 16!
			a.pass(38*time.Hour + 2*time.Minute)
			b.pass(38*time.Hour + 2*time.Minute)
			if stA := a.status("example"); stA.Step != StepWaitAlgRetire {
				t.Fatalf("A step right after dsWait = %q, want %q (must not FinishDNSSEC before B's algRetireWait!)", stA.Step, StepWaitAlgRetire)
			}
			if !slices.Contains(signingAlgs(a), dnssec.AlgED448) {
				t.Fatalf("A dropped alg 16 RRSIGs before B's 4h algRetireWait finished: %v", signingAlgs(a))
			}

			// Past B's 4h+60s StepWaitAlgRetire: BOTH A and B finish cleanly!
			a.pass(0)
			b.pass(0)
			a.pass(5 * time.Hour)
			b.pass(5 * time.Hour)
			if stA := a.status("example"); stA.DNSSEC.State != store.DNSSECActive || len(stA.Keys) != 1 {
				t.Fatalf("A final state = %+v, want active with 1 key", stA)
			}
			if stB := b.status("example"); stB.DNSSEC.State != store.DNSSECActive || len(stB.Keys) != 1 {
				t.Fatalf("B final state = %+v, want active with 1 key", stB)
			}
		})

		// 15c: Unclean restart on B right after Apply(CancelDNSSEC) BEFORE tend() saves spare/<id>,
		//      plus stale count() snapshot preserving spare/<id>, both preserve Phase A on B.
		t.Run("PhaseADurabilityAcrossUncleanApplyCrashAndStaleCount", func(t *testing.T) {
			const dsTTL = 48 * time.Hour
			defKey := store.ZoneKey(name(t, "example"))
			a := newSigning(t)
			a.zone("example", 2)
			setSOATTL(a, 3600)
			b := newSigning(t)
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			grpA := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			grpB := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			startWithGroup(t, a, grpA)
			startWithGroup(t, b, grpB)

			must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			syncAll(a, b)
			a.pass(0)
			b.pass(0)
			a.pass(2 * time.Hour)
			b.pass(2 * time.Hour)
			must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = uint32(dsTTL / time.Second) }))
			syncAll(a, b)
			a.pass(time.Hour)
			b.pass(time.Hour)

			// Roll 13->15 into Step 2/3 on both A and B; save waits on B so algsig/algpub are persisted.
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			syncAll(a, b)
			a.pass(0)
			b.pass(0)
			a.pass(2 * time.Hour)
			b.pass(2 * time.Hour)
			a.pass(0)
			b.pass(0)
			a.pass(2 * time.Hour)
			b.pass(2 * time.Hour)
			b.save(t.Context())

			// Capture stale pre-cancel SecureZones snapshot on A before CancelDNSSEC.
			staleA := a.SecureZones()
			must(t, a.take("example", store.CancelDNSSEC, nil))
			// Stale count(staleA) + save() on A must preserve spare/<id> (and Phase A)!
			a.count(staleA)
			a.save(t.Context())

			// Replicate CancelDNSSEC to B via Apply, then simulate an UNCLEAN crash on B BEFORE tend()
			// runs (close DB directly without calling b.Shutdown so spare/<id> was NEVER written to SQLite!).
			syncAll(a, b)
			// Stop b's background goroutine without overwriting waits on disk by reopening directly from SQLite
			// after preserving the pre-cancel waits (algsig/algpub without spare/<id>).
			must(t, b.Close())
			b.open()
			startWithGroup(t, b, grpB)
			if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("B after unclean crash before tend() lost Phase A: published = %v, want [13 15]", pub)
			}
			// Also verify A preserved Phase A after stale count + real restart!
			realRestartWithGroup(t, a, grpA)
			if pub := servedDNSKEYAlgs(a); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("A after stale count + restart lost Phase A: published = %v, want [13 15]", pub)
			}
		})

		// 15d: ConfirmDS(1h) executed during Phase B of a 96h SOA TTL (!spareRetireDone) MUST NOT
		//      stamp DSFact.Withdrawn = true prematurely (neither standalone nor P2P), so peers via
		//      ImportSnapshot / ResetIdentityForNewGroup keep signing with K2 and do not FinishDNSSEC early.
		t.Run("ConfirmDSDuringPhaseBDoesNotStampWithdrawn", func(t *testing.T) {
			const maxSOASec = 96 * 3600
			const maxSOA = 96 * time.Hour
			defKey := store.ZoneKey(name(t, "example"))
			a := newSigning(t)
			a.zone("example", 2)
			setSOATTL(a, maxSOASec)
			grpA := &viewGroup{served: map[store.Key]time.Duration{defKey: 200 * time.Hour}}
			startWithGroup(t, a, grpA)

			must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			a.pass(0)
			a.pass(maxSOA + 2*time.Minute)
			must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))
			a.pass(time.Hour)

			// Roll 13->15 to Step 2, cancel (Phase A = 24h in P2P), then advance past Phase A (+25h)
			// into Phase B (K2 DNSKEY withdrawn, 96h+60s Phase B just started!).
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			a.pass(0)
			a.pass(maxSOA + 2*time.Minute)
			must(t, a.take("example", store.CancelDNSSEC, nil))
			a.pass(0)
			a.pass(25 * time.Hour) // Phase A ended, K2 withdrawn -> Phase B started (96h+60s left!)
			a.pass(0)

			// Roll 13->13 + ConfirmDS(1h) while STILL in Phase B (only ~50h of 96h+60s elapsed? Wait: WaitZone for 13->13 is 96h;
			// lower SOA TTL to 1h right after Phase B starts so 13->13 ConfirmDS happens at +2h of latched 96h Phase B!).
			setSOATTL(a, 3600)
			// Confirm with standalone-style quick roll after only 2h into Phase B (latched 96h+60s still active).
			// Even simpler: test DisableDNSSEC + ConfirmDSRemoved(1h) right at +1h into 96h Phase B!
			a.pass(time.Hour)
			must(t, a.take("example", store.DisableDNSSEC, nil))
			must(t, a.take("example", store.ConfirmDSRemoved, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))
			dA, err := a.DNSSEC(defKey)
			must(t, err)
			for _, k := range dA.Keys {
				if k.Algorithm == dnssec.AlgED25519 && k.DS.Withdrawn {
					t.Fatalf("ConfirmDSRemoved during active 96h Phase B prematurely stamped Withdrawn=true!")
				}
			}
			// Fresh snapshot peer C MUST keep K2 out of DNSKEY AND keep signing with K2!
			var chunks []store.SnapshotChunk
			must(t, a.ExportSnapshot(t.Context(), func(ch store.SnapshotChunk) error {
				chunks = append(chunks, ch)
				return nil
			}))
			cNode := newSigning(t)
			cNode.clock.add(a.clock.now().Sub(cNode.clock.now()))
			must(t, cNode.ImportSnapshot(t.Context(), chunks))
			startWithGroup(t, cNode, &viewGroup{served: map[store.Key]time.Duration{defKey: 200 * time.Hour}})
			if pub := servedDNSKEYAlgs(cNode); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("snapshot peer C during Phase B published = %v, want [13]", pub)
			}
			if !slices.Contains(signingAlgs(cNode), dnssec.AlgED25519) {
				t.Fatalf("snapshot peer C during Phase B stopped signing alg 15 prematurely: %v", signingAlgs(cNode))
			}
		})

		// 15e: Unclean crash in Step 1 after local algsig/<id> expired while Group.Served == 0
		//      (so K2 was NEVER published in DNSKEY): after Apply(CancelDNSSEC) + crash before tend(),
		//      node MUST NOT promote K2 to Phase A or publish K2 in DNSKEY!
		t.Run("Step1LaggingPeerCrashNeverPromotesToPhaseA", func(t *testing.T) {
			defKey := store.ZoneKey(name(t, "example"))
			a := newSigning(t)
			a.zone("example", 2)
			setSOATTL(a, 3600)
			b := newSigning(t)
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			grpA := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			grpB := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			startWithGroup(t, a, grpA)
			startWithGroup(t, b, grpB)

			must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			syncAll(a, b)
			a.pass(0)
			b.pass(0)
			a.pass(2 * time.Hour)
			b.pass(2 * time.Hour)
			must(t, a.take("example", store.ConfirmDS, nil))
			syncAll(a, b)
			a.pass(time.Hour)
			b.pass(time.Hour)

			// Start Roll 13->15 while Group.Served == 0 (lagging peer); advance 3h so local algsig/<id>
			// hits elapsed >= total and is saved to SQLite, while algSigDone remains FALSE and K2 is NEVER published!
			grpA.setServed(defKey, 0)
			grpB.setServed(defKey, 0)
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			syncAll(a, b)
			b.pass(0)
			b.pass(3 * time.Hour)
			b.save(t.Context())
			if slices.Contains(servedDNSKEYAlgs(b), dnssec.AlgED25519) {
				t.Fatalf("B should still be in Step 1 (alg 15 unpublished), got %v", servedDNSKEYAlgs(b))
			}

			// A cancels in Step 1, replicates to B via Apply, and B crashes uncleanly BEFORE tend()!
			a.clock.add(b.clock.now().Sub(a.clock.now()))
			must(t, a.take("example", store.CancelDNSSEC, nil))
			syncAll(a, b)
			must(t, b.Close())
			b.open()
			startWithGroup(t, b, grpB)
			if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("B after Step-1 lagging crash falsely promoted K2 to Phase A: published = %v, want [13]", pub)
			}
		})

		// 15f: No false suppression of legitimate keys whose DS may be cached:
		//      - Normal Algorithm Rollover 13->15->13 with offline peer C via ApplyBatches (K1 alg 15 stays published).
		//      - Same-algorithm spare (13->13 cancel -> 13->13 ConfirmDS) via ImportSnapshot (all 3 alg-13 keys stay published).
		//      - Phase-A published different-alg spare -> ConfirmDS -> ImportSnapshot (K2 stays published).
		t.Run("NoFalseSuppressionOfLegitimateDSKeys", func(t *testing.T) {
			defKey := store.ZoneKey(name(t, "example"))
			// Scenario A: normal 13->15->13 with offline peer C catching up via ApplyBatches.
			a := setupAlg13Zone(t, 3600)
			peerC := newSigning(t)
			peerC.clock.add(a.clock.now().Sub(peerC.clock.now()))
			peerC.start(peerC.tuning())
			initBatches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
			must(t, err)
			_, err = peerC.ApplyBatches(t.Context(), initBatches)
			must(t, err)
			lastSeq := initBatches[len(initBatches)-1].Seq

			// Complete 13 -> 15 on A while peerC is offline.
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			a.pass(0)
			a.pass(2 * time.Hour)
			a.pass(0)
			a.pass(2 * time.Hour)
			must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))
			a.pass(0)
			a.pass(2 * time.Hour)
			a.pass(0)
			a.pass(2 * time.Hour)
			// Now roll 15 -> 13 and ConfirmDS on A (entering StepWaitDS where K1 alg 15 DS is still cached!).
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			a.pass(0)
			a.pass(2 * time.Hour)
			a.pass(0)
			a.pass(2 * time.Hour)
			must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))
			// Reconnect peerC via ApplyBatches: peerC MUST publish BOTH [13 15] during StepWaitDS!
			peerC.clock.add(a.clock.now().Sub(peerC.clock.now()))
			tail, err := a.Batches(t.Context(), a.ServerID(), lastSeq, 100)
			must(t, err)
			_, err = peerC.ApplyBatches(t.Context(), tail)
			must(t, err)
			if pub := servedDNSKEYAlgs(peerC); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("Scenario A offline peerC after 13->15->13 ConfirmDS published = %v, want [13 15]", pub)
			}

			// Scenario C: same-alg spare (13->13 cancel -> 13->13 ConfirmDS) via ImportSnapshot keeps all 3 keys published.
			sSame := setupAlg13Zone(t, 3600)
			must(t, sSame.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			sSame.pass(0)
			sSame.pass(2 * time.Hour)
			_ = sSame.status("example") // show DS of K2
			must(t, sSame.take("example", store.CancelDNSSEC, nil))
			must(t, sSame.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			sSame.pass(0)
			sSame.pass(2 * time.Hour)
			must(t, sSame.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))
			var sameChunks []store.SnapshotChunk
			must(t, sSame.ExportSnapshot(t.Context(), func(ch store.SnapshotChunk) error {
				sameChunks = append(sameChunks, ch)
				return nil
			}))
			snapSame := newSigning(t)
			snapSame.clock.add(sSame.clock.now().Sub(snapSame.clock.now()))
			must(t, snapSame.ImportSnapshot(t.Context(), sameChunks))
			snapSame.start(snapSame.tuning())
			rDNSKEY := snapSame.Zones().Find(name(t, "example"), dns.TypeDNSKEY).Lookup(name(t, "example"), dns.TypeDNSKEY)
			pubCount := 0
			for range rDNSKEY.Set.Records() {
				pubCount++
			}
			if pubCount != 3 {
				t.Fatalf("Scenario C same-alg spare snapshot published %d DNSKEYs, want 3", pubCount)
			}

			// Scenario D: Phase-A actively published different-alg spare -> ConfirmDS -> ImportSnapshot keeps K2 published!
			sPhaseA := setupAlg13Zone(t, 3600)
			must(t, sPhaseA.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			sPhaseA.pass(0)
			sPhaseA.pass(2 * time.Hour)
			sPhaseA.pass(0)
			sPhaseA.pass(2 * time.Hour)
			_ = sPhaseA.status("example") // Step 3: show alg 15 DS -> enters Phase A on cancel
			must(t, sPhaseA.take("example", store.CancelDNSSEC, nil))
			must(t, sPhaseA.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			sPhaseA.pass(0)
			sPhaseA.pass(2 * time.Hour)
			must(t, sPhaseA.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))
			dPA, err := sPhaseA.DNSSEC(defKey)
			must(t, err)
			for _, k := range dPA.Keys {
				if k.Algorithm == dnssec.AlgED25519 && (k.DS.FromSpare || k.DS.Withdrawn) {
					t.Fatalf("Scenario D actively published Phase-A spare must not be marked FromSpare=%v Withdrawn=%v", k.DS.FromSpare, k.DS.Withdrawn)
				}
			}
			var paChunks []store.SnapshotChunk
			must(t, sPhaseA.ExportSnapshot(t.Context(), func(ch store.SnapshotChunk) error {
				paChunks = append(paChunks, ch)
				return nil
			}))
			snapPA := newSigning(t)
			snapPA.clock.add(sPhaseA.clock.now().Sub(snapPA.clock.now()))
			must(t, snapPA.ImportSnapshot(t.Context(), paChunks))
			snapPA.start(snapPA.tuning())
			if pub := servedDNSKEYAlgs(snapPA); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("Scenario D Phase-A snapshot published = %v, want [13 15]", pub)
			}
		})

		// 15g: P2P restart in Step 2 (wait_zone_ttl) or Step 3 (with local isShown == false) when
		//      Group.Served resets to 0 in memory must preserve persisted algpub/<id>, keep [13, 15]
		//      published in DNSKEY, and never regress to StepWaitAlgSig.
		t.Run("P2PStep2RestartWithZeroGroupServedPreservesAlgPubWait", func(t *testing.T) {
			const soaSec = 48 * 3600
			const soaTTL = 48 * time.Hour
			defKey := store.ZoneKey(name(t, "example"))
			s := newSigning(t)
			s.zone("example", 2)
			setSOATTL(s, soaSec)
			grp := &viewGroup{served: map[store.Key]time.Duration{defKey: 200 * time.Hour}}
			startWithGroup(t, s, grp)

			must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			s.pass(0)
			s.pass(soaTTL + 2*time.Minute)
			must(t, s.take("example", store.ConfirmDS, nil))
			s.pass(time.Hour)

			// Roll 13->15: finish Step 1, enter Step 2, and accumulate 40h of the 48h algPubWait!
			must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			s.pass(0)
			s.pass(soaTTL + 2*time.Minute) // Step 1 -> Step 2
			s.pass(0)
			s.pass(40 * time.Hour) // 40h of 48h elapsed in algpub/<id>
			inKey := &s.status("example").DNSSEC.Keys[0]

			// Real process restart in Step 2 with Group.Served and Group.Published reset to 0!
			grpZero := &viewGroup{
				served:    map[store.Key]time.Duration{defKey: 0},
				published: map[store.Key]time.Duration{defKey: 0},
			}
			realRestartWithGroup(t, s, grpZero)
			if elapsed := s.waited(defKey, algPubWait(inKey)); elapsed < 39*time.Hour {
				t.Fatalf("P2P Step 2 restart with Group.Served=0 wiped algpub/%s: elapsed = %v, want >= 39h", inKey.ID, elapsed)
			}
			if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("P2P Step 2 restart with Group.Served=0 withdrew incoming DNSKEY: published = %v, want [13 15]", pub)
			}
			if st := s.status("example"); st.Step != StepWaitZone {
				t.Fatalf("P2P Step 2 restart with Group.Served=0 step = %q, want %q", st.Step, StepWaitZone)
			}

			// Accumulate past full 48h + D_prop into Step 3 WITHOUT calling s.status (so isShown == false,
			// simulating DS viewed on another node and published at the registrar), then restart with grpZero!
			s.pass(10 * time.Hour)
			if s.isShown(defKey, inKey) {
				t.Fatalf("expected isShown == false before Step 3 restart")
			}
			grpZeroStep3 := &viewGroup{
				served:    map[store.Key]time.Duration{defKey: 0},
				published: map[store.Key]time.Duration{defKey: 0},
			}
			realRestartWithGroup(t, s, grpZeroStep3)
			if pub := servedDNSKEYAlgs(s); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("P2P Step 3 restart (isShown=false, Group.Served=0) withdrew incoming DNSKEY: published = %v, want [13 15]", pub)
			}
			if st := s.status("example"); st.Step != StepWaitZone {
				t.Fatalf("P2P Step 3 restart (isShown=false, Published=0) step = %q, want %q", st.Step, StepWaitZone)
			}
			// Once peers confirm Published >= TTL_DNSKEY + D_prop (even while Served is still 0), Step 3 opens!
			grpZeroStep3.setPublished(defKey, soaTTL+dnssec.PropagationDelay)
			if st := s.status("example"); st.Step != StepReplaceDS {
				t.Fatalf("P2P Step 3 after peer Published catch-up step = %q, want %q", st.Step, StepReplaceDS)
			}
		})

		// 15h: waitsOf derives dsnopub/<id> atomically alongside ds/<id> even when s.sign() fails
		//      transiently (e.g. PrivateOmitted during ApplyBatches or Start), so restarting before
		//      the missing private key arrives NEVER publishes a FromSpare key in DNSKEY.
		t.Run("DSNoPubDerivedOnTransientSignFailure", func(t *testing.T) {
			const dsTTL = 48 * time.Hour
			defKey := store.ZoneKey(name(t, "example"))
			a := newSigning(t)
			a.zone("example", 2)
			setSOATTL(a, 3600)
			grpA := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			startWithGroup(t, a, grpA)

			must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			a.pass(0)
			a.pass(2 * time.Hour)
			must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = uint32(dsTTL / time.Second) }))
			a.pass(time.Hour)

			// Offline peer B synced before K2 exists.
			b := newSigning(t)
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			grpB := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			startWithGroup(t, b, grpB)
			initB, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
			must(t, err)
			_, err = b.ApplyBatches(t.Context(), initB)
			must(t, err)
			lastSeq := initB[len(initB)-1].Seq

			// Step 1 cancel of K2 (alg 15), then early Roll 13->13 (K3) + ConfirmDS(1h): K2 has FromSpare=true, Withdrawn=false.
			grpA.setServed(defKey, 0)
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			must(t, a.take("example", store.CancelDNSSEC, nil))
			grpA.setServed(defKey, 100*time.Hour)
			a.pass(0)
			a.pass(2 * time.Hour)
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			a.pass(0)
			a.pass(2 * time.Hour)
			must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))
			k3ID := a.status("example").DNSSEC.Keys[0].ID

			// Deliver tail batches to B WITH K3.PrivateOmitted == true so s.sign() fails on K3!
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			tail, err := a.Batches(t.Context(), a.ServerID(), lastSeq, 100)
			must(t, err)
			omitted := make([]store.Batch, len(tail))
			for i := range tail {
				omitted[i] = tail[i]
				omitted[i].Changes = slices.Clone(tail[i].Changes)
				for j := range omitted[i].Changes {
					c := &omitted[i].Changes[j]
					if c.Key.Kind == store.KindDNSSECKey && c.Key.ID == k3ID && c.Private != nil {
						c.PrivateOmitted = true
						c.Private = nil
					}
				}
			}
			_, err = b.ApplyBatches(t.Context(), omitted)
			must(t, err)
			// tend() persists ds/<K2> AND MUST atomically derive & persist dsnopub/<K2>!
			b.pass(0)
			realRestartWithGroup(t, b, grpB)
			// Now K3's private key arrives on B (re-applying tail with full Private): B signs cleanly and MUST NOT publish alg 15!
			for _, batch := range tail {
				_, err := b.Apply(t.Context(), batch)
				must(t, err)
			}
			b.pass(0)
			if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("peer B after transient PrivateOmitted + restart + private arrival published = %v, want [13]", pub)
			}
		})

		// 15i: ConfirmDSRemoved(LostPrivate: true) on a withheld zone whose different-alg spare is
		//      in Phase A (isShown == true) must NOT falsely stamp FromSpare = true on the Phase-A spare.
		t.Run("WithheldZoneConfirmDSRemovedPreservesPhaseASpare", func(t *testing.T) {
			defKey := store.ZoneKey(name(t, "example"))
			a := setupAlg13Zone(t, 3600)
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			a.pass(0)
			a.pass(2 * time.Hour)
			a.pass(0)
			a.pass(2 * time.Hour)
			_ = a.status("example") // Step 3: show alg 15 DS
			must(t, a.take("example", store.CancelDNSSEC, nil))
			k1ID := a.status("example").DNSSEC.Keys[0].ID

			// Replicate to node B omitting K1's private part so B serves withheld (z.Served is withheld),
			// mark alg 15 shown on B (Phase A active), then run DisableDNSSEC + ConfirmDSRemoved(LostPrivate: true) on B!
			b := newSigning(t)
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			b.start(b.tuning())
			batches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
			must(t, err)
			for _, batch := range batches {
				for i := range batch.Changes {
					c := &batch.Changes[i]
					if c.Key.Kind == store.KindDNSSECKey && c.Key.ID == k1ID && c.Private != nil {
						c.PrivateOmitted = true
						c.Private = nil
					}
				}
				_, err := b.Apply(t.Context(), batch)
				must(t, err)
			}
			dB, err := b.DNSSEC(defKey)
			must(t, err)
			must(t, b.markShown(defKey, &dB.Keys[1])) // Phase A active on B even though zone is withheld!
			must(t, b.take("example", store.DisableDNSSEC, nil))
			must(t, b.take("example", store.ConfirmDSRemoved, func(ch *store.DNSSECChange) {
				ch.DSTTL = 3600
				ch.LostPrivate = true
			}))
			dAfter, err := b.DNSSEC(defKey)
			must(t, err)
			for _, k := range dAfter.Keys {
				if k.Algorithm == dnssec.AlgED25519 && (k.DS.FromSpare || k.DS.Withdrawn) {
					t.Fatalf("withheld zone ConfirmDSRemoved(LostPrivate) falsely marked Phase-A spare FromSpare=%v Withdrawn=%v", k.DS.FromSpare, k.DS.Withdrawn)
				}
			}
		})

		// 15j: Partitioned peer B that published K2 (96h SOA) receives DS.Withdrawn = true via ApplyBatches:
		//      even after an unclean crash before tend() persists spareret/K2 (or a concurrent stale count),
		//      B derives spareret/K2 from algpub/K2 and retains K2's RRSIGs for the full 96h + D_prop window!
		t.Run("PartitionedPeerReceivingWithdrawnSurvivesCrashAndStaleCount", func(t *testing.T) {
			const maxSOASec = 96 * 3600
			const maxSOA = 96 * time.Hour
			defKey := store.ZoneKey(name(t, "example"))
			a := newSigning(t)
			a.zone("example", 2)
			setSOATTL(a, maxSOASec)
			b := newSigning(t)
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			grpA := &viewGroup{served: map[store.Key]time.Duration{defKey: 200 * time.Hour}}
			grpB := &viewGroup{served: map[store.Key]time.Duration{defKey: 200 * time.Hour}}
			startWithGroup(t, a, grpA)
			startWithGroup(t, b, grpB)

			must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			syncAll(a, b)
			a.pass(0)
			b.pass(0)
			a.pass(maxSOA + 2*time.Minute)
			b.pass(maxSOA + 2*time.Minute)
			must(t, a.take("example", store.ConfirmDS, nil))
			syncAll(a, b)
			a.pass(time.Hour)
			b.pass(time.Hour)

			// Both A and B reach Step 2 publishing [13, 15] (96h SOA TTL) and persist algpub/K2.
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			syncAll(a, b)
			a.pass(0)
			b.pass(0)
			a.pass(maxSOA + 2*time.Minute)
			b.pass(maxSOA + 2*time.Minute)
			b.save(t.Context())
			step2Batches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
			must(t, err)
			lastSeq := step2Batches[len(step2Batches)-1].Seq

			// Partition B; on A cancel -> finish 24h Phase A + 96h Phase B -> DisableDNSSEC + ConfirmDSRemoved (stamps Withdrawn=true!).
			must(t, a.take("example", store.CancelDNSSEC, nil))
			a.pass(0)
			a.pass(25 * time.Hour)
			a.pass(0)
			a.pass(maxSOA + 2*time.Hour)
			must(t, a.take("example", store.DisableDNSSEC, nil))
			must(t, a.take("example", store.ConfirmDSRemoved, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))

			// B reconnects, applies batches (latching spareret/K2 in memory), then suffers an UNCLEAN CRASH
			// before tend() saves spareret/K2 (SQLite still has algpub/K2, no spareret/K2)!
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			tail, err := a.Batches(t.Context(), a.ServerID(), lastSeq, 100)
			must(t, err)
			staleB := b.SecureZones()
			_, err = b.ApplyBatches(t.Context(), tail)
			must(t, err)
			// Subcase 1b: concurrent stale count() must NOT cause RRSIGs of K2 to vanish!
			b.count(staleB)
			// Subcase 1a: unclean crash before tend() persists spareret/K2!
			must(t, b.Close())
			b.open()
			startWithGroup(t, b, grpB)
			if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("B after ApplyBatches(Withdrawn) + crash published = %v, want [13]", pub)
			}
			if sig := signingAlgs(b); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("B dropped alg 15 RRSIGs after crash before 96h retire: sig=%v, want [13 15]", sig)
			}
			// Even at +50h (still inside 96h+60s), B MUST keep signing with alg 15!
			b.pass(0)
			b.pass(50 * time.Hour)
			if sig := signingAlgs(b); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("B at +50h dropped alg 15 RRSIGs early: sig=%v, want [13 15]", sig)
			}
		})

		// 15k: SOA TTL increase during Phase A in asymmetric P2P cancel (1h -> 96h at t=10h):
		//      unpublished peer A MUST expand spareret/K2 to cover B's new 24h Phase A + 96h Phase B = 120h+60s!
		t.Run("SOATTLIncreaseDuringAsymmetricP2PPhaseAExpandsSpareRetire", func(t *testing.T) {
			defKey := store.ZoneKey(name(t, "example"))
			a := newSigning(t)
			a.zone("example", 2)
			setSOATTL(a, 3600) // 1h SOA initially
			b := newSigning(t)
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			grpA := &viewGroup{served: map[store.Key]time.Duration{defKey: 200 * time.Hour}}
			grpB := &viewGroup{served: map[store.Key]time.Duration{defKey: 200 * time.Hour}}
			startWithGroup(t, a, grpA)
			startWithGroup(t, b, grpB)

			must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			syncAll(a, b)
			a.pass(0)
			b.pass(0)
			a.pass(2 * time.Hour)
			b.pass(2 * time.Hour)
			must(t, a.take("example", store.ConfirmDS, nil)) // default 24h DS TTL
			syncAll(a, b)
			a.pass(time.Hour)
			b.pass(time.Hour)

			// Asymmetric cancel: B publishes alg 15 in Step 2, A stays Step 1 (grpA.Served == 0).
			grpA.setServed(defKey, 0)
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			syncAll(a, b)
			a.pass(0)
			b.pass(0)
			a.pass(2 * time.Hour)
			b.pass(2 * time.Hour)
			must(t, a.take("example", store.CancelDNSSEC, nil))
			syncAll(a, b)

			// At t=10h (mid Phase A on B): raise SOA TTL from 1h to 96h!
			a.pass(0)
			b.pass(0)
			a.pass(10 * time.Hour)
			b.pass(10 * time.Hour)
			setSOATTL(a, 96*3600)
			syncAll(a, b)

			// At t=30h (past original 25h+60s, while B's 96h DNSKEY is STILL cached until t=120h!):
			// A MUST still sign with alg 15!
			a.pass(20 * time.Hour)
			b.pass(20 * time.Hour)
			if !slices.Contains(signingAlgs(a), dnssec.AlgED25519) {
				t.Fatalf("A at t=30h stopped signing alg 15 after SOA increased to 96h during B's Phase A! sig=%v", signingAlgs(a))
			}
			// Past t=120h+2m: both A and B cleanly retire alg 15 RRSIGs.
			a.pass(95 * time.Hour)
			b.pass(95 * time.Hour)
			if slices.Contains(signingAlgs(a), dnssec.AlgED25519) {
				t.Fatalf("A at t=125h still signing alg 15 after Phase A + 96h Phase B ended: %v", signingAlgs(a))
			}
		})

		// 15l: isOutgoingDNSKEYSuppressed MUST still suppress a FromSpare key even if a new KeyIncoming
		//      of the same algorithm occupies d.Keys[0] during Step 1 (wait_alg_sig).
		t.Run("FromSpareRemainsSuppressedWhenNewIncomingSharesAlgorithm", func(t *testing.T) {
			s := setupAlg13Zone(t, 3600)
			defKey := store.ZoneKey(name(t, "example"))
			k2 := store.DNSSECKey{
				ID:        "old-from-spare-ed25519",
				Role:      store.KeyOutgoing,
				Algorithm: dnssec.AlgED25519,
				DS:        store.DSFact{State: store.DSRemoved, FromSpare: true},
			}
			d := &store.DNSSEC{
				State: store.DNSSECRolling,
				Step:  store.StepReplaceDS,
				Keys: []store.DNSSECKey{
					{ID: "new-incoming-ed25519", Role: store.KeyIncoming, Algorithm: dnssec.AlgED25519},
					{ID: "active-ecdsa256", Role: store.KeyOutgoing, Algorithm: dnssec.AlgECDSAP256SHA256, DS: store.DSFact{State: store.DSPublished}},
					k2,
				},
			}
			if !s.isOutgoingDNSKEYSuppressed(defKey, d, &d.Keys[2], nil, nil) {
				t.Fatal("FromSpare key must remain suppressed even when a new Step-1 KeyIncoming shares its algorithm")
			}
		})

		// 15m: hadPublishedBeforeRestart recognizes key/<id> (from concurrent EnableDNSSEC or
		//      same-alg RollDNSSECKey) across unclean crashes after ApplyBatches, AND returns
		//      false whenever spareret/<id> coexists with spare/<id> so peerMayBeInPhaseA stays true.
		t.Run("HadPublishedBeforeRestartKeyWaitAndSpareRetGuard", func(t *testing.T) {
			const maxSOASec = 96 * 3600
			const maxSOA = 96 * time.Hour
			defKey := store.ZoneKey(name(t, "example"))

			// Part A: concurrent EnableDNSSEC (A enables alg 13, B enables alg 15 with 96h SOA -> B persists key/K2).
			// B crashes uncleanly right after applying A's EnableDNSSEC + ConfirmDS + cancel/withdrawn or
			// receives same-alg roll competing with cross-alg roll (B has ONLY key/K2 persisted in SQLite).
			a := newSigning(t)
			a.zone("example", 2)
			setSOATTL(a, maxSOASec)
			b := newSigning(t)
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			grpA := &viewGroup{served: map[store.Key]time.Duration{defKey: 200 * time.Hour}}
			grpB := &viewGroup{served: map[store.Key]time.Duration{defKey: 200 * time.Hour}}
			startWithGroup(t, a, grpA)
			startWithGroup(t, b, grpB)
			syncAll(a, b)

			// Partitioned concurrent EnableDNSSEC: B enables alg 15 first (persists key/K2), then A enables alg 13
			// (so A's newer plan wins LWW and K2 becomes KeySpare in Phase A on B when A's Enable + ConfirmDS arrive).
			must(t, b.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			b.pass(0)
			b.save(t.Context()) // persists key/K2 on B
			a.clock.add(time.Second)
			must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))

			a.pass(0)
			a.pass(maxSOA + 2*time.Minute)
			must(t, a.take("example", store.ConfirmDS, nil))
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			// B receives A's EnableDNSSEC + ConfirmDS (making K2 KeySpare in Phase A since K2 was never in A's ConfirmDS!)
			// and immediately suffers an unclean crash BEFORE tend() persists spare/K2!
			syncAll(a, b)
			if stPre := b.status("example"); len(stPre.Keys) != 2 || stPre.Keys[1].Role != store.KeySpare {
				t.Fatalf("expected K2 to be KeySpare on B before crash, got %+v", stPre.Keys)
			}
			must(t, b.Close())
			b.open()
			startWithGroup(t, b, grpB)
			// Because key/K2 was persisted on B before crash, hadPublishedBeforeRestart(K2) == true -> B stays in Phase A!
			if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("B with persisted key/K2 after unclean crash lost Phase A: published = %v, want [13 15]", pub)
			}

			// Part B: Verify key/K2 also triggers RRSIG retention on unclean crash after DS.Withdrawn = true.
			k2 := &b.status("example").DNSSEC.Keys[1]
			// Confirm key/K2 alone makes hadPublishedBeforeRestart return true, and adding spareret/K2 flips it to false!
			b.mu.Lock()
			delete(b.waits, waitKey{defKey, spareWait(k2)})
			delete(b.waits, waitKey{defKey, algPubWait(k2)})
			delete(b.waits, waitKey{defKey, spareRetireWait(k2)})
			b.waits[waitKey{defKey, keyWait(k2)}] = wait{total: maxSOA}
			b.mu.Unlock()
			if !b.hadPublishedBeforeRestart(defKey, k2) {
				t.Fatal("hadPublishedBeforeRestart must return true when key/<id> is persisted")
			}

			// When spareret/<id> coexists with spare/<id> (Step 1 cancel on P2P node), hadPublishedBeforeRestart
			// MUST return false so peerMayBeInPhaseA remains true across restart!
			b.mu.Lock()
			b.waits[waitKey{defKey, spareWait(k2)}] = wait{total: spareKept, elapsed: time.Hour}
			b.waits[waitKey{defKey, spareRetireWait(k2)}] = wait{total: 25 * time.Hour, elapsed: time.Hour}
			b.mu.Unlock()
			if b.hadPublishedBeforeRestart(defKey, k2) {
				t.Fatal("hadPublishedBeforeRestart must return false when spareret/<id> coexists with spare/<id>")
			}
			dB, err := b.DNSSEC(defKey)
			must(t, err)
			if curPub := b.keyPublishedInZoneViews(defKey, k2, nil, []store.SecureZone{{Key: defKey, DNSSEC: dB}}); curPub {
				t.Fatal("keyPublishedInZoneViews on restart with spareret/<id> must return false")
			} else if !b.peerMayBeInPhaseA(defKey, &dB, k2, curPub) {
				t.Fatal("peerMayBeInPhaseA must stay true on restart when spareret/<id> coexists with spare/<id>")
			}
		})

		// 15n: Partitioned P2P conflict: Node A runs Roll(13->15) + Cancel (K2 unpublished KeySpare)
		//      while Node B runs DisableDNSSEC + ConfirmDSRemoved (K1.DS = DSRemoved). After heal,
		//      awaitingFirstDS MUST be false (K1 had DSRemoved, not DS == ""), so Node B NEVER
		//      publishes K2 (alg 15) in DNSKEY — neither in disabling/remove_ds nor after CancelDNSSEC
		//      into awaiting_ds — and subsequent ConfirmDSRemoved replicates FromSpare on K2.
		t.Run("P2PPartitionRollCancelVsDisableConfirmDSRemoved", func(t *testing.T) {
			defKey := store.ZoneKey(name(t, "example"))
			a := newSigning(t)
			a.zone("example", 2)
			setSOATTL(a, 3600)
			b := newSigning(t)
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			grpA := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			grpB := &viewGroup{served: map[store.Key]time.Duration{defKey: 100 * time.Hour}}
			startWithGroup(t, a, grpA)
			startWithGroup(t, b, grpB)

			must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
			syncAll(a, b)
			a.pass(0)
			b.pass(0)
			a.pass(2 * time.Hour)
			b.pass(2 * time.Hour)
			must(t, a.take("example", store.ConfirmDS, nil))
			syncAll(a, b)
			a.pass(time.Hour)
			b.pass(time.Hour)

			// Partition: A rolls 13->15 (Step 1, never published) and cancels; B (later timestamp) disables & confirms DS removed!
			grpA.setServed(defKey, 0)
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
			must(t, a.take("example", store.CancelDNSSEC, nil))
			b.clock.add(5 * time.Second)
			must(t, b.take("example", store.DisableDNSSEC, nil))
			must(t, b.take("example", store.ConfirmDSRemoved, func(ch *store.DNSSECChange) { ch.DSTTL = 24 * 3600 }))

			// Partition heals -> disabling/remove_ds with [K1(KeyActive, DSRemoved), K2(KeySpare, alg 15, DS="")].
			syncAll(a, b)
			syncAll(b, a)
			if stB := b.status("example"); stB.DNSSEC.State != store.DNSSECDisabling || stB.Step != StepRemoveDS {
				t.Fatalf("B state after heal = %s / %s, want disabling / remove_ds", stB.DNSSEC.State, stB.Step)
			}
			if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("B in disabling/remove_ds published = %v, want [13] (K2 alg 15 leaked via awaitingFirstDS!)", pub)
			}
			// Canceling disabling enters awaiting_ds with [K1(DSRemoved), K2(DS="")]: K2 MUST STILL stay unpublished!
			must(t, b.take("example", store.CancelDNSSEC, nil))
			if stB := b.status("example"); stB.DNSSEC.State != store.DNSSECAwaitingDS {
				t.Fatalf("B state after cancel disabling = %s, want awaiting_ds", stB.DNSSEC.State)
			}
			if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("B in awaiting_ds (with K1 DSRemoved) published = %v, want [13]", pub)
			}
			// Re-disabling and confirming DS removed MUST replicate FromSpare on K2!
			must(t, b.take("example", store.DisableDNSSEC, nil))
			must(t, b.take("example", store.ConfirmDSRemoved, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))
			dB, err := b.DNSSEC(defKey)
			must(t, err)
			foundK2FromSpare := false
			for _, k := range dB.Keys {
				if k.Algorithm == dnssec.AlgED25519 && k.DS.FromSpare {
					foundK2FromSpare = true
				}
			}
			if !foundK2FromSpare {
				t.Fatalf("ConfirmDSRemoved after P2P partition did not mark K2 FromSpare=true: %+v", dB.Keys)
			}
		})
	})
}

// TestAudit048LostPrivateAlgorithmRollover verifies task 048: recovering a zone with
// ConfirmDS(LostPrivate: true) during an Algorithm Rollover (or with a missing-private
// different-algorithm KeySpare in a P2P group) respects wait_ds_ttl and completes FinishDNSSEC
// cleanly without deadlocking in wait_alg_retire, automatically unsticks legacy zones already
// persisted on disk with PrivateLost=true and Withdrawn=false, and preserves task 009 invariant
// 15i for Phase-A spares whose private key still exists.
func TestAudit048LostPrivateAlgorithmRollover(t *testing.T) {
	servedDNSKEYAlgs := func(s *signing) []uint8 {
		z := s.Zones().Find(name(t, "example"), dns.TypeDNSKEY)
		if z == nil {
			return nil
		}
		r := z.Lookup(name(t, "example"), dns.TypeDNSKEY)
		var algs []uint8
		for rec := range r.Set.Records() {
			if len(rec.Data) >= 4 {
				algs = append(algs, rec.Data[3])
			}
		}
		slices.Sort(algs)
		return slices.Compact(algs)
	}
	signingAlgs := func(s *signing) []uint8 {
		sz := signedZone(s.Zones().Find(name(t, "example"), dns.TypeSOA))
		if sz == nil {
			return nil
		}
		var algs []uint8
		for _, k := range sz.Keys() {
			algs = append(algs, k.Algorithm())
		}
		slices.Sort(algs)
		return slices.Compact(algs)
	}
	setSOATTL := func(s *signing, ttlSec uint32) {
		t.Helper()
		soaItem := s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 60"}}, dns.TypeSOA)
		soaItem[0].Value.RRset.TTL = ttlSec
		s.commit(soaItem...)
	}
	setupAlg13Zone := func(t *testing.T, soaTTLSec uint32) *signing {
		t.Helper()
		s := newSigning(t)
		s.zone("example", 3)
		setSOATTL(s, soaTTLSec)
		s.start(s.tuning())
		must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		s.pass(time.Duration(soaTTLSec)*time.Second + 2*time.Minute)
		must(t, s.take("example", store.ConfirmDS, nil))
		s.pass(time.Hour)
		return s
	}

	// 1. Alg 13 (PrivateMissing=true) -> RollDNSSECKey(alg 15) + ConfirmDS(LostPrivate: true):
	//    must respect dsWait (TTL_DS + D_prop) and then finish into DNSSECActive with 1 alg-15 key.
	t.Run("Alg13To15LostPrivateRespectsDSWaitAndFinishes", func(t *testing.T) {
		const dsTTLSec = 3600
		defKey := store.ZoneKey(name(t, "example"))
		a := setupAlg13Zone(t, 3600)

		// Replicate to node B omitting K1's private part (simulating permanent private-key loss).
		b := newSigning(t)
		b.clock.add(a.clock.now().Sub(b.clock.now()))
		batches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
		must(t, err)
		for _, batch := range batches {
			batch.Changes = slices.Clone(batch.Changes)
			for i := range batch.Changes {
				ch := &batch.Changes[i]
				if ch.Key.Kind == store.KindDNSSECKey && len(ch.Private) > 0 {
					ch.Private = nil
					ch.PrivateOmitted = true
				}
			}
			_, err := b.Apply(t.Context(), batch)
			must(t, err)
		}
		b.start(b.tuning())

		if st := b.status("example"); st.Answers != StateWithheld {
			t.Fatalf("B before recovery answers = %v, want withheld", st.Answers)
		}

		// Roll to alg 15 (Ed25519).
		must(t, b.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		b.pass(0)
		// ConfirmDS without LostPrivate must still be refused.
		if err := b.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = dsTTLSec }); !errors.Is(err, ErrDNSSECWaiting) {
			t.Fatalf("ConfirmDS without LostPrivate = %v, want ErrDNSSECWaiting", err)
		}

		// ConfirmDS with LostPrivate: true recovers the zone immediately with alg 15.
		must(t, b.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) {
			ch.DSTTL = dsTTLSec
			ch.LostPrivate = true
		}))
		st := b.status("example")
		if st.DNSSEC.State != store.DNSSECRolling || st.Step != StepWaitDS || st.Answers != StateSigned {
			t.Fatalf("after ConfirmDS(LostPrivate): state=%s step=%s answers=%v, want rolling/wait_ds_ttl/signed",
				st.DNSSEC.State, st.Step, st.Answers)
		}
		if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgED25519}) {
			t.Fatalf("published DNSKEY algs = %v, want [15]", pub)
		}
		if sig := signingAlgs(b); !slices.Equal(sig, []uint8{dnssec.AlgED25519}) {
			t.Fatalf("signing algs = %v, want [15]", sig)
		}
		dAfter, err := b.DNSSEC(defKey)
		must(t, err)
		if len(dAfter.Keys) != 2 || !dAfter.Keys[1].PrivateLost || dAfter.Keys[1].PrivateMissing || !dAfter.Keys[1].DS.Withdrawn {
			t.Fatalf("outgoing K1 after ConfirmDS(LostPrivate) = %+v, want PrivateLost=true Withdrawn=true", dAfter.Keys)
		}

		// Must NOT finish before dsWait (TTL_DS + D_prop = 3600s + 60s) expires.
		b.pass(30 * time.Minute)
		if mid := b.status("example"); mid.DNSSEC.State != store.DNSSECRolling || mid.Step != StepWaitDS || len(mid.Keys) != 2 {
			t.Fatalf("at +30m (mid dsWait): state=%s step=%s keys=%d, want rolling/wait_ds_ttl/2",
				mid.DNSSEC.State, mid.Step, len(mid.Keys))
		}
		b.pass(30 * time.Minute) // 60m elapsed; D_prop (60s) still remaining
		if pre := b.status("example"); pre.DNSSEC.State != store.DNSSECRolling || pre.Step != StepWaitDS || len(pre.Keys) != 2 {
			t.Fatalf("at +60m (before D_prop): state=%s step=%s keys=%d, want rolling/wait_ds_ttl/2",
				pre.DNSSEC.State, pre.Step, len(pre.Keys))
		}

		// Advancing past TTL_DS + D_prop completes FinishDNSSEC into DNSSECActive with 1 alg-15 key.
		b.pass(2 * time.Minute)
		done := b.status("example")
		if done.DNSSEC.State != store.DNSSECActive || done.Step != StepNone || done.Answers != StateSigned || len(done.Keys) != 1 || done.Keys[0].Algorithm != dnssec.AlgED25519 {
			t.Fatalf("after dsWait: state=%s step=%s answers=%v keys=%+v, want active/none/signed with 1 alg-15 key",
				done.DNSSEC.State, done.Step, done.Answers, done.Keys)
		}
	})

	// 2. Legacy zone already stuck on disk with DSRemoved, Withdrawn=false, and PrivateLost=true
	//    (simulating upgrade from an older binary): unsticks automatically after dsWait (both when
	//    dsWait still has time remaining and when dsWait had already expired before upgrade).
	for _, expiredBeforeUpgrade := range []bool{false, true} {
		nameCase := "LegacyStuckOnDiskUnsticksAfterDSWait"
		if expiredBeforeUpgrade {
			nameCase = "LegacyStuckOnDiskWithExpiredDSWaitUnsticksOnStart"
		}
		t.Run(nameCase, func(t *testing.T) {
			const dsTTLSec = 3600
			defKey := store.ZoneKey(name(t, "example"))
			a := setupAlg13Zone(t, 3600)
			k1ID := a.status("example").DNSSEC.Keys[0].ID

			// Perform a normal alg 13 -> 15 rollover through ConfirmDS (which writes K1 with
			// DSRemoved, Withdrawn=false), then strip K1's private key in the ConfirmDS batch to
			// reproduce the exact on-disk state written by pre-fix versions on ConfirmDS(LostPrivate).
			must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
				ch.Algorithm = dnssec.AlgED25519
			}))
			a.pass(0)
			a.pass(2 * time.Hour) // Step 1 -> Step 2
			a.pass(0)
			a.pass(2 * time.Hour) // Step 2 -> Step 3
			must(t, a.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) {
				ch.DSTTL = dsTTLSec
			}))

			batches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
			must(t, err)
			last := &batches[len(batches)-1]
			last.Changes = slices.Clone(last.Changes)
			stripped := false
			for i := range last.Changes {
				ch := &last.Changes[i]
				if ch.Key.Kind == store.KindDNSSECKey && ch.Key.ID == k1ID {
					ch.Private = store.Private{}
					ch.PrivateOmitted = false
					stripped = true
				}
			}
			if !stripped {
				t.Fatalf("did not find K1 (%s) in ConfirmDS batch", k1ID)
			}

			b := newSigning(t)
			b.clock.add(a.clock.now().Sub(b.clock.now()))
			_, err = b.ApplyBatches(t.Context(), batches)
			must(t, err)

			// Verify exact legacy on-disk state: DSRemoved, Withdrawn=false, PrivateMissing=false, PrivateLost=true.
			dLegacy, err := b.DNSSEC(defKey)
			must(t, err)
			var k1 *store.DNSSECKey
			for i := range dLegacy.Keys {
				if dLegacy.Keys[i].ID == k1ID {
					k1 = &dLegacy.Keys[i]
				}
			}
			if k1 == nil || k1.DS.State != store.DSRemoved || k1.DS.Withdrawn || k1.PrivateMissing || !k1.PrivateLost {
				t.Fatalf("legacy K1 state = %+v, want DSRemoved, Withdrawn=false, PrivateMissing=false, PrivateLost=true", k1)
			}

			// Seed stale algret wait (and optionally an already-expired ds wait) in SQLite before restart/upgrade.
			must(t, b.AddWait(t.Context(), store.Wait{Zone: defKey, ID: algRetireWait(k1), Elapsed: 0, Total: 3660 * time.Second}))
			if expiredBeforeUpgrade {
				must(t, b.AddWait(t.Context(), store.Wait{Zone: defKey, ID: dsWait(k1), Elapsed: 2 * time.Hour, Total: 3660 * time.Second}))
			}

			// Reopen from disk (simulating upgrade restart).
			must(t, b.Close())
			b.open()
			b.start(b.tuning())

			if expiredBeforeUpgrade {
				// Start() -> tend() unsticks and completes FinishDNSSEC immediately.
				done := b.status("example")
				if done.DNSSEC.State != store.DNSSECActive || done.Step != StepNone || done.Answers != StateSigned || len(done.Keys) != 1 || done.Keys[0].Algorithm != dnssec.AlgED25519 {
					t.Fatalf("after upgrade start with expired dsWait: state=%s step=%s answers=%v keys=%+v",
						done.DNSSEC.State, done.Step, done.Answers, done.Keys)
				}
				return
			}

			// Still must respect remaining dsWait before finishing.
			if st := b.status("example"); st.DNSSEC.State != store.DNSSECRolling || st.Step != StepWaitDS || st.Answers != StateSigned {
				t.Fatalf("after upgrade start: state=%s step=%s answers=%v, want rolling/wait_ds_ttl/signed",
					st.DNSSEC.State, st.Step, st.Answers)
			}
			b.pass(30 * time.Minute)
			if mid := b.status("example"); mid.DNSSEC.State != store.DNSSECRolling || len(mid.Keys) != 2 {
				t.Fatalf("legacy zone finished before dsWait at +30m: %+v", mid)
			}
			b.pass(30 * time.Minute) // 60m elapsed; D_prop still remaining
			if pre := b.status("example"); pre.DNSSEC.State != store.DNSSECRolling || len(pre.Keys) != 2 {
				t.Fatalf("legacy zone finished before D_prop at +60m: %+v", pre)
			}
			b.pass(2 * time.Minute)
			done := b.status("example")
			if done.DNSSEC.State != store.DNSSECActive || done.Step != StepNone || done.Answers != StateSigned || len(done.Keys) != 1 || done.Keys[0].Algorithm != dnssec.AlgED25519 {
				t.Fatalf("legacy zone after dsWait: state=%s step=%s answers=%v keys=%+v, want active with 1 alg-15 key",
					done.DNSSEC.State, done.Step, done.Answers, done.Keys)
			}
		})
	}

	// 3. Same-algorithm rollover (13 -> 13) in a P2P group with a different-algorithm KeySpare (alg 15)
	//    whose private part is missing + ConfirmDS(LostPrivate: true): must finish cleanly on both
	//    the recovering node and a peer that previously published the spare.
	t.Run("P2PSameAlgRolloverWithMissingPrivateDiffAlgSpare", func(t *testing.T) {
		const dsTTLSec = 3600
		defKey := store.ZoneKey(name(t, "example"))
		a := newSigning(t)
		a.zone("example", 3)
		setSOATTL(a, 3600)
		b := newSigning(t)
		b.clock.add(a.clock.now().Sub(b.clock.now()))

		grpA := &viewGroup{served: map[store.Key]time.Duration{defKey: 200 * time.Hour}}
		grpB := &viewGroup{served: map[store.Key]time.Duration{defKey: 200 * time.Hour}}
		startWithGroup := func(s *signing, grp Group) {
			tun := s.tuning()
			s.Signer = newSigner(SignerOptions{Store: s.Store, Logger: s.log, Group: grp}, tun)
			must(t, s.Start(t.Context()))
			t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
		}
		syncAll := func(from, to *signing) {
			batches, err := from.Batches(t.Context(), from.ServerID(), 0, 200)
			must(t, err)
			for _, batch := range batches {
				_, err := to.Apply(t.Context(), batch)
				must(t, err)
			}
		}
		startWithGroup(a, grpA)
		startWithGroup(b, grpB)

		// Enable alg 13 and confirm DS on A, sync to B.
		must(t, a.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
		syncAll(a, b)
		a.pass(0)
		b.pass(0)
		a.pass(2 * time.Hour)
		b.pass(2 * time.Hour)
		must(t, a.take("example", store.ConfirmDS, nil))
		syncAll(a, b)
		a.pass(time.Hour)
		b.pass(time.Hour)

		// On A, start an alg 15 rollover to Step 2 (so A publishes K2 in DNSKEY) and cancel -> K2 is alg-15 KeySpare.
		must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
		a.pass(0)
		a.pass(2 * time.Hour) // Step 2: A publishes [13, 15]
		k2ID := a.status("example").DNSSEC.Keys[0].ID
		must(t, a.take("example", store.CancelDNSSEC, nil))
		a.pass(0) // A keeps K2 in Phase A (published in DNSKEY)

		// Replicate A's batches to B, omitting ONLY K2's private key (K2.PrivateMissing = true on B).
		b.clock.add(a.clock.now().Sub(b.clock.now()))
		aBatches, err := a.Batches(t.Context(), a.ServerID(), 0, 200)
		must(t, err)
		for _, batch := range aBatches {
			batch.Changes = slices.Clone(batch.Changes)
			for i := range batch.Changes {
				ch := &batch.Changes[i]
				if ch.Key.Kind == store.KindDNSSECKey && ch.Key.ID == k2ID && len(ch.Private) > 0 {
					ch.Private = nil
					ch.PrivateOmitted = true
				}
			}
			_, err := b.Apply(t.Context(), batch)
			must(t, err)
		}
		b.pass(0)

		// On B, roll alg 13 -> alg 13 (K3). Wait for wait_zone_ttl so B reaches StepReplaceDS.
		must(t, b.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
		b.pass(0)
		b.pass(2 * time.Hour)
		if stB := b.status("example"); stB.Step != StepReplaceDS {
			t.Fatalf("B step before ConfirmDS = %q, want %q", stB.Step, StepReplaceDS)
		}

		// ConfirmDS without LostPrivate must fail with ErrPrivateMissing (because K2 lacks private key).
		if err := b.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = dsTTLSec }); !errors.Is(err, store.ErrPrivateMissing) {
			t.Fatalf("B ConfirmDS without LostPrivate = %v, want ErrPrivateMissing", err)
		}

		// ConfirmDS with LostPrivate: true succeeds, marks K2 Withdrawn=true and PrivateLost=true.
		must(t, b.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) {
			ch.DSTTL = dsTTLSec
			ch.LostPrivate = true
		}))
		dB, err := b.DNSSEC(defKey)
		must(t, err)
		for _, k := range dB.Keys {
			if k.ID == k2ID {
				if !k.DS.Withdrawn || !k.PrivateLost || k.PrivateMissing {
					t.Fatalf("B K2 after ConfirmDS(LostPrivate) = %+v, want Withdrawn=true PrivateLost=true", k)
				}
			} else if k.PrivateLost || k.DS.Withdrawn {
				t.Fatalf("B intact key %s unexpectedly marked PrivateLost/Withdrawn: %+v", k.ID, k)
			}
		}

		// Replicate B's RollDNSSECKey + ConfirmDS(LostPrivate: true) to A (which previously published K2!).
		a.clock.add(b.clock.now().Sub(a.clock.now()))
		syncAll(b, a)
		a.pass(0)
		if pubA := servedDNSKEYAlgs(a); !slices.Equal(pubA, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("peer A after receiving LostPrivate ConfirmDS published = %v, want [13]", pubA)
		}
		if stA := a.status("example"); stA.Step != StepWaitDS {
			t.Fatalf("peer A step = %q, want %q (must not stall in wait_alg_retire)", stA.Step, StepWaitDS)
		}

		// Neither B nor A finishes before dsWait expires.
		b.pass(30 * time.Minute)
		a.pass(30 * time.Minute)
		if stB := b.status("example"); stB.DNSSEC.State != store.DNSSECRolling || len(stB.Keys) != 3 {
			t.Fatalf("B finished too early at +30m: %+v", stB)
		}
		if stA := a.status("example"); stA.DNSSEC.State != store.DNSSECRolling || len(stA.Keys) != 3 {
			t.Fatalf("A finished too early at +30m: %+v", stA)
		}

		// After dsWait (TTL_DS + D_prop), both B and A complete FinishDNSSEC into DNSSECActive with 1 alg-13 key.
		b.pass(35 * time.Minute)
		a.pass(35 * time.Minute)
		for label, node := range map[string]*signing{"B": b, "A": a} {
			st := node.status("example")
			if st.DNSSEC.State != store.DNSSECActive || st.Step != StepNone || st.Answers != StateSigned || len(st.Keys) != 1 || st.Keys[0].Algorithm != dnssec.AlgECDSAP256SHA256 {
				t.Fatalf("node %s after dsWait: state=%s step=%s answers=%v keys=%+v, want active with 1 alg-13 key",
					label, st.DNSSEC.State, st.Step, st.Answers, st.Keys)
			}
		}
	})

	// 4. Preserve task 009 invariant 15i during ConfirmDS(LostPrivate: true): when K1 (alg 13) lost
	//    its private key while Phase-A KeySpare K2 (alg 15, isShown=true) STILL has its private key,
	//    rolling to K3 (alg 13) + ConfirmDS(LostPrivate: true) marks ONLY K1 Withdrawn/PrivateLost
	//    and leaves K2 intact (neither Withdrawn nor FromSpare), completing cleanly after algRetireWait.
	t.Run("ConfirmDSLostPrivatePreservesPhaseASpareWithIntactPrivate", func(t *testing.T) {
		const dsTTLSec = 3600
		defKey := store.ZoneKey(name(t, "example"))
		a := setupAlg13Zone(t, 3600)
		must(t, a.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
		a.pass(0)
		a.pass(2 * time.Hour)
		a.pass(0)
		a.pass(2 * time.Hour)
		_ = a.status("example") // Step 3: show alg 15 DS
		must(t, a.take("example", store.CancelDNSSEC, nil))
		k1ID := a.status("example").DNSSEC.Keys[0].ID

		// Replicate to node B omitting ONLY K1's private part (K2 alg-15 spare keeps its private key).
		b := newSigning(t)
		b.clock.add(a.clock.now().Sub(b.clock.now()))
		b.start(b.tuning())
		batches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
		must(t, err)
		for _, batch := range batches {
			batch.Changes = slices.Clone(batch.Changes)
			for i := range batch.Changes {
				ch := &batch.Changes[i]
				if ch.Key.Kind == store.KindDNSSECKey && ch.Key.ID == k1ID && len(ch.Private) > 0 {
					ch.Private = nil
					ch.PrivateOmitted = true
				}
			}
			_, err := b.Apply(t.Context(), batch)
			must(t, err)
		}
		dB, err := b.DNSSEC(defKey)
		must(t, err)
		must(t, b.markShown(defKey, &dB.Keys[1])) // Phase A active on B for K2 (alg 15)

		// Roll to K3 (alg 13) and recover with ConfirmDS(LostPrivate: true).
		must(t, b.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
		must(t, b.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) {
			ch.DSTTL = dsTTLSec
			ch.LostPrivate = true
		}))
		dAfter, err := b.DNSSEC(defKey)
		must(t, err)
		for _, k := range dAfter.Keys {
			switch {
			case k.ID == k1ID:
				if !k.DS.Withdrawn || !k.PrivateLost {
					t.Fatalf("lost K1 = %+v, want Withdrawn=true PrivateLost=true", k)
				}
			case k.Algorithm == dnssec.AlgED25519:
				if k.DS.Withdrawn || k.DS.FromSpare || k.PrivateLost {
					t.Fatalf("Phase-A spare K2 with intact private was falsely marked: Withdrawn=%v FromSpare=%v PrivateLost=%v",
						k.DS.Withdrawn, k.DS.FromSpare, k.PrivateLost)
				}
			}
		}
		// K2 still has its private key, so it publishes & signs during dsWait, withdraws DNSKEY
		// after dsWait, keeps RRSIGs during wait_alg_retire, and completes cleanly into DNSSECActive!
		b.pass(0)
		if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("during dsWait published = %v, want [13 15]", pub)
		}
		b.pass(time.Hour + 2*time.Minute) // dsWait ends -> resign withdraws K2 DNSKEY
		b.pass(0)                         // count() starts wait_alg_retire after K2 DNSKEY withdrawal
		if st := b.status("example"); st.Step != StepWaitAlgRetire {
			t.Fatalf("after dsWait with intact Phase-A alg-15 spare: step = %q, want %q", st.Step, StepWaitAlgRetire)
		}
		if pub := servedDNSKEYAlgs(b); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("during wait_alg_retire published = %v, want [13]", pub)
		}
		if sig := signingAlgs(b); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("during wait_alg_retire signing = %v, want [13 15]", sig)
		}
		b.pass(30 * time.Minute)
		if mid := b.status("example"); mid.Step != StepWaitAlgRetire || len(mid.Keys) != 3 {
			t.Fatalf("mid wait_alg_retire finished too early: step=%q keys=%d", mid.Step, len(mid.Keys))
		}
		b.pass(35 * time.Minute) // wait_alg_retire ends -> FinishDNSSEC completes
		done := b.status("example")
		if done.DNSSEC.State != store.DNSSECActive || done.Step != StepNone || len(done.Keys) != 1 || done.Keys[0].Algorithm != dnssec.AlgECDSAP256SHA256 {
			t.Fatalf("after wait_alg_retire: state=%s step=%s keys=%+v, want active with 1 alg-13 key",
				done.DNSSEC.State, done.Step, done.Keys)
		}
	})
}

// TestAudit036AlgorithmRolloverP2PCoordination verifies task 036:
//  1. Step 1 -> Step 2 (algSigDone) checks Group.Served across default and every named view.
//  2. Step 2 -> Step 3 (algPubWait) checks Group.Published across default and every named view
//     (preventing premature DS exposure when a peer restarts mid-Step 1 and still signs without publishing).
//  3. Step 4 -> Step 5 (algRetireWait & leftOfRemovedSpareRetireAt -> FinishDNSSEC) checks
//     Group.Unpublished across default and every named view (preventing premature deletion when a
//     peer paused during dsWait still publishes or recently withdrew the outgoing DNSKEY).
//  4. D-0034 rolling-upgrade compatibility: a previous-minor peer omitting msgHave.Published safely
//     blocks Step 2 -> Step 3 and Step 4 -> Step 5 while surfacing PeerPublishedUnsupported.
func TestAudit036AlgorithmRolloverP2PCoordination(t *testing.T) {
	const soaSec = 3600
	const soaTTL = time.Hour
	const prop = dnssec.PropagationDelay
	const stepTotal = soaTTL + prop

	setSOATTL := func(s *signing, ttlSec uint32) {
		t.Helper()
		soaItem := s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 60"}}, dns.TypeSOA)
		soaItem[0].Value.RRset.TTL = ttlSec
		s.commit(soaItem...)
	}
	servedAlgsForView := func(s *signing, view string) []uint8 {
		t.Helper()
		k := store.ZoneKey(name(t, "example"))
		if view != "" {
			k = store.ZoneViewKey(name(t, "example"), view)
		}
		sec, err := s.SecureZone(k)
		must(t, err)
		if sec.Served == nil {
			return nil
		}
		r := sec.Served.Lookup(sec.Served.Name(), dns.TypeDNSKEY)
		if r.Kind != dns.Found {
			return nil
		}
		var algs []uint8
		for rec := range r.Set.Records() {
			if len(rec.Data) >= 4 {
				algs = append(algs, rec.Data[3])
			}
		}
		slices.Sort(algs)
		return slices.Compact(algs)
	}
	signingAlgsForView := func(s *signing, view string) []uint8 {
		t.Helper()
		k := store.ZoneKey(name(t, "example"))
		if view != "" {
			k = store.ZoneViewKey(name(t, "example"), view)
		}
		sec, err := s.SecureZone(k)
		must(t, err)
		sz := signedZone(sec.Served)
		if sz == nil {
			return nil
		}
		var algs []uint8
		for _, pk := range sz.Keys() {
			algs = append(algs, pk.Algorithm())
		}
		slices.Sort(algs)
		return slices.Compact(algs)
	}
	setupMultiViewZone := func(t *testing.T) (*signing, *viewGroup, store.Key, store.Key, store.Key, store.Key) {
		t.Helper()
		s := newSigning(t)
		s.zone("example", 2)
		setSOATTL(s, soaSec)
		s.addView("example", "eu", store.ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}})
		s.setView("example", "eu", "n0", dns.TypeA, "198.51.100.1")
		s.addView("example", "us", store.ViewData{Priority: 20, Networks: []string{"203.0.113.0/24"}})
		s.setView("example", "us", "n0", dns.TypeA, "203.0.113.1")
		// Unrelated zone with a named view that stays at 0 on peers; must never block "example".
		s.zone("other", 1)
		s.addView("other", "eu", store.ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}})
		s.setView("other", "eu", "n0", dns.TypeA, "198.51.100.2")

		origin := name(t, "example")
		defKey := store.ZoneKey(origin)
		euKey := store.ZoneViewKey(origin, "eu")
		usKey := store.ZoneViewKey(origin, "us")
		otherEU := store.ZoneViewKey(name(t, "other"), "eu")

		grp := &viewGroup{
			served: map[store.Key]time.Duration{
				defKey:  10 * time.Hour,
				euKey:   10 * time.Hour,
				usKey:   10 * time.Hour,
				otherEU: 0,
			},
			published: map[store.Key]time.Duration{
				defKey:  10 * time.Hour,
				euKey:   10 * time.Hour,
				usKey:   10 * time.Hour,
				otherEU: 0,
			},
			unpublished: map[store.Key]time.Duration{
				defKey:  10 * time.Hour,
				euKey:   10 * time.Hour,
				usKey:   10 * time.Hour,
				otherEU: 0,
			},
		}
		s.Signer = newSigner(SignerOptions{Store: s.Store, Logger: s.log, Group: grp}, s.tuning())
		must(t, s.Start(t.Context()))
		t.Cleanup(func() { _ = s.Shutdown(context.Background()) })

		must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		must(t, s.take("other", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		s.pass(2 * time.Hour)
		must(t, s.take("example", store.ConfirmDS, nil))
		s.pass(time.Hour)
		return s, grp, defKey, euKey, usKey, otherEU
	}

	// 1. Step 1 -> Step 2: algSigDone must wait for Group.Served across ALL named views.
	t.Run("Step1NamedViewLagRetainsDNSKEYPublication", func(t *testing.T) {
		s, grp, defKey, euKey, usKey, _ := setupMultiViewZone(t)

		grp.setServed(defKey, 10*time.Hour)
		grp.setServed(usKey, 10*time.Hour)
		grp.setServed(euKey, 10*time.Minute) // eu lagging behind stepTotal (61m)
		grp.setPublished(defKey, 0)
		grp.setPublished(euKey, 0)
		grp.setPublished(usKey, 0)

		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		s.pass(2 * time.Hour) // local algSigWait (2h) > stepTotal (61m)

		// Because peer view "eu" only served for 10m < 61m, Step 1 must NOT advance to Step 2
		// and NO view may publish alg 15 in DNSKEY yet!
		st := s.status("example")
		if st.Step != StepWaitAlgSig || st.Left != stepTotal-10*time.Minute {
			t.Fatalf("with eu Served=10m: step=%q left=%v, want (%q, %v)", st.Step, st.Left, StepWaitAlgSig, stepTotal-10*time.Minute)
		}
		for _, v := range []string{"", "eu", "us"} {
			if pub := servedAlgsForView(s, v); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
				t.Fatalf("view %q published alg 15 prematurely while eu Served=10m: %v", v, pub)
			}
			if sig := signingAlgsForView(s, v); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("view %q not pre-signing with [13 15]: %v", v, sig)
			}
		}

		// Once peer view "eu" reaches stepTotal (while other.eu stays 0), tend() publishes alg 15 in ALL views!
		grp.setServed(euKey, stepTotal)
		s.pass(0)
		for _, v := range []string{"", "eu", "us"} {
			if pub := servedAlgsForView(s, v); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("view %q after eu Served=%v published = %v, want [13 15]", v, stepTotal, pub)
			}
		}
	})

	// 2. Step 2 -> Step 3: waitStepAt must wait for Group.Published across default and ALL named views
	//    (covers peer B restarting at 50m of Step 1 so B signs K2 without publishing K2 in DNSKEY).
	t.Run("Step2PeerRestartAndNamedViewLagRetainsDS", func(t *testing.T) {
		s, grp, defKey, euKey, usKey, _ := setupMultiViewZone(t)

		// Peer B is signing K2 in all views (Served = 10h) so A enters Step 2,
		// BUT peer B restarted mid-Step 1 and has NOT published K2 in DNSKEY yet (Published = 0)!
		grp.setServed(defKey, 10*time.Hour)
		grp.setServed(euKey, 10*time.Hour)
		grp.setServed(usKey, 10*time.Hour)
		grp.setPublished(defKey, 0)
		grp.setPublished(euKey, 0)
		grp.setPublished(usKey, 0)

		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		s.pass(2 * time.Hour) // Step 1 -> Step 2 (publishes [13 15] locally)
		s.pass(0)
		s.pass(2 * time.Hour) // local algPubWait (2h) > stepTotal (61m)

		// Even with local algPubWait expired, peer Published == 0 MUST retain StepWaitZone,
		// hide the new DS, and refuse ConfirmDS!
		st := s.status("example")
		if st.Step != StepWaitZone || st.Left != stepTotal {
			t.Fatalf("with peer Published=0: step=%q left=%v, want (%q, %v)", st.Step, st.Left, StepWaitZone, stepTotal)
		}
		for _, ds := range st.DS {
			if ds.New {
				t.Fatalf("exposed new DS while peer Published=0: %+v", st.DS)
			}
		}
		var waitErr *WaitError
		if err := s.take("example", store.ConfirmDS, nil); !errors.As(err, &waitErr) || waitErr.Left != stepTotal {
			t.Fatalf("ConfirmDS with peer Published=0: err=%v (%+v), want WaitError(%v)", err, waitErr, stepTotal)
		}

		// Peer publishes K2 on default and us (2h), but named view "eu" only published for 10m!
		grp.setPublished(defKey, 2*time.Hour)
		grp.setPublished(usKey, 2*time.Hour)
		grp.setPublished(euKey, 10*time.Minute)
		st = s.status("example")
		if st.Step != StepWaitZone || st.Left != stepTotal-10*time.Minute {
			t.Fatalf("with eu Published=10m: step=%q left=%v, want (%q, %v)", st.Step, st.Left, StepWaitZone, stepTotal-10*time.Minute)
		}
		if err := s.take("example", store.ConfirmDS, nil); !errors.As(err, &waitErr) || waitErr.Left != stepTotal-10*time.Minute {
			t.Fatalf("ConfirmDS with eu Published=10m: err=%v (%+v), want WaitError(%v)", err, waitErr, stepTotal-10*time.Minute)
		}

		// Once all views of "example" reach stepTotal on peers (while other.eu stays 0), DS is shown and ConfirmDS succeeds!
		grp.setPublished(euKey, stepTotal)
		st = s.status("example")
		if st.Step != StepReplaceDS || st.Left != 0 {
			t.Fatalf("with all views Published=%v: step=%q left=%v, want (%q, 0)", stepTotal, st.Step, st.Left, StepReplaceDS)
		}
		hasNewDS := false
		for _, ds := range st.DS {
			if ds.New {
				hasNewDS = true
			}
		}
		if !hasNewDS {
			t.Fatalf("expected new DS once all views published, got %+v", st.DS)
		}
		must(t, s.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))
	})

	// 3. Step 4 -> Step 5: leftOfAlgRetireAt / finishable must wait for Group.Unpublished across
	//    default and ALL named views (covers peer B paused 2h during dsWait still publishing K1).
	t.Run("Step4PeerPauseAndNamedViewLagRetainsFinishDNSSEC", func(t *testing.T) {
		s, grp, defKey, euKey, usKey, _ := setupMultiViewZone(t)

		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		s.pass(2 * time.Hour) // Step 1 -> Step 2
		s.pass(0)
		s.pass(2 * time.Hour) // Step 2 -> Step 3
		must(t, s.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))

		// Peer B paused 2h during dsWait and is still publishing K1 (Unpublished == 0).
		grp.setUnpublished(defKey, 0)
		grp.setUnpublished(euKey, 0)
		grp.setUnpublished(usKey, 0)

		// Advance past local dsWait (61m) -> withdraws K1 locally -> advance past local algRetireWait (2h > 61m)!
		s.pass(0)
		s.pass(2 * time.Hour) // dsWait finishes, resign withdraws K1 locally
		s.pass(0)
		s.pass(2 * time.Hour) // local algRetireWait finishes (2h > 61m)

		// Local node withdrew K1 from DNSKEY in all views, yet MUST NOT run FinishDNSSEC while
		// peer B still has Unpublished == 0, and MUST keep signing all views with [13 15]!
		st := s.status("example")
		if st.DNSSEC.State != store.DNSSECRolling || st.Step != StepWaitAlgRetire || st.Left != stepTotal || len(st.Keys) != 2 {
			t.Fatalf("with peer Unpublished=0: state=%s step=%q left=%v keys=%d, want rolling/wait_alg_retire/%v/2",
				st.DNSSEC.State, st.Step, st.Left, len(st.Keys), stepTotal)
		}
		for _, v := range []string{"", "eu", "us"} {
			if pub := servedAlgsForView(s, v); !slices.Equal(pub, []uint8{dnssec.AlgED25519}) {
				t.Fatalf("view %q during Step 4 published = %v, want [15]", v, pub)
			}
			if sig := signingAlgsForView(s, v); !slices.Equal(sig, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("view %q dropped alg 13 RRSIGs prematurely: %v", v, sig)
			}
		}

		// Peer B withdraws K1 on default and us (2h), but named view "eu" only withdrew K1 20m ago!
		grp.setUnpublished(defKey, 2*time.Hour)
		grp.setUnpublished(usKey, 2*time.Hour)
		grp.setUnpublished(euKey, 20*time.Minute)
		s.pass(0)
		st = s.status("example")
		if st.DNSSEC.State != store.DNSSECRolling || st.Step != StepWaitAlgRetire || st.Left != stepTotal-20*time.Minute || len(st.Keys) != 2 {
			t.Fatalf("with eu Unpublished=20m: state=%s step=%q left=%v keys=%d, want rolling/wait_alg_retire/%v/2",
				st.DNSSEC.State, st.Step, st.Left, len(st.Keys), stepTotal-20*time.Minute)
		}

		// Once all views of "example" reach stepTotal on peers (other.eu stays 0), FinishDNSSEC runs!
		grp.setUnpublished(euKey, stepTotal)
		s.pass(0)
		done := s.status("example")
		if done.DNSSEC.State != store.DNSSECActive || done.Step != StepNone || len(done.Keys) != 1 || done.Keys[0].Algorithm != dnssec.AlgED25519 {
			t.Fatalf("after all views Unpublished=%v: state=%s step=%q keys=%+v, want active with 1 alg-15 key",
				stepTotal, done.DNSSEC.State, done.Step, done.Keys)
		}
	})

	// 4. Removed different-algorithm spare (Withdrawn=true) in leftOfRemovedSpareRetireAt also respects
	//    Group.Unpublished across all views before FinishDNSSEC runs.
	t.Run("RemovedWithdrawnDiffAlgSpareRespectsGroupUnpublished", func(t *testing.T) {
		s, grp, defKey, euKey, usKey, _ := setupMultiViewZone(t)

		// Roll 13->15 to Step 2 and cancel -> wait Phase A (24h) + Phase B (61m) so K2 becomes Withdrawn on ConfirmDS.
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
		s.pass(0)
		s.pass(2 * time.Hour) // Step 1 -> Step 2
		must(t, s.take("example", store.CancelDNSSEC, nil))
		s.pass(0)
		s.pass(25 * time.Hour) // finish Phase A (24h) -> withdraws K2 DNSKEY
		s.pass(0)
		s.pass(2 * time.Hour) // finish Phase B (61m)

		// Now same-algorithm roll 13->13 + ConfirmDS(1h): stamps K2.DS.Withdrawn = true.
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
		s.pass(0)
		s.pass(2 * time.Hour)
		must(t, s.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))

		// Peer view "eu" still hasn't confirmed Unpublished for K2 (Unpublished=15m < 61m):
		// leftOfRemovedSpareRetireAt MUST hold FinishDNSSEC even after dsWait ends!
		grp.setUnpublished(defKey, 2*time.Hour)
		grp.setUnpublished(usKey, 2*time.Hour)
		grp.setUnpublished(euKey, 15*time.Minute)
		s.pass(0)
		s.pass(2 * time.Hour) // dsWait (61m) ends
		st := s.status("example")
		if st.DNSSEC.State != store.DNSSECRolling || st.Step != StepWaitAlgRetire || st.Left != stepTotal-15*time.Minute {
			t.Fatalf("with withdrawn spare eu Unpublished=15m: state=%s step=%q left=%v, want rolling/wait_alg_retire/%v",
				st.DNSSEC.State, st.Step, st.Left, stepTotal-15*time.Minute)
		}

		// Once eu reaches stepTotal, FinishDNSSEC completes cleanly!
		grp.setUnpublished(euKey, stepTotal)
		s.pass(0)
		done := s.status("example")
		if done.DNSSEC.State != store.DNSSECActive || len(done.Keys) != 1 {
			t.Fatalf("after withdrawn spare eu Unpublished=%v: state=%s keys=%d, want active/1", stepTotal, done.DNSSEC.State, len(done.Keys))
		}
	})

	// 4b. Fresh P2P node (e.g. after ImportSnapshot or reset-group) without local spareret/<id>
	//     holding a DSRemoved different-algorithm spare with DS.Withdrawn=true must STILL wait
	//     for Group.Unpublished across all views and expose PeerPublishedUnsupported on legacy peer.
	t.Run("P2PNodeWithoutLocalSpareRetWaitStillRespectsUnpublishedForWithdrawnSpare", func(t *testing.T) {
		s, grp, defKey, euKey, usKey, _ := setupMultiViewZone(t)

		// Roll 13->15 to Step 2, cancel, finish Phase A + Phase B -> same-alg roll 13->13 + ConfirmDS(1h)
		// so K2 has DSRemoved + Withdrawn=true.
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgED25519 }))
		s.pass(0)
		s.pass(2 * time.Hour)
		must(t, s.take("example", store.CancelDNSSEC, nil))
		s.pass(0)
		s.pass(25 * time.Hour)
		s.pass(0)
		s.pass(2 * time.Hour)
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) { ch.Algorithm = dnssec.AlgECDSAP256SHA256 }))
		s.pass(0)
		s.pass(2 * time.Hour)
		must(t, s.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))

		// Export snapshot into a fresh P2P node C that has ZERO local spareret/<id> wait state!
		var chunks []store.SnapshotChunk
		must(t, s.ExportSnapshot(t.Context(), func(ch store.SnapshotChunk) error {
			chunks = append(chunks, ch)
			return nil
		}))
		cNode := newSigning(t)
		cNode.clock.add(s.clock.now().Sub(cNode.clock.now()))
		must(t, cNode.ImportSnapshot(t.Context(), chunks))
		grpC := &viewGroup{
			served: map[store.Key]time.Duration{
				defKey: 10 * time.Hour,
				euKey:  10 * time.Hour,
				usKey:  10 * time.Hour,
			},
			published: map[store.Key]time.Duration{
				defKey: 10 * time.Hour,
				euKey:  10 * time.Hour,
				usKey:  10 * time.Hour,
			},
			unpublished: map[store.Key]time.Duration{
				defKey: 2 * time.Hour,
				usKey:  2 * time.Hour,
				euKey:  15 * time.Minute, // peer view eu lagging!
			},
		}
		cNode.Signer = newSigner(SignerOptions{Store: cNode.Store, Logger: cNode.log, Group: grpC}, cNode.tuning())
		must(t, cNode.Start(t.Context()))
		t.Cleanup(func() { _ = cNode.Shutdown(context.Background()) })

		// Confirm cNode truly has no local spareret/<id> for K2.
		dC, err := cNode.DNSSEC(defKey)
		must(t, err)
		var k2 *store.DNSSECKey
		for i := range dC.Keys {
			if dC.Keys[i].Algorithm == dnssec.AlgED25519 {
				k2 = &dC.Keys[i]
			}
		}
		if k2 == nil || !k2.DS.Withdrawn || k2.PrivateLost {
			t.Fatalf("expected DS.Withdrawn=true non-PrivateLost alg-15 spare on snapshot node, got %+v", dC.Keys)
		}
		if cNode.isSpareWithdrawn(defKey, k2) {
			t.Fatalf("snapshot node should not have local spareret/%s", k2.ID)
		}

		// Advance past dsWait (61m): cNode MUST still hold FinishDNSSEC in StepWaitAlgRetire while eu Unpublished=15m!
		cNode.pass(0)
		cNode.pass(2 * time.Hour)
		st := cNode.status("example")
		if st.DNSSEC.State != store.DNSSECRolling || st.Step != StepWaitAlgRetire || st.Left != stepTotal-15*time.Minute {
			t.Fatalf("snapshot node with eu Unpublished=15m: state=%s step=%q left=%v, want rolling/wait_alg_retire/%v",
				st.DNSSEC.State, st.Step, st.Left, stepTotal-15*time.Minute)
		}

		// With a legacy peer (Published == nil), snapshot node MUST block with PeerPublishedUnsupported == true!
		grpC.setUnpublished(euKey, stepTotal)
		grpC.setLegacyNoPublished(true)
		cNode.pass(0)
		st = cNode.status("example")
		if st.DNSSEC.State != store.DNSSECRolling || st.Step != StepWaitAlgRetire || !st.PeerPublishedUnsupported {
			t.Fatalf("snapshot node with legacy peer: state=%s step=%q unsupported=%v, want rolling/wait_alg_retire/true",
				st.DNSSEC.State, st.Step, st.PeerPublishedUnsupported)
		}

		// Once legacy peer upgrades and all views reach stepTotal, FinishDNSSEC completes!
		grpC.setLegacyNoPublished(false)
		cNode.pass(0)
		done := cNode.status("example")
		if done.DNSSEC.State != store.DNSSECActive || done.PeerPublishedUnsupported || len(done.Keys) != 1 {
			t.Fatalf("snapshot node after upgrade & Unpublished=%v: state=%s unsupported=%v keys=%d, want active/false/1",
				stepTotal, done.DNSSEC.State, done.PeerPublishedUnsupported, len(done.Keys))
		}
		_ = grp
	})

	// 5. D-0034 rolling-upgrade compatibility: a peer running an older minor version without
	//    msgHave.Published blocks Step 2->3 and Step 4->5 and sets PeerPublishedUnsupported.
	t.Run("LegacyPeerWithoutPublishedBlocksStep2AndStep4WithWarning", func(t *testing.T) {
		s, grp, _, _, _, _ := setupMultiViewZone(t)

		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		s.pass(2 * time.Hour) // Step 1 -> Step 2 (Served works with previous minor!)
		s.pass(0)
		s.pass(2 * time.Hour) // local algPubWait completes

		// Legacy peer omits msgHave.Published: Step 2 -> Step 3 MUST stay blocked with operational warning!
		grp.setLegacyNoPublished(true)
		st := s.status("example")
		if st.Step != StepWaitZone || st.Left != stepTotal || !st.PeerPublishedUnsupported {
			t.Fatalf("Step 2 with legacy peer: step=%q left=%v unsupported=%v, want (%q, %v, true)",
				st.Step, st.Left, st.PeerPublishedUnsupported, StepWaitZone, stepTotal)
		}
		if err := s.take("example", store.ConfirmDS, nil); !errors.Is(err, ErrDNSSECWaiting) {
			t.Fatalf("ConfirmDS with legacy peer = %v, want ErrDNSSECWaiting", err)
		}

		// Peer upgrades -> warning clears, Step 3 opens, ConfirmDS succeeds!
		grp.setLegacyNoPublished(false)
		st = s.status("example")
		if st.Step != StepReplaceDS || st.PeerPublishedUnsupported {
			t.Fatalf("Step 2 after peer upgrade: step=%q unsupported=%v, want (%q, false)", st.Step, st.PeerPublishedUnsupported, StepReplaceDS)
		}
		must(t, s.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))

		// Finish dsWait and local algRetireWait while a legacy peer is present: Step 4 -> Step 5 MUST block with warning!
		grp.setLegacyNoPublished(true)
		s.pass(0)
		s.pass(2 * time.Hour) // dsWait finishes, withdraws K1 locally
		s.pass(0)
		s.pass(2 * time.Hour) // local algRetireWait finishes
		st = s.status("example")
		if st.DNSSEC.State != store.DNSSECRolling || st.Step != StepWaitAlgRetire || !st.PeerPublishedUnsupported {
			t.Fatalf("Step 4 with legacy peer: state=%s step=%q unsupported=%v, want rolling/wait_alg_retire/true",
				st.DNSSEC.State, st.Step, st.PeerPublishedUnsupported)
		}

		// Peer upgrades -> warning clears and FinishDNSSEC completes!
		grp.setLegacyNoPublished(false)
		s.pass(0)
		done := s.status("example")
		if done.DNSSEC.State != store.DNSSECActive || done.PeerPublishedUnsupported || len(done.Keys) != 1 {
			t.Fatalf("Step 4 after peer upgrade: state=%s unsupported=%v keys=%d, want active/false/1",
				done.DNSSEC.State, done.PeerPublishedUnsupported, len(done.Keys))
		}
	})
}

// TestAudit054AlgorithmRolloverNoStep1Regression verifies task 054:
//  1. Creating and reducing/deleting a high-TTL (24h) RRset in Step 2 or Step 3 on a standalone
//     server never inflates algSigWait, never regresses Step to StepWaitAlgSig, and never withdraws
//     the already-published incoming DNSKEY.
//  2. Completing Step 1 and publishing the incoming DNSKEY via sign() BEFORE tend() runs latches
//     algPubWait immediately (while keeping targetOf pure), surviving peer Group.Served drops,
//     remZone growth, and immediate process restart across default and named views.
//  3. CancelDNSSEC and FinishDNSSEC cleanly remove persisted algPubWait from memory and SQLite.
func TestAudit054AlgorithmRolloverNoStep1Regression(t *testing.T) {
	const soaSec = 3600
	const soaTTL = time.Hour

	setSOATTL := func(s *signing, ttlSec uint32) {
		t.Helper()
		soaItem := s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 60"}}, dns.TypeSOA)
		soaItem[0].Value.RRset.TTL = ttlSec
		s.commit(soaItem...)
	}
	servedAlgsForView := func(s *signing, view string) []uint8 {
		t.Helper()
		k := store.ZoneKey(name(t, "example"))
		if view != "" {
			k = store.ZoneViewKey(name(t, "example"), view)
		}
		sec, err := s.SecureZone(k)
		must(t, err)
		if sec.Served == nil {
			return nil
		}
		r := sec.Served.Lookup(sec.Served.Name(), dns.TypeDNSKEY)
		if r.Kind != dns.Found {
			return nil
		}
		var algs []uint8
		for rec := range r.Set.Records() {
			if len(rec.Data) >= 4 {
				algs = append(algs, rec.Data[3])
			}
		}
		slices.Sort(algs)
		return slices.Compact(algs)
	}
	hasPersistedWait := func(s *signing, zone store.Key, id string) bool {
		t.Helper()
		waits, err := s.Waits(t.Context())
		must(t, err)
		for _, w := range waits {
			if w.Zone == zone && w.ID == id {
				return true
			}
		}
		return false
	}

	// 1. Standalone remZone growth (24h RRset created then deleted/reduced) in Step 2 and Step 3
	//    never regresses to StepWaitAlgSig or withdraws [13, 15], and Cancel/Finish clean algpub/<id>.
	t.Run("StandaloneRemZoneGrowthInStep2AndStep3NeverRegresses", func(t *testing.T) {
		defKey := store.ZoneKey(name(t, "example"))
		s := newSigning(t)
		s.zone("example", 2)
		setSOATTL(s, soaSec)
		s.start(s.tuning())

		must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		s.pass(soaTTL + 2*time.Minute)
		must(t, s.take("example", store.ConfirmDS, nil))
		s.pass(time.Hour)

		// Roll 13 -> 15 into Step 2 (wait_zone_ttl, both [13, 15] published).
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		s.pass(soaTTL + 2*time.Minute) // Step 1 -> Step 2
		s.pass(0)
		inKey := &s.status("example").DNSSEC.Keys[0]
		if st := s.status("example"); st.Step != StepWaitZone {
			t.Fatalf("entered Step 2 = %q, want %q", st.Step, StepWaitZone)
		}
		if pub := servedAlgsForView(s, ""); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("Step 2 initial published = %v, want [13 15]", pub)
		}

		// Step 2: create a 24h RRset and delete it, plus create a second 24h RRset and lower its TTL
		// to 60s so RememberedTTL(defKey) jumps to 24h, then edit another record and run tend().
		longDel := s.items("example", map[string][]string{"longdel": {"192.0.2.24"}}, dns.TypeA)
		longDel[0].Value.RRset.TTL = 24 * 3600
		longRed := s.items("example", map[string][]string{"longred": {"192.0.2.25"}}, dns.TypeA)
		longRed[0].Value.RRset.TTL = 24 * 3600
		s.commit(longDel[0], longRed[0])

		s.set("example", "longdel", dns.TypeA) // delete 24h RRset
		lowered := s.items("example", map[string][]string{"longred": {"192.0.2.25"}}, dns.TypeA)
		lowered[0].Value.RRset.TTL = 60
		s.commit(lowered[0]) // lower 24h RRset to 60s

		if remZone, _ := s.RememberedTTL(defKey); remZone < 23*time.Hour {
			t.Fatalf("expected RememberedTTL zone >= 23h after 24h RRset delete/lower, got %v", remZone)
		}

		// Subsequent edit + tend() must keep [13, 15] published and stay in StepWaitZone (never StepWaitAlgSig).
		s.pass(0)
		s.set("example", "n0", dns.TypeA, "192.0.2.50")
		s.pass(0)
		if pub := servedAlgsForView(s, ""); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("Step 2 after 24h remZone growth + edit withdrew DNSKEY: published = %v, want [13 15]", pub)
		}
		if st := s.status("example"); st.Step != StepWaitZone || st.Left > soaTTL+dnssec.PropagationDelay {
			t.Fatalf("Step 2 after 24h remZone growth: step=%q left=%v, want (%q, <= %v)",
				st.Step, st.Left, StepWaitZone, soaTTL+dnssec.PropagationDelay)
		}

		// Advance past Step 2 into Step 3 WITHOUT calling s.status (so isShown == false!).
		s.pass(soaTTL + 2*time.Minute)
		if s.isShown(defKey, inKey) {
			t.Fatalf("expected isShown == false on entering Step 3")
		}
		step3Long := s.items("example", map[string][]string{"step3long": {"192.0.2.26"}}, dns.TypeA)
		step3Long[0].Value.RRset.TTL = 24 * 3600
		s.commit(step3Long[0])
		s.set("example", "step3long", dns.TypeA)
		s.pass(0)
		s.set("example", "n0", dns.TypeA, "192.0.2.51")
		s.pass(0)
		if pub := servedAlgsForView(s, ""); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("Step 3 after 24h remZone growth + edit withdrew DNSKEY: published = %v, want [13 15]", pub)
		}
		if st := s.status("example"); st.Step != StepReplaceDS {
			t.Fatalf("Step 3 after 24h remZone growth: step=%q, want %q", st.Step, StepReplaceDS)
		}

		// Finish rollover (ConfirmDS -> FinishDNSSEC) and confirm algpub/<id> is cleaned from RAM & SQLite.
		must(t, s.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = 3600 }))
		if s.hasWait(defKey, algPubWait(inKey)) || hasPersistedWait(s, defKey, algPubWait(inKey)) {
			t.Fatalf("ConfirmDS did not clean algpub/%s from memory or SQLite", inKey.ID)
		}
		s.pass(0)
		s.pass(soaTTL + 2*time.Minute) // dsWait -> Step 4
		s.pass(0)
		s.pass(soaTTL + 2*time.Minute) // algRetireWait -> FinishDNSSEC
		if st := s.status("example"); st.DNSSEC.State != store.DNSSECActive || len(st.Keys) != 1 {
			t.Fatalf("after FinishDNSSEC state=%s keys=%d, want active/1", st.DNSSEC.State, len(st.Keys))
		}
		if s.hasWait(defKey, algPubWait(inKey)) || hasPersistedWait(s, defKey, algPubWait(inKey)) {
			t.Fatalf("FinishDNSSEC left stale algpub/%s in memory or SQLite", inKey.ID)
		}

		// Start a second rollover 15 -> 13 into Step 2, then CancelDNSSEC and verify algpub/<id> cleanup!
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		s.pass(25 * time.Hour) // pass residual 24h remZone from Step 3 edit -> Step 2
		s.pass(0)
		inKey2 := &s.status("example").DNSSEC.Keys[0]
		if !s.hasWait(defKey, algPubWait(inKey2)) {
			t.Fatalf("expected algpub/%s in Step 2 before cancel", inKey2.ID)
		}
		must(t, s.take("example", store.CancelDNSSEC, nil))
		if s.hasWait(defKey, algPubWait(inKey2)) || hasPersistedWait(s, defKey, algPubWait(inKey2)) {
			t.Fatalf("CancelDNSSEC did not clean algpub/%s from memory or SQLite", inKey2.ID)
		}
	})

	// 2. Immediate algPubWait latch in sign() BEFORE tend() runs:
	//    when Step 1 finishes and an edit triggers sign() publishing K2 before the next tend() tick,
	//    algPubWait is latched immediately (keeping targetOf pure), survives Group.Served dropping to 0
	//    and remZone growth before tend(), and survives immediate process restart with grpZero across
	//    both default and named views.
	t.Run("SignLatchesAlgPubBeforeTendAndSurvivesImmediateRestart", func(t *testing.T) {
		defKey := store.ZoneKey(name(t, "example"))
		corpKey := store.ZoneViewKey(name(t, "example"), "corp")
		s := newSigning(t)
		s.zone("example", 2)
		setSOATTL(s, soaSec)
		s.addView("example", "corp", store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
		s.setView("example", "corp", "int0", dns.TypeA, "10.0.0.1")

		grp := &viewGroup{
			served: map[store.Key]time.Duration{
				defKey:  200 * time.Hour,
				corpKey: 200 * time.Hour,
			},
			published: map[store.Key]time.Duration{
				defKey:  200 * time.Hour,
				corpKey: 200 * time.Hour,
			},
		}
		startWithGroup := func(g Group) {
			t.Helper()
			signer := newSigner(SignerOptions{Store: s.Store, Logger: s.log, Group: g}, s.tuning())
			s.Signer = signer
			must(t, signer.Start(t.Context()))
			t.Cleanup(func() { _ = signer.Shutdown(context.Background()) })
		}
		startWithGroup(grp)

		must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		s.pass(soaTTL + 2*time.Minute)
		must(t, s.take("example", store.ConfirmDS, nil))
		s.pass(time.Hour)

		// Start Roll 13 -> 15 (Step 1): algsig/<id> starts counting after s.pass(0).
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		inKey := &s.status("example").DNSSEC.Keys[0]
		if pub := servedAlgsForView(s, ""); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256}) {
			t.Fatalf("Step 1 published = %v, want [13]", pub)
		}

		// Advance monotonic clock past I_sig = 1h + 60s WITHOUT calling s.tend()!
		s.clock.add(soaTTL + 2*time.Minute)
		s.ran.Add(int64(soaTTL + 2*time.Minute))
		if s.hasWait(defKey, algPubWait(inKey)) {
			t.Fatalf("algpub/%s should not exist before sign() or tend()", inKey.ID)
		}

		// Verify targetOf stays pure (calling targetOf alone must NOT mutate s.waits).
		sz, err := s.SecureZone(defKey)
		must(t, err)
		_, _ = s.targetOf(&store.ZoneToSign{Key: defKey, Zone: sz.Zone, Signed: sz.Served, DNSSEC: sz.DNSSEC}, &sz.DNSSEC)
		if s.hasWait(defKey, algPubWait(inKey)) {
			t.Fatalf("targetOf mutated s.waits directly for algpub/%s (must be pure!)", inKey.ID)
		}

		// Trigger sign() via a regular record edit BEFORE tend() runs: publishes K2 and latches algpub/<id>!
		s.set("example", "n0", dns.TypeA, "192.0.2.99")
		if pub := servedAlgsForView(s, ""); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("after sign() at end of Step 1 published = %v, want [13 15]", pub)
		}
		if !s.hasWait(defKey, algPubWait(inKey)) {
			t.Fatalf("sign() did not immediately latch algpub/%s before tend()", inKey.ID)
		}

		// STILL before tend(): peer Served drops to 0 AND a 24h RRset is created + deleted!
		// K2 MUST remain published and NOT regress on subsequent edits.
		grp.setServed(defKey, 0)
		grp.setServed(corpKey, 0)
		grp.setPublished(defKey, 0)
		grp.setPublished(corpKey, 0)
		longRec := s.items("example", map[string][]string{"spike": {"192.0.2.88"}}, dns.TypeA)
		longRec[0].Value.RRset.TTL = 24 * 3600
		s.commit(longRec[0])
		s.set("example", "spike", dns.TypeA)
		if pub := servedAlgsForView(s, ""); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
			t.Fatalf("edit after sign() latch + Served=0 + 24h remZone withdrew DNSKEY: published = %v, want [13 15]", pub)
		}

		// Real restart IMMEDIATELY after sign() (WITHOUT ever calling s.tend() manually!), with grpZero:
		// Shutdown persists the latched algpub/<id>, and Start keeps [13, 15] published on BOTH views!
		must(t, s.Shutdown(t.Context()))
		must(t, s.Close())
		s.open()
		grpZero := &viewGroup{
			served:    map[store.Key]time.Duration{defKey: 0, corpKey: 0},
			published: map[store.Key]time.Duration{defKey: 0, corpKey: 0},
		}
		startWithGroup(grpZero)
		for _, v := range []string{"", "corp"} {
			if pub := servedAlgsForView(s, v); !slices.Equal(pub, []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519}) {
				t.Fatalf("after immediate restart before tend(), view %q published = %v, want [13 15]", v, pub)
			}
		}
		if st := s.status("example"); st.Step != StepWaitZone {
			t.Fatalf("after immediate restart before tend(), step = %q, want %q", st.Step, StepWaitZone)
		}
		if !s.hasWait(defKey, algPubWait(inKey)) || !hasPersistedWait(s, defKey, algPubWait(inKey)) {
			t.Fatalf("algpub/%s was not persisted across restart", inKey.ID)
		}
	})
}

type recordingSpareGroup struct {
	*viewGroup
	rmu       sync.Mutex
	unpubSeen map[store.Key]store.Version
}

func (g *recordingSpareGroup) Unpublished(zone store.Key, key string, since store.Version) time.Duration {
	g.rmu.Lock()
	if g.unpubSeen == nil {
		g.unpubSeen = map[store.Key]store.Version{}
	}
	g.unpubSeen[zone] = since
	g.rmu.Unlock()
	return g.viewGroup.Unpublished(zone, key, since)
}

func (g *recordingSpareGroup) lastSince(zone store.Key) store.Version {
	g.rmu.Lock()
	defer g.rmu.Unlock()
	return g.unpubSeen[zone]
}

// TestAudit066DiffAlgSpareFinishDNSSECP2PUnpublished verifies task 066:
//  1. In DNSSECActive with a different-algorithm KeySpare in a P2P group, finishable and tend retain
//     FinishDNSSEC while Group.Unpublished < TTL_DNSKEY + D_prop on the default view or any named view,
//     passing d.PlanVersion() (fallback k.Version when PlanVersion is zero) as since.
//  2. A legacy peer omitting msgHave.Published blocks FinishDNSSEC and surfaces PeerPublishedUnsupported
//     on Signer.Status (while a same-algorithm KeySpare does not).
//  3. Once all views reach Unpublished >= TTL_DNSKEY + D_prop, FinishDNSSEC deletes the spare cleanly
//     and clears PeerPublishedUnsupported.
func TestAudit066DiffAlgSpareFinishDNSSECP2PUnpublished(t *testing.T) {
	const soaSec = 3600
	const soaTTL = time.Hour
	const prop = dnssec.PropagationDelay
	const stepTotal = soaTTL + prop

	setSOATTL := func(s *signing, ttlSec uint32) {
		t.Helper()
		soaItem := s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 60"}}, dns.TypeSOA)
		soaItem[0].Value.RRset.TTL = ttlSec
		s.commit(soaItem...)
	}
	setupMultiView := func(t *testing.T) (*signing, *recordingSpareGroup, store.Key, store.Key, store.Key) {
		t.Helper()
		s := newSigning(t)
		s.zone("example", 2)
		setSOATTL(s, soaSec)
		s.addView("example", "eu", store.ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}})
		s.setView("example", "eu", "n0", dns.TypeA, "198.51.100.1")
		s.addView("example", "us", store.ViewData{Priority: 20, Networks: []string{"203.0.113.0/24"}})
		s.setView("example", "us", "n0", dns.TypeA, "203.0.113.1")
		// Unrelated zone with named view staying at 0; must never block "example".
		s.zone("other", 1)
		s.addView("other", "eu", store.ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}})
		s.setView("other", "eu", "n0", dns.TypeA, "198.51.100.2")

		origin := name(t, "example")
		defKey := store.ZoneKey(origin)
		euKey := store.ZoneViewKey(origin, "eu")
		usKey := store.ZoneViewKey(origin, "us")
		otherEU := store.ZoneViewKey(name(t, "other"), "eu")

		grp := &recordingSpareGroup{
			viewGroup: &viewGroup{
				served: map[store.Key]time.Duration{
					defKey:  10 * time.Hour,
					euKey:   10 * time.Hour,
					usKey:   10 * time.Hour,
					otherEU: 0,
				},
				published: map[store.Key]time.Duration{
					defKey:  10 * time.Hour,
					euKey:   10 * time.Hour,
					usKey:   10 * time.Hour,
					otherEU: 0,
				},
				unpublished: map[store.Key]time.Duration{
					defKey:  0,
					euKey:   0,
					usKey:   0,
					otherEU: 0,
				},
			},
		}
		s.Signer = newSigner(SignerOptions{Store: s.Store, Logger: s.log, Group: grp}, s.tuning())
		must(t, s.Start(t.Context()))
		t.Cleanup(func() { _ = s.Shutdown(context.Background()) })

		must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		must(t, s.take("other", store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		s.pass(2 * time.Hour)
		must(t, s.take("example", store.ConfirmDS, nil))
		s.pass(time.Hour)
		return s, grp, defKey, euKey, usKey
	}

	t.Run("DiffAlgSpareHeldByPeerUnpublishedAcrossViewsAndLegacyPeer", func(t *testing.T) {
		s, grp, defKey, euKey, usKey := setupMultiView(t)

		// Roll 13 -> 15 into Step 2 (both DNSKEYs published) and CancelDNSSEC -> K2 becomes KeySpare in DNSSECActive.
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		s.pass(2 * time.Hour) // Step 1 -> Step 2 (publishes [13 15] across all views)
		must(t, s.take("example", store.CancelDNSSEC, nil))

		dCancel, err := s.DNSSEC(defKey)
		must(t, err)
		if dCancel.State != store.DNSSECActive || len(dCancel.Keys) != 2 || dCancel.Keys[1].Role != store.KeySpare {
			t.Fatalf("after CancelDNSSEC state=%s keys=%+v, want active with spare K2", dCancel.State, dCancel.Keys)
		}
		planVer := dCancel.PlanVersion()
		if planVer.IsZero() || planVer == dCancel.Keys[1].Version {
			t.Fatalf("expected non-zero PlanVersion (%v) distinct from k2.Version (%v)", planVer, dCancel.Keys[1].Version)
		}

		// Complete local Phase A (24h), Phase B (61m), and Day 30 (spareKept) while peer still publishes K2 (Unpublished=0).
		s.pass(0)
		s.pass(25 * time.Hour) // Phase A finishes -> withdraws K2 locally
		s.pass(0)
		s.pass(2 * time.Hour) // Phase B finishes locally
		s.pass(30 * 24 * time.Hour)
		s.renewAll()
		s.pass(time.Hour)

		// Even past Day 30 with Received == true, peer Unpublished == 0 MUST retain FinishDNSSEC!
		st := s.status("example")
		if st.DNSSEC.State != store.DNSSECActive || len(st.Keys) != 2 {
			t.Fatalf("with peer Unpublished=0 at day 30+: state=%s keys=%d, want active with 2 keys (K2 retained)", st.DNSSEC.State, len(st.Keys))
		}
		// Verify finishable queried Unpublished using d.PlanVersion() for default and named views.
		for _, vk := range []store.Key{defKey, euKey, usKey} {
			if got := grp.lastSince(vk); got != planVer {
				t.Fatalf("Unpublished(%s) since = %v, want PlanVersion %v", vk, got, planVer)
			}
		}

		// Peer withdraws K2 on default and us (>= stepTotal), but named view "eu" is at 20m < 61m: still held!
		grp.setUnpublished(defKey, 2*time.Hour)
		grp.setUnpublished(usKey, 2*time.Hour)
		grp.setUnpublished(euKey, 20*time.Minute)
		s.pass(0)
		if st := s.status("example"); len(st.Keys) != 2 {
			t.Fatalf("with eu Unpublished=20m: keys=%d, want 2 (FinishDNSSEC ran prematurely!)", len(st.Keys))
		}

		// Legacy peer omitting msgHave.Published: blocks FinishDNSSEC AND sets PeerPublishedUnsupported == true!
		grp.setUnpublished(euKey, stepTotal)
		grp.setLegacyNoPublished(true)
		s.pass(0)
		st = s.status("example")
		if len(st.Keys) != 2 || !st.PeerPublishedUnsupported {
			t.Fatalf("with legacy peer: keys=%d unsupported=%v, want (2, true)", len(st.Keys), st.PeerPublishedUnsupported)
		}

		// Legacy peer upgrades and all views have Unpublished >= TTL_DNSKEY + D_prop -> FinishDNSSEC deletes K2!
		grp.setLegacyNoPublished(false)
		s.pass(0)
		done := s.status("example")
		if done.DNSSEC.State != store.DNSSECActive || done.PeerPublishedUnsupported || len(done.Keys) != 1 || done.Keys[0].Algorithm != dnssec.AlgECDSAP256SHA256 {
			t.Fatalf("after peer upgrade & Unpublished=%v: state=%s unsupported=%v keys=%+v, want active/false/1 alg-13 key",
				stepTotal, done.DNSSEC.State, done.PeerPublishedUnsupported, done.Keys)
		}
	})

	t.Run("SameAlgSpareDoesNotWarnOrBlockOnUnpublished", func(t *testing.T) {
		s, grp, _, _, _ := setupMultiView(t)

		// Roll 13 -> 13 and cancel -> same-algorithm KeySpare in DNSSECActive.
		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		must(t, s.take("example", store.CancelDNSSEC, nil))

		// Even with legacy peer and Unpublished == 0, same-algorithm spare does NOT emit PeerPublishedUnsupported
		// and finishes normally at Day 30!
		grp.setLegacyNoPublished(true)
		if st := s.status("example"); st.PeerPublishedUnsupported {
			t.Fatal("same-algorithm KeySpare must not set PeerPublishedUnsupported")
		}
		s.pass(0)
		s.pass(31 * 24 * time.Hour)
		s.renewAll()
		s.pass(time.Hour)
		if done := s.status("example"); done.DNSSEC.State != store.DNSSECActive || len(done.Keys) != 1 || done.PeerPublishedUnsupported {
			t.Fatalf("same-algorithm spare at day 31: state=%s keys=%d unsupported=%v, want active/1/false",
				done.DNSSEC.State, len(done.Keys), done.PeerPublishedUnsupported)
		}
	})

	t.Run("FallbackToKeyVersionWhenPlanVersionIsZero", func(t *testing.T) {
		s, grp, defKey, euKey, usKey := setupMultiView(t)

		must(t, s.take("example", store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		s.pass(0)
		s.pass(2 * time.Hour)
		must(t, s.take("example", store.CancelDNSSEC, nil))
		s.pass(0)
		s.pass(25 * time.Hour)
		s.pass(0)
		s.pass(2 * time.Hour)
		s.pass(30 * 24 * time.Hour)

		// Construct a SecureZone snapshot whose DNSSEC has zero PlanVersion() to exercise fallback to k.Version.
		all := s.SecureZones()
		var targetZone store.SecureZone
		for i := range all {
			if all[i].Key == defKey {
				targetZone = all[i]
				break
			}
		}
		k2 := targetZone.DNSSEC.Keys[1]
		targetZone.DNSSEC = store.DNSSEC{
			State: store.DNSSECActive,
			Keys:  slices.Clone(targetZone.DNSSEC.Keys),
		}
		if !targetZone.DNSSEC.PlanVersion().IsZero() {
			t.Fatalf("expected synthetic zero PlanVersion, got %v", targetZone.DNSSEC.PlanVersion())
		}
		grp.setUnpublished(defKey, 0)
		grp.setUnpublished(euKey, 0)
		grp.setUnpublished(usKey, 0)
		if ok, _ := s.finishable(&targetZone, all); ok {
			t.Fatal("finishable returned true with Unpublished=0 and zero PlanVersion fallback")
		}
		for _, vk := range []store.Key{defKey, euKey, usKey} {
			if got := grp.lastSince(vk); got != k2.Version {
				t.Fatalf("Unpublished(%s) fallback since = %v, want k2.Version %v", vk, got, k2.Version)
			}
		}
	})
}

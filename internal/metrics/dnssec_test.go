package metrics

import (
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/server"
)

func TestDNSSECCollector(t *testing.T) {
	zones := map[server.SigningState]int{server.StateSigned: 3, server.StateUnsigned: 4, server.StateWithheld: 5}
	collect := func() string {
		return gather(t, DNSSECCollector(func() server.SignerStats {
			return server.SignerStats{
				Zones: zones, Expired: 6, Pending: 7, Left: 90 * time.Second, Made: 8, Wait: time.Minute,
				DynamicSignatures: 11, DynamicCacheHits: 12, DynamicLimited: 13,
				Steps: map[server.Step]int{
					server.StepNone:          9,
					server.StepWaitAlgSig:    2,
					server.StepWaitZone:      10,
					server.StepWaitAlgRetire: 1,
				},
			}
		}))
	}
	want := `# HELP udns_dnssec_zones Zones with DNSSEC, by what their answers are made from: the zone as it is, signed (signed), as it was signed before the last change (outdated), without signatures (unsigned), or nothing but SERVFAIL (withheld).
# TYPE udns_dnssec_zones gauge
udns_dnssec_zones{state="signed"} 3
udns_dnssec_zones{state="outdated"} 0
udns_dnssec_zones{state="unsigned"} 4
udns_dnssec_zones{state="withheld"} 5
# HELP udns_dnssec_steps Zones with DNSSEC, by what is missing for their next state: nothing (none), something that the administrator does at the registrar (publish_ds, replace_ds, remove_ds), or time (wait_alg_sig, wait_zone_ttl, wait_ds_ttl, wait_alg_retire).
# TYPE udns_dnssec_steps gauge
udns_dnssec_steps{step="none"} 9
udns_dnssec_steps{step="publish_ds"} 0
udns_dnssec_steps{step="wait_alg_sig"} 2
udns_dnssec_steps{step="wait_zone_ttl"} 10
udns_dnssec_steps{step="replace_ds"} 0
udns_dnssec_steps{step="wait_ds_ttl"} 0
udns_dnssec_steps{step="wait_alg_retire"} 1
udns_dnssec_steps{step="remove_ds"} 0
# HELP udns_dnssec_longest_wait_seconds Time left of the longest wait of a step of DNSSEC, or zero.
# TYPE udns_dnssec_longest_wait_seconds gauge
udns_dnssec_longest_wait_seconds 60
# HELP udns_dnssec_signatures_made_total Signatures made, for edits, renewals and changes of keys.
# TYPE udns_dnssec_signatures_made_total counter
udns_dnssec_signatures_made_total 8
# HELP udns_dnssec_dynamic_signatures_total On-the-fly DNSSEC signatures created for dynamic synthesis ($GENERATE and Auto-PTR) and RFC 4470 proofs.
# TYPE udns_dnssec_dynamic_signatures_total counter
udns_dnssec_dynamic_signatures_total 11
# HELP udns_dnssec_dynamic_cache_hits_total Cache hits served from the on-the-fly DNSSEC LRU cache without consuming signing quota.
# TYPE udns_dnssec_dynamic_cache_hits_total counter
udns_dnssec_dynamic_cache_hits_total 12
# HELP udns_dnssec_dynamic_limited_total On-the-fly DNSSEC signing operations rejected by the global or per-network rate limiter.
# TYPE udns_dnssec_dynamic_limited_total counter
udns_dnssec_dynamic_limited_total 13
# HELP udns_dnssec_expired_zones Zones with a signature that is out of its time in their answers.
# TYPE udns_dnssec_expired_zones gauge
udns_dnssec_expired_zones 6
# HELP udns_dnssec_pending_signatures Signatures still to be made of the zones that are being signed apart.
# TYPE udns_dnssec_pending_signatures gauge
udns_dnssec_pending_signatures 7
# HELP udns_dnssec_signatures_left_seconds For how long every signature in the answers is still valid.
# TYPE udns_dnssec_signatures_left_seconds gauge
udns_dnssec_signatures_left_seconds 90
`
	if out := collect(); out != want {
		t.Errorf("output:\n%s\nwant:\n%s", out, want)
	}
	// Without a signed zone, there is no time left to speak of.
	zones = map[server.SigningState]int{server.StateUnsigned: 1}
	if out := collect(); strings.Contains(out, "left_seconds") {
		t.Errorf("output:\n%s", out)
	}
}

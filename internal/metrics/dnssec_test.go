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
			return server.SignerStats{Zones: zones, Expired: 6, Pending: 7, Left: 90 * time.Second}
		}))
	}
	want := `# HELP udns_dnssec_zones Zones with DNSSEC, by what their answers are made from: the zone as it is, signed (signed), as it was signed before the last change (outdated), without signatures (unsigned), or nothing but SERVFAIL (withheld).
# TYPE udns_dnssec_zones gauge
udns_dnssec_zones{state="signed"} 3
udns_dnssec_zones{state="outdated"} 0
udns_dnssec_zones{state="unsigned"} 4
udns_dnssec_zones{state="withheld"} 5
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

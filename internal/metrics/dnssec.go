package metrics

import "github.com/patrickbrandao/udns-server/internal/server"

// signingStates are the values of the label state, in the order in which they are written.
var signingStates = []server.SigningState{server.StateSigned, server.StateOutdated, server.StateUnsigned, server.StateWithheld}

// DNSSECCollector writes how the zones with DNSSEC are in the answers (specs/006). stats is called on
// each scrape.
func DNSSECCollector(stats func() server.SignerStats) Collector {
	return CollectorFunc(func(w *Writer) {
		s := stats()
		w.Family("udns_dnssec_zones", "Zones with DNSSEC, by what their answers are made from: the zone as it is, signed (signed), "+
			"as it was signed before the last change (outdated), without signatures (unsigned), or nothing but SERVFAIL (withheld).", Gauge)
		for _, state := range signingStates {
			w.Sample(float64(s.Zones[state]), L("state", string(state)))
		}
		w.Family("udns_dnssec_expired_zones", "Zones with a signature that is out of its time in their answers.", Gauge)
		w.Sample(float64(s.Expired))
		w.Family("udns_dnssec_pending_signatures", "Signatures still to be made of the zones that are being signed apart.", Gauge)
		w.Sample(float64(s.Pending))
		if s.Zones[server.StateSigned]+s.Zones[server.StateOutdated] > 0 {
			w.Family("udns_dnssec_signatures_left_seconds", "For how long every signature in the answers is still valid.", Gauge)
			w.Sample(s.Left.Seconds())
		}
	})
}

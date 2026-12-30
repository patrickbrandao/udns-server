package metrics

import "github.com/patrickbrandao/udns-server/internal/server"

// signingStates are the values of the label state, in the order in which they are written.
var signingStates = []server.SigningState{server.StateSigned, server.StateOutdated, server.StateUnsigned, server.StateWithheld}

// steps are the values of the label step, in the order in which they are written.
var steps = []struct {
	label string
	step  server.Step
}{
	{"none", server.StepNone},
	{"publish_ds", server.StepPublishDS},
	{"wait_alg_sig", server.StepWaitAlgSig},
	{"wait_zone_ttl", server.StepWaitZone},
	{"replace_ds", server.StepReplaceDS},
	{"wait_ds_ttl", server.StepWaitDS},
	{"wait_alg_retire", server.StepWaitAlgRetire},
	{"remove_ds", server.StepRemoveDS},
}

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
		w.Family("udns_dnssec_steps", "Zones with DNSSEC, by what is missing for their next state: nothing (none), something that the administrator "+
			"does at the registrar (publish_ds, replace_ds, remove_ds), or time (wait_alg_sig, wait_zone_ttl, wait_ds_ttl, wait_alg_retire).", Gauge)
		for _, step := range steps {
			w.Sample(float64(s.Steps[step.step]), L("step", step.label))
		}
		w.Family("udns_dnssec_longest_wait_seconds", "Time left of the longest wait of a step of DNSSEC, or zero.", Gauge)
		w.Sample(s.Wait.Seconds())
		w.Family("udns_dnssec_signatures_made_total", "Signatures made, for edits, renewals and changes of keys.", Counter)
		w.Sample(float64(s.Made))
		w.Family("udns_dnssec_dynamic_signatures_total", "On-the-fly DNSSEC signatures created for dynamic synthesis ($GENERATE and Auto-PTR) and RFC 4470 proofs.", Counter)
		w.Sample(float64(s.DynamicSignatures))
		w.Family("udns_dnssec_dynamic_cache_hits_total", "Cache hits served from the on-the-fly DNSSEC LRU cache without consuming signing quota.", Counter)
		w.Sample(float64(s.DynamicCacheHits))
		w.Family("udns_dnssec_dynamic_limited_total", "On-the-fly DNSSEC signing operations rejected by the global or per-network rate limiter.", Counter)
		w.Sample(float64(s.DynamicLimited))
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

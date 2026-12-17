package metrics

import "sync/atomic"

// EditSources are the valid values of the source label of udns_edits_total, in output order
// (specs/014).
var EditSources = []string{"web", "api", "mcp", "dns-update", "cli", "server"}

// EditStats holds edit, conflict and inactive-RRset counts (specs/014).
type EditStats struct {
	// Edits counts committed edits by origin: web, api, mcp, dns-update, cli, server.
	Edits map[string]uint64
	// Conflicts counts version conflicts encountered when saving or reconciling edits.
	Conflicts uint64
	// InactiveRRsets is the current number of inactive RRsets across all zones.
	InactiveRRsets int
}

// EditCounters provides lock-free counters for edits by source and version conflicts.
type EditCounters struct {
	web       atomic.Uint64
	api       atomic.Uint64
	mcp       atomic.Uint64
	dnsUpdate atomic.Uint64
	cli       atomic.Uint64
	server    atomic.Uint64
	conflicts atomic.Uint64
}

// IncEdit increments the edit counter for source ("web", "api", "mcp", "dns-update",
// "cli" or "server"). Unknown sources are ignored.
func (c *EditCounters) IncEdit(source string) {
	switch source {
	case "web":
		c.web.Add(1)
	case "api":
		c.api.Add(1)
	case "mcp":
		c.mcp.Add(1)
	case "dns-update":
		c.dnsUpdate.Add(1)
	case "cli":
		c.cli.Add(1)
	case "server":
		c.server.Add(1)
	}
}

// IncConflict increments the version-conflict counter.
func (c *EditCounters) IncConflict() {
	c.conflicts.Add(1)
}

// Snapshot returns an EditStats copy combined with the current inactive RRset count.
func (c *EditCounters) Snapshot(inactiveRRsets int) EditStats {
	return EditStats{
		Edits: map[string]uint64{
			"web":        c.web.Load(),
			"api":        c.api.Load(),
			"mcp":        c.mcp.Load(),
			"dns-update": c.dnsUpdate.Load(),
			"cli":        c.cli.Load(),
			"server":     c.server.Load(),
		},
		Conflicts:      c.conflicts.Load(),
		InactiveRRsets: inactiveRRsets,
	}
}

// EditsCollector writes edit counts by origin, conflicts and inactive RRsets (specs/014).
// stats is called on each scrape.
func EditsCollector(stats func() EditStats) Collector {
	return CollectorFunc(func(w *Writer) {
		s := stats()
		w.Family("udns_edits_total", "Committed zone and record edits, by origin.", Counter)
		for _, src := range EditSources {
			w.Sample(float64(s.Edits[src]), L("source", src))
		}
		w.Family("udns_conflicts_total", "Version conflicts encountered while saving or reconciling edits.", Counter)
		w.Sample(float64(s.Conflicts))
		w.Family("udns_inactive_rrsets", "Record sets currently kept inactive due to conflicting records.", Gauge)
		w.Sample(float64(s.InactiveRRsets))
	})
}

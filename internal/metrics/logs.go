package metrics

import (
	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// LogCollector writes the counters of the log queues and destinations (specs/014):
// records dropped per queue and per destination, records written, records lost by a
// failing destination, and how full each queue is. stats is called on each scrape.
func LogCollector(stats func() ulog.Stats) Collector {
	return CollectorFunc(func(w *Writer) {
		s := stats()
		queues := []struct {
			name string
			q    ulog.QueueStats
		}{{"general", s.General}, {"security", s.Security}}

		w.Family("udns_log_queue_dropped_total",
			"Log records discarded because the entry queue was full or the logger was closed.", Counter)
		for _, q := range queues {
			w.Sample(float64(q.q.Dropped), L("queue", q.name))
		}
		w.Family("udns_log_queue_records", "Log records waiting in the entry queue.", Gauge)
		for _, q := range queues {
			w.Sample(float64(q.q.Len), L("queue", q.name))
		}
		w.Family("udns_log_queue_capacity_records", "Capacity of the entry queue, in log records.", Gauge)
		for _, q := range queues {
			w.Sample(float64(q.q.Cap), L("queue", q.name))
		}

		dests := s.Destinations
		destFamily := func(name, help string, typ Type, value func(ulog.DestinationStats) float64) {
			w.Family(name, help, typ)
			for _, d := range dests {
				w.Sample(value(d), L("destination", string(d.Destination)))
			}
		}
		destFamily("udns_log_destination_written_total", "Log records written to the destination.", Counter,
			func(d ulog.DestinationStats) float64 { return float64(d.Written) })
		destFamily("udns_log_destination_dropped_total",
			"Log records discarded because the output queue of the destination was full, or because the "+
				"shutdown deadline passed before they were written.", Counter,
			func(d ulog.DestinationStats) float64 { return float64(d.Dropped) })
		destFamily("udns_log_destination_failed_total",
			"Log records lost because the destination failed or was unavailable.", Counter,
			func(d ulog.DestinationStats) float64 { return float64(d.Failed) })
		destFamily("udns_log_destination_queue_records", "Log records waiting in the output queue of the destination.",
			Gauge, func(d ulog.DestinationStats) float64 { return float64(d.Len) })
		destFamily("udns_log_destination_queue_capacity_records",
			"Capacity of the output queue of the destination, in log records.", Gauge,
			func(d ulog.DestinationStats) float64 { return float64(d.Cap) })
	})
}

package metrics

import "time"

// BackupDestinations are the supported backup destination label values ("local" and "s3").
var BackupDestinations = []string{"local", "s3"}

// BackupDestinationStats holds backup metrics for one destination ("local" or "s3").
type BackupDestinationStats struct {
	// Destination is "local" or "s3".
	Destination string
	// LastSuccess is the completion time of the last successful backup; zero until one succeeds.
	LastSuccess time.Time
	// LastSizeBytes is the size in bytes of the last successful backup.
	LastSizeBytes int64
	// Failures is the cumulative count of failed backup runs for this destination.
	Failures uint64
}

// BackupStats holds backup metrics across configured destinations (specs/014, specs/015).
type BackupStats struct {
	Destinations []BackupDestinationStats
}

// BackupCollector writes last backup success timestamp, last backup size and failure counts
// per destination ("local", "s3") (specs/014, specs/015). stats is called on each scrape.
func BackupCollector(stats func() BackupStats) Collector {
	return CollectorFunc(func(w *Writer) {
		s := stats()
		byDest := make(map[string]BackupDestinationStats, len(s.Destinations))
		order := make([]string, 0, len(s.Destinations))
		for _, d := range s.Destinations {
			if d.Destination == "" {
				continue
			}
			if _, exists := byDest[d.Destination]; !exists {
				order = append(order, d.Destination)
			}
			byDest[d.Destination] = d
		}
		// Emit known destinations ("local", "s3") first in deterministic order, then any others.
		sorted := make([]BackupDestinationStats, 0, len(byDest))
		seen := make(map[string]bool, len(byDest))
		for _, name := range BackupDestinations {
			if d, ok := byDest[name]; ok {
				sorted = append(sorted, d)
				seen[name] = true
			}
		}
		for _, name := range order {
			if !seen[name] {
				sorted = append(sorted, byDest[name])
			}
		}

		w.Family("udns_backup_last_success_timestamp_seconds",
			"Completion time of the last successful backup, in seconds since the Unix epoch, by destination.", Gauge)
		for _, d := range sorted {
			if !d.LastSuccess.IsZero() {
				w.Sample(float64(d.LastSuccess.Unix()), L("destination", d.Destination))
			}
		}
		w.Family("udns_backup_last_size_bytes",
			"Size of the last successful backup in bytes, by destination.", Gauge)
		for _, d := range sorted {
			if !d.LastSuccess.IsZero() {
				w.Sample(float64(d.LastSizeBytes), L("destination", d.Destination))
			}
		}
		w.Family("udns_backup_failures_total",
			"Failed backup attempts, by destination.", Counter)
		for _, d := range sorted {
			w.Sample(float64(d.Failures), L("destination", d.Destination))
		}
	})
}

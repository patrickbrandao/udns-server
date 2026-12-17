package metrics

import (
	"strings"
	"testing"
	"time"
)

func TestBackupCollector(t *testing.T) {
	localTS := time.Unix(1750000000, 0).UTC()
	out := gather(t, BackupCollector(func() BackupStats {
		return BackupStats{
			Destinations: []BackupDestinationStats{
				{
					Destination: "s3",
					Failures:    2,
				},
				{
					Destination:   "local",
					LastSuccess:   localTS,
					LastSizeBytes: 65536,
					Failures:      1,
				},
				{
					Destination: "", // ignored
				},
			},
		}
	}))

	wants := []string{
		`udns_backup_last_success_timestamp_seconds{destination="local"} 1.75e+09`,
		`udns_backup_last_size_bytes{destination="local"} 65536`,
		`udns_backup_failures_total{destination="local"} 1`,
		`udns_backup_failures_total{destination="s3"} 2`,
	}
	for _, want := range wants {
		if !strings.Contains(out, "\n"+want+"\n") {
			t.Errorf("missing line %q in:\n%s", want, out)
		}
	}
	// s3 has never succeeded, so last_success and last_size must not be emitted for s3.
	if strings.Contains(out, `udns_backup_last_success_timestamp_seconds{destination="s3"}`) {
		t.Errorf("unexpected last_success for s3 with zero timestamp:\n%s", out)
	}
	if strings.Contains(out, `udns_backup_last_size_bytes{destination="s3"}`) {
		t.Errorf("unexpected last_size for s3 with zero timestamp:\n%s", out)
	}
	// Verify deterministic ordering: local emitted before s3.
	idxLocal := strings.Index(out, `udns_backup_failures_total{destination="local"}`)
	idxS3 := strings.Index(out, `udns_backup_failures_total{destination="s3"}`)
	if idxLocal < 0 || idxS3 < 0 || idxLocal > idxS3 {
		t.Errorf("expected local before s3 in output:\n%s", out)
	}
}

func TestBackupCollectorEmptyAndExtraDestination(t *testing.T) {
	emptyOut := gather(t, BackupCollector(func() BackupStats { return BackupStats{} }))
	for _, fam := range []string{
		"udns_backup_last_success_timestamp_seconds",
		"udns_backup_last_size_bytes",
		"udns_backup_failures_total",
	} {
		if !strings.Contains(emptyOut, "# TYPE "+fam) {
			t.Errorf("missing family header %s in:\n%s", fam, emptyOut)
		}
	}

	extraOut := gather(t, BackupCollector(func() BackupStats {
		return BackupStats{
			Destinations: []BackupDestinationStats{
				{Destination: "custom", LastSuccess: time.Unix(1700000000, 0), LastSizeBytes: 123, Failures: 0},
			},
		}
	}))
	if !strings.Contains(extraOut, `udns_backup_last_size_bytes{destination="custom"} 123`) {
		t.Errorf("missing custom destination sample:\n%s", extraOut)
	}
}

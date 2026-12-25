package backup

import (
	"context"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestF17SecretHygieneZeroing(t *testing.T) {
	itemSecret := []byte("dnssec-private-key-material-0123456789")
	reserveSecret := []byte("tsig-reserve-secret-material-012345678")
	changeSecret := []byte("batch-change-secret-material-012345678")

	decoded := &DecodedBackup{
		Chunks: []store.SnapshotChunk{{
			Items:   []store.SnapshotItem{{Private: itemSecret}},
			Reserve: []store.SnapshotReserve{{Private: reserveSecret}},
			Batches: []store.Batch{{Changes: []store.Change{{Private: changeSecret}}}},
		}},
	}
	ClearDecodedBackup(decoded)

	for name, buf := range map[string][]byte{
		"item":    itemSecret,
		"reserve": reserveSecret,
		"change":  changeSecret,
	} {
		for i, b := range buf {
			if b != 0 {
				t.Fatalf("%s secret byte[%d] = %d, want 0 after ClearDecodedBackup", name, i, b)
			}
		}
	}

	// Verify Scheduler.Close zeroes its in-memory backup key slice.
	dir := t.TempDir()
	st, err := store.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	sched, err := NewScheduler(Options{
		Store:   st,
		DataDir: dir,
		Config: config.Backup{
			Key: config.NewSecret("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	keyAlias := sched.key
	if len(keyAlias) != KeySize {
		t.Fatalf("scheduler key len = %d, want %d", len(keyAlias), KeySize)
	}
	sched.Close()
	for i, b := range keyAlias {
		if b != 0 {
			t.Fatalf("scheduler key byte[%d] = %d, want 0 after Close", i, b)
		}
	}
	if sched.Enabled() {
		t.Fatal("scheduler still reports Enabled() after Close")
	}
}

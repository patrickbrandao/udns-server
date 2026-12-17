package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalWriteListAndRotate(t *testing.T) {
	ctx := context.Background()
	st, _, _ := newPopulatedStore(t)
	key := testKey(t, 0x55)
	dataDir := t.TempDir()

	base := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	for i := range 10 {
		ts := base.AddDate(0, 0, i)
		blob, hdr, err := CreateBytes(ctx, st, "ns1/bad name", key, ts)
		if err != nil {
			t.Fatalf("day %d CreateBytes: %v", i, err)
		}
		name := formatBackupFilename(hdr.CreatedAt, "ns1/bad name")
		p, err := WriteLocal(dataDir, name, blob)
		if err != nil {
			t.Fatalf("day %d WriteLocal: %v", i, err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("backup file mode = %o, want 0600", fi.Mode().Perm())
		}
	}

	// Verify directory permissions are 0700.
	dirInfo, err := os.Stat(localBackupsDir(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("backups dir mode = %o, want 0700", dirInfo.Mode().Perm())
	}

	// Plant a temporary file and a symlink inside backups/; ListLocal must ignore both.
	bdir := localBackupsDir(dataDir)
	if err := os.WriteFile(filepath.Join(bdir, ".tmp-leftover.udnsbak"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(bdir, "udns-backup-20261201T000000.000Z-evil.udnsbak")); err != nil {
		t.Fatal(err)
	}

	listed, err := ListLocal(dataDir)
	if err != nil {
		t.Fatalf("ListLocal: %v", err)
	}
	if len(listed) != 10 {
		t.Fatalf("ListLocal count = %d, want 10", len(listed))
	}
	// Verify newest-first ordering.
	if !listed[0].Timestamp.Equal(base.AddDate(0, 0, 9)) {
		t.Fatalf("newest timestamp = %v, want %v", listed[0].Timestamp, base.AddDate(0, 0, 9))
	}
	if !listed[9].Timestamp.Equal(base) {
		t.Fatalf("oldest timestamp = %v, want %v", listed[9].Timestamp, base)
	}

	// Rotate keeping default 7 copies.
	deleted, err := RotateLocal(dataDir, DefaultLocalKeep)
	if err != nil {
		t.Fatalf("RotateLocal: %v", err)
	}
	if deleted != 3 {
		t.Fatalf("RotateLocal deleted = %d, want 3", deleted)
	}
	remaining, err := ListLocal(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 7 {
		t.Fatalf("remaining = %d, want 7", len(remaining))
	}
	// Oldest remaining must be day 3 (index 3).
	if !remaining[6].Timestamp.Equal(base.AddDate(0, 0, 3)) {
		t.Fatalf("oldest remaining = %v, want %v", remaining[6].Timestamp, base.AddDate(0, 0, 3))
	}

	// Collision handling: writing same filename creates a distinct file instead of overwriting.
	dupName := remaining[0].Name
	blob, _, err := CreateBytes(ctx, st, "ns1", key, remaining[0].Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := WriteLocal(dataDir, dupName, blob)
	if err != nil {
		t.Fatalf("WriteLocal collision: %v", err)
	}
	if filepath.Base(p2) == dupName {
		t.Fatalf("collision overwrote %s", dupName)
	}
}

func TestLocalRejectsSymlinkBackupsDir(t *testing.T) {
	dataDir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, localBackupsDir(dataDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteLocal(dataDir, "udns-backup-20261217T030000.000Z-ns1.udnsbak", []byte("data")); !errors.Is(err, ErrSymlink) {
		t.Fatalf("WriteLocal symlink dir err = %v, want ErrSymlink", err)
	}
	if _, err := ListLocal(dataDir); !errors.Is(err, ErrSymlink) {
		t.Fatalf("ListLocal symlink dir err = %v, want ErrSymlink", err)
	}
}

func TestLocalEdgeCases(t *testing.T) {
	if got := sanitizeServerName("..."); got != "server" {
		t.Fatalf("sanitizeServerName(...) = %q, want server", got)
	}
	if got := sanitizeServerName(string(make([]byte, 100))); len(got) != 64 {
		t.Fatalf("sanitizeServerName long len = %d, want 64", len(got))
	}
	if _, ok := parseBackupFilenameTime("bad.txt"); ok {
		t.Fatal("parseBackupFilenameTime accepted bad.txt")
	}
	if _, ok := parseBackupFilenameTime("udns-backup-notadate-ns1.udnsbak"); ok {
		t.Fatal("parseBackupFilenameTime accepted bad date")
	}

	if _, err := WriteLocal("", "a.udnsbak", []byte("x")); err == nil {
		t.Fatal("WriteLocal empty dataDir succeeded")
	}
	if _, err := WriteLocal(t.TempDir(), "../escape.udnsbak", []byte("x")); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("WriteLocal path traversal = %v", err)
	}
	if _, err := ListLocal(""); err == nil {
		t.Fatal("ListLocal empty dataDir succeeded")
	}

	// Non-existent backups/ returns empty slice, nil error.
	emptyDir := t.TempDir()
	if entries, err := ListLocal(emptyDir); err != nil || len(entries) != 0 {
		t.Fatalf("ListLocal empty = (%d, %v)", len(entries), err)
	}
	if del, err := RotateLocal(emptyDir, 0); err != nil || del != 0 {
		t.Fatalf("RotateLocal empty = (%d, %v)", del, err)
	}

	// Loose permissions (0755) on backups/ are tightened to 0700 by WriteLocal.
	dir := t.TempDir()
	bdir := localBackupsDir(dir)
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteLocal(dir, "udns-backup-20261217T030000.000Z-ns1.udnsbak", []byte("not-a-valid-header")); err != nil {
		t.Fatalf("WriteLocal tighten perm: %v", err)
	}
	fi, err := os.Stat(bdir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("backups dir perm after WriteLocal = (%o, %v), want 0700", fi.Mode().Perm(), err)
	}
	// ListLocal falls back to filename timestamp and modtime when header is unreadable.
	if err := os.WriteFile(filepath.Join(bdir, "custom.udnsbak"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := ListLocal(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("ListLocal fallback = (%d, %v), want 2", len(entries), err)
	}

	// Symlink at target filename is refused by WriteLocal.
	symName := "udns-backup-20261217T040000.000Z-ns1.udnsbak"
	if err := os.Symlink("/etc/hosts", filepath.Join(bdir, symName)); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteLocal(dir, symName, []byte("x")); !errors.Is(err, ErrSymlink) {
		t.Fatalf("WriteLocal symlink target = %v, want ErrSymlink", err)
	}

	// Regular file at <data_dir>/backups is rejected.
	fileDir := t.TempDir()
	if err := os.WriteFile(localBackupsDir(fileDir), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteLocal(fileDir, "a.udnsbak", []byte("x")); err == nil {
		t.Fatal("WriteLocal with file at backups path succeeded")
	}
	if _, err := ListLocal(fileDir); err == nil {
		t.Fatal("ListLocal with file at backups path succeeded")
	}
}

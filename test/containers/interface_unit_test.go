package containers

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestWriteCertificateRestrictiveUmask proves that writeCertificate makes the ephemeral directory
// and PEM files readable by the container user (10001) even when the host runs with umask 077,
// while leaving the permissions of the parent run folder untouched.
func TestWriteCertificateRestrictiveUmask(t *testing.T) {
	oldMask := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(oldMask) })

	shared := filepath.Join(t.TempDir(), "containers", "run-shared")
	makeSharedDir(t, shared)

	dir := filepath.Join(shared, "certificate")
	writeCertificate(t, dir)

	checkPerm := func(path string, want os.FileMode) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %04o, want %04o", filepath.Base(path), got, want)
		}
	}

	checkPerm(shared, 0o700)
	checkPerm(dir, 0o755)
	checkPerm(filepath.Join(dir, "cert.pem"), 0o644)
	checkPerm(filepath.Join(dir, "private.pem"), 0o644)

	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "private.pem"))
	if err != nil {
		t.Fatalf("load generated certificate pair: %v", err)
	}
	if len(pair.Certificate) == 0 {
		t.Fatal("generated certificate pair has no certificate")
	}
}

// TestMakeSharedDirIsolatesRunFolder proves that makeSharedDir creates the per-run folder with
// mode 0700 under both default and restrictive umasks, without altering the permissions of an
// existing parent folder.
func TestMakeSharedDirIsolatesRunFolder(t *testing.T) {
	for _, tc := range []struct {
		name string
		mask int
	}{
		{name: "umask-022", mask: 0o022},
		{name: "umask-077", mask: 0o077},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := filepath.Join(t.TempDir(), "containers")
			if err := os.Mkdir(parent, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(parent, 0o750); err != nil {
				t.Fatal(err)
			}

			oldMask := syscall.Umask(tc.mask)
			t.Cleanup(func() { syscall.Umask(oldMask) })

			shared := filepath.Join(parent, "run-shared")
			makeSharedDir(t, shared)

			parentInfo, err := os.Stat(parent)
			if err != nil {
				t.Fatalf("stat parent: %v", err)
			}
			if got := parentInfo.Mode().Perm(); got != 0o750 {
				t.Errorf("parent mode = %04o, want 0750 (must not change existing folder permissions)", got)
			}

			sharedInfo, err := os.Stat(shared)
			if err != nil {
				t.Fatalf("stat shared: %v", err)
			}
			if got := sharedInfo.Mode().Perm(); got != 0o700 {
				t.Errorf("shared mode = %04o, want 0700", got)
			}
		})
	}
}

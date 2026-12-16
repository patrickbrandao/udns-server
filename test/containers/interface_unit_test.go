package containers

import (
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// The tests in this file change the process-wide umask via syscall.Umask (and some also change
// PATH or the working directory). Because umask is shared by every goroutine in the test binary,
// none of these tests or their subtests may call t.Parallel().

// setTestUmask sets the process umask to mask and restores the previous mask in t.Cleanup.
// Callers must not use t.Parallel().
func setTestUmask(t *testing.T, mask int) {
	t.Helper()
	oldMask := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(oldMask) })
}

func checkPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s mode = %04o, want %04o", filepath.Base(path), got, want)
	}
}

// installDockerStub puts a minimal docker stub ahead of PATH so unit tests can exercise newRun,
// cleanup and buildImage without a Docker daemon (including inside the Linux container of
// `make check`). Callers must not use t.Parallel().
func installDockerStub(t *testing.T, arch string) {
	t.Helper()
	binDir := t.TempDir()
	stub := filepath.Join(binDir, "docker")
	script := fmt.Sprintf(`#!/bin/sh
case "$1" in
info)
	case "$3" in
	"{{.CgroupVersion}}") printf '2\n' ;;
	*) printf '27.0.0\n' ;;
	esac
	exit 0
	;;
compose)
	exit 0
	;;
image)
	if [ "$2" = "inspect" ] && [ "$3" = "--format" ]; then
		printf '%%s\n' %q
		exit 0
	fi
	exit 1
	;;
ps|volume|network)
	exit 0
	;;
*)
	echo "unexpected docker command: $*" >&2
	exit 1
	;;
esac
`, arch)
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stub, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestWriteCertificateRestrictiveUmask proves that writeCertificate makes the ephemeral directory
// and PEM files readable by the container user (10001) even when the host runs with umask 077,
// while leaving the permissions of the parent run folder untouched.
//
// This test mutates the process umask via syscall.Umask and must not call t.Parallel().
func TestWriteCertificateRestrictiveUmask(t *testing.T) {
	setTestUmask(t, 0o077)

	shared := filepath.Join(t.TempDir(), "containers", "run-shared")
	makeSharedDir(t, shared)

	dir := filepath.Join(shared, "certificate")
	writeCertificate(t, dir)

	checkPerm(t, shared, 0o700)
	checkPerm(t, dir, 0o755)
	checkPerm(t, filepath.Join(dir, "cert.pem"), 0o644)
	checkPerm(t, filepath.Join(dir, "private.pem"), 0o644)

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
//
// This test mutates the process umask via syscall.Umask; neither it nor its subtests may call
// t.Parallel().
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

			setTestUmask(t, tc.mask)

			shared := filepath.Join(parent, "run-shared")
			makeSharedDir(t, shared)

			checkPerm(t, parent, 0o750)
			checkPerm(t, shared, 0o700)
		})
	}
}

// TestNewRunIsolatesSharedDir proves that newRun creates its per-run shared folder through
// makeSharedDir (mode 0700 under both umask 022 and umask 077) without altering the permissions
// of an existing parent folder.
//
// This test mutates the process umask via syscall.Umask (as well as PATH and the working
// directory); neither it nor its subtests may call t.Parallel().
func TestNewRunIsolatesSharedDir(t *testing.T) {
	for _, tc := range []struct {
		name string
		mask int
	}{
		{name: "umask-022", mask: 0o022},
		{name: "umask-077", mask: 0o077},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installDockerStub(t, runtime.GOARCH)

			fakeRoot, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fakeRoot, "go.mod"), []byte("module example.com/test\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fakeRoot, ".env"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			workDir := filepath.Join(fakeRoot, "test", "containers")
			if err := os.MkdirAll(workDir, 0o755); err != nil {
				t.Fatal(err)
			}
			parent := filepath.Join(fakeRoot, ".cache", "containers")
			if err := os.MkdirAll(parent, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(parent, 0o750); err != nil {
				t.Fatal(err)
			}

			t.Chdir(workDir)
			setTestUmask(t, tc.mask)

			r := newRun(t)

			if got := filepath.Dir(r.shared); got != parent {
				t.Fatalf("filepath.Dir(r.shared) = %q, want %q", got, parent)
			}
			checkPerm(t, parent, 0o750)
			checkPerm(t, r.shared, 0o700)
		})
	}
}

// TestBuildImageProbeRestrictiveUmask proves that buildImage sets mode 0755 on the compiled probe
// binary even when the host runs with umask 077 (so UID 10001 can execute the bind-mounted /probe
// inside the container), while leaving the per-run shared folder isolated at 0700.
//
// This test mutates the process umask via syscall.Umask (as well as PATH) and must not call
// t.Parallel().
func TestBuildImageProbeRestrictiveUmask(t *testing.T) {
	installDockerStub(t, runtime.GOARCH)

	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(t.TempDir(), "containers", "run-shared")
	makeSharedDir(t, shared)

	setTestUmask(t, 0o077)

	r := &run{
		ctx:     t.Context(),
		root:    root,
		project: "udnschecktest",
		image:   "udns-server-check",
		tag:     "udnschecktest",
		shared:  shared,
	}
	r.buildImage(t)

	if r.arch != runtime.GOARCH {
		t.Errorf("r.arch = %q, want %q", r.arch, runtime.GOARCH)
	}
	wantProbe := filepath.Join(shared, "probe")
	if r.probe != wantProbe {
		t.Errorf("r.probe = %q, want %q", r.probe, wantProbe)
	}
	info, err := os.Stat(r.probe)
	if err != nil {
		t.Fatalf("stat probe: %v", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		t.Errorf("probe is not a non-empty regular file: mode=%v size=%d", info.Mode(), info.Size())
	}
	checkPerm(t, r.probe, 0o755)
	checkPerm(t, shared, 0o700)
}

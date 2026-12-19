package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// newPair makes a certificate that signs itself.
func newPair(t *testing.T, expires time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ns1.example.net", Organization: []string{"Test CA"}},
		NotBefore:    expires.Add(-time.Hour),
		NotAfter:     expires,
		DNSNames:     []string{"ns1.example.net"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cert-test-*")
	if err != nil {
		t.Fatal(err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		t.Fatal(err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		t.Fatal(err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		t.Fatal(err)
	}
}

func TestFile(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if _, err := Load(certFile, keyFile); err == nil || !strings.Contains(err.Error(), "cannot read the certificate") {
		t.Errorf("without files: %v", err)
	}
	first, later := time.Now().Add(time.Hour).UTC().Truncate(time.Second), time.Now().Add(2*time.Hour).UTC().Truncate(time.Second)
	cert1, key1 := newPair(t, first)
	cert2, key2 := newPair(t, later)
	write(t, certFile, cert1)
	if _, err := Load(certFile, keyFile); err == nil || !strings.Contains(err.Error(), "cannot read the key") {
		t.Errorf("without a key: %v", err)
	}
	write(t, keyFile, key1)
	f, err := Load(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	var _ Provider = f

	inUse := func(want time.Time) {
		t.Helper()
		c, err := f.GetCertificate(nil)
		if err != nil || !c.Leaf.NotAfter.Equal(want) || !f.Expires().Equal(want) {
			t.Errorf("the certificate ends at %v, want %v (%v)", f.Expires(), want, err)
		}
	}
	inUse(first)

	st := f.Status()
	if st.Source != SourceFile || !st.NotAfter.Equal(first) || !st.NotBefore.Equal(first.Add(-time.Hour)) {
		t.Errorf("unexpected initial status: %+v", st)
	}
	if !strings.Contains(st.Issuer, "ns1.example.net") || st.RenewalFailing || st.LastError != "" || st.LastAttempt.IsZero() {
		t.Errorf("unexpected initial status metadata: %+v", st)
	}

	if changed, err := f.Check(); changed || err != nil {
		t.Errorf("without a change: %t, %v", changed, err)
	}

	// Fast path when file mtime is older than the 2s granularity window.
	oldTime := time.Now().Add(-10 * time.Second)
	if err := os.Chtimes(certFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keyFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if changed, err := f.Check(); changed || err != nil {
		t.Errorf("syncing cached mtime: %t, %v", changed, err)
	}
	if changed, err := f.Check(); changed || err != nil {
		t.Errorf("fast path mtime check: %t, %v", changed, err)
	}

	// Half of the change is there: the one in use goes on, and the error comes once.
	write(t, certFile, cert2)
	if changed, err := f.Check(); changed || err == nil || strings.Contains(err.Error(), "BEGIN") {
		t.Errorf("the key is of another certificate: %t, %v", changed, err)
	}
	st = f.Status()
	if !st.RenewalFailing || st.LastError == "" || !st.NotAfter.Equal(first) {
		t.Errorf("status after mismatch error: %+v", st)
	}
	if changed, err := f.Check(); changed || err != nil {
		t.Errorf("the same error again: %t, %v", changed, err)
	}
	inUse(first)
	write(t, keyFile, key2)
	if changed, err := f.Check(); !changed || err != nil {
		t.Errorf("changed: %t, %v", changed, err)
	}
	inUse(later)
	st = f.Status()
	if st.RenewalFailing || st.LastError != "" || !st.NotAfter.Equal(later) {
		t.Errorf("status after recovery: %+v", st)
	}

	write(t, certFile, cert1)
	if _, err := f.Check(); err == nil {
		t.Error("an error after a success is not reported")
	}

	other := filepath.Join(dir, "other")
	write(t, other+"c", cert1)
	write(t, other+"k", key1)
	f.SetFiles(other+"c", other+"k")
	if changed, err := f.Reload(); !changed || err != nil {
		t.Errorf("other files: %t, %v", changed, err)
	}
	inUse(first)
	write(t, other+"k", bytes.Repeat([]byte("a"), maxFile+1))
	if _, err := f.Reload(); err == nil || !strings.Contains(err.Error(), "1 MB") {
		t.Errorf("a huge file: %v", err)
	}
	inUse(first)
}

func TestFileWatchAutoReloadAndPreserveOnError(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	first := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	second := time.Now().Add(4 * time.Hour).UTC().Truncate(time.Second)
	cert1, key1 := newPair(t, first)
	cert2, key2 := newPair(t, second)
	write(t, certFile, cert1)
	write(t, keyFile, key1)

	f, err := Load(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1.example.net",
		Level:   ulog.LevelInfo,
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()
	f.SetLogger(logger)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var errSeen atomic.Bool
	reloaded := make(chan struct{}, 4)
	errCh := make(chan error, 4)

	done := make(chan struct{})
	go func() {
		defer close(done)
		f.Watch(ctx, 15*time.Millisecond, func(changed bool, err error) {
			if err != nil {
				errSeen.Store(true)
				select {
				case errCh <- err:
				default:
				}
			}
			if changed {
				select {
				case reloaded <- struct{}{}:
				default:
				}
			}
		})
	}()

	// Corrupt the certificate file: Watch must keep the current certificate and report error.
	write(t, certFile, []byte("not a pem certificate"))
	f.TriggerReload()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected non-nil reload error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reload error event")
	}
	if !f.Expires().Equal(first) {
		t.Fatalf("corrupted file replaced active cert: got %v, want %v", f.Expires(), first)
	}
	if st := f.Status(); !st.RenewalFailing || st.LastError == "" {
		t.Fatalf("expected RenewalFailing=true on corrupted file, got %+v", st)
	}

	// Replace with valid new pair: Watch must automatically reload without restart.
	write(t, certFile, cert2)
	write(t, keyFile, key2)
	select {
	case <-reloaded:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for automatic reload")
	}
	if !f.Expires().Equal(second) {
		t.Fatalf("expected reloaded cert %v, got %v", second, f.Expires())
	}
	if st := f.Status(); st.RenewalFailing || st.LastError != "" || !st.NotAfter.Equal(second) {
		t.Fatalf("expected healthy status after reload, got %+v", st)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Watch did not exit after context cancellation")
	}
}

func TestFileZeroValueDefensive(t *testing.T) {
	var f File
	if _, err := f.GetCertificate(nil); err == nil {
		t.Error("expected error from zero File.GetCertificate")
	}
	if !f.Expires().IsZero() {
		t.Errorf("expected zero Expires, got %v", f.Expires())
	}
	if st := f.Status(); st.Source != SourceFile {
		t.Errorf("expected SourceFile, got %+v", st)
	}
	// TriggerReload on nil channel must be a no-op.
	f.TriggerReload()
}

func TestFileReloadFailureRecoverySameMtimeAndWatch(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	first := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	cert1, key1 := newPair(t, first)
	write(t, certFile, cert1)
	write(t, keyFile, key1)

	oldTime := time.Now().Add(-10 * time.Second).Truncate(time.Second)
	if err := os.Chtimes(certFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keyFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	f, err := Load(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	// Prime fast-path stat cache.
	if changed, err := f.Check(); changed || err != nil {
		t.Fatalf("initial Check: changed=%v err=%v", changed, err)
	}

	// 1. Direct Reload() fails on corrupted file -> RenewalFailing becomes true.
	write(t, certFile, []byte("corrupted pem"))
	if _, err := f.Reload(); err == nil {
		t.Fatal("expected Reload error on corrupted cert")
	}
	if st := f.Status(); !st.RenewalFailing || st.LastError == "" {
		t.Fatalf("expected RenewalFailing=true after failed Reload, got %+v", st)
	}

	// Restore exact original cert with identical mtime and size: Check() must NOT take the fast path
	// and must clear RenewalFailing cleanly.
	write(t, certFile, cert1)
	if err := os.Chtimes(certFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if changed, err := f.Check(); changed || err != nil {
		t.Fatalf("Check after same-mtime restore: changed=%v err=%v", changed, err)
	}
	if st := f.Status(); st.RenewalFailing || st.LastError != "" || !st.NotAfter.Equal(first) {
		t.Fatalf("Check stayed stuck in RenewalFailing after same-mtime restore: %+v", st)
	}

	// 2. Watch() recovery after same-cert restore (with same mtime) must emit log and onEvent(false, nil).
	var logBuf bytes.Buffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1.example.net",
		Level:   ulog.LevelInfo,
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()
	f.SetLogger(logger)

	// Fail via direct Reload() first, then restore original cert with same old mtime
	// before starting Watch() so a periodic tick cannot race between corrupting the file
	// and restoring it.
	write(t, certFile, []byte("corrupted pem 2"))
	if _, err := f.Reload(); err == nil {
		t.Fatal("expected Reload error")
	}
	write(t, certFile, cert1)
	if err := os.Chtimes(certFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type watchEvt struct {
		changed bool
		err     error
	}
	events := make(chan watchEvt, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.Watch(ctx, 15*time.Millisecond, func(changed bool, err error) {
			events <- watchEvt{changed: changed, err: err}
		})
	}()
	f.TriggerReload()

	select {
	case ev := <-events:
		if ev.changed || ev.err != nil {
			t.Fatalf("expected recovery event (changed=false, err=nil), got %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Watch did not fire recovery callback after Reload failure + same-mtime restore")
	}
	if st := f.Status(); st.RenewalFailing || st.LastError != "" {
		t.Fatalf("expected healthy status after Watch recovery, got %+v", st)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Watch did not stop on cancel")
	}
	_ = logger.Shutdown(context.Background())
	if !strings.Contains(logBuf.String(), "certificate file reload recovered") {
		t.Errorf("expected recovery log entry, got:\n%s", logBuf.String())
	}
}

func TestReadFileRegularAndSymlink(t *testing.T) {
	dir := t.TempDir()
	realCert := filepath.Join(dir, "real-cert.pem")
	realKey := filepath.Join(dir, "real-key.pem")
	exp := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	certPEM, keyPEM := newPair(t, exp)
	write(t, realCert, certPEM)
	write(t, realKey, keyPEM)

	// Valid symlinks to regular PEM files must load cleanly (supports atomic cert symlink swaps).
	certLink := filepath.Join(dir, "live-cert.pem")
	keyLink := filepath.Join(dir, "live-key.pem")
	if err := os.Symlink(realCert, certLink); err != nil {
		t.Fatalf("symlink cert: %v", err)
	}
	if err := os.Symlink(realKey, keyLink); err != nil {
		t.Fatalf("symlink key: %v", err)
	}
	f, err := Load(certLink, keyLink)
	if err != nil {
		t.Fatalf("Load via valid symlinks failed: %v", err)
	}
	if !f.Expires().Equal(exp) {
		t.Fatalf("symlink cert Expires = %v, want %v", f.Expires(), exp)
	}

	// Directory is rejected as non-regular.
	subDir := filepath.Join(dir, "certdir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if _, err := Load(subDir, realKey); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("Load directory as cert: err = %v, want 'not a regular file'", err)
	}
	if _, err := Load(realCert, subDir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("Load directory as key: err = %v, want 'not a regular file'", err)
	}

	// FIFO (and symlink to FIFO) is rejected immediately without blocking on open(2).
	fifoPath := filepath.Join(dir, "cert.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	fifoLink := filepath.Join(dir, "fifo-link.pem")
	if err := os.Symlink(fifoPath, fifoLink); err != nil {
		t.Fatalf("symlink fifo: %v", err)
	}
	for _, tc := range []struct {
		name string
		path string
	}{
		{"fifo", fifoPath},
		{"symlink to fifo", fifoLink},
	} {
		done := make(chan error, 1)
		go func(p string) {
			_, loadErr := Load(p, realKey)
			done <- loadErr
		}(tc.path)
		select {
		case loadErr := <-done:
			if loadErr == nil || !strings.Contains(loadErr.Error(), "not a regular file") {
				t.Errorf("Load %s: err = %v, want 'not a regular file'", tc.name, loadErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Load %s blocked instead of rejecting non-regular file", tc.name)
		}
	}

	// Revalidate opened file descriptor: if the path is swapped between Stat and Open
	// (different inode or non-regular target), readFileWithOpen must reject it, while
	// opening the same symlink target succeeds.
	otherCert := filepath.Join(dir, "other-cert.pem")
	write(t, otherCert, certPEM)
	if _, err := readFileWithOpen(realCert, func(string) (*os.File, error) {
		return os.Open(otherCert)
	}); err == nil || !strings.Contains(err.Error(), "file changed while opening") {
		t.Errorf("readFileWithOpen swapped inode: err = %v, want 'file changed while opening'", err)
	}
	if _, err := readFileWithOpen(realCert, func(string) (*os.File, error) {
		return os.Open(subDir)
	}); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("readFileWithOpen swapped to directory: err = %v, want 'not a regular file'", err)
	}
	got, err := readFileWithOpen(certLink, os.Open)
	if err != nil {
		t.Fatalf("readFileWithOpen valid symlink failed: %v", err)
	}
	if !bytes.Equal(got, certPEM) {
		t.Fatalf("readFileWithOpen valid symlink returned %d bytes, want %d", len(got), len(certPEM))
	}
}

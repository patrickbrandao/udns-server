// Package cert manages the server's own HTTPS certificate (specs/003, D-0029).
// It supports loading PEM files with automatic reload on change and issuing or
// renewing certificates via ACME (RFC 8555) using HTTP-01 and TLS-ALPN-01 (RFC 8737).
package cert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// maxFile is the maximum size allowed for a certificate or key file.
const maxFile = 1 << 20

// defaultWatchInterval is the default polling interval for automatic file reload.
const defaultWatchInterval = time.Minute

// Certificate source values reported in Status.Source and TLSInspect.Source.
const (
	SourceFile    = "file"
	SourceACME    = "acme"
	SourceManaged = "managed"
	SourceNone    = "none"
)

// Status describes the observable state of the server's HTTPS certificate
// for metrics, status reporting and structured logs (specs/003, specs/014).
type Status struct {
	NotBefore      time.Time
	NotAfter       time.Time
	Issuer         string
	Source         string
	RenewalFailing bool
	LastError      string
	LastAttempt    time.Time
}

// Provider supplies the server's HTTPS certificate and its observable status.
// Both *File and *ACME implement Provider.
type Provider interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
	Expires() time.Time
	Status() Status
}

// File is a certificate loaded from PEM files with support for manual and periodic
// automatic reload. Its methods may be called concurrently.
type File struct {
	current atomic.Pointer[tls.Certificate]
	status  atomic.Pointer[Status]
	trigger chan struct{}
	nowFn   func() time.Time

	mu            sync.Mutex // held while the files are read or paths/logger change
	cert, key     string
	loadedCert    string
	loadedKey     string
	certMod       time.Time
	certSize      int64
	keyMod        time.Time
	keySize       int64
	digest        [sha256.Size]byte
	lastErrorText string
	logger        *ulog.Logger
}

// Load reads a certificate (with its chain) and its private key from PEM files.
func Load(certFile, keyFile string) (*File, error) {
	f := &File{
		cert:    certFile,
		key:     keyFile,
		trigger: make(chan struct{}, 1),
	}
	if _, err := f.Reload(); err != nil {
		return nil, err
	}
	return f, nil
}

// SetLogger attaches an optional structured logger used by Watch.
func (f *File) SetLogger(l *ulog.Logger) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logger = l
}

// SetFiles sets the paths to read on the next Reload or Check. It does not read them.
func (f *File) SetFiles(certFile, keyFile string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cert, f.key = certFile, keyFile
}

// TriggerReload wakes a running Watch loop so it checks the files immediately.
func (f *File) TriggerReload() {
	if f.trigger == nil {
		return
	}
	select {
	case f.trigger <- struct{}{}:
	default:
	}
}

func (f *File) now() time.Time {
	if f.nowFn != nil {
		return f.nowFn()
	}
	return time.Now()
}

// Reload reads the files and reports whether they hold a different certificate.
// On error, the certificate already in use is preserved.
func (f *File) Reload() (changed bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	changed, err = f.reload()
	if err == nil {
		f.lastErrorText = ""
	} else {
		f.lastErrorText = err.Error()
	}
	return changed, err
}

func (f *File) isFailing() bool {
	st := f.status.Load()
	return st != nil && st.RenewalFailing
}

func (f *File) reload() (changed bool, err error) {
	attempt := f.now().UTC()

	certInfo, certStatErr := os.Stat(f.cert)
	keyInfo, keyStatErr := os.Stat(f.key)

	// Fast path: when paths, mtime and size are unchanged, no prior reload error is
	// pending recovery, and mtimes are past the 1-second filesystem timestamp
	// granularity window, avoid rereading the files.
	if certStatErr == nil && keyStatErr == nil &&
		f.current.Load() != nil && f.lastErrorText == "" && !f.isFailing() &&
		f.cert == f.loadedCert && f.key == f.loadedKey &&
		certInfo.ModTime().Equal(f.certMod) && certInfo.Size() == f.certSize &&
		keyInfo.ModTime().Equal(f.keyMod) && keyInfo.Size() == f.keySize &&
		attempt.Sub(certInfo.ModTime()) > 2*time.Second &&
		attempt.Sub(keyInfo.ModTime()) > 2*time.Second {
		return false, nil
	}

	certPEM, err := readFile(f.cert)
	if err != nil {
		err = fmt.Errorf("cannot read the certificate: %w", err)
		f.recordError(attempt, err)
		return false, err
	}
	keyPEM, err := readFile(f.key)
	if err != nil {
		err = fmt.Errorf("cannot read the key: %w", err)
		f.recordError(attempt, err)
		return false, err
	}
	defer clear(keyPEM)

	digest := sha256.Sum256(bytes.Join([][]byte{certPEM, keyPEM}, []byte{0}))
	if cur := f.current.Load(); cur != nil && digest == f.digest {
		if certStatErr == nil && keyStatErr == nil {
			f.loadedCert, f.loadedKey = f.cert, f.key
			f.certMod, f.certSize = certInfo.ModTime(), certInfo.Size()
			f.keyMod, f.keySize = keyInfo.ModTime(), keyInfo.Size()
		}
		f.recordSuccess(attempt, cur.Leaf)
		return false, nil
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		f.recordError(attempt, err)
		return false, err
	}
	if pair.Leaf == nil {
		leaf, perr := x509.ParseCertificate(pair.Certificate[0])
		if perr != nil {
			f.recordError(attempt, perr)
			return false, perr
		}
		pair.Leaf = leaf
	}

	f.digest = digest
	if certStatErr == nil && keyStatErr == nil {
		f.loadedCert, f.loadedKey = f.cert, f.key
		f.certMod, f.certSize = certInfo.ModTime(), certInfo.Size()
		f.keyMod, f.keySize = keyInfo.ModTime(), keyInfo.Size()
	}
	f.current.Store(&pair)
	f.recordSuccess(attempt, pair.Leaf)
	return true, nil
}

func (f *File) recordSuccess(attempt time.Time, leaf *x509.Certificate) {
	st := Status{
		Source:         SourceFile,
		RenewalFailing: false,
		LastError:      "",
		LastAttempt:    attempt,
	}
	if leaf != nil {
		st.NotBefore = leaf.NotBefore.UTC()
		st.NotAfter = leaf.NotAfter.UTC()
		st.Issuer = leaf.Issuer.String()
	}
	f.status.Store(&st)
}

func (f *File) recordError(attempt time.Time, err error) {
	var st Status
	if prev := f.status.Load(); prev != nil {
		st = *prev
	}
	st.Source = SourceFile
	st.RenewalFailing = true
	st.LastError = err.Error()
	st.LastAttempt = attempt
	f.status.Store(&st)
}

// Check is Reload for periodic callers: a repeating error is returned only once
// until the error message changes or a reload succeeds.
func (f *File) Check() (changed bool, err error) {
	changed, _, err = f.check()
	return changed, err
}

func (f *File) check() (changed, recovered bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	wasFailing := f.isFailing()
	changed, err = f.reload()
	if err == nil {
		f.lastErrorText = ""
		return changed, wasFailing, nil
	}
	if text := err.Error(); text != f.lastErrorText {
		f.lastErrorText = text
		return false, false, err
	}
	return false, false, nil
}

// Watch periodically checks the certificate and key files for changes and reloads
// them automatically without restarting (specs/003). If onEvent is non-nil, it is
// called whenever the certificate changes, a new error occurs, or a reload recovers
// from a previous error. Watch blocks until ctx is canceled.
func (f *File) Watch(ctx context.Context, interval time.Duration, onEvent func(changed bool, err error)) {
	if interval <= 0 {
		interval = defaultWatchInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-f.trigger:
		case <-ticker.C:
		}
		changed, recovered, err := f.check()
		if !changed && !recovered && err == nil {
			continue
		}
		f.mu.Lock()
		logger := f.logger
		f.mu.Unlock()
		if err != nil && logger != nil {
			logger.Error("certificate file reload failed; keeping current certificate",
				ulog.String("error", err.Error()))
		}
		if changed && logger != nil {
			logger.Info("certificate file reloaded", ulog.Time("not_after", f.Expires()))
		} else if recovered && logger != nil {
			logger.Info("certificate file reload recovered", ulog.Time("not_after", f.Expires()))
		}
		if onEvent != nil {
			onEvent(changed, err)
		}
	}
}

func readFile(path string) ([]byte, error) {
	return readFileWithOpen(path, os.Open)
}

func readFileWithOpen(path string, openFn func(string) (*os.File, error)) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	file, err := openFn(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if !os.SameFile(info, after) {
		return nil, errors.New("file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxFile+1))
	if err == nil && len(data) > maxFile {
		err = errors.New("the file has more than 1 MB")
	}
	return data, err
}

// GetCertificate is for tls.Config: each new connection gets the certificate in use.
func (f *File) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := f.current.Load()
	if c == nil {
		return nil, errors.New("cert: no certificate loaded")
	}
	return c, nil
}

// Expires returns the end of the validity of the certificate in use.
func (f *File) Expires() time.Time {
	if c := f.current.Load(); c != nil && c.Leaf != nil {
		return c.Leaf.NotAfter
	}
	return time.Time{}
}

// Status returns the observable state of the file-backed certificate.
func (f *File) Status() Status {
	if st := f.status.Load(); st != nil {
		return *st
	}
	return Status{Source: SourceFile}
}

// ExportPrivateKeyDER serializes the currently loaded private key as unencrypted
// PKCS#8 DER bytes. Callers must zero the returned slice with clear() (D-0064).
func (f *File) ExportPrivateKeyDER() ([]byte, error) {
	c := f.current.Load()
	if c == nil || c.PrivateKey == nil {
		return nil, ErrNoCertificate
	}
	return dnssec.MarshalAnyPrivateKeyPKCS8(c.PrivateKey)
}

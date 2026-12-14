// Package cert keeps the certificate of the server itself, for HTTPS (specs/003). It reads the one of two files, and
// again when they change. The certificate by ACME comes in a later version.
package cert

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// maxFile is the most that a file may have. A chain has some kilobytes.
const maxFile = 1 << 20

// File is a certificate in PEM files. Its methods may be called concurrently.
type File struct {
	current atomic.Pointer[tls.Certificate]

	mu            sync.Mutex // held while the files are read
	cert, key     string
	digest        [sha256.Size]byte
	lastErrorText string
}

// Load reads a certificate, with its chain, and its key.
func Load(certFile, keyFile string) (*File, error) {
	f := &File{cert: certFile, key: keyFile}
	if _, err := f.Reload(); err != nil {
		return nil, err
	}
	return f, nil
}

// SetFiles says where to look from now on. It does not read them.
func (f *File) SetFiles(certFile, keyFile string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cert, f.key = certFile, keyFile
}

// Reload reads the files, and reports whether they have another certificate. After an error, the one that was in use goes
// on.
func (f *File) Reload() (changed bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reload()
}

func (f *File) reload() (changed bool, err error) {
	certPEM, err := readFile(f.cert)
	if err != nil {
		return false, fmt.Errorf("cannot read the certificate: %w", err)
	}
	keyPEM, err := readFile(f.key)
	if err != nil {
		return false, fmt.Errorf("cannot read the key: %w", err)
	}
	digest := sha256.Sum256(bytes.Join([][]byte{certPEM, keyPEM}, []byte{0}))
	if f.current.Load() != nil && digest == f.digest {
		return false, nil
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return false, err
	}
	f.digest = digest
	f.current.Store(&pair)
	return true, nil
}

// Check is Reload for who calls it from time to time: an error that goes on is returned once.
func (f *File) Check() (changed bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	changed, err = f.reload()
	if err == nil {
		f.lastErrorText = ""
		return changed, nil
	}
	if text := err.Error(); text != f.lastErrorText {
		f.lastErrorText = text
		return false, err
	}
	return false, nil
}

func readFile(path string) ([]byte, error) {
	file, err := os.Open(path) //nolint:gosec // G304: the operator chooses the file, in the configuration
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxFile+1))
	if err == nil && len(data) > maxFile {
		err = errors.New("the file has more than 1 MB")
	}
	return data, err
}

// GetCertificate is for tls.Config: each new connection gets the certificate in use.
func (f *File) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return f.current.Load(), nil
}

// Expires returns the end of the validity of the certificate in use.
func (f *File) Expires() time.Time { return f.current.Load().Leaf.NotAfter }

package sync

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

const (
	// authExportLabel binds the group-secret HMAC to a specific TLS 1.3 session (D-0012).
	authExportLabel = "udns-sync-auth-v1"
	// authExportLen is the length in bytes of the exported TLS keying material.
	authExportLen = 32

	roleClient = "client"
	roleServer = "server"
)

var (
	errAuthFailed   = errors.New("group secret authentication failed")
	errNoSecret     = errors.New("group secret is not configured")
	errNotTLS13     = errors.New("TLS 1.3 is required")
	errInvalidAuth  = errors.New("invalid auth message")
	errWrongVersion = errors.New("incompatible protocol version")
)

// secretDigest identifies a secret without exposing its bytes.
type secretDigest [sha256.Size]byte

// secretRing holds the active and optional previous group secrets for lock-free/race-safe rotation.
type secretRing struct {
	mu       sync.RWMutex
	current  []byte
	curHash  secretDigest
	hasCur   bool
	previous []byte
	prevHash secretDigest
	hasPrev  bool
}

func newSecretRing(current, previous []byte) *secretRing {
	r := &secretRing{}
	r.set(current, previous)
	return r
}

func (r *secretRing) set(current, previous []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.current)
	clear(r.previous)
	if len(current) > 0 {
		r.current = bytes.Clone(current)
		r.curHash = sha256.Sum256(r.current)
		r.hasCur = true
	} else {
		r.current = nil
		r.curHash = secretDigest{}
		r.hasCur = false
	}
	if len(previous) > 0 && !bytes.Equal(previous, current) {
		r.previous = bytes.Clone(previous)
		r.prevHash = sha256.Sum256(r.previous)
		r.hasPrev = true
	} else {
		r.previous = nil
		r.prevHash = secretDigest{}
		r.hasPrev = false
	}
}

func (r *secretRing) zero() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.current)
	r.current = nil
	r.curHash = secretDigest{}
	r.hasCur = false
	clear(r.previous)
	r.previous = nil
	r.prevHash = secretDigest{}
	r.hasPrev = false
}

// snapshot returns defensive copies of current and previous secrets and their digests.
func (r *secretRing) snapshot() (cur []byte, curHash secretDigest, prev []byte, prevHash secretDigest) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.hasCur {
		cur = bytes.Clone(r.current)
		curHash = r.curHash
	}
	if r.hasPrev {
		prev = bytes.Clone(r.previous)
		prevHash = r.prevHash
	}
	return cur, curHash, prev, prevHash
}

// acceptsDigest reports whether a previously authenticated connection's secret is still valid.
func (r *secretRing) acceptsDigest(d secretDigest) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.hasCur && hmac.Equal(d[:], r.curHash[:]) {
		return true
	}
	if r.hasPrev && hmac.Equal(d[:], r.prevHash[:]) {
		return true
	}
	return false
}

// buildAuth creates the outgoing auth message for localRole using the exported TLS keying material.
func (r *secretRing) buildAuth(ekm []byte, localRole string) (msgAuth, error) {
	cur, _, prev, _ := r.snapshot()
	defer clear(cur)
	defer clear(prev)
	if len(cur) == 0 {
		return msgAuth{}, errNoSecret
	}
	msg := msgAuth{
		MAC: computeAuthMAC(cur, ekm, localRole),
	}
	if len(prev) > 0 {
		msg.MACPrev = computeAuthMAC(prev, ekm, localRole)
	}
	return msg, nil
}

// verifyAuth checks the peer's auth message in constant time against current and previous secrets.
// It returns the digest of the matched secret so connections authenticated with a retired secret
// can be closed immediately when the previous secret is removed.
func (r *secretRing) verifyAuth(ekm []byte, peerRole string, msg msgAuth) (secretDigest, error) {
	if len(msg.MAC) != sha256.Size {
		return secretDigest{}, errInvalidAuth
	}
	if len(msg.MACPrev) != 0 && len(msg.MACPrev) != sha256.Size {
		return secretDigest{}, errInvalidAuth
	}
	cur, curHash, prev, prevHash := r.snapshot()
	defer clear(cur)
	defer clear(prev)
	if len(cur) == 0 {
		return secretDigest{}, errNoSecret
	}

	expectCur := computeAuthMAC(cur, ekm, peerRole)
	matchedCur := hmac.Equal(msg.MAC, expectCur)
	if len(msg.MACPrev) == sha256.Size {
		if hmac.Equal(msg.MACPrev, expectCur) {
			matchedCur = true
		}
	}

	matchedPrev := false
	if len(prev) > 0 {
		expectPrev := computeAuthMAC(prev, ekm, peerRole)
		if hmac.Equal(msg.MAC, expectPrev) {
			matchedPrev = true
		}
		if len(msg.MACPrev) == sha256.Size && hmac.Equal(msg.MACPrev, expectPrev) {
			matchedPrev = true
		}
	}

	if matchedCur {
		return curHash, nil
	}
	if matchedPrev {
		return prevHash, nil
	}
	return secretDigest{}, errAuthFailed
}

// computeAuthMAC computes HMAC-SHA-256(secret, ekm || 0x00 || role).
func computeAuthMAC(secret, ekm []byte, role string) []byte {
	m := hmac.New(sha256.New, secret)
	_, _ = m.Write(ekm)
	_, _ = m.Write([]byte{0})
	_, _ = m.Write([]byte(role))
	return m.Sum(nil)
}

// exportKeyingMaterial verifies TLS 1.3 and exports session-unique keying material for auth proof.
func exportKeyingMaterial(conn *tls.Conn) ([]byte, error) {
	state := conn.ConnectionState()
	if !state.HandshakeComplete || state.Version != tls.VersionTLS13 {
		return nil, errNotTLS13
	}
	return state.ExportKeyingMaterial(authExportLabel, nil, authExportLen)
}

// generateEphemeralCert creates a self-signed ECDSA P-256 certificate in memory (D-0012).
// Trust is established exclusively through the group secret HMAC, not X.509 validation.
func generateEphemeralCert(now time.Time) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate sync TLS key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate sync TLS serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "udns-sync"},
		NotBefore:    now.Add(-1 * time.Hour),
		NotAfter:     now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create sync TLS certificate: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, nil
}

func serverTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
}

func clientTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // G402: D-0012 trust comes from HMAC over TLS 1.3 ExportKeyingMaterial with group secret
		Certificates:       []tls.Certificate{cert},
	}
}

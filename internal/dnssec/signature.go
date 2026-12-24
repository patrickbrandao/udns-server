package dnssec

import (
	"encoding/binary"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Times of a signature (specs/006).
const (
	// Validity is for how long a signature is good after it is made.
	Validity = 14 * 24 * time.Hour
	// Backdate is how long before that it begins to be good, for who has a clock behind the one of
	// this server.
	Backdate = time.Hour
	// MaxTTL is the largest TTL served and signed in a zone with DNSSEC (4 days; RFC 6781, section 4.4.2; D-0053).
	MaxTTL uint32 = 4 * 24 * 60 * 60
	// PropagationDelay is D_prop, the minimum propagation delay across the P2P group for RFC 6781/7583 windows (specs/006).
	PropagationDelay = 60 * time.Second
)

// Places of the fields in a Signature header (RFC 4034, section 3.1).
const (
	algorithmAt  = 2
	labelsAt     = 3
	ttlAt        = 4
	expirationAt = 8
	inceptionAt  = 12
	tagAt        = 16
	signerAt     = 18 // where the name of the signer goes, which is not stored in Signature
	signatureLen = signerAt + pointLen
)

// Signature is a signature of a set of records by a key of their zone: the data of its RRSIG
// record, without the name of the signer, which is the one of the zone. The backing slice resides
// inside a pointer-free byte block of signatureStore so it incurs no per-signature GC work.
// The zero value is no signature.
type Signature struct {
	data []byte
}

// AppendData appends to dst the data of the RRSIG record. The rest of the record has the name and the
// TTL of the set in the answer (RFC 4034, section 3): the ones of the question, with a wildcard,
// and of a negative answer, with the SOA.
func (s Signature) AppendData(dst []byte, zone dns.Name) []byte {
	if len(s.data) < signerAt {
		return dst
	}
	dst = append(dst, s.data[:signerAt]...)
	dst = zone.Lower().AppendWire(dst)
	return append(dst, s.data[signerAt:]...)
}

// KeyTag returns the tag of the key that made it.
func (s Signature) KeyTag() uint16 {
	if len(s.data) < signerAt {
		return 0
	}
	return binary.BigEndian.Uint16(s.data[tagAt:])
}

// Algorithm returns the DNSSEC algorithm number of the signature.
func (s Signature) Algorithm() uint8 {
	if len(s.data) < signerAt {
		return 0
	}
	return s.data[algorithmAt]
}

// TimeLeft returns for how long the signature will still be good: zero when it no longer is, or is
// not yet, which happens when the clock went back.
//
// The record has the times in 32 bits, which are compared as RFC 1982 says: what matters is the
// distance, of up to 68 years, and not which number is larger. The numbers start again from zero in
// 2106.
func (s Signature) TimeLeft(now time.Time) time.Duration {
	if len(s.data) < signerAt || s.data[algorithmAt] == 0 {
		return 0
	}
	return timeLeft(binary.BigEndian.Uint32(s.data[inceptionAt:]), binary.BigEndian.Uint32(s.data[expirationAt:]), now)
}

func timeLeft(begins, ends uint32, now time.Time) time.Duration {
	at := seconds(now)
	if before(at, begins) || before(ends, at) {
		return 0
	}
	return time.Duration(ends-at) * time.Second
}

// before reports whether the time a is before b, when they are at most 68 years apart.
func before(a, b uint32) bool { return int32(a-b) < 0 } //nolint:gosec // serial number arithmetic: the sign is the answer

// seconds returns the time as a signature has it.
func seconds(t time.Time) uint32 { return uint32(t.Unix() & 0xffffffff) }

// writeSignatureHeader fills the 18-byte RRSIG header (all fields before the signer name).
func writeSignatureHeader(dst []byte, t dns.Type, alg uint8, ttl uint32, labels int, now time.Time, tag uint16) {
	binary.BigEndian.PutUint16(dst[0:2], uint16(t))
	dst[algorithmAt] = alg
	dst[labelsAt] = byte(labels & 0xff)
	binary.BigEndian.PutUint32(dst[ttlAt:], ttl)
	binary.BigEndian.PutUint32(dst[expirationAt:], seconds(now.Add(Validity)))
	binary.BigEndian.PutUint32(dst[inceptionAt:], seconds(now.Add(-Backdate)))
	binary.BigEndian.PutUint16(dst[tagAt:], tag)
}

// signedLabels returns the number of labels that a signature says (RFC 4034, section 3.1.3): without
// the root and, in a wildcard, without the asterisk, which is how who checks it knows that the
// answer comes from one.
func signedLabels(owner dns.Name) int {
	n := owner.NumLabels()
	if owner.IsWildcard() {
		n--
	}
	return n
}

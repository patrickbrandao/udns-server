package validate

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestValidatorAllAlgorithmsAndDS384(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	zone, err := dns.ParseName("example.com")
	if err != nil {
		t.Fatal(err)
	}

	makeDNSKEY := func(alg byte, raw []byte) []byte {
		out := []byte{1, 1, 3, alg}
		return append(out, raw...)
	}
	makeRRSIG := func(alg byte, tag uint16, rdata []byte, sign func([]byte) []byte) []byte {
		head := make([]byte, 18)
		binary.BigEndian.PutUint16(head[0:2], uint16(dns.TypeDNSKEY))
		head[2] = alg
		head[3] = 2
		binary.BigEndian.PutUint32(head[4:8], 3600)
		binary.BigEndian.PutUint32(head[8:12], uint32(now.Add(time.Hour).Unix()&0xffffffff))
		binary.BigEndian.PutUint32(head[12:16], uint32(now.Add(-time.Hour).Unix()&0xffffffff))
		binary.BigEndian.PutUint16(head[16:18], tag)
		wire := append(append([]byte{}, head...), nameOf(zone).wire()...)
		wire = append(wire, nameOf(zone).wire()...)
		wire = binary.BigEndian.AppendUint16(wire, uint16(dns.TypeDNSKEY))
		wire = append(wire, 0, 1)
		wire = binary.BigEndian.AppendUint32(wire, 3600)
		wire = binary.BigEndian.AppendUint16(wire, uint16(len(rdata)&0xffff))
		wire = append(wire, rdata...)
		sig := sign(wire)
		return slices.Concat(head, nameOf(zone).wire(), sig)
	}

	type algCase struct {
		name string
		alg  byte
		key  []byte
		sign func([]byte) []byte
	}
	var cases []algCase

	// RSA 2048 (alg 8 and 10)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	exp := big.NewInt(int64(rsaKey.E)).Bytes()
	rsaRaw := slices.Concat([]byte{byte(len(exp) & 0xff)}, exp, rsaKey.N.Bytes())
	cases = append(cases,
		algCase{"RSASHA256", 8, rsaRaw, func(data []byte) []byte {
			h := sha256.Sum256(data)
			s, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, h[:])
			if err != nil {
				t.Fatal(err)
			}
			return s
		}},
		algCase{"RSASHA512", 10, rsaRaw, func(data []byte) []byte {
			h := sha512.Sum512(data)
			s, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA512, h[:])
			if err != nil {
				t.Fatal(err)
			}
			return s
		}},
	)

	// P-384 (alg 14)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Pt, err := p384Key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, algCase{"ECDSAP384", 14, p384Pt[1:], func(data []byte) []byte {
		h := sha512.Sum384(data)
		r, s, err := ecdsa.Sign(rand.Reader, p384Key, h[:])
		if err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 96)
		r.FillBytes(out[:48])
		s.FillBytes(out[48:])
		return out
	}})

	// Ed25519 (alg 15)
	ed25519Pub, ed25519Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, algCase{"ED25519", 15, ed25519Pub, func(data []byte) []byte {
		return ed25519.Sign(ed25519Priv, data)
	}})

	// Ed448 (alg 16)
	ed448Pub, ed448Priv, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, algCase{"ED448", 16, ed448Pub, func(data []byte) []byte {
		return ed448.Sign(ed448Priv, data, "")
	}})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dnskey := makeDNSKEY(tc.alg, tc.key)
			tag := tagOf(dnskey)
			rrsig := makeRRSIG(tc.alg, tag, dnskey, tc.sign)
			recs := []dns.Record{
				{Name: zone, Type: dns.TypeDNSKEY, Class: dns.ClassIN, TTL: 3600, Data: dnskey},
				{Name: zone, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 3600, Data: rrsig},
			}
			// SHA-384 DS (digest type 4)
			h384 := sha512.Sum384(append(nameOf(zone).wire(), dnskey...))
			ds384 := binary.BigEndian.AppendUint16(nil, tag)
			ds384 = append(ds384, tc.alg, 4)
			ds384 = append(ds384, h384[:]...)
			if _, err := TrustedKeys(zone, [][]byte{ds384}, recs, now); err != nil {
				t.Fatalf("TrustedKeys SHA-384 failed: %v", err)
			}
		})
	}

	// Negative check paths for check() and parseRSAPub().
	v := Validator{Zone: zone, Now: now}
	if v.check(8, []byte{1, 2}, nil, nil) {
		t.Error("short RSA key accepted")
	}
	if v.check(8, []byte{0, 0, 1, 3, 1, 2}, nil, nil) {
		t.Error("non-canonical 3-byte RSA exp accepted")
	}
	if v.check(8, []byte{5, 1, 2, 3, 4, 5, 1}, nil, nil) {
		t.Error("oversized RSA exp accepted")
	}
	if v.check(8, []byte{1, 2, 1, 2, 3, 4}, nil, nil) {
		t.Error("even RSA exp accepted")
	}
	if v.check(8, []byte{1, 3, 1, 2, 3, 4}, nil, nil) {
		t.Error("small RSA modulus accepted")
	}
	if v.check(14, make([]byte, 10), nil, nil) || v.check(14, make([]byte, 96), nil, make([]byte, 96)) {
		t.Error("invalid P-384 accepted")
	}
	if v.check(15, make([]byte, 10), nil, nil) {
		t.Error("invalid Ed25519 accepted")
	}
	if v.check(16, make([]byte, 10), nil, nil) {
		t.Error("invalid Ed448 accepted")
	}
	if v.check(5, make([]byte, 64), nil, make([]byte, 64)) {
		t.Error("obsolete algorithm 5 accepted")
	}
}

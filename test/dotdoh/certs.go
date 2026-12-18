package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	serialV1 = 1001
	serialV2 = 2002
)

// generateCAAndLeaves creates a test root CA plus two server certificates (serials 1001 and 2002)
// signed by that CA so clients validate TLS via ca.pem and live rotation can be verified by serial.
func generateCAAndLeaves(dir string, hosts []string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: test cert directory
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate CA key: %w", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "udns-dotdoh-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("create CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), caPEM, 0o644); err != nil { //nolint:gosec // G306: public test CA
		return err
	}

	for _, pair := range []struct {
		serial   int64
		certFile string
		keyFile  string
	}{
		{serialV1, "cert.pem", "key.pem"},
		{serialV2, "cert-v2.pem", "key-v2.pem"},
	} {
		if err := issueLeaf(dir, pair.certFile, pair.keyFile, pair.serial, hosts, caCert, caKey); err != nil {
			return err
		}
	}
	return nil
}

func issueLeaf(dir, certFile, keyFile string, serial int64, hosts []string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate leaf key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "dot.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("sign leaf cert %d: %w", serial, err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, certFile), certPEM, 0o644); err != nil { //nolint:gosec // G306: test cert
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, keyFile), keyPEM, 0o600); err != nil { //nolint:gosec // G703: explicit test cert directory
		return err
	}
	return nil
}

// Compact MaxMind DB v2 country builder for DoH proxy-forwarded GeoIP view tests (D-0044).
const (
	mmdbSepSize       = 16
	mmdbEmptySentinel = ^uint32(0)
	mmdbDataBit       = uint32(1) << 31
)

var mmdbMarker = []byte{0xAB, 0xCD, 0xEF, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'}

type mmdbNode struct{ left, right uint32 }
type mmdbEntry struct {
	prefix netip.Prefix
	offset uint32
}

func writeCountryMMDB(path, spec string) error {
	var data []byte
	var entries []mmdbEntry
	cache := map[string]uint32{}

	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		cidr, cc, ok := strings.Cut(part, "=")
		if !ok {
			return fmt.Errorf("invalid MMDB entry %q", part)
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			return err
		}
		iso := strings.ToUpper(strings.TrimSpace(cc))
		if len(iso) != 2 {
			return fmt.Errorf("invalid country %q", cc)
		}
		off, exists := cache[iso]
		if !exists {
			raw := encMMDBMap([][2][]byte{
				{encMMDBString("country"), encMMDBMap([][2][]byte{{encMMDBString("iso_code"), encMMDBString(iso)}})},
			})
			off = uint32(len(data)) //nolint:gosec // G115: tiny synthetic test DB
			data = append(data, raw...)
			cache[iso] = off
		}
		entries = append(entries, mmdbEntry{prefix: p.Masked(), offset: off})
	}

	nodes := []mmdbNode{{left: mmdbEmptySentinel, right: mmdbEmptySentinel}}
	insert := func(bits []byte, bitLen int, off uint32) {
		idx := uint32(0)
		for i := range bitLen {
			bit := (bits[i/8] >> uint(7-(i%8))) & 1
			cur := nodes[idx].left
			if bit != 0 {
				cur = nodes[idx].right
			}
			if i == bitLen-1 {
				if bit == 0 {
					nodes[idx].left = mmdbDataBit | off
				} else {
					nodes[idx].right = mmdbDataBit | off
				}
				return
			}
			if cur == mmdbEmptySentinel || (cur&mmdbDataBit) != 0 {
				next := uint32(len(nodes)) //nolint:gosec // G115: tiny synthetic tree
				nodes = append(nodes, mmdbNode{left: cur, right: cur})
				if bit == 0 {
					nodes[idx].left = next
				} else {
					nodes[idx].right = next
				}
				idx = next
			} else {
				idx = cur
			}
		}
	}
	for _, e := range entries {
		addr := e.prefix.Addr()
		if addr.Is4() {
			var buf [16]byte
			a4 := addr.As4()
			copy(buf[12:], a4[:])
			insert(buf[:], 96+e.prefix.Bits(), e.offset)
		} else {
			a6 := addr.As16()
			insert(a6[:], e.prefix.Bits(), e.offset)
		}
	}

	nodeCount := uint32(len(nodes)) //nolint:gosec // G115: tiny synthetic tree
	resolve := func(v uint32) uint32 {
		if v == mmdbEmptySentinel {
			return nodeCount
		}
		if (v & mmdbDataBit) != 0 {
			return nodeCount + mmdbSepSize + (v &^ mmdbDataBit)
		}
		return v
	}
	var out []byte
	for _, n := range nodes {
		l, r := resolve(n.left), resolve(n.right)
		out = append(out, byte((l>>16)&0xFF), byte((l>>8)&0xFF), byte(l&0xFF),
			byte((r>>16)&0xFF), byte((r>>8)&0xFF), byte(r&0xFF))
	}
	out = append(out, make([]byte, mmdbSepSize)...)
	out = append(out, data...)
	out = append(out, mmdbMarker...)
	out = append(out, encMMDBMap([][2][]byte{
		{encMMDBString("binary_format_major_version"), encMMDBUint16(2)},
		{encMMDBString("binary_format_minor_version"), encMMDBUint16(0)},
		{encMMDBString("node_count"), encMMDBUint32(nodeCount)},
		{encMMDBString("record_size"), encMMDBUint16(24)},
		{encMMDBString("ip_version"), encMMDBUint16(6)},
		{encMMDBString("database_type"), encMMDBString("udns-DoH-Country")},
		{encMMDBString("build_epoch"), encMMDBUint64(1700000500)},
	})...)

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: test dir
		return err
	}
	return os.WriteFile(path, out, 0o644) //nolint:gosec // G306: test MMDB
}

func encMMDBHeader(typ byte, size uint32) []byte {
	var out []byte
	var sf byte
	var extra []byte
	if size < 29 {
		sf = byte(size)
	} else {
		sf = 29
		extra = []byte{byte((size - 29) & 0xFF)}
	}
	if typ >= 7 {
		out = append(out, sf, typ-7)
	} else {
		out = append(out, (typ<<5)|sf)
	}
	return append(out, extra...)
}

func encMMDBString(s string) []byte {
	return append(encMMDBHeader(2, uint32(len(s))), s...) //nolint:gosec // G115: short test string
}

func encMMDBUint16(v uint16) []byte {
	switch {
	case v == 0:
		return encMMDBHeader(5, 0)
	case v <= 0xFF:
		return append(encMMDBHeader(5, 1), byte(v))
	default:
		return append(encMMDBHeader(5, 2), byte(v>>8), byte(v&0xFF))
	}
}

func encMMDBUint32(v uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	i := 0
	for i < 4 && buf[i] == 0 {
		i++
	}
	return append(encMMDBHeader(6, uint32(4-i)), buf[i:]...) //nolint:gosec // G115: 0 <= 4-i <= 4
}

func encMMDBUint64(v uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	i := 0
	for i < 8 && buf[i] == 0 {
		i++
	}
	return append(encMMDBHeader(9, uint32(8-i)), buf[i:]...) //nolint:gosec // G115: 0 <= 8-i <= 8
}

func encMMDBMap(pairs [][2][]byte) []byte {
	out := encMMDBHeader(7, uint32(len(pairs))) //nolint:gosec // G115: small map
	for _, p := range pairs {
		out = append(out, p[0]...)
		out = append(out, p[1]...)
	}
	return out
}

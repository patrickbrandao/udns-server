package dns

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

var (
	ErrInvalidPEM      = errors.New("no valid CERTIFICATE PEM block found")
	ErrInvalidTLSAArgs = errors.New("invalid TLSA usage (0..3), selector (0..1) or matching type (0..2)")
)

// TLSAFromPEM generates the canonical TLSA RDATA text ("usage selector matching hex")
// from an X.509 PEM certificate (RFC 6698, D-0057).
func TLSAFromPEM(pemData []byte, usage, selector, matching uint8) (string, error) {
	if usage > 3 || selector > 1 || matching > 2 {
		return "", ErrInvalidTLSAArgs
	}
	var block *pem.Block
	rest := pemData
	for {
		block, rest = pem.Decode(rest)
		if block == nil {
			return "", ErrInvalidPEM
		}
		if block.Type == "CERTIFICATE" {
			break
		}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("invalid X.509 certificate: %w", err)
	}
	var material []byte
	if selector == 0 {
		material = cert.Raw
	} else {
		material = cert.RawSubjectPublicKeyInfo
	}
	var digest []byte
	switch matching {
	case 0:
		digest = material
	case 1:
		sum := sha256.Sum256(material)
		digest = sum[:]
	case 2:
		sum := sha512.Sum512(material)
		digest = sum[:]
	}
	text := fmt.Sprintf("%d %d %d %s", usage, selector, matching, hex.EncodeToString(digest))
	if _, err := ParseData(TypeTLSA, text, Name{}); err != nil {
		return "", err
	}
	return text, nil
}

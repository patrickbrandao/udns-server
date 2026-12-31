package cert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// CSRRequest describes the fields embedded into a PKCS#10 Certificate Signing Request.
type CSRRequest struct {
	Subject        pkix.Name
	DNSNames       []string
	IPAddresses    []net.IP
	EmailAddresses []string
	URIs           []*url.URL
}

// ParsedCSR holds the verified fields extracted from a PKCS#10 CSR (classical or PQC).
type ParsedCSR struct {
	Algorithm       AsymmetricAlgorithm
	Subject         pkix.Name
	DNSNames        []string
	IPAddresses     []net.IP
	EmailAddresses  []string
	URIs            []*url.URL
	SPKIDER         []byte
	PublicKeySHA256 string
}

var (
	oidExtensionRequest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}
	oidSubjectAltName   = asn1.ObjectIdentifier{2, 5, 29, 17}
)

// CreateAsymmetricCSR generates a DER-encoded PKCS#10 CSR for any signing algorithm in the
// classical + PQC suite (RSA, NIST ECDSA, Ed25519, Ed448, ML-DSA-44/65/87, all 12 Pure
// SLH-DSA variants, and all 18 Composite ML-DSA RFC 10073 combinations).
// Non-signing algorithms (ML-KEM, X-Wing, X25519, X448, standalone Brainpool) return ErrCannotSign.
func CreateAsymmetricCSR(key *AsymmetricKey, req CSRRequest) ([]byte, error) {
	if key == nil {
		return nil, ErrInvalidKey
	}
	if !key.info.CanSign {
		return nil, ErrCannotSign
	}

	// Use Go 1.27 crypto/x509.CreateCertificateRequest where natively supported.
	switch key.info.Family {
	case "rsa":
		tmpl := buildX509CSRTemplate(req)
		return x509.CreateCertificateRequest(rand.Reader, tmpl, key.rsaKey)
	case "ecdsa":
		tmpl := buildX509CSRTemplate(req)
		return x509.CreateCertificateRequest(rand.Reader, tmpl, key.ecdsaKey)
	case "eddsa":
		if key.Algorithm == AlgEd25519 {
			tmpl := buildX509CSRTemplate(req)
			return x509.CreateCertificateRequest(rand.Reader, tmpl, key.ed25519Key)
		}
		return buildCustomPKCS10CSR(key, req)
	case "ml-dsa":
		if key.mldsaKey != nil {
			tmpl := buildX509CSRTemplate(req)
			return x509.CreateCertificateRequest(rand.Reader, tmpl, key.mldsaKey)
		}
		// expandedKey-only ML-DSA key: sign via custom PKCS#10 builder using circl.
		return buildCustomPKCS10CSR(key, req)
	case "slh-dsa", "composite-ml-dsa":
		return buildCustomPKCS10CSR(key, req)
	default:
		return nil, ErrCannotSign
	}
}

// CreateAsymmetricCSRPEM generates a PEM-encoded "CERTIFICATE REQUEST" PKCS#10 CSR.
func CreateAsymmetricCSRPEM(key *AsymmetricKey, req CSRRequest) ([]byte, error) {
	der, err := CreateAsymmetricCSR(key, req)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: der,
	}), nil
}

func buildX509CSRTemplate(req CSRRequest) *x509.CertificateRequest {
	return &x509.CertificateRequest{
		Subject:        req.Subject,
		DNSNames:       req.DNSNames,
		IPAddresses:    req.IPAddresses,
		EmailAddresses: req.EmailAddresses,
		URIs:           req.URIs,
	}
}

type pkcs10Attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

type pkcs10CertificationRequestInfo struct {
	Version    int
	Subject    asn1.RawValue
	PublicKey  asn1.RawValue
	Attributes []pkcs10Attribute `asn1:"tag:0"`
}

type pkcs10CertificationRequest struct {
	Raw                asn1.RawContent
	RequestInfo        asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
}

func buildSANExtensionValue(req CSRRequest) ([]byte, error) {
	var rawValues []asn1.RawValue
	for _, email := range req.EmailAddresses {
		rawValues = append(rawValues, asn1.RawValue{
			Tag:   1,
			Class: asn1.ClassContextSpecific,
			Bytes: []byte(email),
		})
	}
	for _, name := range req.DNSNames {
		rawValues = append(rawValues, asn1.RawValue{
			Tag:   2,
			Class: asn1.ClassContextSpecific,
			Bytes: []byte(name),
		})
	}
	for _, uri := range req.URIs {
		if uri == nil {
			continue
		}
		rawValues = append(rawValues, asn1.RawValue{
			Tag:   6,
			Class: asn1.ClassContextSpecific,
			Bytes: []byte(uri.String()),
		})
	}
	for _, ip := range req.IPAddresses {
		ipBytes := ip.To4()
		if ipBytes == nil {
			ipBytes = ip.To16()
		}
		if ipBytes == nil {
			return nil, fmt.Errorf("%w: invalid IP address", ErrInvalidCSR)
		}
		rawValues = append(rawValues, asn1.RawValue{
			Tag:   7,
			Class: asn1.ClassContextSpecific,
			Bytes: ipBytes,
		})
	}
	if len(rawValues) == 0 {
		return nil, nil
	}
	return asn1.Marshal(rawValues)
}

func buildCustomPKCS10CSR(key *AsymmetricKey, req CSRRequest) ([]byte, error) {
	subjDER, err := asn1.Marshal(req.Subject.ToRDNSequence())
	if err != nil {
		return nil, err
	}

	var attrs []pkcs10Attribute
	sanVal, err := buildSANExtensionValue(req)
	if err != nil {
		return nil, err
	}
	if len(sanVal) > 0 {
		extSeqDER, err := asn1.Marshal([]pkix.Extension{{
			Id:    oidSubjectAltName,
			Value: sanVal,
		}})
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, pkcs10Attribute{
			Type:   oidExtensionRequest,
			Values: []asn1.RawValue{{FullBytes: extSeqDER}},
		})
	}

	cri := pkcs10CertificationRequestInfo{
		Version:    0,
		Subject:    asn1.RawValue{FullBytes: subjDER},
		PublicKey:  asn1.RawValue{FullBytes: key.spkiDER},
		Attributes: attrs,
	}
	criDER, err := asn1.Marshal(cri)
	if err != nil {
		return nil, err
	}

	sig, err := key.SignMessage(criDER)
	if err != nil {
		return nil, err
	}

	// RFC 8410 (Ed448), RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA), RFC 10073 (Composite ML-DSA):
	// AlgorithmIdentifier.parameters MUST be absent (never NULL).
	sigAlg := pkix.AlgorithmIdentifier{Algorithm: key.info.OID}
	return asn1.Marshal(struct {
		RequestInfo        asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          asn1.BitString
	}{
		RequestInfo:        asn1.RawValue{FullBytes: criDER},
		SignatureAlgorithm: sigAlg,
		Signature:          asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	})
}

// VerifyAsymmetricCSR parses and cryptographically verifies a DER- or PEM-encoded PKCS#10 CSR
// for any classical or PQC signing algorithm (including ML-DSA, SLH-DSA, Ed448, and all 18
// Composite ML-DSA RFC 10073 combinations).
func VerifyAsymmetricCSR(csrData []byte) (*ParsedCSR, error) {
	der := csrData
	trimmed := bytes.TrimSpace(csrData)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		block, rest := pem.Decode(trimmed)
		if block == nil || len(bytes.TrimSpace(rest)) != 0 || block.Type != "CERTIFICATE REQUEST" {
			return nil, ErrInvalidCSR
		}
		der = block.Bytes
	}
	if len(der) == 0 {
		return nil, ErrInvalidCSR
	}

	// Parse outer CertificationRequest ASN.1 structure first so we can inspect AlgorithmIdentifier.
	var outer pkcs10CertificationRequest
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 {
		return nil, ErrInvalidCSR
	}

	sigOID := outer.SignatureAlgorithm.Algorithm

	// Check PQC / Ed448 / Composite ML-DSA algorithms (all require absent parameters).
	if alg, ok := lookupCustomCSRObjectIdentifier(sigOID); ok {
		return verifyCustomPKCS10CSR(alg, &outer)
	}

	// Otherwise verify via Go 1.27 crypto/x509 (RSA, NIST ECDSA, Ed25519, ML-DSA).
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCSR, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCSR, err)
	}
	alg, err := algorithmFromX509PublicKey(csr.PublicKey)
	if err != nil {
		return nil, err
	}
	return &ParsedCSR{
		Algorithm:       alg,
		Subject:         csr.Subject,
		DNSNames:        csr.DNSNames,
		IPAddresses:     csr.IPAddresses,
		EmailAddresses:  csr.EmailAddresses,
		URIs:            csr.URIs,
		SPKIDER:         bytes.Clone(csr.RawSubjectPublicKeyInfo),
		PublicKeySHA256: PublicKeySHA256(csr.RawSubjectPublicKeyInfo),
	}, nil
}

func lookupCustomCSRObjectIdentifier(oid asn1.ObjectIdentifier) (AsymmetricAlgorithm, bool) {
	if oid.Equal(oidEd448) {
		return AlgEd448, true
	}
	for _, info := range algorithmCatalog {
		if (info.Family == "slh-dsa" || info.Family == "composite-ml-dsa" || info.Family == "ml-dsa") && oid.Equal(info.OID) {
			return info.Algorithm, true
		}
	}
	return "", false
}

func verifyCustomPKCS10CSR(alg AsymmetricAlgorithm, outer *pkcs10CertificationRequest) (*ParsedCSR, error) {
	// Parameters MUST be absent for Ed448, ML-DSA, SLH-DSA and Composite ML-DSA.
	if len(outer.SignatureAlgorithm.Parameters.FullBytes) != 0 {
		return nil, fmt.Errorf("%w: unexpected AlgorithmIdentifier parameters", ErrInvalidCSR)
	}

	var cri pkcs10CertificationRequestInfo
	rest, err := asn1.Unmarshal(outer.RequestInfo.FullBytes, &cri)
	if err != nil || len(rest) != 0 || cri.Version != 0 {
		return nil, ErrInvalidCSR
	}

	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if r, err := asn1.Unmarshal(cri.PublicKey.FullBytes, &spki); err != nil || len(r) != 0 {
		return nil, ErrInvalidCSR
	}
	if !spki.Algorithm.Algorithm.Equal(outer.SignatureAlgorithm.Algorithm) || len(spki.Algorithm.Parameters.FullBytes) != 0 {
		return nil, fmt.Errorf("%w: SPKI algorithm does not match CSR signature algorithm", ErrInvalidCSR)
	}

	if spki.PublicKey.BitLength%8 != 0 || outer.Signature.BitLength%8 != 0 {
		return nil, fmt.Errorf("%w: non-byte-aligned BIT STRING", ErrInvalidCSR)
	}
	pubBytes := spki.PublicKey.RightAlign()
	sigBytes := outer.Signature.RightAlign()
	criDER := outer.RequestInfo.FullBytes
	info := algorithmByName[alg]

	switch info.Family {
	case "ml-dsa":
		params, _, _, err := mldsaParamsByAlg(alg)
		if err != nil {
			return nil, err
		}
		pk, err := mldsa.NewPublicKey(params, pubBytes)
		if err != nil {
			return nil, ErrInvalidCSR
		}
		if err := mldsa.Verify(pk, criDER, sigBytes, nil); err != nil {
			return nil, fmt.Errorf("%w: ML-DSA signature invalid", ErrInvalidCSR)
		}
	case "slh-dsa":
		id := slhdsaIDByAlg[alg]
		pk := slhdsa.PublicKey{ID: id}
		if err := pk.UnmarshalBinary(pubBytes); err != nil {
			return nil, ErrInvalidCSR
		}
		if !slhdsa.Verify(&pk, slhdsa.NewMessage(criDER), sigBytes, nil) {
			return nil, fmt.Errorf("%w: SLH-DSA signature invalid", ErrInvalidCSR)
		}
	case "eddsa":
		if alg != AlgEd448 || len(pubBytes) != ed448.PublicKeySize {
			return nil, ErrInvalidCSR
		}
		if !ed448.Verify(ed448.PublicKey(pubBytes), criDER, sigBytes, "") {
			return nil, fmt.Errorf("%w: Ed448 signature invalid", ErrInvalidCSR)
		}
	case "composite-ml-dsa":
		spec, ok := compositeSpecByAlg(alg)
		if !ok {
			return nil, ErrUnsupportedAlgorithm
		}
		if err := verifyComposite(spec, pubBytes, criDER, sigBytes); err != nil {
			return nil, err
		}
	default:
		return nil, ErrUnsupportedAlgorithm
	}

	var rdnSeq pkix.RDNSequence
	if r, err := asn1.Unmarshal(cri.Subject.FullBytes, &rdnSeq); err != nil || len(r) != 0 {
		return nil, ErrInvalidCSR
	}
	var subj pkix.Name
	subj.FillFromRDNSequence(&rdnSeq)

	parsed := &ParsedCSR{
		Algorithm:       alg,
		Subject:         subj,
		SPKIDER:         bytes.Clone(cri.PublicKey.FullBytes),
		PublicKeySHA256: PublicKeySHA256(cri.PublicKey.FullBytes),
	}

	for _, attr := range cri.Attributes {
		if !attr.Type.Equal(oidExtensionRequest) {
			continue
		}
		for _, val := range attr.Values {
			var exts []pkix.Extension
			if r, err := asn1.Unmarshal(val.FullBytes, &exts); err != nil || len(r) != 0 {
				return nil, ErrInvalidCSR
			}
			for _, ext := range exts {
				if !ext.Id.Equal(oidSubjectAltName) {
					continue
				}
				if err := parseSANExtensionValue(ext.Value, parsed); err != nil {
					return nil, err
				}
			}
		}
	}

	return parsed, nil
}

func parseSANExtensionValue(val []byte, out *ParsedCSR) error {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(val, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence {
		return ErrInvalidCSR
	}
	body := seq.Bytes
	for len(body) > 0 {
		var item asn1.RawValue
		body, err = asn1.Unmarshal(body, &item)
		if err != nil {
			return ErrInvalidCSR
		}
		if item.Class != asn1.ClassContextSpecific {
			continue
		}
		switch item.Tag {
		case 1:
			out.EmailAddresses = append(out.EmailAddresses, string(item.Bytes))
		case 2:
			out.DNSNames = append(out.DNSNames, string(item.Bytes))
		case 6:
			u, err := url.Parse(string(item.Bytes))
			if err != nil {
				return ErrInvalidCSR
			}
			out.URIs = append(out.URIs, u)
		case 7:
			if len(item.Bytes) != net.IPv4len && len(item.Bytes) != net.IPv6len {
				return ErrInvalidCSR
			}
			out.IPAddresses = append(out.IPAddresses, net.IP(bytes.Clone(item.Bytes)))
		}
	}
	return nil
}

func algorithmFromX509PublicKey(pub any) (AsymmetricAlgorithm, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve.Params().BitSize {
		case 224:
			return AlgECDSAP224, nil
		case 256:
			return AlgECDSAP256, nil
		case 384:
			return AlgECDSAP384, nil
		case 521:
			return AlgECDSAP521, nil
		}
	case ed25519.PublicKey:
		return AlgEd25519, nil
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return AlgMLDSA44, nil
		case mldsa.MLDSA65():
			return AlgMLDSA65, nil
		case mldsa.MLDSA87():
			return AlgMLDSA87, nil
		}
	default:
		// Check RSA by bit length via interface / type assertion.
		if rk, ok := pub.(interface{ Size() int }); ok {
			switch rk.Size() * 8 {
			case 2048:
				return AlgRSA2048, nil
			case 3072:
				return AlgRSA3072, nil
			case 4096:
				return AlgRSA4096, nil
			case 8192:
				return AlgRSA8192, nil
			case 16384:
				return AlgRSA16384, nil
			}
		}
	}
	return "", errors.New("cert: unrecognized CSR public key algorithm")
}

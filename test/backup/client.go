package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

const sessionCookieName = "__Host-udns-session"

type dnssecKeyView struct {
	KeyTag int    `json:"key_tag"`
	State  string `json:"state"`
	DNSKEY string `json:"dnskey"`
}

type dsRecord struct {
	KeyTag     int    `json:"key_tag"`
	Algorithm  int    `json:"algorithm"`
	DigestType int    `json:"digest_type"`
	Digest     string `json:"digest"`
	Record     string `json:"record"`
}

type dnssecState struct {
	State  string          `json:"state"`
	Denial string          `json:"denial"`
	Keys   []dnssecKeyView `json:"keys"`
	DS     []dsRecord      `json:"ds"`
}

// computeDSFromKeys derives the RFC 4034 SHA-256 DS records from DNSKEY presentation strings.
func computeDSFromKeys(zone string, keys []dnssecKeyView) ([]dsRecord, error) {
	zname, err := dns.ParseName(zone)
	if err != nil {
		return nil, err
	}
	var out []dsRecord
	for _, k := range keys {
		rdata, err := dns.ParseData(dns.TypeDNSKEY, k.DNSKEY, zname)
		if err != nil {
			return nil, fmt.Errorf("parse DNSKEY for %s: %w", zone, err)
		}
		pub, err := dnssec.ParsePublicKey(rdata)
		if err != nil {
			return nil, fmt.Errorf("parse public key for %s: %w", zone, err)
		}
		dsWire := pub.DS(zname)
		out = append(out, dsRecord{
			KeyTag:     int(pub.Tag()),
			Algorithm:  int(dsWire[2]),
			DigestType: int(dsWire[3]),
			Digest:     strings.ToUpper(hex.EncodeToString(dsWire[4:])),
			Record:     string(dns.AppendData(nil, dns.TypeDS, dsWire)),
		})
	}
	return out, nil
}

type backupState struct {
	OrigServerID string                 `json:"orig_server_id"`
	AdminUser    string                 `json:"admin_user"`
	AdminPass    string                 `json:"admin_pass"`
	AdminToken   string                 `json:"admin_token"`
	EditorUser   string                 `json:"editor_user"`
	EditorPass   string                 `json:"editor_pass"`
	EditorToken  string                 `json:"editor_token"`
	ViewerUser   string                 `json:"viewer_user"`
	ViewerPass   string                 `json:"viewer_pass"`
	ViewerToken  string                 `json:"viewer_token"`
	TSIGKeyName  string                 `json:"tsig_key_name"`
	TSIGSecret   string                 `json:"tsig_secret"`
	Zones        map[string]dnssecState `json:"zones"`
	DNSAnswers   map[string][]string    `json:"dns_answers"`
}

// generateTestPKI writes a test CA plus TLS certificates for udns-server (orig1, new1, new2)
// and Pebble (pebble), plus pebble-config.json with dedicated HTTP-01 (5002) and TLS-ALPN-01 (5001) ports.
func generateTestPKI(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: bind-mounted into test containers
		return err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	caSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "udns-backup-test-ca"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0o644); err != nil { //nolint:gosec // G306: public test CA cert
		return err
	}

	writeLeaf := func(prefix, cn string, dnsNames, ips []string) error {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return err
		}
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-1 * time.Hour),
			NotAfter:              time.Now().Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			DNSNames:              dnsNames,
		}
		for _, s := range ips {
			if ip := net.ParseIP(s); ip != nil {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			return err
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return err
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		if err := os.WriteFile(filepath.Join(dir, prefix+".crt"), certPEM, 0o644); err != nil { //nolint:gosec // G306: test cert
			return err
		}
		return os.WriteFile(filepath.Join(dir, prefix+".key"), keyPEM, 0o644) //nolint:gosec // G306: ephemeral test key read by container user 10001
	}

	if err := writeLeaf("server", "udns-server", []string{"orig1", "new1", "new2", "localhost"}, []string{"127.0.0.1"}); err != nil {
		return err
	}
	if err := writeLeaf("pebble", "pebble", []string{"pebble", "localhost"}, []string{"127.0.0.1"}); err != nil {
		return err
	}

	pebbleCfg := `{
  "pebble": {
    "listenAddress": "0.0.0.0:14000",
    "managementListenAddress": "0.0.0.0:15000",
    "certificate": "/pki/pebble.crt",
    "privateKey": "/pki/pebble.key",
    "httpPort": 5002,
    "tlsPort": 5001,
    "ocspResponderURL": "",
    "externalAccountBindingRequired": false,
    "domainBlocklist": []
  }
}
`
	return os.WriteFile(filepath.Join(dir, "pebble-config.json"), []byte(pebbleCfg), 0o644) //nolint:gosec // G306: test Pebble config
}

func newHTTPClientWithCA(caPath string, timeout time.Duration) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		raw, err := os.ReadFile(caPath) //nolint:gosec // G304: test CA path
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("failed to parse CA certificate %s", caPath)
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}, nil
}

type apiClient struct {
	base string
	http *http.Client
}

func (c *apiClient) doJSON(ctx context.Context, method, pathStr, cookie, token, ifMatch, ifNoneMatch string, body any) (int, []byte, http.Header, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.base, "/")+pathStr, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch {
	case token != "":
		req.Header.Set("Authorization", "Bearer "+token)
	case cookie != "":
		req.Header.Set("Cookie", sessionCookieName+"="+cookie)
		if method != http.MethodGet {
			req.Header.Set("X-UDNS-Request", "web")
		}
	case method != http.MethodGet:
		req.Header.Set("X-UDNS-Request", "web")
	}
	if ifMatch != "" {
		if !strings.HasPrefix(ifMatch, `"`) {
			ifMatch = `"` + ifMatch + `"`
		}
		req.Header.Set("If-Match", ifMatch)
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, resp.Header, err
}

func (c *apiClient) signInAndSetPermanentPassword(ctx context.Context, user, initialPass, permPass string) (string, error) {
	code, raw, hdr, err := c.doJSON(ctx, http.MethodPost, "/api/v1/session", "", "", "", "", map[string]string{
		"username": user,
		"password": initialPass,
	})
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("sign in %s: status=%d err=%w body=%s", user, code, err, raw)
	}
	cookie := extractSessionCookie(hdr)
	if cookie == "" {
		return "", fmt.Errorf("sign in %s: missing session cookie", user)
	}
	var sess struct {
		MustChangePassword bool `json:"must_change_password"`
	}
	if err := json.Unmarshal(raw, &sess); err == nil && sess.MustChangePassword {
		code, raw, _, err = c.doJSON(ctx, http.MethodPut, "/api/v1/me/password", cookie, "", "", "", map[string]string{
			"current_password": initialPass,
			"new_password":     permPass,
		})
		if err != nil || code != http.StatusOK {
			return "", fmt.Errorf("change password for %s: status=%d err=%w body=%s", user, code, err, raw)
		}
	}
	return cookie, nil
}

func extractSessionCookie(h http.Header) string {
	for _, sc := range h.Values("Set-Cookie") {
		if after, ok := strings.CutPrefix(sc, sessionCookieName+"="); ok {
			val, _, _ := strings.Cut(after, ";")
			return val
		}
	}
	return ""
}

func (c *apiClient) createToken(ctx context.Context, cookie, name, role string, zones []string) (string, error) {
	code, raw, _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/tokens", cookie, "", "", "", map[string]any{
		"name":       name,
		"role":       role,
		"zones":      zones,
		"acme_only":  false,
		"acme_name":  nil,
		"expires_at": nil,
	})
	if err != nil || code != http.StatusCreated {
		return "", fmt.Errorf("create token %s: status=%d err=%w body=%s", name, code, err, raw)
	}
	var resp struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Secret == "" {
		return "", fmt.Errorf("create token %s: missing secret in %s", name, raw)
	}
	return resp.Secret, nil
}

func (c *apiClient) getDNSSEC(ctx context.Context, token, zone string) (dnssecState, string, error) {
	code, raw, hdr, err := c.doJSON(ctx, http.MethodGet, "/api/v1/zones/"+zone+"/dnssec", "", token, "", "", nil)
	if err != nil || code != http.StatusOK {
		return dnssecState{}, "", fmt.Errorf("get dnssec %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	var st dnssecState
	if err := json.Unmarshal(raw, &st); err != nil {
		return dnssecState{}, "", err
	}
	etag := strings.Trim(hdr.Get("ETag"), `"`)
	return st, etag, nil
}

// queryDNS sends a UDP DNS query with EDNS0 DO=1 and returns RCode plus formatted answer lines.
func queryDNS(ctx context.Context, addr, fqdn string, qtype dns.Type) (dns.RCode, []string, bool, error) {
	name, err := dns.ParseName(fqdn)
	if err != nil {
		return 0, nil, false, err
	}
	var buf [512]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: 0x4b1d, RecursionDesired: false})
	if err := b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true}); err != nil {
		return 0, nil, false, err
	}
	if err := b.AddQuestion(dns.Question{Name: name, Type: qtype, Class: dns.ClassIN}); err != nil {
		return 0, nil, false, err
	}
	wire, err := b.Finish()
	if err != nil {
		return 0, nil, false, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return 0, nil, false, err
	}
	defer func() { _ = conn.Close() }()
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(3 * time.Second)
	}
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(wire); err != nil {
		return 0, nil, false, err
	}
	respBuf := make([]byte, 4096)
	n, err := conn.Read(respBuf)
	if err != nil {
		return 0, nil, false, err
	}
	var msg dns.Message
	if err := msg.Unpack(respBuf[:n]); err != nil {
		return 0, nil, false, err
	}
	var answers []string
	hasRRSIG := false
	for rr := range msg.Records(dns.SectionAnswer) {
		if rr.Type == dns.TypeRRSIG {
			hasRRSIG = true
			continue
		}
		if rr.Type == qtype {
			answers = append(answers, string(dns.AppendData(nil, rr.Type, rr.Data)))
		}
	}
	slices.Sort(answers)
	return msg.Header.RCode, answers, hasRRSIG, nil
}

// sendSignedUpdate builds an RFC 2136 DNS UPDATE adding an A record for fqdn inside zone,
// signs it with RFC 8945 HMAC-SHA256 TSIG using keyName/secretB64, and asserts NOERROR.
func sendSignedUpdate(ctx context.Context, addr, zone, fqdn, ip, keyName, secretB64 string) error {
	secret, err := base64.StdEncoding.DecodeString(secretB64)
	if err != nil {
		return fmt.Errorf("decode TSIG secret: %w", err)
	}
	zname, err := dns.ParseName(zone)
	if err != nil {
		return err
	}
	rname, err := dns.ParseName(fqdn)
	if err != nil {
		return err
	}
	kname, err := dns.ParseName(keyName)
	if err != nil {
		return err
	}
	rdata, err := dns.ParseData(dns.TypeA, ip, zname)
	if err != nil {
		return err
	}
	const reqID uint16 = 0x6b2c
	var buf [1024]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: reqID, Opcode: dns.OpcodeUpdate})
	if err := b.AddQuestion(dns.Question{Name: zname, Type: dns.TypeSOA, Class: dns.ClassIN}); err != nil {
		return err
	}
	if err := b.AddRecord(dns.SectionAuthority, dns.Record{Name: rname, Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: rdata}); err != nil {
		return err
	}
	unsigned, err := b.Finish()
	if err != nil {
		return err
	}

	algName, err := dns.ParseName("hmac-sha256.")
	if err != nil {
		return err
	}
	tsec := uint64(time.Now().UTC().Unix()) //nolint:gosec // G115: current UTC unix timestamp
	var tbuf [8]byte
	binary.BigEndian.PutUint64(tbuf[:], tsec)

	var macInput bytes.Buffer
	macInput.Write(unsigned)
	macInput.Write(kname.Lower().AppendWire(nil))
	_ = binary.Write(&macInput, binary.BigEndian, uint16(dns.ClassANY))
	_ = binary.Write(&macInput, binary.BigEndian, uint32(0))
	macInput.Write(algName.AppendWire(nil))
	macInput.Write(tbuf[2:])
	_ = binary.Write(&macInput, binary.BigEndian, uint16(300))
	_ = binary.Write(&macInput, binary.BigEndian, uint16(0))
	_ = binary.Write(&macInput, binary.BigEndian, uint16(0))

	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(macInput.Bytes())
	digest := mac.Sum(nil)

	var tsigRData bytes.Buffer
	tsigRData.Write(algName.AppendWire(nil))
	tsigRData.Write(tbuf[2:])
	_ = binary.Write(&tsigRData, binary.BigEndian, uint16(300))
	_ = binary.Write(&tsigRData, binary.BigEndian, uint16(len(digest))) //nolint:gosec // G115: 32 bytes
	tsigRData.Write(digest)
	_ = binary.Write(&tsigRData, binary.BigEndian, reqID)
	_ = binary.Write(&tsigRData, binary.BigEndian, uint16(0))
	_ = binary.Write(&tsigRData, binary.BigEndian, uint16(0))

	signed := make([]byte, 0, len(unsigned)+128)
	signed = append(signed, unsigned...)
	arCount := binary.BigEndian.Uint16(signed[10:12])
	binary.BigEndian.PutUint16(signed[10:12], arCount+1)
	signed = append(signed, kname.AppendWire(nil)...)
	signed = binary.BigEndian.AppendUint16(signed, uint16(dns.TypeTSIG))
	signed = binary.BigEndian.AppendUint16(signed, uint16(dns.ClassANY))
	signed = binary.BigEndian.AppendUint32(signed, 0)
	signed = binary.BigEndian.AppendUint16(signed, uint16(tsigRData.Len())) //nolint:gosec // G115
	signed = append(signed, tsigRData.Bytes()...)

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(3 * time.Second)
	}
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(signed); err != nil {
		return err
	}
	var resp [1500]byte
	n, err := conn.Read(resp[:])
	if err != nil {
		return err
	}
	var msg dns.Message
	if err := msg.Unpack(resp[:n]); err != nil {
		return err
	}
	if msg.Header.RCode != dns.RCodeNoError {
		return fmt.Errorf("TSIG DNS UPDATE %s at %s returned %s, want NOERROR", fqdn, addr, msg.Header.RCode)
	}
	return nil
}

// s3DownloadIndependent downloads key from a path-style S3 endpoint using an independent AWS SigV4 implementation.
func s3DownloadIndependent(ctx context.Context, endpoint, bucket, region, accessKey, secretKey, key string, now func() time.Time) ([]byte, error) {
	if now == nil {
		now = time.Now
	}
	u, err := url.Parse(strings.TrimRight(endpoint, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid S3 endpoint %q", endpoint)
	}
	cleanKey := strings.TrimLeft(key, "/")
	escapedParts := []string{awsEncodeSegment(bucket)}
	for seg := range strings.SplitSeq(cleanKey, "/") {
		escapedParts = append(escapedParts, awsEncodeSegment(seg))
	}
	canonicalURI := path.Join(u.Path, "/")
	if canonicalURI == "/" {
		canonicalURI = "/" + strings.Join(escapedParts, "/")
	} else {
		canonicalURI = strings.TrimRight(canonicalURI, "/") + "/" + strings.Join(escapedParts, "/")
	}

	t := now().UTC()
	amzDate := t.Format("20060102T150405Z")
	dateStamp := t.Format("20060102")
	emptyHash := sha256Hex(nil)

	host := u.Host
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", host, emptyHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{
		http.MethodGet,
		canonicalURI,
		"",
		canonicalHeaders,
		signedHeaders,
		emptyHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, signature)

	fullURL := fmt.Sprintf("%s://%s%s", u.Scheme, host, canonicalURI)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, err
	}
	req.Host = host
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", emptyHash)
	req.Header.Set("Authorization", authHeader)

	hc := &http.Client{Timeout: 30 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("S3 GET %s returned HTTP %d: %s", key, resp.StatusCode, string(data))
	}
	return data, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(msg))
	return mac.Sum(nil)
}

func awsEncodeSegment(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// verifySelfACMEServer fetches Pebble's root CA from /roots/0 and verifies that the target
// udns-server presents a valid HTTPS certificate chain for serverName signed by Pebble, serves
// HTTPS over that verified connection, and reports healthy certificate metrics.
func verifySelfACMEServer(ctx context.Context, label, httpsAddr, serverName, metricsURL, pebbleMgmtURL, caPath string, timeout time.Duration, out io.Writer) error {
	mgmtClient, err := newHTTPClientWithCA(caPath, 15*time.Second)
	if err != nil {
		return fmt.Errorf("%s: build mgmt client: %w", label, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(pebbleMgmtURL, "/")+"/roots/0", nil)
	if err != nil {
		return err
	}
	resp, err := mgmtClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s: fetch Pebble root CA: %w", label, err)
	}
	rootPEM, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: Pebble /roots/0 status=%d err=%w", label, resp.StatusCode, err)
	}
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(rootPEM) {
		return fmt.Errorf("%s: parse Pebble root CA PEM failed", label)
	}

	// Build an HTTPS client that dials httpsAddr directly while validating ServerName against Pebble's root CA.
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	verifiedClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(dctx, network, httpsAddr)
			},
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: serverName,
				RootCAs:    rootPool,
			},
		},
	}

	deadline := time.Now().Add(timeout)
	var lastErr error
	var leaf *x509.Certificate
	for time.Now().Before(deadline) {
		hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+serverName+"/api/v1/openapi.json", nil)
		if err != nil {
			return err
		}
		hresp, err := verifiedClient.Do(hreq)
		if err == nil {
			_, _ = io.Copy(io.Discard, hresp.Body)
			_ = hresp.Body.Close()
			if hresp.StatusCode == http.StatusOK && hresp.TLS != nil && len(hresp.TLS.PeerCertificates) > 0 {
				leaf = hresp.TLS.PeerCertificates[0]
				if err := leaf.VerifyHostname(serverName); err != nil {
					lastErr = fmt.Errorf("VerifyHostname(%s): %w", serverName, err)
				} else {
					lastErr = nil
					break
				}
			} else {
				lastErr = fmt.Errorf("HTTP %d (peer certs=%d)", hresp.StatusCode, len(hresp.TLS.PeerCertificates))
			}
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(400 * time.Millisecond):
		}
	}
	if lastErr != nil || leaf == nil {
		return fmt.Errorf("%s: HTTPS certificate from Pebble did not become valid for %s at %s: %w", label, serverName, httpsAddr, lastErr)
	}

	if metricsURL != "" {
		metrics, err := scrapeMetrics(ctx, metricsURL)
		if err != nil {
			return fmt.Errorf("%s: scrape metrics: %w", label, err)
		}
		notAfter, ok := metrics["udns_tls_cert_not_after_timestamp_seconds"]
		if !ok || notAfter <= float64(time.Now().Unix()) {
			return fmt.Errorf("%s: udns_tls_cert_not_after_timestamp_seconds=%v (present=%t), want future timestamp", label, notAfter, ok)
		}
		failing, ok := metrics["udns_tls_cert_renewal_failing"]
		if !ok || failing != 0 {
			return fmt.Errorf("%s: udns_tls_cert_renewal_failing=%v (present=%t), want 0", label, failing, ok)
		}
	}

	_, _ = fmt.Fprintf(out, "backup: self-ACME %s verified for %s (issuer=%q, expires=%s)\n",
		label, serverName, leaf.Issuer.CommonName, leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func scrapeMetrics(ctx context.Context, metricsURL string) (map[string]float64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(metricsURL, "/")+"/metrics", nil)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: 10 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /metrics returned HTTP %d", resp.StatusCode)
	}
	out := make(map[string]float64)
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseFloat(fields[1], 64)
		if err == nil {
			out[fields[0]] = v
		}
	}
	return out, nil
}

func assertNoPlaintextLeak(data []byte, forbidden []string) error {
	for _, needle := range forbidden {
		if needle != "" && bytes.Contains(data, []byte(needle)) {
			return fmt.Errorf("encrypted backup unexpectedly contains plaintext %q", needle)
		}
	}
	return nil
}

func checkBackupMetrics(ctx context.Context, metricsURL string, out io.Writer) error {
	m, err := scrapeMetrics(ctx, metricsURL)
	if err != nil {
		return err
	}
	for _, k := range []string{
		`udns_backup_last_success_timestamp_seconds{destination="local"}`,
		`udns_backup_last_success_timestamp_seconds{destination="s3"}`,
		`udns_backup_last_size_bytes{destination="local"}`,
		`udns_backup_last_size_bytes{destination="s3"}`,
	} {
		v, ok := m[k]
		if !ok || v <= 0 {
			return fmt.Errorf("metric %s = %v (present=%t), want > 0", k, v, ok)
		}
	}
	for _, k := range []string{
		`udns_backup_failures_total{destination="local"}`,
		`udns_backup_failures_total{destination="s3"}`,
	} {
		if v, ok := m[k]; ok && v != 0 {
			return fmt.Errorf("metric %s = %v, want 0", k, v)
		}
	}
	_, _ = fmt.Fprintf(out, "backup: metrics verified (local+s3 success timestamp & size > 0, failures = 0)\n")
	return nil
}

func equalDS(a, b []dsRecord) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	key := func(d dsRecord) string {
		return fmt.Sprintf("%d:%d:%d:%s", d.KeyTag, d.Algorithm, d.DigestType, strings.ToUpper(d.Digest))
	}
	ka := make([]string, len(a))
	kb := make([]string, len(b))
	for i := range a {
		ka[i] = key(a[i])
		kb[i] = key(b[i])
	}
	slices.Sort(ka)
	slices.Sort(kb)
	return slices.Equal(ka, kb)
}

func waitDNSAnswer(ctx context.Context, addr, fqdn string, qtype dns.Type, wantRCode dns.RCode, wantAnswers []string, wantRRSIG bool, timeout time.Duration) error {
	wantSorted := append([]string(nil), wantAnswers...)
	slices.Sort(wantSorted)
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		rcode, got, hasRRSIG, err := queryDNS(ctx, addr, fqdn, qtype)
		if err == nil && rcode == wantRCode && (!wantRRSIG || hasRRSIG) && (wantAnswers == nil || slices.Equal(got, wantSorted)) {
			return nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("rcode=%s (want %s) rrsig=%t (want %t) answers=%v (want %v)", rcode, wantRCode, hasRRSIG, wantRRSIG, got, wantSorted)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return fmt.Errorf("DNS %s %s at %s: %w", fqdn, qtype, addr, lastErr)
}

func checkEmptyDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(entries) != 0 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		return fmt.Errorf("target directory %s was modified on rejected restore: %v", dir, names)
	}
	return nil
}

// pickSubnetIPs picks two high host IPv4 addresses inside a Docker bridge CIDR subnet
// so DNS A records can be provisioned before starting ACME containers with --ip.
func pickSubnetIPs(cidr string) (string, string, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil || !p.Addr().Is4() {
		return "", "", fmt.Errorf("invalid IPv4 subnet %q", cidr)
	}
	base := p.Masked().Addr().As4()
	hostBits := 32 - p.Bits()
	if hostBits < 4 {
		return "", "", fmt.Errorf("subnet %q too small for test IPs", cidr)
	}
	v := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	offset := uint32(200)
	maxHost := (uint32(1) << hostBits) - 4
	if offset > maxHost {
		offset = maxHost
	}
	toIP := func(n uint32) string {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], n)
		return netip.AddrFrom4(b).String()
	}
	return toIP(v + offset), toIP(v + offset + 1), nil
}

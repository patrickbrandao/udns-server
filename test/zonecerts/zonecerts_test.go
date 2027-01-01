package main

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestCLIUsageCertMemAndSecretScan(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{"cert", "-dir", dir, "-hosts", "localhost,127.0.0.1,acme.zonecerts.test"}, &out); err != nil {
		t.Fatalf("cert: %v", err)
	}
	for _, f := range []string{"ca.crt", "ca.key", "server.crt", "server.key"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Size() == 0 {
			t.Fatalf("missing %s: err=%v", f, err)
		}
	}
	for _, args := range [][]string{nil, {"unknown"}, {"cert"}, {"acme-server"}, {"run-main"}, {"run-rolling-before"}, {"scan-secrets"}} {
		if err := runMain(t.Context(), args, io.Discard); err == nil {
			t.Errorf("expected error for args %v", args)
		}
	}
	if err := runMain(t.Context(), []string{"proc-mem", "-label", "unit", "-max-mib", "1048576"}, &out); err != nil {
		t.Fatalf("proc-mem: %v", err)
	}

	// Secret scanner: clean pass + canary leak detection + PEM marker detection.
	logDir := filepath.Join(t.TempDir(), "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "clean.log"), []byte("normal operational log line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mkPath := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(mkPath, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	stPath := filepath.Join(t.TempDir(), "state.json")
	if err := saveState(stPath, &suiteState{Canaries: map[string]string{"tok": "SUPER-SECRET-TOKEN-999"}}); err != nil {
		t.Fatal(err)
	}
	if err := runMain(t.Context(), []string{"scan-secrets", "-state", stPath, "-dir", logDir, "-master-key", mkPath}, &out); err != nil {
		t.Fatalf("clean scan-secrets failed: %v", err)
	}

	// Inject canary leak -> MUST fail!
	if err := os.WriteFile(filepath.Join(logDir, "leak.log"), []byte("leaked SUPER-SECRET-TOKEN-999 here"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMain(t.Context(), []string{"scan-secrets", "-state", stPath, "-dir", logDir}, io.Discard); err == nil {
		t.Fatal("expected scan-secrets to detect canary leak")
	}
	_ = os.Remove(filepath.Join(logDir, "leak.log"))

	// Inject master.key base64 leak -> MUST fail!
	mkB64 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	if err := os.WriteFile(filepath.Join(logDir, "mkb64.log"), []byte("leaked "+mkB64+" here"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMain(t.Context(), []string{"scan-secrets", "-state", stPath, "-dir", logDir, "-master-key", mkPath}, io.Discard); err == nil {
		t.Fatal("expected scan-secrets to detect master.key base64 leak")
	}
	_ = os.Remove(filepath.Join(logDir, "mkb64.log"))

	// Inject PEM marker -> MUST fail!
	if err := os.WriteFile(filepath.Join(logDir, "pem.log"), []byte("-----BEGIN PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMain(t.Context(), []string{"scan-secrets", "-state", stPath, "-dir", logDir}, io.Discard); err == nil {
		t.Fatal("expected scan-secrets to detect PEM marker")
	}
}

func TestACMEMockServerFullLifecycle(t *testing.T) {
	pkiDir := filepath.Join(t.TempDir(), "pki")
	if err := generateTestPKI(pkiDir, []string{"localhost", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}

	// Start a tiny UDP DNS responder returning dynamic _acme-challenge TXT + fake RRSIG.
	var (
		txtMu     sync.Mutex
		txtValues []string
	)
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			var q dns.Message
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			var rbuf [4096]byte
			var b dns.Builder
			b.Reset(rbuf[:], dns.Header{ID: q.Header.ID, Response: true, Authoritative: true})
			_ = b.AddQuestion(q.Question)
			txtMu.Lock()
			vals := append([]string(nil), txtValues...)
			txtMu.Unlock()
			for _, v := range vals {
				if len(v) > 255 {
					continue
				}
				rd := append([]byte{uint8(len(v))}, []byte(v)...) //nolint:gosec // G115: len(v) <= 255 checked above
				_ = b.AddRecord(dns.SectionAnswer, dns.Record{
					Name: q.Question.Name, Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: rd,
				})
			}
			// Synthetic RRSIG marker record so DO=1 RRSIG detection is covered.
			_ = b.AddRecord(dns.SectionAnswer, dns.Record{
				Name: q.Question.Name, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 60, Data: make([]byte, 20),
			})
			out, _ := b.Finish()
			_, _ = pc.WriteTo(out, addr)
		}
	}()

	acmeAddr := freeTCPAddr(t)
	ctrlAddr := freeTCPAddr(t)
	eabHMAC := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- runMain(ctx, []string{
			"acme-server",
			"-listen", acmeAddr,
			"-control", ctrlAddr,
			"-cert", filepath.Join(pkiDir, "server.crt"),
			"-key", filepath.Join(pkiDir, "server.key"),
			"-ca-cert", filepath.Join(pkiDir, "ca.crt"),
			"-ca-key", filepath.Join(pkiDir, "ca.key"),
			"-dns-targets", pc.LocalAddr().String(),
			"-eab-kid", "kid-unit",
			"-eab-hmac", eabHMAC,
		}, io.Discard)
	}()

	ctrlURL := "http://" + ctrlAddr
	plainHC := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ctrlURL+"/healthz", nil)
		resp, gerr := plainHC.Do(req)
		if gerr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 1. EAB + dns-01 + ARI + KeyChange + Revoke flow.
	ac, err := cert.NewZoneACMEClient(cert.ZoneACMEClientConfig{
		DirectoryURL:         "https://" + acmeAddr + "/eab/directory",
		CABundleFile:         filepath.Join(pkiDir, "ca.crt"),
		AllowPrivateARIHosts: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := ac.FetchDirectory(ctx)
	if err != nil {
		t.Fatalf("FetchDirectory: %v", err)
	}
	accKey, err := cert.GenerateAsymmetricKey(cert.AlgECDSAP384, cert.GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := ac.RegisterAccount(ctx, dir, cert.RegisterAccountRequest{
		AccountKey:           accKey,
		Email:                "ops@zctest",
		TermsOfServiceAgreed: true,
		EABKID:               "kid-unit",
		EABHMACKey:           eabHMAC,
	})
	if err != nil {
		t.Fatalf("RegisterAccount EAB: %v", err)
	}
	thumb, err := cert.JWKThumbprint(accKey)
	if err != nil {
		t.Fatal(err)
	}

	ordURL, ord, _, err := ac.CreateOrder(ctx, dir, accKey, reg.AccountURL, cert.NewOrderRequest{
		Identifiers: []string{"unit.zctest", "*.unit.zctest"},
		Profile:     "classic",
	})
	if err != nil {
		t.Fatalf("CreateOrder: %v", err)
	}
	var chalURLs []string
	var digests []string
	for _, azURL := range ord.Authorizations {
		az, _, aerr := ac.GetAuthorization(ctx, dir, accKey, reg.AccountURL, azURL)
		if aerr != nil {
			t.Fatalf("GetAuthorization: %v", aerr)
		}
		for _, ch := range az.Challenges {
			if ch.Type == "dns-01" {
				_, val := cert.ComputeDNS01Record(az.Identifier.Value, ch.Token, thumb)
				digests = append(digests, val)
				chalURLs = append(chalURLs, ch.URL)
			}
		}
	}
	// Publishing ONLY 1 of the 2 sibling digests MUST be rejected by handleChallenge!
	txtMu.Lock()
	txtValues = digests[:1]
	txtMu.Unlock()
	if _, _, err := ac.RespondChallenge(ctx, dir, accKey, reg.AccountURL, chalURLs[0]); err == nil {
		t.Fatal("expected RespondChallenge to fail when sibling digest is missing from RRset")
	}

	// Publishing BOTH sibling digests simultaneously alongside an external TXT succeeds!
	txtMu.Lock()
	txtValues = append([]string{"external-keep-me"}, digests...)
	txtMu.Unlock()
	for _, cu := range chalURLs {
		if _, _, err := ac.RespondChallenge(ctx, dir, accKey, reg.AccountURL, cu); err != nil {
			t.Fatalf("RespondChallenge: %v", err)
		}
	}

	leafKey, err := cert.GenerateAsymmetricKey(cert.AlgECDSAP256, cert.GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := cert.CreateAsymmetricCSR(leafKey, cert.CSRRequest{
		Subject:  pkix.Name{CommonName: "unit.zctest"},
		DNSNames: []string{"unit.zctest", "*.unit.zctest"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ord, _, err = ac.FinalizeOrder(ctx, dir, accKey, reg.AccountURL, ord.Finalize, csrDER)
	if err != nil {
		t.Fatalf("FinalizeOrder: %v", err)
	}
	if _, _, err := ac.GetOrder(ctx, dir, accKey, reg.AccountURL, ordURL); err != nil {
		t.Fatalf("GetOrder: %v", err)
	}
	chainPEM, err := ac.DownloadCertificate(ctx, dir, accKey, reg.AccountURL, ord.Certificate, "")
	if err != nil {
		t.Fatalf("DownloadCertificate: %v", err)
	}
	blk, _ := pem.Decode(chainPEM)
	ariID, err := cert.ComputeARICertID(blk.Bytes)
	if err != nil || ariID == "" {
		t.Fatalf("ComputeARICertID: id=%q err=%v", ariID, err)
	}

	// Toggle ARI immediate via control API and call FetchRenewalInfo!
	reqImm, _ := http.NewRequestWithContext(ctx, http.MethodPost, ctrlURL+"/control/ari-immediate", strings.NewReader(`{"immediate":true}`))
	respImm, err := plainHC.Do(reqImm)
	if err != nil {
		t.Fatal(err)
	}
	_ = respImm.Body.Close()
	ariInfo, _, err := ac.FetchRenewalInfo(ctx, dir, ariID)
	if err != nil || ariInfo == nil {
		t.Fatalf("FetchRenewalInfo: info=%+v err=%v", ariInfo, err)
	}

	// RevokeCert + KeyChange (wrong oldKey rejected, matching oldKey accepted)!
	if err := ac.RevokeCert(ctx, dir, accKey, reg.AccountURL, blk.Bytes, leafKey, cert.RevocationKeyCompromise); err != nil {
		t.Fatalf("RevokeCert: %v", err)
	}
	newAccKey, err := cert.GenerateAsymmetricKey(cert.AlgECDSAP384, cert.GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wrongOldKey, err := cert.GenerateAsymmetricKey(cert.AlgECDSAP384, cert.GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if wrongOldJWK, jerr := cert.MarshalPublicJWK(wrongOldKey); jerr == nil {
		innerPayload, merr := json.Marshal(struct {
			Account string          `json:"account"`
			OldKey  json.RawMessage `json:"oldKey"`
		}{Account: reg.AccountURL, OldKey: json.RawMessage(wrongOldJWK)})
		if merr != nil {
			t.Fatalf("marshal bad keyChange inner: %v", merr)
		}
		innerJWS, _ := cert.SignJWS(newAccKey, "", "", dir.KeyChange, innerPayload)
		// Fetch fresh nonce and send outer JWS signed by real accKey with mismatched inner.oldKey -> MUST fail 400!
		hcTLS, _ := newHTTPClient(filepath.Join(pkiDir, "ca.crt"), 5*time.Second)
		nReq, _ := http.NewRequestWithContext(ctx, http.MethodHead, dir.NewNonce, nil)
		nResp, nerr := hcTLS.Do(nReq)
		if nerr != nil {
			t.Fatalf("fetch nonce for bad keyChange: %v", nerr)
		}
		nonce := nResp.Header.Get("Replay-Nonce")
		_ = nResp.Body.Close()
		outerJWS, _ := cert.SignJWS(accKey, reg.AccountURL, nonce, dir.KeyChange, innerJWS)
		kcReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, dir.KeyChange, bytes.NewReader(outerJWS))
		kcReq.Header.Set("Content-Type", "application/jose+json")
		kcResp, kcerr := hcTLS.Do(kcReq)
		if kcerr != nil {
			t.Fatalf("bad keyChange POST: %v", kcerr)
		}
		_ = kcResp.Body.Close()
		if kcResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("keyChange with mismatched oldKey returned status=%d, want 400", kcResp.StatusCode)
		}
	}
	if err := ac.KeyChange(ctx, dir, accKey, newAccKey, reg.AccountURL); err != nil {
		t.Fatalf("KeyChange: %v", err)
	}

	// 2. PQC ML-DSA-65 account + leaf certificate flow!
	pqcAC, err := cert.NewZoneACMEClient(cert.ZoneACMEClientConfig{
		DirectoryURL:         "https://" + acmeAddr + "/pqc/directory",
		CABundleFile:         filepath.Join(pkiDir, "ca.crt"),
		AllowPrivateARIHosts: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	pqcDir, err := pqcAC.FetchDirectory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pqcAccKey, err := cert.GenerateAsymmetricKey(cert.AlgMLDSA65, cert.GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pqcReg, err := pqcAC.RegisterAccount(ctx, pqcDir, cert.RegisterAccountRequest{
		AccountKey: pqcAccKey, Email: "pqc@zctest", TermsOfServiceAgreed: true,
	})
	if err != nil {
		t.Fatalf("RegisterAccount ML-DSA-65: %v", err)
	}
	pqcThumb, _ := cert.JWKThumbprint(pqcAccKey)
	_, pqcOrd, _, err := pqcAC.CreateOrder(ctx, pqcDir, pqcAccKey, pqcReg.AccountURL, cert.NewOrderRequest{
		Identifiers: []string{"pqc.zctest"},
	})
	if err != nil {
		t.Fatal(err)
	}
	az, _, err := pqcAC.GetAuthorization(ctx, pqcDir, pqcAccKey, pqcReg.AccountURL, pqcOrd.Authorizations[0])
	if err != nil {
		t.Fatal(err)
	}
	_, pqcVal := cert.ComputeDNS01Record(az.Identifier.Value, az.Challenges[0].Token, pqcThumb)
	txtMu.Lock()
	txtValues = []string{pqcVal}
	txtMu.Unlock()
	if _, _, err := pqcAC.RespondChallenge(ctx, pqcDir, pqcAccKey, pqcReg.AccountURL, az.Challenges[0].URL); err != nil {
		t.Fatal(err)
	}
	pqcLeaf, _ := cert.GenerateAsymmetricKey(cert.AlgMLDSA65, cert.GenerateKeyOptions{})
	pqcCSR, err := cert.CreateAsymmetricCSR(pqcLeaf, cert.CSRRequest{
		Subject: pkix.Name{CommonName: "pqc.zctest"}, DNSNames: []string{"pqc.zctest"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pqcAC.FinalizeOrder(ctx, pqcDir, pqcAccKey, pqcReg.AccountURL, pqcOrd.Finalize, pqcCSR); err != nil {
		t.Fatalf("FinalizeOrder ML-DSA-65: %v", err)
	}

	// Check stats endpoint.
	reqSt, _ := http.NewRequestWithContext(ctx, http.MethodGet, ctrlURL+"/control/stats", nil)
	respSt, err := plainHC.Do(reqSt)
	if err != nil {
		t.Fatal(err)
	}
	var st acmeMockStats
	_ = json.NewDecoder(respSt.Body).Decode(&st)
	_ = respSt.Body.Close()
	if st.EABVerifiedCalls < 1 || st.PQCAccountCalls < 1 || st.PQCLeafCertsIssued < 1 || st.ARICalls < 1 || st.KeyChangeCalls < 1 || st.RevokeCalls < 1 ||
		st.SimultaneousTXTPairs < 2 || st.SimultaneousTXTSetsByFQDN["_acme-challenge.unit.zctest."] != 3 {
		t.Fatalf("unexpected ACME mock stats: %+v", st)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("acme-server exit: %v", err)
	}
}

func TestDNSMockUDPAndTCPDelegation(t *testing.T) {
	dnsAddr := freeTCPAddr(t)
	ctrlAddr := freeTCPAddr(t)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- runMain(ctx, []string{"dns-mock", "-listen", dnsAddr, "-control", ctrlAddr}, io.Discard)
	}()

	ctrlURL := "http://" + ctrlAddr
	hc := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ctrlURL+"/healthz", nil)
		resp, gerr := hc.Do(req)
		if gerr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	sendUDP := func(qname string, rd bool) dns.Message {
		n, _ := dns.ParseName(qname)
		var qbuf [512]byte
		var b dns.Builder
		b.Reset(qbuf[:], dns.Header{ID: 0x1111, RecursionDesired: rd})
		_ = b.SetEDNS(dns.EDNS{UDPSize: 1232})
		_ = b.AddQuestion(dns.Question{Name: n, Type: dns.TypeNS, Class: dns.ClassIN})
		wire, _ := b.Finish()
		var d net.Dialer
		c, derr := d.DialContext(ctx, "udp", dnsAddr)
		if derr != nil {
			t.Fatal(derr)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write(wire)
		rb := make([]byte, 4096)
		rn, rerr := c.Read(rb)
		if rerr != nil {
			t.Fatal(rerr)
		}
		var m dns.Message
		if err := m.Unpack(rb[:rn]); err != nil {
			t.Fatal(err)
		}
		return m
	}

	// Before delegation -> NXDOMAIN.
	if m := sendUDP("iter.zctest.", false); m.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN before delegation, got %s", m.Header.RCode)
	}

	// Publish delegation -> referral NS + glue A over UDP and TCP!
	body := `{"zone":"iter.zctest","ns_names":["ns1.iter.zctest."],"target_ip":"198.51.100.21"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ctrlURL+"/control/delegate", strings.NewReader(body))
	resp, err := hc.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("delegate: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()

	if m := sendUDP("iter.zctest.", false); m.Header.RCode != dns.RCodeNoError {
		t.Fatalf("expected NOERROR referral after delegation, got %s", m.Header.RCode)
	}

	// TCP query check.
	n, _ := dns.ParseName("iter.zctest.")
	var qbuf [512]byte
	var b dns.Builder
	b.Reset(qbuf[:], dns.Header{ID: 0x2222})
	_ = b.AddQuestion(dns.Question{Name: n, Type: dns.TypeNS, Class: dns.ClassIN})
	wire, _ := b.Finish()
	var d net.Dialer
	tc, err := d.DialContext(ctx, "tcp", dnsAddr)
	if err != nil {
		t.Fatal(err)
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(wire))) //nolint:gosec // G115: small test wire query
	_, _ = tc.Write(hdr[:])
	_, _ = tc.Write(wire)
	_, _ = io.ReadFull(tc, hdr[:])
	tb := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	_, _ = io.ReadFull(tc, tb)
	_ = tc.Close()
	var tm dns.Message
	if err := tm.Unpack(tb); err != nil || tm.Header.RCode != dns.RCodeNoError {
		t.Fatalf("TCP referral failed: err=%v rcode=%s", err, tm.Header.RCode)
	}

	// Undelegate + stats.
	reqU, _ := http.NewRequestWithContext(ctx, http.MethodPost, ctrlURL+"/control/undelegate", strings.NewReader(`{"zone":"iter.zctest"}`))
	respU, err := hc.Do(reqU)
	if err != nil {
		t.Fatal(err)
	}
	_ = respU.Body.Close()
	if m := sendUDP("iter.zctest.", true); m.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN after undelegate, got %s", m.Header.RCode)
	}
	reqS, _ := http.NewRequestWithContext(ctx, http.MethodGet, ctrlURL+"/control/stats", nil)
	respS, err := hc.Do(reqS)
	if err != nil {
		t.Fatal(err)
	}
	_ = respS.Body.Close()

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("dns-mock exit: %v", err)
	}
}

func TestRetentionAndRollingMockHelpers(t *testing.T) {
	if err := verifyCertificateRetentionSimulatedClock(t.Context()); err != nil {
		t.Fatalf("verifyCertificateRetentionSimulatedClock: %v", err)
	}

	pkiDir := filepath.Join(t.TempDir(), "pki")
	if err := generateTestPKI(pkiDir, []string{"localhost", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := makeSignedPairWithCA(filepath.Join(pkiDir, "ca.crt"), filepath.Join(pkiDir, "ca.key"), []string{"rollv5.zctest", "*.rollv5.zctest"}, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := assertCertMatchesPrivateKey(certPEM, keyPEM); err != nil {
		t.Fatalf("assertCertMatchesPrivateKey: %v", err)
	}

	// Exercise runRollingBefore and runRollingAfter against lightweight in-process HTTP+DNS mocks.
	var (
		mu      sync.Mutex
		warnOn  = false
		txtSeen = map[string]string{}
	)
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			var q dns.Message
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			var rb [2048]byte
			var b dns.Builder
			b.Reset(rb[:], dns.Header{ID: q.Header.ID, Response: true, Authoritative: true})
			_ = b.AddQuestion(q.Question)
			mu.Lock()
			v := txtSeen[q.Question.Name.Lower().String()]
			mu.Unlock()
			if v != "" && len(v) <= 255 {
				rd := append([]byte{uint8(len(v))}, []byte(v)...) //nolint:gosec // G115: len(v) <= 255 checked above
				_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Question.Name, Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: rd})
			}
			out, _ := b.Finish()
			_, _ = pc.WriteTo(out, addr)
		}
	}()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/session":
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "s1", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			_, _ = io.WriteString(w, `{"must_change_password":false}`)
		case r.URL.Path == "/api/v1/tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"secret":"test-token"}`)
		case r.URL.Path == "/api/v1/status":
			mu.Lock()
			wFlag := warnOn
			mu.Unlock()
			if wFlag {
				_, _ = io.WriteString(w, `{"state":"synchronized","peers_connected":1,"pending_batches":0,"warnings":[{"code":"incompatible_version"}]}`)
			} else {
				_, _ = io.WriteString(w, `{"state":"synchronized","peers_connected":1,"pending_batches":0,"warnings":[]}`)
			}
		case r.URL.Path == "/api/v1/zones":
			w.WriteHeader(http.StatusCreated)
		case strings.Contains(r.URL.Path, "/rrsets/"):
			parts := strings.Split(r.URL.Path, "/")
			recName := parts[len(parts)-2]
			var body struct {
				Records []string `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Records) > 0 {
				mu.Lock()
				txtSeen[recName+"."+rollCertZone+"."] = strings.Trim(body.Records[0], `"`)
				mu.Unlock()
			}
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/keys"):
			mu.Lock()
			warnOn = true
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/keys/roll-pqc"):
			_, _ = io.WriteString(w, `{"key_id":"roll-pqc","algorithm":"ml-dsa-65"}`)
		case strings.HasSuffix(r.URL.Path, "/certificate/upload"):
			_, _ = io.WriteString(w, `{"status":"active","current_version":1}`)
		case strings.HasSuffix(r.URL.Path, "/certificate/bundle"):
			if b, err := json.Marshal(map[string]string{"certificate": certPEM, "private_key": keyPEM}); err == nil {
				_, _ = w.Write(b)
			}
		case r.URL.Path == "/metrics":
			_, _ = io.WriteString(w, "udns_sync_invalid_batches_total 0\n")
		case strings.Contains(r.URL.Path, "/audit") || strings.Contains(r.URL.Path, "/access-log") || strings.Contains(r.URL.Path, "/history"):
			_, _ = io.WriteString(w, `{"items":[]}`)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	caBundle := filepath.Join(t.TempDir(), "ca.crt")
	origCA, err := os.ReadFile(filepath.Join(pkiDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caBundle, append(origCA, srvPEM...), 0o600); err != nil { //nolint:gosec // G703: temp dir path in unit test
		t.Fatal(err)
	}

	cfgPath := filepath.Join(t.TempDir(), "roll.json")
	stPath := filepath.Join(t.TempDir(), "state.json")
	metSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, "udns_sync_invalid_batches_total 0")
	}))
	defer metSrv.Close()
	rollExportDir := filepath.Join(t.TempDir(), "roll-export")
	cfgBytes, err := json.Marshal(rollingConfig{
		NewURL: srv.URL, OldURL: srv.URL, NewDNS: pc.LocalAddr().String(), OldDNS: pc.LocalAddr().String(),
		NewMetrics: metSrv.URL, OldMetrics: metSrv.URL, CAPath: caBundle, CAKeyPath: filepath.Join(pkiDir, "ca.key"),
		BootPass: "RollBoot1234", PermPass: "RollPerm1234", StatePath: stPath, ExportDir: rollExportDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := runMain(t.Context(), []string{"run-rolling-before", "-config", cfgPath}, io.Discard); err != nil {
		t.Fatalf("run-rolling-before: %v", err)
	}
	mu.Lock()
	warnOn = false
	mu.Unlock()
	if err := runMain(t.Context(), []string{"run-rolling-after", "-config", cfgPath}, io.Discard); err != nil {
		t.Fatalf("run-rolling-after: %v", err)
	}
	for _, fn := range []string{
		"audit-rollnew.json", "access-rollnew.json", "history-rollv5.zctest-rollnew.json", "metrics-rollnew.txt",
		"audit-rollold.json", "access-rollold.json", "history-rollv5.zctest-rollold.json", "metrics-rollold.txt",
	} {
		if _, err := os.Stat(filepath.Join(rollExportDir, fn)); err != nil {
			t.Fatalf("missing exported rolling artifact %s: %v", fn, err)
		}
	}
}

func TestRunMainScenariosAgainstMock(t *testing.T) {
	pkiDir := filepath.Join(t.TempDir(), "pki")
	if err := generateTestPKI(pkiDir, []string{"localhost", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	caCertPath := filepath.Join(pkiDir, "ca.crt")
	caKeyPath := filepath.Join(pkiDir, "ca.key")

	// Pre-generate real keys/certs so cryptographic verifications in scenarios 1-6 pass identically!
	pqcKey, err := cert.GenerateAsymmetricKey(cert.AlgMLDSA65, cert.GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pqcKeyPEMSeed, err := cert.MarshalPrivateKeyPEM(pqcKey, cert.ExportKeyOptions{PQCFormat: cert.PQCFormatSeed})
	if err != nil {
		t.Fatal(err)
	}
	pqcKeyPEMExpanded, err := cert.MarshalPrivateKeyPEM(pqcKey, cert.ExportKeyOptions{PQCFormat: cert.PQCFormatExpanded})
	if err != nil {
		t.Fatal(err)
	}
	pqcKeyPEMBoth, err := cert.MarshalPrivateKeyPEM(pqcKey, cert.ExportKeyOptions{PQCFormat: cert.PQCFormatBoth})
	if err != nil {
		t.Fatal(err)
	}
	pqcCSR, err := cert.CreateAsymmetricCSRPEM(pqcKey, cert.CSRRequest{Subject: pkix.Name{CommonName: "manual.zctest"}, DNSNames: []string{"manual.zctest"}})
	if err != nil {
		t.Fatal(err)
	}
	pqcCertChain, err := signCSRWithValidity(caCertPath, caKeyPath, string(pqcCSR), 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ecKey1, err := cert.GenerateAsymmetricKey(cert.AlgECDSAP384, cert.GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ecKey1PEM, err := cert.MarshalPrivateKeyPEM(ecKey1, cert.ExportKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ecCSR1, err := cert.CreateAsymmetricCSRPEM(ecKey1, cert.CSRRequest{Subject: pkix.Name{CommonName: "rot.zctest"}, DNSNames: []string{"rot.zctest", "*.rot.zctest"}})
	if err != nil {
		t.Fatal(err)
	}
	ecCert1Chain, err := signCSRWithValidity(caCertPath, caKeyPath, string(ecCSR1), 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ecKey2, err := cert.GenerateAsymmetricKey(cert.AlgECDSAP384, cert.GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ecKey2PEM, err := cert.MarshalPrivateKeyPEM(ecKey2, cert.ExportKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ecCSR2, err := cert.CreateAsymmetricCSRPEM(ecKey2, cert.CSRRequest{Subject: pkix.Name{CommonName: "rot.zctest"}, DNSNames: []string{"rot.zctest", "*.rot.zctest"}})
	if err != nil {
		t.Fatal(err)
	}
	ecCert2Chain, err := signCSRWithValidity(caCertPath, caKeyPath, string(ecCSR2), 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	encKey2PEM, err := cert.MarshalPrivateKeyPEM(ecKey2, cert.ExportKeyOptions{Encrypted: true, Passphrase: []byte("StrictExportPass-2026!")})
	if err != nil {
		t.Fatal(err)
	}
	ecPub2PEM, err := cert.MarshalPublicKeyPEM(ecKey2)
	if err != nil {
		t.Fatal(err)
	}
	manualCSR, err := cert.CreateAsymmetricCSRPEM(ecKey1, cert.CSRRequest{Subject: pkix.Name{CommonName: "manual.zctest"}, DNSNames: []string{"manual.zctest", "*.manual.zctest"}})
	if err != nil {
		t.Fatal(err)
	}

	// Tiny UDP DNS responder returning external-acme-keep-me + RRSIG.
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			var q dns.Message
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			var rb [4096]byte
			var b dns.Builder
			if q.Question.Name.Lower().String() == "_acme-challenge.pqc.zctest." {
				b.Reset(rb[:], dns.Header{ID: q.Header.ID, Response: true, Authoritative: true, RCode: dns.RCodeNXDomain})
				_ = b.AddQuestion(q.Question)
			} else {
				b.Reset(rb[:], dns.Header{ID: q.Header.ID, Response: true, Authoritative: true})
				_ = b.AddQuestion(q.Question)
				const txtVal = "external-acme-keep-me"
				rd := append([]byte{byte(len(txtVal))}, []byte(txtVal)...)
				_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Question.Name, Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: rd})
				_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Question.Name, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 60, Data: make([]byte, 20)})
			}
			out, _ := b.Finish()
			_, _ = pc.WriteTo(out, addr)
		}
	}()

	var (
		mu          sync.Mutex
		delegated   = map[string]bool{}
		caaFixed    = false
		quorumDown  = false
		rotCertVer  uint64
		rotKeyVer   uint64 = 1
		rotOnRenew  bool
		acmeCertVer uint64
		acmeKeyVer  uint64 = 1
		ariCertVer  uint64 = 1
		electIssued bool
		reauthed    bool
		acmeStats   = acmeMockStats{
			OrdersByDomain:            map[string]int{},
			SimultaneousTXTSetsByFQDN: map[string]int{},
		}
		manualUpVer uint64
		nodeIss     = [3]int{1, 0, 0}
	)

	// Pre-compute elected node index for elect.zctest under mock server IDs 1, 2, 3 so mock metrics match!
	electZName, _ := dns.ParseName("elect.zctest")
	mockElectWinner := cert.ElectZoneCertServer(electZName, "default", store.ServerID(1), []store.ServerID{2, 3})
	mockElectIdx := 0
	switch mockElectWinner {
	case 2:
		mockElectIdx = 1
	case 3:
		mockElectIdx = 2
	}

	acmeCtrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/control/stats":
			mu.Lock()
			st := acmeStats
			mu.Unlock()
			if b, err := json.Marshal(st); err == nil {
				_, _ = w.Write(b)
			}
		case "/control/ari-immediate":
			var req struct {
				Immediate bool `json:"immediate"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			if req.Immediate {
				acmeStats.ARICalls++
				acmeStats.ReplacesSeen = append(acmeStats.ReplacesSeen, "ari-1")
				ariCertVer = 2
			}
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer acmeCtrl.Close()

	dnsCtrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/control/delegate" {
			var d zoneDelegation
			_ = json.NewDecoder(r.Body).Decode(&d)
			mu.Lock()
			delegated[strings.TrimSuffix(strings.ToLower(d.Zone), ".")] = true
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer dnsCtrl.Close()

	metSrvs := make([]*httptest.Server, 3)
	for idx := range 3 {
		nodeIdx := idx
		metSrvs[idx] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			iss := nodeIss[nodeIdx]
			mu.Unlock()
			_, _ = fmt.Fprintf(w, "udns_zone_certificates_total{status=\"active\"} 1\nudns_zone_certificate_expiry_seconds 7776000\nudns_zone_certificate_issuance_total{profile=\"acme-eab\",result=\"success\"} %d\nudns_zone_certificate_delegation_checks_total{mode=\"iterative\",result=\"ok\"} 1\nudns_zone_certificate_downloads_total{artifact=\"bundle\",status=\"200\"} 1\n", iss)
		}))
		defer metSrvs[idx].Close()
	}
	metSrv := metSrvs[0]

	// Build deterministic SHA256SUMS for acme.zctest files.
	fileData := map[string][]byte{
		"privkey.pem":   ecKey2PEM,
		"pubkey.pem":    ecPub2PEM,
		"cert.pem":      []byte(ecCert2Chain),
		"chain.pem":     []byte(ecCert2Chain),
		"fullchain.pem": []byte(ecCert2Chain),
	}
	var sumsBuf strings.Builder
	for _, fn := range []string{"privkey.pem", "pubkey.pem", "cert.pem", "chain.pem", "fullchain.pem"} {
		_, _ = fmt.Fprintf(&sumsBuf, "%s  %s\n", sha256Hex(fileData[fn]), fn)
	}
	sumsBytes := []byte(sumsBuf.String())

	newNodeSrv := func(strict bool) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHdr := r.Header.Get("Authorization")
			tok, _ := strings.CutPrefix(authHdr, "Bearer ")
			cookie := ""
			if ck, err := r.Cookie(sessionCookieName); err == nil {
				cookie = ck.Value
			}
			switch {
			case r.URL.Path == "/api/v1/session":
				var body struct {
					Username string `json:"username"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "ck-" + body.Username, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				_, _ = io.WriteString(w, `{"must_change_password":false}`)
			case r.URL.Path == "/api/v1/session/reauthenticate":
				mu.Lock()
				reauthed = true
				mu.Unlock()
				_, _ = io.WriteString(w, `{"ok":true}`)
			case r.URL.Path == "/api/v1/tokens":
				var body struct {
					Name string `json:"name"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprintf(w, `{"secret":"tok-%s-123456"}`, body.Name)
			case r.URL.Path == "/api/v1/status":
				mu.Lock()
				qd := quorumDown
				mu.Unlock()
				if qd {
					_, _ = io.WriteString(w, `{"state":"degraded","peers_connected":0,"pending_batches":0}`)
				} else {
					_, _ = io.WriteString(w, `{"state":"synchronized","peers_connected":2,"pending_batches":0}`)
				}
			case r.URL.Path == "/api/v1/servers":
				_, _ = io.WriteString(w, `{"items":[{"id":"0000000000000001","name":"ns1.zonecerts.test"},{"id":"0000000000000002","name":"ns2.zonecerts.test"},{"id":"0000000000000003","name":"ns3.zonecerts.test"}]}`)
			case r.URL.Path == "/api/v1/zones" && r.Method == http.MethodPost:
				var body struct {
					Names           []string `json:"names"`
					AutoCertificate bool     `json:"auto_certificate"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				if body.AutoCertificate && len(body.Names) > 0 && body.Names[0] == "elect.zctest" {
					mu.Lock()
					if !electIssued {
						electIssued = true
						acmeStats.OrdersByDomain["elect.zctest"] = 1
						acmeStats.OrdersByDomain["*.elect.zctest"] = 1
						nodeIss[mockElectIdx]++
					}
					mu.Unlock()
				}
				w.WriteHeader(http.StatusCreated)
			case r.URL.Path == "/api/v1/users" && r.Method == http.MethodPost:
				w.WriteHeader(http.StatusCreated)
			case strings.Contains(r.URL.Path, "/permissions/") || strings.HasSuffix(r.URL.Path, "/views"):
				w.WriteHeader(http.StatusCreated)
			case strings.HasSuffix(r.URL.Path, "/dnssec"):
				w.Header().Set("ETag", `"d1"`)
				_, _ = io.WriteString(w, `{"state":"off"}`)
			case strings.HasSuffix(r.URL.Path, "/dnssec/enable"):
				_, _ = io.WriteString(w, `{"state":"active"}`)
			case strings.Contains(r.URL.Path, "/rrsets/"):
				if tok == "tok-zc-viewer-dl-123456" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if r.Method == http.MethodGet {
					w.Header().Set("ETag", `"caa1"`)
					_, _ = io.WriteString(w, `{"records":[]}`)
					return
				}
				if strings.HasSuffix(r.URL.Path, "/CAA") && r.Header.Get("If-Match") != "" {
					mu.Lock()
					caaFixed = true
					mu.Unlock()
					w.WriteHeader(http.StatusOK)
					return
				}
				w.WriteHeader(http.StatusCreated)
			case strings.HasSuffix(r.URL.Path, "/certificate/config"):
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if strings.Contains(r.URL.Path, "/rot.zctest/") {
					mu.Lock()
					rotOnRenew, _ = body["rotate_on_renew"].(bool)
					mu.Unlock()
				}
				_, _ = io.WriteString(w, `{"status":"disabled"}`)
			case strings.HasSuffix(r.URL.Path, "/certificate/renew"):
				mu.Lock()
				defer mu.Unlock()
				switch {
				case strings.Contains(r.URL.Path, "/acme.zctest/"):
					if quorumDown {
						w.WriteHeader(http.StatusConflict)
						_, _ = io.WriteString(w, `{"code":"cluster_quorum_not_met"}`)
						return
					}
					acmeCertVer++
					acmeStats.EABVerifiedCalls++
					acmeStats.DNSSECVerified += 2
					acmeStats.SimultaneousTXTPairs += 2
					acmeStats.SimultaneousTXTSetsByFQDN["_acme-challenge.acme.zctest."] = 3
					acmeStats.ProfilesSeen = []string{"classic"}
					_, _ = fmt.Fprintf(w, `{"status":"active","current_version":%d,"key_version":%d,"sans":["acme.zctest","*.acme.zctest"]}`, acmeCertVer, acmeKeyVer)
				case strings.Contains(r.URL.Path, "/pqc.zctest/"):
					acmeStats.PQCAccountCalls++
					acmeStats.PQCLeafCertsIssued++
					acmeStats.SimultaneousTXTPairs += 2
					acmeStats.SimultaneousTXTSetsByFQDN["_acme-challenge.pqc.zctest."] = 2
					_, _ = io.WriteString(w, `{"status":"active","current_version":1,"key_version":1,"sans":["pqc.zctest","*.pqc.zctest"]}`)
				case strings.Contains(r.URL.Path, "/iter.zctest/"):
					if !delegated["iter.zctest"] {
						w.WriteHeader(http.StatusPreconditionFailed)
						return
					}
					acmeStats.OrdersByDomain["iter.zctest"]++
					_, _ = io.WriteString(w, `{"status":"active","current_version":1}`)
				case strings.Contains(r.URL.Path, "/res.zctest/"):
					if !delegated["res.zctest"] || !caaFixed {
						w.WriteHeader(http.StatusPreconditionFailed)
						return
					}
					acmeStats.OrdersByDomain["res.zctest"]++
					_, _ = io.WriteString(w, `{"status":"active","current_version":1}`)
				case strings.Contains(r.URL.Path, "/ari.zctest/"):
					_, _ = io.WriteString(w, `{"status":"active","current_version":1,"key_version":1}`)
				case strings.Contains(r.URL.Path, "/rot.zctest/"):
					rotCertVer++
					if rotOnRenew {
						rotKeyVer++
					}
					_, _ = fmt.Fprintf(w, `{"status":"active","current_version":%d,"key_version":%d}`, rotCertVer, rotKeyVer)
				}
			case strings.Contains(r.URL.Path, "/certificates/mail.acme.zctest/renew"):
				_, _ = io.WriteString(w, `{"status":"active","sans":["mail.acme.zctest"]}`)
			case strings.Contains(r.URL.Path, "/certificates/smtp.acme.zctest/renew"):
				_, _ = io.WriteString(w, `{"status":"active","sans":["smtp.acme.zctest"]}`)
			case strings.HasSuffix(r.URL.Path, "/roll-key"):
				mu.Lock()
				acmeStats.KeyChangeCalls++
				mu.Unlock()
				_, _ = io.WriteString(w, `{"profile":"acme-eab","thumbprint":"new-thumb"}`)
			case strings.HasSuffix(r.URL.Path, "/certificate/revoke"):
				mu.Lock()
				acmeStats.RevokeCalls++
				acmeStats.RevocationReasons = append(acmeStats.RevocationReasons, "1")
				acmeCertVer++
				acmeKeyVer++
				cv, kv := acmeCertVer, acmeKeyVer
				mu.Unlock()
				_, _ = fmt.Fprintf(w, `{"status":"active","current_version":%d,"key_version":%d}`, cv, kv)
			case strings.HasSuffix(r.URL.Path, "/certificate") && r.Method == http.MethodGet:
				if cookie == "ck-zc-viewonly" {
					w.WriteHeader(http.StatusForbidden)
					_, _ = io.WriteString(w, `{"code":"view_access_denied"}`)
					return
				}
				mu.Lock()
				delIter := delegated["iter.zctest"]
				delRes := delegated["res.zctest"]
				cf := caaFixed
				cv, kv := acmeCertVer, acmeKeyVer
				av := ariCertVer
				ei := electIssued
				mu.Unlock()
				switch {
				case strings.Contains(r.URL.Path, "/iter.zctest/") && !delIter:
					_, _ = io.WriteString(w, `{"status":"waiting_delegation"}`)
				case strings.Contains(r.URL.Path, "/res.zctest/") && !delRes:
					_, _ = io.WriteString(w, `{"status":"waiting_delegation"}`)
				case strings.Contains(r.URL.Path, "/res.zctest/") && !cf:
					_, _ = io.WriteString(w, `{"status":"caa_blocked","last_error":"CAA blocks sectigo.com"}`)
				case strings.Contains(r.URL.Path, "/ari.zctest/"):
					_, _ = fmt.Fprintf(w, `{"status":"active","current_version":%d,"key_version":1}`, av)
				case strings.Contains(r.URL.Path, "/elect.zctest/"):
					if ei {
						_, _ = io.WriteString(w, `{"status":"active","current_version":1,"key_version":1}`)
					} else {
						_, _ = io.WriteString(w, `{"status":"pending","current_version":0,"key_version":0}`)
					}
				default:
					_, _ = fmt.Fprintf(w, `{"status":"active","current_version":%d,"key_version":%d}`, cv, kv)
				}
			case strings.Contains(r.URL.Path, "/certificate/files/"):
				if strict {
					mu.Lock()
					ra := reauthed
					mu.Unlock()
					if cookie != "" && !ra {
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"code":"reauth_required"}`)
						return
					}
					if tok == "tok-strict-admin-nocap-123456" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					if r.Header.Get("X-UDNS-Export-Passphrase") == "" {
						w.WriteHeader(http.StatusUnprocessableEntity)
						return
					}
					w.Header().Set("Cache-Control", "no-store")
					_, _ = w.Write(encKey2PEM)
					return
				}
				fn := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
				w.Header().Set("ETag", `"etag-v1"`)
				w.Header().Set("Cache-Control", "no-store")
				if strings.Contains(r.URL.Path, "/pqc.zctest/") && fn == "privkey.pem" {
					_, _ = w.Write(pqcKeyPEMSeed)
					return
				}
				if strings.Contains(r.URL.Path, "/pqc.zctest/") && fn == "cert.pem" {
					_, _ = io.WriteString(w, pqcCertChain)
					return
				}
				if fn == "SHA256SUMS" {
					_, _ = w.Write(sumsBytes)
					return
				}
				_, _ = w.Write(fileData[fn])
			case strings.HasSuffix(r.URL.Path, "/bundle"):
				if tok == "tok-zc-acme-only-123456" || (tok == "tok-rr-mail-tok-123456" && !strings.Contains(r.URL.Path, "mail.acme.zctest")) ||
					(tok == "tok-zc-viewer-dl-123456" && strings.Contains(r.URL.Path, "mail.acme.zctest")) {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if r.Header.Get("If-None-Match") == `"etag-v1"` {
					w.WriteHeader(http.StatusNotModified)
					return
				}
				if b, err := json.Marshal(struct {
					PrivateKey  string `json:"private_key"`
					Certificate string `json:"certificate"`
					KeyVersion  int    `json:"key_version"`
					CertVersion int    `json:"cert_version"`
				}{
					PrivateKey: string(ecKey2PEM), Certificate: ecCert2Chain,
					KeyVersion: 2, CertVersion: 3,
				}); err == nil {
					_, _ = w.Write(b)
				}
			case strings.HasSuffix(r.URL.Path, "/certificates") && r.Method == http.MethodPost:
				var body struct {
					RecordName string `json:"record_name"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				if tok == "tok-rr-mail-tok-123456" && body.RecordName != "smtp.acme.zctest" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusCreated)
			case strings.HasSuffix(r.URL.Path, "/tsig-keys") && r.Method == http.MethodPost:
				if strict {
					if tok != "tok-strict-admin-mkeys-123456" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, `{"secret":"test-tsig-strict"}`)
					return
				}
				if tok == "tok-zc-viewer-dl-123456" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"secret":"test-tsig-main"}`)
			case strings.HasSuffix(r.URL.Path, "/tsig-keys") || strings.Contains(r.URL.Path, "/dnssec/keys/"):
				w.WriteHeader(http.StatusForbidden)
			case strings.HasSuffix(r.URL.Path, "/certificate/upload"):
				mu.Lock()
				manualUpVer++
				v := manualUpVer
				mu.Unlock()
				_, _ = fmt.Fprintf(w, `{"key_id":"vault-ec","current_version":%d,"mode":"manual"}`, v)
			case strings.HasSuffix(r.URL.Path, "/certificate/history"):
				_, _ = io.WriteString(w, `{"total_count":3,"items":[]}`)
			case strings.HasSuffix(r.URL.Path, "/certificate/history/1"):
				if b, err := json.Marshal(struct {
					PrivateKey  string `json:"private_key"`
					Certificate string `json:"certificate"`
					KeyVersion  int    `json:"key_version"`
				}{PrivateKey: string(ecKey1PEM), Certificate: ecCert1Chain, KeyVersion: 1}); err == nil {
					_, _ = w.Write(b)
				}
			case strings.HasSuffix(r.URL.Path, "/keys") && r.Method == http.MethodPost:
				w.WriteHeader(http.StatusCreated)
			case strings.HasSuffix(r.URL.Path, "/csr") && r.Method == http.MethodPost:
				if strings.Contains(r.URL.Path, "/k-mlkem768/") {
					w.WriteHeader(http.StatusUnprocessableEntity)
					return
				}
				csrOut := string(pqcCSR)
				if strings.Contains(r.URL.Path, "/vault-ec/") {
					csrOut = string(manualCSR)
				}
				if b, err := json.Marshal(struct {
					CSRPEM string `json:"csr_pem"`
				}{CSRPEM: csrOut}); err == nil {
					_, _ = w.Write(b)
				}
			case strings.HasSuffix(r.URL.Path, "/private"):
				pemOut := pqcKeyPEMSeed
				switch r.URL.Query().Get("pqc_format") {
				case "expanded":
					pemOut = pqcKeyPEMExpanded
				case "both":
					pemOut = pqcKeyPEMBoth
				}
				if b, err := json.Marshal(struct {
					PrivateKeyPEM string `json:"private_key_pem"`
				}{PrivateKeyPEM: string(pemOut)}); err == nil {
					_, _ = w.Write(b)
				}
			case r.URL.Path == "/mcp":
				var req struct {
					Method string `json:"method"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				if strict {
					if req.Method == "tools/list" {
						_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
					} else {
						_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"{\"code\":\"forbidden\"}"}]}}`)
					}
					return
				}
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"isError":false,"content":[{"type":"text","text":"-----BEGIN PRIVATE KEY-----"}]}}`)
			case strings.Contains(r.URL.Path, "/audit") || strings.Contains(r.URL.Path, "/access-log") || strings.Contains(r.URL.Path, "/history"):
				_, _ = io.WriteString(w, `{"items":[]}`)
			default:
				w.WriteHeader(http.StatusOK)
			}
		}))
	}

	mainSrv := newNodeSrv(false)
	defer mainSrv.Close()
	strictSrv := newNodeSrv(true)
	defer strictSrv.Close()

	caBundle := filepath.Join(t.TempDir(), "ca.crt")
	origCA, err := os.ReadFile(caCertPath)
	if err != nil {
		t.Fatal(err)
	}
	b1 := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mainSrv.Certificate().Raw})
	b2 := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: strictSrv.Certificate().Raw})
	if err := os.WriteFile(caBundle, append(append(origCA, b1...), b2...), 0o600); err != nil { //nolint:gosec // G703: temp dir path in unit test
		t.Fatal(err)
	}

	// Fake `udns-server` helper script for Scenario 6 CLI test (copies exact fixture files with 0600/0644, runs reload-cmd on change/watch).
	fixtureDir := filepath.Join(t.TempDir(), "fixtures")
	if err := os.MkdirAll(fixtureDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for fn, data := range fileData {
		if err := os.WriteFile(filepath.Join(fixtureDir, fn), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(fixtureDir, "SHA256SUMS"), sumsBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(t.TempDir(), "fake-udns-server")
	fakeScript := fmt.Sprintf(`#!/bin/sh
set -eu
mode=once
out=""
rcmd=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--watch) mode=watch; shift ;;
	--out) out="$2"; shift 2 ;;
	--reload-cmd) rcmd="$2"; shift 2 ;;
	*) shift ;;
	esac
done
if [ "$mode" = "once" ]; then
	if [ -f "$out/.udns-etag" ]; then
		echo '{"status":"not_modified"}'
		exit 0
	fi
	mkdir -p "$out"
	cp %q/* "$out/"
	chmod 0600 "$out/privkey.pem"
	chmod 0644 "$out/pubkey.pem" "$out/cert.pem" "$out/chain.pem" "$out/fullchain.pem" "$out/SHA256SUMS"
	echo '"etag-v1"' >"$out/.udns-etag"
	[ -n "$rcmd" ] && sh -c "$rcmd"
	echo '{"status":"updated"}'
	exit 0
fi
sleep 0.5
[ -n "$rcmd" ] && sh -c "$rcmd"
sleep 5
`, fixtureDir)
	if err := os.WriteFile(fakeBin, []byte(fakeScript), 0o700); err != nil {
		t.Fatal(err)
	}

	mainHostPort := strings.TrimPrefix(mainSrv.URL, "https://")
	strictHostPort := strings.TrimPrefix(strictSrv.URL, "https://")
	metHostPort := strings.TrimPrefix(metSrv.URL, "http://")
	cfg := suiteConfig{
		Nodes: []nodeEndpoint{
			{Name: "ns1", Container: "c-ns1", HTTPSURL: mainSrv.URL, DNSAddr: pc.LocalAddr().String(), MetricsURL: metSrvs[0].URL, IP: "198.51.100.21"},
			{Name: "ns2", Container: "c-ns2", HTTPSURL: mainSrv.URL, DNSAddr: pc.LocalAddr().String(), MetricsURL: metSrvs[1].URL, IP: "198.51.100.22"},
			{Name: "ns3", Container: "c-ns3", HTTPSURL: mainSrv.URL, DNSAddr: pc.LocalAddr().String(), MetricsURL: metSrvs[2].URL, IP: "198.51.100.23"},
		},
		StrictNode:     nodeEndpoint{Name: "strict", Container: "c-strict", HTTPSURL: strictSrv.URL, MetricsURL: metSrv.URL, IP: "198.51.100.24"},
		ACMEControlURL: acmeCtrl.URL,
		DNSControlURL:  dnsCtrl.URL,
		CAPath:         caBundle,
		CAKeyPath:      caKeyPath,
		UDNSBin:        fakeBin,
		BootPass:       "BootPass1234",
		PermPass:       "PermPass1234",
		StrictBootPass: "StrictBoot1234",
		StrictPermPass: "StrictPerm1234",
		EABHMAC:        "dGVzdC1lYWItaG1hYy1rZXk",
		StateOut:       filepath.Join(t.TempDir(), "state.json"),
		ExportDir:      filepath.Join(t.TempDir(), "export"),
	}

	hc, err := newHTTPClient(caBundle, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sc := &scenarioCtx{
		cfg:               cfg,
		hc:                hc,
		plainHC:           &http.Client{Timeout: 5 * time.Second},
		nodes:             []*restClient{{base: mainSrv.URL, http: hc}, {base: mainSrv.URL, http: hc}, {base: mainSrv.URL, http: hc}},
		strict:            &restClient{base: strictSrv.URL, http: hc},
		canaries:          make(map[string]string),
		postElectionGrace: 5 * time.Millisecond,
		out:               io.Discard,
		dockerFn: func(_ context.Context, args ...string) (string, error) {
			switch args[0] {
			case "stop":
				mu.Lock()
				quorumDown = true
				mu.Unlock()
			case "start":
				mu.Lock()
				quorumDown = false
				mu.Unlock()
			case "port":
				switch args[2] {
				case "2443/tcp":
					if args[1] == "c-strict" {
						return strictHostPort, nil
					}
					return mainHostPort, nil
				case "53/udp":
					return pc.LocalAddr().String(), nil
				case "2055/tcp":
					switch args[1] {
					case "c-ns2":
						return strings.TrimPrefix(metSrvs[1].URL, "http://"), nil
					case "c-ns3":
						return strings.TrimPrefix(metSrvs[2].URL, "http://"), nil
					default:
						return metHostPort, nil
					}
				}
			}
			return "ok", nil
		},
	}
	cookie, err := sc.nodes[0].signInPermanent(t.Context(), "admin", cfg.BootPass, cfg.PermPass)
	if err != nil {
		t.Fatal(err)
	}
	sc.cookie = cookie
	sc.adminTok = "tok-zc-admin-123456"
	if err := sc.runScenario1ACMEFull(t.Context()); err != nil {
		t.Fatalf("scenario 1: %v", err)
	}
	if err := sc.runScenario2DelegationAndCAA(t.Context()); err != nil {
		t.Fatalf("scenario 2: %v", err)
	}
	if err := sc.runScenario3ClusterAndQuorum(t.Context()); err != nil {
		t.Fatalf("scenario 3: %v", err)
	}
	if err := sc.runScenario4ManualRotateVaultAndRetention(t.Context()); err != nil {
		t.Fatalf("scenario 4: %v", err)
	}
	if err := sc.runScenario5MultiTenantAndPolicies(t.Context()); err != nil {
		t.Fatalf("scenario 5: %v", err)
	}
	if err := sc.runScenario6CertPullCLI(t.Context()); err != nil {
		t.Fatalf("scenario 6: %v", err)
	}
	if err := sc.exportArtifactsForLeakScan(t.Context()); err != nil {
		t.Fatalf("exportArtifactsForLeakScan: %v", err)
	}
	if err := sc.waitNodesSynced(t.Context(), []int{0, 1, 2}, 2, 3*time.Second); err != nil {
		t.Fatalf("waitNodesSynced: %v", err)
	}
	if err := sc.refreshNodePorts(t.Context(), 0); err != nil {
		t.Fatalf("refreshNodePorts: %v", err)
	}
	// Cover RS256, EdDSA, ML-DSA-44, and ML-DSA-87 JWK verification branches in verifyJWKSignature.
	for _, alg := range []cert.AsymmetricAlgorithm{cert.AlgRSA2048, cert.AlgEd25519, cert.AlgMLDSA44, cert.AlgMLDSA87} {
		k, kerr := cert.GenerateAsymmetricKey(alg, cert.GenerateKeyOptions{})
		if kerr != nil {
			t.Fatal(kerr)
		}
		jwsBytes, serr := cert.SignJWS(k, "", "n", "https://example.test", []byte(`{"ok":true}`))
		if serr != nil {
			t.Fatal(serr)
		}
		var env struct {
			Protected string `json:"protected"`
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		}
		_ = json.Unmarshal(jwsBytes, &env)
		hdrBytes, _ := base64.RawURLEncoding.DecodeString(env.Protected)
		var hdr cert.JWSHeader
		_ = json.Unmarshal(hdrBytes, &hdr)
		sig, _ := base64.RawURLEncoding.DecodeString(env.Signature)
		if verr := verifyJWKSignature(hdr.Alg, hdr.JWK, []byte(env.Protected+"."+env.Payload), sig); verr != nil {
			t.Fatalf("verifyJWKSignature(%s): %v", alg, verr)
		}
		if _, terr := jwkThumbprintFromBytes(hdr.JWK); terr != nil {
			t.Fatalf("jwkThumbprintFromBytes(%s): %v", alg, terr)
		}
	}
}

func TestDNSMockForwardServFailAndHelpers(t *testing.T) {
	srv := newMockDNSServer()
	qn, err := dns.ParseName("a.fwd.zctest.")
	if err != nil {
		t.Fatal(err)
	}
	var qbuf [512]byte
	var qb dns.Builder
	qb.Reset(qbuf[:], dns.Header{ID: 77, RecursionDesired: true})
	_ = qb.AddQuestion(dns.Question{Name: qn, Type: dns.TypeA, Class: dns.ClassIN})
	qwire, _ := qb.Finish()

	// RD=1 without delegation -> NXDOMAIN.
	resp := srv.handleWireQuery(t.Context(), qwire)
	var m dns.Message
	if err := m.Unpack(resp); err != nil || m.Header.RCode != dns.RCodeNXDomain {
		t.Fatalf("want NXDOMAIN for undelegated RD=1, got rcode=%v err=%v", m.Header.RCode, err)
	}

	// buildServFail direct check.
	sf := srv.buildServFail(dns.Message{Header: dns.Header{ID: 77, RecursionDesired: true}, Question: dns.Question{Name: qn, Type: dns.TypeA, Class: dns.ClassIN}}, true)
	if err := m.Unpack(sf); err != nil || m.Header.RCode != dns.RCodeServFail || !m.Header.RecursionAvailable {
		t.Fatalf("want SERVFAIL with RA=true, got rcode=%v ra=%t err=%v", m.Header.RCode, m.Header.RecursionAvailable, err)
	}

	// forwardDNSQuery + handleWireQuery RD=1 RA=1 wire bit verification against a local UDP responder.
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			var q dns.Message
			if q.Unpack(buf[:n]) == nil {
				var rb [512]byte
				var b dns.Builder
				// Respond with RA=false so handleWireQuery MUST set the wire RA=1 bit!
				b.Reset(rb[:], dns.Header{ID: q.Header.ID, Response: true, Authoritative: true, RecursionDesired: q.Header.RecursionDesired, RecursionAvailable: false})
				_ = b.AddQuestion(q.Question)
				out, _ := b.Finish()
				_, _ = pc.WriteTo(out, addr)
			}
		}
	}()
	got, err := forwardDNSQuery(t.Context(), pc.LocalAddr().String(), qwire)
	if err != nil || len(got) < 12 {
		t.Fatalf("forwardDNSQuery failed: err=%v len=%d", err, len(got))
	}
	srv.mu.Lock()
	srv.delegations["fwd.zctest."] = zoneDelegation{
		Zone: "fwd.zctest.", NSNames: []string{"ns1.fwd.zctest."}, TargetIP: pc.LocalAddr().String(),
	}
	srv.mu.Unlock()
	fwdWire := srv.handleWireQuery(t.Context(), qwire)
	var fm dns.Message
	if err := fm.Unpack(fwdWire); err != nil || !fm.Header.RecursionAvailable || fm.Header.RCode != dns.RCodeNoError {
		t.Fatalf("RD=1 forwarded wire response missing RA=1: err=%v ra=%t rcode=%s", err, fm.Header.RecursionAvailable, fm.Header.RCode)
	}

	// Verify bad-config error handling in cmdRunMain & cmdRunRolling.
	badCfg := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badCfg, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMain(t.Context(), []string{"run-main", "-config", badCfg}, io.Discard); err == nil {
		t.Fatal("expected run-main to fail on malformed JSON")
	}
	if err := runMain(t.Context(), []string{"run-rolling-after", "-config", badCfg}, io.Discard); err == nil {
		t.Fatal("expected run-rolling-after to fail on malformed JSON")
	}
}

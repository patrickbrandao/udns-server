package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
	usync "github.com/patrickbrandao/udns-server/internal/sync"
)

type stubQuorumProvider struct {
	mu          sync.Mutex
	quorum      usync.QuorumStatus
	syncedPeers []store.ServerID
	waitDelay   time.Duration
	waitCalls   atomic.Int32
	lastWaitSeq uint64
}

func (q *stubQuorumProvider) QuorumInfo() usync.QuorumStatus {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.quorum
}

func (q *stubQuorumProvider) SyncedPeerIDs() []store.ServerID {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.syncedPeers)
}

func (q *stubQuorumProvider) WaitPeerReplication(ctx context.Context, origin store.ServerID, seq uint64) error {
	q.waitCalls.Add(1)
	q.mu.Lock()
	q.lastWaitSeq = seq
	delay := q.waitDelay
	q.mu.Unlock()
	if delay > 0 {
		return sleepContext(ctx, delay)
	}
	return nil
}

// coordTestACME is a full DNS-01/dns-account-01/dns-persist-01 ACME mock CA for coordinator tests.
type coordTestACME struct {
	t      *testing.T
	server *httptest.Server
	store  *store.Store
	zone   dns.Name

	mu                 sync.Mutex
	caKey              *ecdsa.PrivateKey
	caCert             *x509.Certificate
	nonces             map[string]bool
	nonceSeq           int
	accountJWK         map[string][]byte
	orders             map[string]*coordOrder
	authzs             map[string]*coordAuthz
	orderSeq           int
	authzSeq           int
	challengeType      string // default "dns-01"
	preValidated       bool
	failChallengeOnce  bool
	rejectKeyReuse     bool
	seenLeafPubKeys    map[string]bool
	challengeCalls     atomic.Int32
	orderCalls         atomic.Int32
	observedTXTsAtChal []string
	retryAfterOnOrder  string
	ariWindow          *ARIInfo
	keyChangeStatus    int
	certLifetime       time.Duration
	nowFn              func() time.Time
}

type coordOrder struct {
	id          string
	status      string
	identifiers []ACMEIdentifier
	authzIDs    []string
	certPEM     []byte
}

type coordAuthz struct {
	id        string
	status    string
	ident     ACMEIdentifier
	wildcard  bool
	token     string
	chalURL   string
	chalType  string
	chalError *ACMEProblemError
}

func newCoordTestACME(t *testing.T, st *store.Store, zone dns.Name, nowFn func() time.Time) *coordTestACME {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := nowFn()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Coordinator Test CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{0x01, 0x02, 0x03, 0x04},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	c := &coordTestACME{
		t:               t,
		store:           st,
		zone:            zone,
		caKey:           caKey,
		caCert:          caCert,
		nonces:          make(map[string]bool),
		accountJWK:      make(map[string][]byte),
		orders:          make(map[string]*coordOrder),
		authzs:          make(map[string]*coordAuthz),
		seenLeafPubKeys: make(map[string]bool),
		challengeType:   config.ACMEChallengeDNS01,
		keyChangeStatus: http.StatusOK,
		certLifetime:    90 * 24 * time.Hour,
		nowFn:           nowFn,
	}
	c.server = httptest.NewTLSServer(http.HandlerFunc(c.serveHTTP))
	t.Cleanup(c.server.Close)
	return c
}

func (c *coordTestACME) nextNonceLocked() string {
	c.nonceSeq++
	n := base64.RawURLEncoding.EncodeToString([]byte("cn-" + big.NewInt(int64(c.nonceSeq)).String()))
	c.nonces[n] = true
	return n
}

func (c *coordTestACME) serveHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/directory":
		w.Header().Set("Content-Type", "application/json")
		writeZoneTestJSON(c.t, w, map[string]any{
			"newNonce":    c.server.URL + "/new-nonce",
			"newAccount":  c.server.URL + "/new-account",
			"newOrder":    c.server.URL + "/new-order",
			"keyChange":   c.server.URL + "/key-change",
			"revokeCert":  c.server.URL + "/revoke-cert",
			"renewalInfo": c.server.URL + "/renewal-info",
			"meta": map[string]any{
				"caaIdentities": []string{"test-ca.example"},
			},
		})
	case r.URL.Path == "/new-nonce":
		c.mu.Lock()
		n := c.nextNonceLocked()
		c.mu.Unlock()
		w.Header().Set("Replay-Nonce", n)
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.URL.Path, "/renewal-info/"):
		c.mu.Lock()
		ari := c.ariWindow
		c.mu.Unlock()
		if ari == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Retry-After", "3600")
		w.Header().Set("Content-Type", "application/json")
		writeZoneTestJSON(c.t, w, ari)
	case r.URL.Path == "/new-account":
		hdr, _, ok := c.verifyJWS(w, r)
		if !ok {
			return
		}
		accURL := c.server.URL + "/acct/shared"
		c.mu.Lock()
		c.accountJWK[accURL] = bytes.Clone(hdr.JWK)
		c.mu.Unlock()
		w.Header().Set("Location", accURL)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	case r.URL.Path == "/key-change":
		hdr, payload, ok := c.verifyJWS(w, r)
		if !ok {
			return
		}
		c.mu.Lock()
		st := c.keyChangeStatus
		c.mu.Unlock()
		if st == http.StatusNotImplemented {
			w.WriteHeader(http.StatusNotImplemented)
			_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:rejectedIdentifier","status":501}`))
			return
		}
		innerHdr, _, err := VerifyJWS(payload, nil)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		c.mu.Lock()
		c.accountJWK[hdr.KID] = bytes.Clone(innerHdr.JWK)
		c.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	case r.URL.Path == "/revoke-cert":
		if _, _, ok := c.verifyJWS(w, r); !ok {
			return
		}
		w.WriteHeader(http.StatusOK)
	case r.URL.Path == "/new-order":
		c.orderCalls.Add(1)
		_, payload, ok := c.verifyJWS(w, r)
		if !ok {
			return
		}
		var req struct {
			Identifiers []ACMEIdentifier `json:"identifiers"`
		}
		_ = json.Unmarshal(payload, &req)
		c.mu.Lock()
		if c.retryAfterOnOrder != "" {
			ra := c.retryAfterOnOrder
			c.mu.Unlock()
			w.Header().Set("Retry-After", ra)
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:rateLimited","detail":"unpause at https://le.test/unpause?jwt=tok","status":429}`))
			return
		}
		c.orderSeq++
		oid := big.NewInt(int64(c.orderSeq)).String()
		ord := &coordOrder{
			id:          oid,
			status:      "pending",
			identifiers: req.Identifiers,
		}
		var authzURLs []string
		if c.preValidated {
			ord.status = "ready"
		} else {
			for _, ident := range req.Identifiers {
				c.authzSeq++
				aid := big.NewInt(int64(c.authzSeq)).String()
				tok := "token-" + aid + "-validbase64url"
				val := ident.Value
				wild := false
				if strings.HasPrefix(val, "*.") {
					wild = true
					val = strings.TrimPrefix(val, "*.")
				}
				az := &coordAuthz{
					id:       aid,
					status:   "pending",
					ident:    ACMEIdentifier{Type: "dns", Value: val},
					wildcard: wild,
					token:    tok,
					chalType: c.challengeType,
					chalURL:  c.server.URL + "/chal/" + aid,
				}
				c.authzs[aid] = az
				ord.authzIDs = append(ord.authzIDs, aid)
				authzURLs = append(authzURLs, c.server.URL+"/authz/"+aid)
			}
		}
		c.orders[oid] = ord
		c.mu.Unlock()

		w.Header().Set("Location", c.server.URL+"/order/"+oid)
		w.WriteHeader(http.StatusCreated)
		writeZoneTestJSON(c.t, w, ACMEOrder{
			Status:         ord.status,
			Identifiers:    ord.identifiers,
			Authorizations: authzURLs,
			Finalize:       c.server.URL + "/finalize/" + oid,
		})
	case strings.HasPrefix(r.URL.Path, "/authz/"):
		if _, _, ok := c.verifyJWS(w, r); !ok {
			return
		}
		aid := strings.TrimPrefix(r.URL.Path, "/authz/")
		c.mu.Lock()
		az := c.authzs[aid]
		c.mu.Unlock()
		if az == nil {
			http.NotFound(w, r)
			return
		}
		ch := ACMEChallenge{
			Type:   az.chalType,
			URL:    az.chalURL,
			Token:  az.token,
			Status: az.status,
			Error:  az.chalError,
		}
		if az.chalType == config.ACMEChallengeDNSPersist01 {
			ch.IssuerDomainNames = []string{"test-ca.example"}
		}
		writeZoneTestJSON(c.t, w, ACMEAuthorization{
			Status:     az.status,
			Identifier: az.ident,
			Wildcard:   az.wildcard,
			Challenges: []ACMEChallenge{ch},
		})
	case strings.HasPrefix(r.URL.Path, "/chal/"):
		c.challengeCalls.Add(1)
		if _, _, ok := c.verifyJWS(w, r); !ok {
			return
		}
		aid := strings.TrimPrefix(r.URL.Path, "/chal/")
		c.mu.Lock()
		az := c.authzs[aid]
		failOnce := c.failChallengeOnce
		if failOnce {
			c.failChallengeOnce = false
		}
		c.mu.Unlock()
		if az == nil {
			http.NotFound(w, r)
			return
		}
		// Inspect live store TXT records at validation time!
		if served := c.store.Zones().Find(c.zone, dns.TypeSOA); served != nil {
			// Check _acme-challenge.<domain>. or _validation-persist.<domain>.
			for _, prefix := range []string{"_acme-challenge.", "_validation-persist."} {
				if n, err := dns.ParseName(prefix + az.ident.Value + "."); err == nil {
					if res := served.Lookup(n, dns.TypeTXT); res.Kind == dns.Found {
						var vals []string
						for rec := range res.Set.Records() {
							vals = append(vals, decodeWireTXTForTest(rec.Data))
						}
						c.mu.Lock()
						c.observedTXTsAtChal = vals
						c.mu.Unlock()
					}
				}
			}
		}

		c.mu.Lock()
		if failOnce {
			az.status = "invalid"
			az.chalError = &ACMEProblemError{Type: "urn:ietf:params:acme:error:dns", Detail: "DNS TXT lookup failed", Status: 400}
		} else {
			az.status = "valid"
			// Transition parent order to ready once all authzs are valid.
			for _, ord := range c.orders {
				allValid := true
				for _, id := range ord.authzIDs {
					if c.authzs[id].status != "valid" {
						allValid = false
						break
					}
				}
				if allValid && ord.status == "pending" {
					ord.status = "ready"
				}
			}
		}
		c.mu.Unlock()

		w.WriteHeader(http.StatusOK)
		writeZoneTestJSON(c.t, w, ACMEChallenge{Type: az.chalType, URL: az.chalURL, Status: az.status})
	case strings.HasPrefix(r.URL.Path, "/order/"):
		if _, _, ok := c.verifyJWS(w, r); !ok {
			return
		}
		oid := strings.TrimPrefix(r.URL.Path, "/order/")
		c.mu.Lock()
		ord := c.orders[oid]
		c.mu.Unlock()
		if ord == nil {
			http.NotFound(w, r)
			return
		}
		certURL := ""
		if ord.status == "valid" {
			certURL = c.server.URL + "/cert/" + oid
		}
		writeZoneTestJSON(c.t, w, ACMEOrder{
			Status:      ord.status,
			Identifiers: ord.identifiers,
			Finalize:    c.server.URL + "/finalize/" + oid,
			Certificate: certURL,
		})
	case strings.HasPrefix(r.URL.Path, "/finalize/"):
		if _, payload, ok := c.verifyJWS(w, r); !ok {
			return
		} else {
			oid := strings.TrimPrefix(r.URL.Path, "/finalize/")
			var req struct {
				CSR string `json:"csr"`
			}
			_ = json.Unmarshal(payload, &req)
			csrDER, _ := base64.RawURLEncoding.DecodeString(req.CSR)
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			spkiHex := PublicKeySHA256(csr.RawSubjectPublicKeyInfo)

			c.mu.Lock()
			if c.rejectKeyReuse && c.seenLeafPubKeys[spkiHex] {
				c.mu.Unlock()
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusBadRequest)
				writeZoneTestJSON(c.t, w, map[string]any{
					"type":   acmeErrorBadPublicKey,
					"detail": "public key has already been used (GTS CP/CPS 4.6.1)",
					"status": 400,
				})
				return
			}
			c.seenLeafPubKeys[spkiHex] = true
			ord := c.orders[oid]
			now := c.nowFn()
			lifetime := c.certLifetime
			c.mu.Unlock()

			leafTmpl := &x509.Certificate{
				SerialNumber:   big.NewInt(int64(1000 + c.orderSeq)),
				Subject:        pkix.Name{CommonName: csr.DNSNames[0]},
				DNSNames:       csr.DNSNames,
				NotBefore:      now.Add(-time.Minute),
				NotAfter:       now.Add(lifetime),
				KeyUsage:       x509.KeyUsageDigitalSignature,
				ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				AuthorityKeyId: c.caCert.SubjectKeyId,
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, c.caCert, csr.PublicKey, c.caKey)
			if err != nil {
				c.t.Fatal(err)
			}
			chainPEM := append(
				pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
				pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.caCert.Raw})...,
			)

			c.mu.Lock()
			ord.certPEM = chainPEM
			ord.status = "valid"
			c.mu.Unlock()

			writeZoneTestJSON(c.t, w, ACMEOrder{
				Status:      "valid",
				Identifiers: ord.identifiers,
				Finalize:    c.server.URL + "/finalize/" + oid,
				Certificate: c.server.URL + "/cert/" + oid,
			})
		}
	case strings.HasPrefix(r.URL.Path, "/cert/"):
		if _, _, ok := c.verifyJWS(w, r); !ok {
			return
		}
		oid := strings.TrimPrefix(r.URL.Path, "/cert/")
		c.mu.Lock()
		ord := c.orders[oid]
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(ord.certPEM)
	default:
		http.NotFound(w, r)
	}
}

func (c *coordTestACME) verifyJWS(w http.ResponseWriter, r *http.Request) (JWSHeader, []byte, bool) {
	var raw bytes.Buffer
	_, _ = raw.ReadFrom(r.Body)
	var body jwsBody
	if err := json.Unmarshal(raw.Bytes(), &body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return JWSHeader{}, nil, false
	}
	hdrBytes, _ := base64.RawURLEncoding.DecodeString(body.Protected)
	var hdr JWSHeader
	_ = json.Unmarshal(hdrBytes, &hdr)

	c.mu.Lock()
	w.Header().Set("Replay-Nonce", c.nextNonceLocked())
	if !c.nonces[hdr.Nonce] {
		c.mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:badNonce","status":400}`))
		return JWSHeader{}, nil, false
	}
	delete(c.nonces, hdr.Nonce)
	jwk := hdr.JWK
	if hdr.KID != "" {
		jwk = c.accountJWK[hdr.KID]
	}
	c.mu.Unlock()

	sig, _ := base64.RawURLEncoding.DecodeString(body.Signature)
	if err := verifyJWSSignatureWithJWK(hdr.Alg, jwk, []byte(body.Protected+"."+body.Payload), sig); err != nil {
		w.WriteHeader(http.StatusForbidden)
		return JWSHeader{}, nil, false
	}
	var payload []byte
	if body.Payload != "" {
		payload, _ = base64.RawURLEncoding.DecodeString(body.Payload)
	}
	return hdr, payload, true
}

func decodeWireTXTForTest(rdata []byte) string {
	var b strings.Builder
	for i := 0; i < len(rdata); {
		n := int(rdata[i])
		i++
		if i+n > len(rdata) {
			break
		}
		b.Write(rdata[i : i+n])
		i += n
	}
	return b.String()
}

func TestElectZoneCertServerRendezvousAndFailover(t *testing.T) {
	z := mustParseDNSName(t, "example.com.")
	s1 := store.ServerID(0x1111)
	s2 := store.ServerID(0x2222)
	s3 := store.ServerID(0x3333)

	// All 3 nodes agree on the exact same winner regardless of peer slice order.
	w1 := ElectZoneCertServer(z, "default", s1, []store.ServerID{s2, s3})
	w2 := ElectZoneCertServer(z, "default", s2, []store.ServerID{s3, s1})
	w3 := ElectZoneCertServer(z, "default", s3, []store.ServerID{s1, s2})
	if w1 != w2 || w2 != w3 {
		t.Fatalf("rendezvous election disagreed across nodes: %v, %v, %v", w1, w2, w3)
	}

	// When the winner disconnects, remaining two nodes agree on the new winner.
	var remaining []store.ServerID
	for _, id := range []store.ServerID{s1, s2, s3} {
		if id != w1 {
			remaining = append(remaining, id)
		}
	}
	f1 := ElectZoneCertServer(z, "default", remaining[0], []store.ServerID{remaining[1]})
	f2 := ElectZoneCertServer(z, "default", remaining[1], []store.ServerID{remaining[0]})
	if f1 != f2 || f1 == w1 {
		t.Fatalf("failover election broken: f1=%v f2=%v old=%v", f1, f2, w1)
	}
}

func TestZoneCertCoordinatorQuorumElectionCAAAndDelegation(t *testing.T) {
	ctx := context.Background()
	st := openTestCertStore(t)
	z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})

	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	ca := newCoordTestACME(t, st, z, func() time.Time { return now })

	s1 := store.ServerID(0x1001)
	s2 := store.ServerID(0x2002)
	s3 := store.ServerID(0x3003)
	winner := ElectZoneCertServer(z, "default", s1, []store.ServerID{s2, s3})
	loser := s1
	if loser == winner {
		loser = s2
	}

	quorum := &stubQuorumProvider{
		quorum:      usync.QuorumStatus{SelfID: loser, SelfReady: true, ConnectedSynced: 2, TotalServers: 3, HasQuorum: true},
		syncedPeers: []store.ServerID{s1, s2, s3},
	}

	var (
		muMetrics        sync.Mutex
		issuanceMetrics  []string
		delegationResult []string
		requireQuorum    = true
		delegationMode   = config.DelegationCheckResolvers
		delegated        = false
	)

	cfgFn := func() config.ZoneCertificatesConfig {
		autoRot := true
		ariOn := true
		return config.ZoneCertificatesConfig{
			Enabled:                true,
			DefaultProfile:         "testca",
			DefaultIncludeApex:     true,
			DefaultIncludeWildcard: true,
			RequireQuorum:          requireQuorum,
			DelegationCheck: config.DelegationCheckConfig{
				Mode:      delegationMode,
				Resolvers: []string{"1.1.1.1:53"},
				Timeout:   2 * time.Second,
			},
			Profiles: map[string]config.ZoneCertProfileConfig{
				"testca": {
					Directory:            ca.server.URL + "/directory",
					AcceptTerms:          true,
					CAAIdentities:        []string{"test-ca.example"},
					ChallengeType:        config.ACMEChallengeDNS01,
					AccountKeyAlgorithm:  "ecdsa-p384",
					AutoRotateOnCAReject: &autoRot,
					ARIEnabled:           &ariOn,
				},
			},
		}
	}

	coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
		Store:              st,
		Quorum:             quorum,
		Config:             cfgFn,
		Now:                func() time.Time { return now },
		PollInterval:       5 * time.Millisecond,
		TXTPropagateWait:   5 * time.Millisecond,
		TXTPropagateTries:  2,
		ReplicationTimeout: 50 * time.Millisecond,
		NewACMEClient: func(_ string, p config.ZoneCertProfileConfig) (*ZoneACMEClient, error) {
			return NewZoneACMEClient(ZoneACMEClientConfig{
				DirectoryURL:         p.Directory,
				HTTPClient:           ca.server.Client(),
				AllowPrivateARIHosts: true,
				Now:                  func() time.Time { return now },
			})
		},
		NewDelegationChecker: func(dc config.DelegationCheckConfig) (*dns.DelegationChecker, error) {
			mode, _ := dns.ParseDelegationMode(dc.Mode)
			return dns.NewDelegationChecker(dns.DelegationConfig{
				Mode:      mode,
				Resolvers: dc.Resolvers,
				Timeout:   2 * time.Second,
				Exchange: func(_ context.Context, _ string, query []byte, _ bool) ([]byte, error) {
					var qMsg dns.Message
					if err := qMsg.Unpack(query); err != nil {
						return nil, err
					}
					var (
						b   dns.Builder
						buf [4096]byte
					)
					b.Reset(buf[:], dns.Header{
						ID:                 qMsg.Header.ID,
						Response:           true,
						Opcode:             qMsg.Header.Opcode,
						Authoritative:      true,
						RecursionDesired:   qMsg.Header.RecursionDesired,
						RecursionAvailable: qMsg.Header.RecursionDesired,
						RCode:              dns.RCodeNoError,
					})
					if qMsg.HasQuestion {
						_ = b.AddQuestion(qMsg.Question)
						q := qMsg.Question
						if q.Type == dns.TypeNS && delegated {
							ns1 := mustParseDNSName(t, "ns1.example.com.")
							_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Name, Type: dns.TypeNS, Class: dns.ClassIN, TTL: 300, Data: ns1.AppendWire(nil)})
						} else if q.Type == dns.TypeTXT {
							if served := st.Zones().Find(z, dns.TypeSOA); served != nil {
								if lr := served.Lookup(q.Name, dns.TypeTXT); lr.Kind == dns.Found {
									for rec := range lr.Set.Records() {
										_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Name, Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: rec.Data})
									}
								}
							}
						}
					}
					raw, err := b.Finish()
					if err != nil {
						return nil, err
					}
					return slices.Clone(raw), nil
				},
			})
		},
		OnIssuance: func(profile, result string) {
			muMetrics.Lock()
			issuanceMetrics = append(issuanceMetrics, profile+":"+result)
			muMetrics.Unlock()
		},
		OnDelegationCheck: func(mode, result string) {
			muMetrics.Lock()
			delegationResult = append(delegationResult, mode+":"+result)
			muMetrics.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled: true,
		Profile: "testca",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Non-elected node returns ErrNotElected and makes ZERO CA calls.
	if err := coord.ReconcileOne(ctx, z, "default"); !errors.Is(err, ErrNotElected) {
		t.Fatalf("expected ErrNotElected, got %v", err)
	}
	if ca.orderCalls.Load() != 0 {
		t.Fatal("non-elected node touched CA")
	}

	// 2. Elected node WITHOUT quorum returns ErrNoQuorum when require_quorum=true.
	quorum.mu.Lock()
	quorum.quorum = usync.QuorumStatus{SelfID: winner, SelfReady: true, ConnectedSynced: 0, TotalServers: 3, HasQuorum: false}
	quorum.syncedPeers = nil
	quorum.mu.Unlock()
	if err := coord.ReconcileOne(ctx, z, "default"); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("expected ErrNoQuorum, got %v", err)
	}

	// 3. Elected node WITH quorum + blocking CAA -> caa_blocked with ZERO CA calls.
	quorum.mu.Lock()
	quorum.quorum = usync.QuorumStatus{SelfID: winner, SelfReady: true, ConnectedSynced: 2, TotalServers: 3, HasQuorum: true}
	quorum.syncedPeers = []store.ServerID{s1, s2, s3}
	quorum.mu.Unlock()

	caaWire := append([]byte{0, byte(len("issue"))}, []byte("issueother-ca.example")...)
	caaSet, err := dns.NewRRset(z, dns.TypeCAA, 300, [][]byte{caaWire})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(z, z, dns.TypeCAA), Value: store.Value{RRset: &caaSet}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := coord.ReconcileOne(ctx, z, "default"); !errors.Is(err, ErrCAABlocked) {
		t.Fatalf("expected ErrCAABlocked, got %v", err)
	}
	rec, _ := st.GetZoneCertificate(ctx, z, "default")
	if rec.Data.Status != store.ZoneCertStatusCAABlocked || ca.orderCalls.Load() != 0 {
		t.Fatalf("expected caa_blocked and 0 CA calls: status=%s calls=%d", rec.Data.Status, ca.orderCalls.Load())
	}

	// Remove blocking CAA.
	caaItem, _ := st.Item(ctx, store.RRsetKey(z, z, dns.TypeCAA))
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: caaItem.Key, Base: caaItem.Version}},
	}); err != nil {
		t.Fatal(err)
	}

	// 4. Not delegated -> waiting_delegation with exponential backoff and ZERO CA calls.
	if err := coord.RenewNow(ctx, z, "default"); !errors.Is(err, ErrDelegationNotReady) {
		t.Fatalf("expected ErrDelegationNotReady, got %v", err)
	}
	rec, _ = st.GetZoneCertificate(ctx, z, "default")
	if rec.Data.Status != store.ZoneCertStatusWaitingDelegation || rec.Data.NextAttemptAt == nil || ca.orderCalls.Load() != 0 {
		t.Fatalf("expected waiting_delegation with backoff and 0 CA calls: %+v", rec.Data)
	}

	// 5. Add pre-existing external TXT at _acme-challenge.example.com. before delegation passes!
	chalName := mustParseDNSName(t, "_acme-challenge.example.com.")
	extTXTVal := "external-certbot-token-keep-me"
	extSet, err := dns.NewRRset(chalName, dns.TypeTXT, 120, [][]byte{encodeTXTRData(extTXTVal)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "user", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:   store.RRsetKey(z, chalName, dns.TypeTXT),
			Value: store.Value{RRset: &extSet, Meta: &store.RRsetMeta{Comment: "user external token"}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	// Now delegation succeeds! Full [example.com, *.example.com] issuance publishes 2 simultaneous TXTs
	// alongside the external TXT (3 total!), waits for replication, verifies LookupTXT, and cleans up ONLY our 2 TXTs!
	delegated = true
	if err := coord.RenewNow(ctx, z, "default"); err != nil {
		t.Fatalf("RenewNow failed after delegation: %v", err)
	}

	// Verify CA saw ALL 3 TXTs simultaneously (1 external + 2 ACME challenges)!
	ca.mu.Lock()
	observed := slices.Clone(ca.observedTXTsAtChal)
	ca.mu.Unlock()
	if len(observed) != 3 || !slices.Contains(observed, extTXTVal) {
		t.Fatalf("expected 3 simultaneous TXTs (external + apex + wildcard) during validation, got %v", observed)
	}
	if quorum.waitCalls.Load() < 1 {
		t.Fatal("expected WaitPeerReplication to be invoked")
	}

	// Verify post-issuance cleanup removed ONLY our 2 TXTs and preserved external TXT + user comment!
	afterChal, err := st.Item(ctx, store.RRsetKey(z, chalName, dns.TypeTXT))
	if err != nil || afterChal.Value.RRset == nil {
		t.Fatalf("external TXT was unexpectedly deleted: err=%v", err)
	}
	var remainingVals []string
	for r := range afterChal.Value.RRset.Records() {
		remainingVals = append(remainingVals, decodeWireTXTForTest(r.Data))
	}
	if len(remainingVals) != 1 || remainingVals[0] != extTXTVal {
		t.Fatalf("expected only external TXT remaining after cleanup, got %v", remainingVals)
	}
	if afterChal.Value.Meta == nil || afterChal.Value.Meta.Comment != "user external token" {
		t.Fatalf("external user comment not restored cleanly: %+v", afterChal.Value.Meta)
	}

	// Verify certificate v1 is active with bound key v1 and all 6 hashes + ETag.
	rec, _ = st.GetZoneCertificate(ctx, z, "default")
	if rec.Data.Status != store.ZoneCertStatusActive || rec.Data.CurrentVersion != 1 || rec.Data.KeyVersion != 1 || rec.Data.ETag == "" {
		t.Fatalf("unexpected active cert state: %+v", rec.Data)
	}

	// Verify observability hooks fired.
	muMetrics.Lock()
	gotIss := slices.Clone(issuanceMetrics)
	gotDel := slices.Clone(delegationResult)
	muMetrics.Unlock()
	if !slices.Contains(gotIss, "testca:caa_blocked") || !slices.Contains(gotIss, "testca:delegation_waiting") || !slices.Contains(gotIss, "testca:success") {
		t.Fatalf("missing expected issuance metrics: %v", gotIss)
	}
	if !slices.Contains(gotDel, "resolvers:not_delegated") || !slices.Contains(gotDel, "resolvers:ok") {
		t.Fatalf("missing expected delegation metrics: %v", gotDel)
	}
}

func TestZoneCertCoordinatorRotationPoliciesARIRevokeRollKeyAndOrphanCleanup(t *testing.T) {
	ctx := context.Background()
	st := openTestCertStore(t)
	z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})

	// Add an A record for mail.example.com to test record-scoped cert + deleted-record pause.
	mailName := mustParseDNSName(t, "mail.example.com.")
	aSet, _ := dns.NewRRset(mailName, dns.TypeA, 300, [][]byte{{192, 0, 2, 10}})
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(z, mailName, dns.TypeA), Value: store.Value{RRset: &aSet}}},
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	ca := newCoordTestACME(t, st, z, func() time.Time { return now })
	autoRot := true
	ariOn := true
	chalType := config.ACMEChallengeDNS01

	coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
		Store: st,
		Config: func() config.ZoneCertificatesConfig {
			return config.ZoneCertificatesConfig{
				Enabled:                true,
				DefaultProfile:         "testca",
				DefaultIncludeApex:     true,
				DefaultIncludeWildcard: true,
				RenewBeforeFraction:    0.333,
				RequireQuorum:          false,
				DelegationCheck:        config.DelegationCheckConfig{Mode: config.DelegationCheckDisabled},
				Profiles: map[string]config.ZoneCertProfileConfig{
					"testca": {
						Directory:            ca.server.URL + "/directory",
						AcceptTerms:          true,
						CAAIdentities:        []string{"test-ca.example"},
						ChallengeType:        chalType,
						AccountKeyAlgorithm:  "ecdsa-p384",
						AutoRotateOnCAReject: &autoRot,
						ARIEnabled:           &ariOn,
					},
				},
			}
		},
		Now:                func() time.Time { return now },
		PollInterval:       5 * time.Millisecond,
		MaxInlinePollWait:  5 * time.Second,
		ReplicationTimeout: 50 * time.Millisecond,
		NewACMEClient: func(_ string, p config.ZoneCertProfileConfig) (*ZoneACMEClient, error) {
			return NewZoneACMEClient(ZoneACMEClientConfig{
				DirectoryURL:         p.Directory,
				HTTPClient:           ca.server.Client(),
				AllowPrivateARIHosts: true,
				Now:                  func() time.Time { return now },
			})
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Configure default cert with rotate_on_renew=false (default).
	if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled: true,
		Profile: "testca",
	}); err != nil {
		t.Fatal(err)
	}
	if err := coord.ReconcileOne(ctx, z, "default"); err != nil {
		t.Fatalf("initial issuance failed: %v", err)
	}

	// Before renewal window -> ReconcileOne is a no-op (zero new orders).
	ordersBefore := ca.orderCalls.Load()
	if err := coord.ReconcileOne(ctx, z, "default"); err != nil {
		t.Fatalf("ReconcileOne before window: %v", err)
	}
	if ca.orderCalls.Load() != ordersBefore {
		t.Fatal("should not renew before proportional window or ARI window")
	}

	// 2. Renewal with rotate_on_renew=false reuses key v1 -> cert v2 points to (default, v1).
	now = now.Add(65 * 24 * time.Hour) // > 2/3 of 90d lifetime
	if err := coord.ReconcileOne(ctx, z, "default"); err != nil {
		t.Fatalf("renewal (reuse key v1) failed: %v", err)
	}
	rec, _ := st.GetZoneCertificate(ctx, z, "default")
	if rec.Data.CurrentVersion != 2 || rec.Data.KeyVersion != 1 {
		t.Fatalf("expected cert v2 reusing key v1, got cert=%d key=%d", rec.Data.CurrentVersion, rec.Data.KeyVersion)
	}

	// 3. GTS policy: CA rejects key reuse (badPublicKey) + auto_rotate_on_ca_reject=true -> auto-stages v2 and promotes atomically!
	ca.mu.Lock()
	ca.rejectKeyReuse = true
	ca.mu.Unlock()
	if err := coord.RenewNow(ctx, z, "default"); err != nil {
		t.Fatalf("auto_rotate_on_ca_reject renewal failed: %v", err)
	}
	rec, _ = st.GetZoneCertificate(ctx, z, "default")
	if rec.Data.CurrentVersion != 3 || rec.Data.KeyVersion != 2 {
		t.Fatalf("expected cert v3 + auto-rotated key v2, got cert=%d key=%d", rec.Data.CurrentVersion, rec.Data.KeyVersion)
	}
	v1Key, _ := st.GetManagedKeyVersion(ctx, z, "default", 1)
	v2Key, _ := st.GetManagedKeyVersion(ctx, z, "default", 2)
	if v1Key.Data.Status != store.ManagedKeyStatusRetired || v1Key.Data.ReplacedAt == nil || v2Key.Data.Status != store.ManagedKeyStatusActive {
		t.Fatalf("key promotion state wrong: v1=%+v v2=%+v", v1Key.Data, v2Key.Data)
	}

	// 4. ARI urgent window (already at/past window end) triggers early renewal even right after issuance!
	ca.mu.Lock()
	ca.rejectKeyReuse = false
	ca.ariWindow = &ARIInfo{
		SuggestedWindow: ARIWindow{
			Start: now.Add(-2 * time.Hour),
			End:   now,
		},
	}
	ca.mu.Unlock()
	if err := coord.ReconcileOne(ctx, z, "default"); err != nil {
		t.Fatalf("ARI-triggered renewal failed: %v", err)
	}
	rec, _ = st.GetZoneCertificate(ctx, z, "default")
	if rec.Data.CurrentVersion != 4 {
		t.Fatalf("expected ARI renewal to produce cert v4, got v%d", rec.Data.CurrentVersion)
	}
	ca.mu.Lock()
	ca.ariWindow = nil
	ca.mu.Unlock()

	// 5. Revoke with keyCompromise + reissue=true marks v2 key compromised, rotates to v3, and issues cert v5!
	if err := coord.Revoke(ctx, z, "default", RevokeZoneCertRequest{
		Reason:  "keyCompromise",
		Reissue: true,
	}); err != nil {
		t.Fatalf("Revoke(keyCompromise, reissue=true): %v", err)
	}
	rec, _ = st.GetZoneCertificate(ctx, z, "default")
	v4Cert, _ := st.GetZoneCertificateVersion(ctx, z, "default", 4)
	v2KeyAfter, _ := st.GetManagedKeyVersion(ctx, z, "default", 2)
	if v4Cert.Data.RevokedAt == nil || v4Cert.Data.RevocationReason != "keyCompromise" {
		t.Fatalf("v4 cert not marked revoked: %+v", v4Cert.Data)
	}
	if v2KeyAfter.Data.Status != store.ManagedKeyStatusCompromised {
		t.Fatalf("v2 key not marked compromised: %+v", v2KeyAfter.Data)
	}
	if rec.Data.CurrentVersion != 5 || rec.Data.KeyVersion != 3 {
		t.Fatalf("expected reissue cert v5 + key v3, got cert=%d key=%d", rec.Data.CurrentVersion, rec.Data.KeyVersion)
	}

	// 6. RollAccountKey (ecdsa-p384 -> ml-dsa-65) and HTTP 501 handling!
	newThumb, err := coord.RollAccountKey(ctx, "testca", "ml-dsa-65")
	if err != nil || newThumb == "" {
		t.Fatalf("RollAccountKey(ml-dsa-65): thumb=%q err=%v", newThumb, err)
	}
	acctRec, _ := st.GetZoneCertAccount(ctx, "testca")
	if acctRec.Data.Algorithm != "ml-dsa-65" || acctRec.Data.Thumbprint != newThumb || acctRec.Data.KeyVersion != 2 {
		t.Fatalf("unexpected rolled account: %+v", acctRec.Data)
	}
	ca.mu.Lock()
	ca.keyChangeStatus = http.StatusNotImplemented
	ca.mu.Unlock()
	if _, err := coord.RollAccountKey(ctx, "testca", "ecdsa-p256"); !errors.Is(err, ErrACMEKeyChangeNotSupported) {
		t.Fatalf("expected ErrACMEKeyChangeNotSupported, got %v", err)
	}
	acctAfter501, _ := st.GetZoneCertAccount(ctx, "testca")
	if acctAfter501.Data.Thumbprint != newThumb {
		t.Fatal("failed HTTP 501 keyChange must preserve previous account key")
	}

	// 7. Record-scoped cert (dns-account-01) + pause when DNS record is deleted!
	chalType = config.ACMEChallengeDNSAccount01
	ca.mu.Lock()
	ca.challengeType = config.ACMEChallengeDNSAccount01
	ca.mu.Unlock()
	if _, err := coord.Service().CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
		RecordName: "mail.example.com",
		Enabled:    true,
		Profile:    "testca",
	}); err != nil {
		t.Fatal(err)
	}
	if err := coord.RenewNow(ctx, z, "mail.example.com"); err != nil {
		t.Fatalf("record cert dns-account-01 issuance failed: %v", err)
	}
	// Delete mail.example.com A record -> pauses cert without touching CA!
	aItem, _ := st.Item(ctx, store.RRsetKey(z, mailName, dns.TypeA))
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: aItem.Key, Base: aItem.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := coord.ReconcileOne(ctx, z, "mail.example.com"); !errors.Is(err, ErrRecordDeleted) {
		t.Fatalf("expected ErrRecordDeleted, got %v", err)
	}
	mailRec, _ := st.GetZoneCertificate(ctx, z, "mail.example.com")
	if mailRec.Data.Status != store.ZoneCertStatusPausedRecordDeleted || mailRec.Data.CurrentVersion != 1 {
		t.Fatalf("expected paused_record_deleted preserving v1, got %+v", mailRec.Data)
	}

	// 8. Challenge failure cleans up TXT immediately and does NOT re-trigger the same challenge!
	chalType = config.ACMEChallengeDNS01
	ca.mu.Lock()
	ca.challengeType = config.ACMEChallengeDNS01
	ca.failChallengeOnce = true
	ca.mu.Unlock()
	callsBefore := ca.challengeCalls.Load()
	err = coord.RenewNow(ctx, z, "default")
	if !errors.Is(err, ErrChallengeFailed) {
		t.Fatalf("expected ErrChallengeFailed, got %v", err)
	}
	// Expect at most 2 challenge calls (apex + wildcard), never retried on the failed one.
	if delta := ca.challengeCalls.Load() - callsBefore; delta > 2 {
		t.Fatalf("failed challenge must not be re-triggered; got %d calls", delta)
	}
	// Verify TXT was cleaned up on failure!
	chalName := mustParseDNSName(t, "_acme-challenge.example.com.")
	if _, err := st.Item(ctx, store.RRsetKey(z, chalName, dns.TypeTXT)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected challenge TXT cleaned up on failure, got err=%v", err)
	}

	// 9. Deferred Retry-After (429 with Retry-After: 1800) persists next_attempt_at and full error without sleeping!
	ca.mu.Lock()
	ca.retryAfterOnOrder = "1800"
	ca.mu.Unlock()
	start := time.Now()
	err = coord.RenewNow(ctx, z, "default")
	if time.Since(start) > 2*time.Second {
		t.Fatal("coordinator slept on 429 Retry-After")
	}
	if !errors.Is(err, ErrACMERateLimited) {
		t.Fatalf("expected ErrACMERateLimited, got %v", err)
	}
	rec, _ = st.GetZoneCertificate(ctx, z, "default")
	if rec.Data.NextAttemptAt == nil || !rec.Data.NextAttemptAt.Equal(now.Add(30*time.Minute)) || !strings.Contains(rec.Data.LastError, "https://le.test/unpause?jwt=tok") {
		t.Fatalf("unexpected 429 persisted state: %+v", rec.Data)
	}
	ca.mu.Lock()
	ca.retryAfterOnOrder = ""
	ca.mu.Unlock()

	// 10. CleanupOrphanChallenges removes orphaned server TXTs while preserving external TXTs!
	orphanVal := "orphaned-server-token-xyz"
	keepVal := "external-keep-me"
	mixedSet, err := dns.NewRRset(chalName, dns.TypeTXT, 60, [][]byte{encodeTXTRData(keepVal), encodeTXTRData(orphanVal)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Source: store.SourceServer,
		Items: []store.EditItem{{
			Key: store.RRsetKey(z, chalName, dns.TypeTXT),
			Value: store.Value{
				RRset: &mixedSet,
				Meta:  &store.RRsetMeta{Comment: appendChallengeMarker("keep-comment", []string{orphanVal})},
			},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	removed, err := coord.CleanupOrphanChallenges(ctx)
	if err != nil || removed != 1 {
		t.Fatalf("CleanupOrphanChallenges = (%d, %v), want (1, nil)", removed, err)
	}
	afterOrphan, err := st.Item(ctx, store.RRsetKey(z, chalName, dns.TypeTXT))
	if err != nil || afterOrphan.Value.RRset == nil || afterOrphan.Value.RRset.Len() != 1 {
		t.Fatalf("expected external TXT preserved after orphan cleanup, got err=%v", err)
	}
	if afterOrphan.Value.Meta == nil || afterOrphan.Value.Meta.Comment != "keep-comment" {
		t.Fatalf("expected comment restored to keep-comment, got %+v", afterOrphan.Value.Meta)
	}
}

func TestZoneCertCoordinatorRunLoopDNSPersist01PreValidatedAndAutoRotateFalse(t *testing.T) {
	ctx := context.Background()
	st := openTestCertStore(t)
	z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})

	now := time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)
	ca := newCoordTestACME(t, st, z, func() time.Time { return now })

	autoRot := false
	ariOn := false
	chalType := config.ACMEChallengeDNSPersist01
	ca.challengeType = config.ACMEChallengeDNSPersist01

	coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
		Store: st,
		Config: func() config.ZoneCertificatesConfig {
			return config.ZoneCertificatesConfig{
				Enabled:                true,
				DefaultProfile:         "persistca",
				DefaultIncludeApex:     true,
				DefaultIncludeWildcard: true,
				RequireQuorum:          false,
				DelegationCheck:        config.DelegationCheckConfig{Mode: config.DelegationCheckIterative, Timeout: 5 * time.Second},
				Profiles: map[string]config.ZoneCertProfileConfig{
					"persistca": {
						Directory:            ca.server.URL + "/directory",
						AcceptTerms:          true,
						CAAIdentities:        []string{"test-ca.example"},
						ChallengeType:        chalType,
						AccountKeyAlgorithm:  "auto",
						PQCLeafSupported:     true, // exercises auto -> ml-dsa-65 account key!
						AutoRotateOnCAReject: &autoRot,
						ARIEnabled:           &ariOn,
						DelegationCheck: &config.DelegationCheckConfig{
							Mode:      config.DelegationCheckDisabled,
							Resolvers: []string{"1.1.1.1:53"},
							Timeout:   3 * time.Second,
						},
					},
				},
			}
		},
		Now:           func() time.Time { return now },
		CheckInterval: 20 * time.Millisecond,
		PollInterval:  5 * time.Millisecond,
		NewACMEClient: func(_ string, p config.ZoneCertProfileConfig) (*ZoneACMEClient, error) {
			return NewZoneACMEClient(ZoneACMEClientConfig{
				DirectoryURL:         p.Directory,
				HTTPClient:           ca.server.Client(),
				AllowPrivateARIHosts: true,
				Now:                  func() time.Time { return now },
			})
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Configure default cert (rotate_on_renew: false) and run background Run(ctx) loop!
	if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled: true,
		Profile: "persistca",
	}); err != nil {
		t.Fatal(err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		coord.Run(runCtx)
		close(done)
	}()

	// Wait until Run() issues the certificate via dns-persist-01 + auto ML-DSA-65 account key.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rec, err := st.GetZoneCertificate(ctx, z, "default")
		if err == nil && rec.Data.Status == store.ZoneCertStatusActive && rec.Data.CurrentVersion == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	<-done

	rec, err := st.GetZoneCertificate(ctx, z, "default")
	if err != nil || rec.Data.Status != store.ZoneCertStatusActive || rec.Data.CurrentVersion != 1 {
		t.Fatalf("Run() did not issue cert via dns-persist-01: %+v err=%v", rec.Data, err)
	}
	// Verify auto account key picked ML-DSA-65 because PQCLeafSupported == true!
	acct, err := st.GetZoneCertAccount(ctx, "persistca")
	if err != nil || acct.Data.Algorithm != "ml-dsa-65" {
		t.Fatalf("expected auto PQC account key ml-dsa-65, got %+v err=%v", acct.Data, err)
	}
	// Verify _validation-persist.example.com. persisted on success!
	persistName := mustParseDNSName(t, "_validation-persist.example.com.")
	pItem, err := st.Item(ctx, store.RRsetKey(z, persistName, dns.TypeTXT))
	if err != nil || pItem.Value.RRset == nil || pItem.Value.RRset.Len() == 0 {
		t.Fatalf("expected _validation-persist TXT to persist on success, got err=%v", err)
	}

	// 2. Test auto_rotate_on_ca_reject == false: CA rejects key reuse -> enters error with key_reuse_rejected!
	ca.mu.Lock()
	ca.preValidated = true
	ca.rejectKeyReuse = true
	ca.mu.Unlock()

	err = coord.RenewNow(ctx, z, "default")
	if !errors.Is(err, ErrACMEKeyReuseRejected) {
		t.Fatalf("expected ErrACMEKeyReuseRejected with auto_rotate_on_ca_reject=false, got %v", err)
	}
	rec, _ = st.GetZoneCertificate(ctx, z, "default")
	if rec.Data.Status != store.ZoneCertStatusError || rec.Data.LastErrorCode != "key_reuse_rejected" {
		t.Fatalf("expected error/key_reuse_rejected, got status=%s code=%s", rec.Data.Status, rec.Data.LastErrorCode)
	}

	// 3. Test rotate_on_renew == true + pre-validated order (order.Status == "ready", zero challenge calls)!
	rot := true
	if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled:       true,
		Profile:       "persistca",
		RotateOnRenew: &rot,
	}); err != nil {
		t.Fatal(err)
	}
	chalBefore := ca.challengeCalls.Load()
	if err := coord.RenewNow(ctx, z, "default"); err != nil {
		t.Fatalf("pre-validated renew with rotate_on_renew=true failed: %v", err)
	}
	if ca.challengeCalls.Load() != chalBefore {
		t.Fatal("pre-validated ready order should skip challenge publication/calls")
	}
	rec, _ = st.GetZoneCertificate(ctx, z, "default")
	if rec.Data.CurrentVersion != 2 || rec.Data.KeyVersion != 2 {
		t.Fatalf("expected cert v2 + key v2 with rotate_on_renew=true, got cert=%d key=%d", rec.Data.CurrentVersion, rec.Data.KeyVersion)
	}
}

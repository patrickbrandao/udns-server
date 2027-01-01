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
	dirCalls           atomic.Int32
	ariCalls           atomic.Int32
	observedTXTsAtChal []string
	retryAfterOnOrder  string
	ariWindow          *ARIInfo
	ariStatus          int
	ariRetryAfter      string
	dirCAAIdentities   []string
	dirOmitCAA         bool
	deferOnFinalize    int // number of times FinalizeOrder returns processing + Retry-After: 30
	deferOnChallenge   int // number of times RespondChallenge returns pending + Retry-After: 30
	deferOnChalHeaders []string
	deferOnAuthz       int // number of times GetAuthorization returns Retry-After: 30
	keyChangeStatus    int
	certLifetime       time.Duration
	nowFn              func() time.Time
}

type coordOrder struct {
	id          string
	status      string
	profile     string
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
		c.dirCalls.Add(1)
		c.mu.Lock()
		caaIDs := c.dirCAAIdentities
		omitCAA := c.dirOmitCAA
		c.mu.Unlock()
		if !omitCAA && len(caaIDs) == 0 {
			caaIDs = []string{"test-ca.example"}
		}
		meta := map[string]any{}
		if !omitCAA {
			meta["caaIdentities"] = caaIDs
		}
		w.Header().Set("Content-Type", "application/json")
		writeZoneTestJSON(c.t, w, map[string]any{
			"newNonce":    c.server.URL + "/new-nonce",
			"newAccount":  c.server.URL + "/new-account",
			"newOrder":    c.server.URL + "/new-order",
			"keyChange":   c.server.URL + "/key-change",
			"revokeCert":  c.server.URL + "/revoke-cert",
			"renewalInfo": c.server.URL + "/renewal-info",
			"meta":        meta,
		})
	case r.URL.Path == "/new-nonce":
		c.mu.Lock()
		n := c.nextNonceLocked()
		c.mu.Unlock()
		w.Header().Set("Replay-Nonce", n)
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.URL.Path, "/renewal-info/"):
		c.ariCalls.Add(1)
		c.mu.Lock()
		ari := c.ariWindow
		ariSt := c.ariStatus
		ariRA := c.ariRetryAfter
		c.mu.Unlock()
		if ariSt != 0 && ariSt != http.StatusOK {
			if ariRA != "" {
				w.Header().Set("Retry-After", ariRA)
			}
			w.WriteHeader(ariSt)
			return
		}
		if ari == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if ariRA != "" {
			w.Header().Set("Retry-After", ariRA)
		} else {
			w.Header().Set("Retry-After", "3600")
		}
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
			Profile     string           `json:"profile"`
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
			profile:     req.Profile,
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
			Profile:        ord.profile,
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
		deferAuthz := c.deferOnAuthz > 0
		if deferAuthz {
			c.deferOnAuthz--
		}
		c.mu.Unlock()
		if az == nil {
			http.NotFound(w, r)
			return
		}
		if deferAuthz {
			w.Header().Set("Retry-After", "30")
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
		var deferChalHeader string
		if len(c.deferOnChalHeaders) > 0 {
			deferChalHeader = c.deferOnChalHeaders[0]
			c.deferOnChalHeaders = c.deferOnChalHeaders[1:]
		} else if c.deferOnChallenge > 0 {
			c.deferOnChallenge--
			deferChalHeader = "30"
		}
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

		if deferChalHeader != "" {
			w.Header().Set("Retry-After", deferChalHeader)
			w.WriteHeader(http.StatusOK)
			writeZoneTestJSON(c.t, w, ACMEChallenge{Type: az.chalType, URL: az.chalURL, Status: "processing"})
			return
		}
		w.WriteHeader(http.StatusOK)
		writeZoneTestJSON(c.t, w, ACMEChallenge{Type: az.chalType, URL: az.chalURL, Status: az.status})
	case strings.HasPrefix(r.URL.Path, "/order/"):
		if _, _, ok := c.verifyJWS(w, r); !ok {
			return
		}
		oid := strings.TrimPrefix(r.URL.Path, "/order/")
		c.mu.Lock()
		ord := c.orders[oid]
		if ord != nil && ord.status == "processing" && len(ord.certPEM) > 0 {
			// Slow CA finishes issuing before the resumed GetOrder arrives.
			ord.status = "valid"
		}
		var authzURLs []string
		if ord != nil {
			for _, aid := range ord.authzIDs {
				authzURLs = append(authzURLs, c.server.URL+"/authz/"+aid)
			}
		}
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
			Status:         ord.status,
			Profile:        ord.profile,
			Identifiers:    ord.identifiers,
			Authorizations: authzURLs,
			Finalize:       c.server.URL + "/finalize/" + oid,
			Certificate:    certURL,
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
			deferFin := c.deferOnFinalize > 0
			if deferFin {
				c.deferOnFinalize--
				ord.status = "processing"
			} else {
				ord.status = "valid"
			}
			c.mu.Unlock()

			if deferFin {
				w.Header().Set("Retry-After", "30")
				writeZoneTestJSON(c.t, w, ACMEOrder{
					Status:      "processing",
					Identifiers: ord.identifiers,
					Finalize:    c.server.URL + "/finalize/" + oid,
				})
				return
			}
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
				Meta:  &store.RRsetMeta{Comment: appendChallengeMarker("keep-comment", st.ServerID().String(), "default", []string{orphanVal})},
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
						AccountKeyAlgorithm:  "ml-dsa-65",
						PQCLeafSupported:     true, // exercises explicit ml-dsa-65 account key!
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
	// Verify explicit ML-DSA-65 account key was used!
	acct, err := st.GetZoneCertAccount(ctx, "persistca")
	if err != nil || acct.Data.Algorithm != "ml-dsa-65" {
		t.Fatalf("expected explicit PQC account key ml-dsa-65, got %+v err=%v", acct.Data, err)
	}
	// Verify _validation-persist.example.com. persisted on success!
	persistName := mustParseDNSName(t, "_validation-persist.example.com.")
	pItem, err := st.Item(ctx, store.RRsetKey(z, persistName, dns.TypeTXT))
	if err != nil || pItem.Value.RRset == nil || pItem.Value.RRset.Len() == 0 {
		t.Fatalf("expected _validation-persist TXT to persist on success, got err=%v", err)
	}

	// 2. Test auto_rotate_on_ca_reject == false: CA rejects key reuse -> preserves active status while
	// current cert is still valid and records LastErrorCode = key_reuse_rejected!
	ca.mu.Lock()
	ca.preValidated = true
	ca.rejectKeyReuse = true
	ca.mu.Unlock()

	err = coord.RenewNow(ctx, z, "default")
	if !errors.Is(err, ErrACMEKeyReuseRejected) {
		t.Fatalf("expected ErrACMEKeyReuseRejected with auto_rotate_on_ca_reject=false, got %v", err)
	}
	rec, _ = st.GetZoneCertificate(ctx, z, "default")
	if rec.Data.Status != store.ZoneCertStatusActive || rec.Data.LastErrorCode != "key_reuse_rejected" {
		t.Fatalf("expected active status preserved while valid with key_reuse_rejected, got status=%s code=%s", rec.Data.Status, rec.Data.LastErrorCode)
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

func TestZoneCertCoordinatorTask163ReviewFixes(t *testing.T) {
	// 1. [A1] splitChallengeMarker preserves operator text BEFORE and AFTER marker;
	// CleanupOrphanChallenges on node B removes only node B's TXTs and preserves node A's TXTs intact.
	t.Run("A1_MultiNodeOrphanCleanupAndCommentPreservation", func(t *testing.T) {
		nodeA := store.ServerID(0xaaaa).String()
		nodeB := store.ServerID(0xbbbb).String()

		c := appendChallengeMarker("before | after", nodeA, "default", []string{"tok-a"})
		midComment := "user before | " + orphanChallengeMarkerPrefix + nodeA + ":" + base64.RawURLEncoding.EncodeToString([]byte("tok-a")) + ";" + nodeB + ":" + base64.RawURLEncoding.EncodeToString([]byte("tok-b")) + " | user after"
		userPart, groups := splitChallengeMarker(midComment)
		if userPart != "user before | user after" {
			t.Fatalf("splitChallengeMarker lost surrounding comment: got %q", userPart)
		}
		if len(groups) != 2 {
			t.Fatalf("expected 2 server groups, got %+v", groups)
		}
		if got := removeChallengeMarkerValues(midComment, nodeB, "", []string{"tok-b"}); !strings.Contains(got, "user before | user after") || !strings.Contains(got, nodeA+":") || strings.Contains(got, nodeB+":") {
			t.Fatalf("removeChallengeMarkerValues(nodeB) = %q", got)
		}
		if got := removeChallengeMarkerValues(c, nodeA, "default", []string{"tok-a"}); got != "before | after" {
			t.Fatalf("expected comment restored to 'before | after', got %q", got)
		}

		// Real store test: node B runs CleanupOrphanChallenges while node A has an active TXT.
		stB := openTestCertStore(t)
		z := mustCreatePrimaryZone(t, stB, "example.com.", store.ZoneData{})
		ctx := context.Background()
		selfB := stB.ServerID().String()
		otherA := store.ServerID(uint64(stB.ServerID()) ^ 0x12345678).String()

		chalName := mustParseDNSName(t, "_acme-challenge.example.com.")
		comment := "ops-prefix | " + orphanChallengeMarkerPrefix + otherA + ":" + base64.RawURLEncoding.EncodeToString([]byte("nodeA-inflight")) + ";" + selfB + ":" + base64.RawURLEncoding.EncodeToString([]byte("nodeB-orphan")) + " | ops-suffix"
		rrset, err := dns.NewRRset(chalName, dns.TypeTXT, 60, [][]byte{
			encodeTXTRData("external-txt"),
			encodeTXTRData("nodeA-inflight"),
			encodeTXTRData("nodeB-orphan"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stB.Commit(ctx, store.Edit{
			Source: store.SourceServer,
			Items: []store.EditItem{{
				Key:   store.RRsetKey(z, chalName, dns.TypeTXT),
				Value: store.Value{RRset: &rrset, Meta: &store.RRsetMeta{Comment: comment}},
			}},
		}); err != nil {
			t.Fatal(err)
		}

		coordB, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{Store: stB})
		if err != nil {
			t.Fatal(err)
		}
		removed, err := coordB.CleanupOrphanChallenges(ctx)
		if err != nil || removed != 1 {
			t.Fatalf("CleanupOrphanChallenges(nodeB) = (%d, %v), want (1, nil)", removed, err)
		}

		item, err := stB.Item(ctx, store.RRsetKey(z, chalName, dns.TypeTXT))
		if err != nil || item.Value.RRset == nil || item.Value.RRset.Len() != 2 {
			t.Fatalf("expected 2 TXTs remaining (external + nodeA), got err=%v len=%v", err, item.Value.RRset)
		}
		var vals []string
		for rec := range item.Value.RRset.Records() {
			vals = append(vals, decodeWireTXTForTest(rec.Data))
		}
		if !slices.Contains(vals, "external-txt") || !slices.Contains(vals, "nodeA-inflight") || slices.Contains(vals, "nodeB-orphan") {
			t.Fatalf("unexpected remaining TXTs after nodeB cleanup: %v", vals)
		}
		if item.Value.Meta == nil || !strings.Contains(item.Value.Meta.Comment, "ops-prefix | ops-suffix") || !strings.Contains(item.Value.Meta.Comment, otherA+":") || strings.Contains(item.Value.Meta.Comment, selfB+":") {
			t.Fatalf("unexpected comment after nodeB cleanup: %+v", item.Value.Meta)
		}
	})

	// 2. [A2] DeferredRetryError (Retry-After: 30) during FinalizeOrder/processing and RespondChallenge
	// persists pending order and resumes to completion without opening a second order!
	t.Run("A2_DeferredRetryResumeNoLivelock", func(t *testing.T) {
		st := openTestCertStore(t)
		z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})
		ctx := context.Background()
		now := time.Date(2026, 12, 31, 17, 0, 0, 0, time.UTC)
		ca := newCoordTestACME(t, st, z, func() time.Time { return now })
		ca.deferOnFinalize = 1

		ariOff := false
		coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
			Store:             st,
			Now:               func() time.Time { return now },
			MaxInlinePollWait: 15 * time.Second,
			PollInterval:      5 * time.Millisecond,
			Config: func() config.ZoneCertificatesConfig {
				return config.ZoneCertificatesConfig{
					Enabled:                true,
					DefaultProfile:         "slowca",
					DefaultIncludeApex:     true,
					DefaultIncludeWildcard: false,
					RequireQuorum:          false,
					DelegationCheck:        config.DelegationCheckConfig{Mode: config.DelegationCheckDisabled},
					Profiles: map[string]config.ZoneCertProfileConfig{
						"slowca": {
							Directory:     ca.server.URL + "/directory",
							AcceptTerms:   true,
							CAAIdentities: []string{"test-ca.example"},
							ARIEnabled:    &ariOff,
						},
					},
				}
			},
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

		noWild := false
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			Profile:         "slowca",
			IncludeWildcard: &noWild,
		}); err != nil {
			t.Fatal(err)
		}

		// First attempt defers on FinalizeOrder Retry-After: 30s without sleeping.
		err = coord.ReconcileOne(ctx, z, "default")
		if !errors.Is(err, ErrACMEDeferredRetry) {
			t.Fatalf("expected ErrACMEDeferredRetry, got %v", err)
		}
		if ca.orderCalls.Load() != 1 {
			t.Fatalf("expected 1 order created, got %d", ca.orderCalls.Load())
		}
		rec, _ := st.GetZoneCertificate(ctx, z, "default")
		if rec.Data.PendingOrderURL == "" || rec.Data.PendingOrderPhase != "finalize" || rec.Data.PendingKeyVersion == 0 || rec.Data.NextAttemptAt == nil {
			t.Fatalf("expected pending order persisted, got %+v", rec.Data)
		}

		// Advance clock past Retry-After (30s) and reconcile again: must resume order #1 and NOT create order #2!
		now = now.Add(31 * time.Second)
		if err := coord.ReconcileOne(ctx, z, "default"); err != nil {
			t.Fatalf("resumed ReconcileOne failed: %v", err)
		}
		if ca.orderCalls.Load() != 1 {
			t.Fatalf("livelock regression: expected still 1 order after resume, got %d", ca.orderCalls.Load())
		}
		rec, _ = st.GetZoneCertificate(ctx, z, "default")
		if rec.Data.Status != store.ZoneCertStatusActive || rec.Data.CurrentVersion != 1 || rec.Data.PendingOrderURL != "" {
			t.Fatalf("expected active v1 with cleared pending order, got %+v", rec.Data)
		}

		// Also test defer on RespondChallenge (Retry-After: 30s) -> TXT preserved during defer and cleaned on resume!
		ca.mu.Lock()
		ca.deferOnChallenge = 1
		ca.mu.Unlock()
		err = coord.RenewNow(ctx, z, "default")
		if !errors.Is(err, ErrACMEDeferredRetry) {
			t.Fatalf("expected ErrACMEDeferredRetry on challenge, got %v", err)
		}
		if ca.orderCalls.Load() != 2 {
			t.Fatalf("expected 2nd order created for RenewNow, got %d", ca.orderCalls.Load())
		}
		rec, _ = st.GetZoneCertificate(ctx, z, "default")
		if rec.Data.PendingOrderPhase != "challenge" || rec.Data.Status != store.ZoneCertStatusRenewing || rec.Data.FailureCount != 0 || rec.Data.LastErrorCode != "retry_after_deferred" {
			t.Fatalf("expected pending challenge + renewing status + zero failure count, got %+v", rec.Data)
		}
		now = now.Add(31 * time.Second)
		if err := coord.ReconcileOne(ctx, z, "default"); err != nil {
			t.Fatalf("resumed challenge ReconcileOne failed: %v", err)
		}
		if ca.orderCalls.Load() != 2 {
			t.Fatalf("expected no extra order created on challenge resume, got %d", ca.orderCalls.Load())
		}
		rec, _ = st.GetZoneCertificate(ctx, z, "default")
		if rec.Data.CurrentVersion != 2 || rec.Data.PendingOrderURL != "" {
			t.Fatalf("expected v2 issued and pending order cleared, got %+v", rec.Data)
		}
		chalName := mustParseDNSName(t, "_acme-challenge.example.com.")
		if _, err := st.Item(ctx, store.RRsetKey(z, chalName, dns.TypeTXT)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected challenge TXT cleaned up after challenge resume, got err=%v", err)
		}
	})

	// 3. [M1] Zero staged key leaks across repeated failures + zero CurrentVersion regression under concurrent RotateManagedKey.
	t.Run("M1_StagedKeyReuseAndNoCurrentVersionRegression", func(t *testing.T) {
		st := openTestCertStore(t)
		z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})
		ctx := context.Background()
		now := time.Date(2026, 12, 31, 18, 0, 0, 0, time.UTC)
		ca := newCoordTestACME(t, st, z, func() time.Time { return now })

		ariOff := false
		coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
			Store:        st,
			Now:          func() time.Time { return now },
			PollInterval: 5 * time.Millisecond,
			Config: func() config.ZoneCertificatesConfig {
				return config.ZoneCertificatesConfig{
					Enabled:                true,
					DefaultProfile:         "testca",
					DefaultIncludeApex:     true,
					DefaultIncludeWildcard: false,
					RequireQuorum:          false,
					DelegationCheck:        config.DelegationCheckConfig{Mode: config.DelegationCheckDisabled},
					Profiles: map[string]config.ZoneCertProfileConfig{
						"testca": {
							Directory:     ca.server.URL + "/directory",
							AcceptTerms:   true,
							CAAIdentities: []string{"test-ca.example"},
							ARIEnabled:    &ariOff,
						},
					},
				}
			},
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

		rotTrue := true
		noWild := false
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			Profile:         "testca",
			IncludeWildcard: &noWild,
			RotateOnRenew:   &rotTrue,
		}); err != nil {
			t.Fatal(err)
		}

		// Trigger 3 consecutive challenge failures with rotate_on_renew=true:
		// must create only ONE staged version (v2) and reuse it without leaking v3, v4!
		for i := range 3 {
			ca.mu.Lock()
			ca.failChallengeOnce = true
			ca.mu.Unlock()
			if err := coord.RenewNow(ctx, z, "default"); !errors.Is(err, ErrChallengeFailed) {
				t.Fatalf("attempt %d: expected ErrChallengeFailed, got %v", i+1, err)
			}
		}
		vers, err := st.ListManagedKeyVersions(ctx, z, "default")
		if err != nil || len(vers) != 2 || vers[1].KeyVersion != 2 || vers[1].Data.Status != store.ManagedKeyStatusStaged {
			t.Fatalf("staged key leaked across retries: got %d versions (%+v)", len(vers), vers)
		}

		// Concurrent RotateManagedKey promotes v3 to CurrentVersion BEFORE promoteIssuedCertificate finishes with staged v2!
		stagedKey, _, err := coord.Service().loadManagedKeyAsymmetric(ctx, z, "default", 2)
		if err != nil {
			t.Fatal(err)
		}
		defer stagedKey.Clear()

		_, _, err = coord.Service().RotateManagedKey(ctx, z, "default", RotateManagedKeyRequest{Reason: "concurrent-op"})
		if err != nil {
			t.Fatal(err)
		}
		mkBefore, _ := st.GetManagedKey(ctx, z, "default")
		if mkBefore.Data.CurrentVersion != 3 {
			t.Fatalf("expected CurrentVersion=3 after RotateManagedKey, got %d", mkBefore.Data.CurrentVersion)
		}

		_, _, certPEM := mustSignTestCertPEM(t, stagedKey, []string{"example.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
		parsed, err := parseAndValidateZoneCertChain(certPEM, z, now, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := coord.promoteIssuedCertificate(ctx, z, "default", "testca", "", "https://ca/order/1", "https://ca/cert/1", parsed, stagedKey, signingKeyPlan{
			keyZone:        z,
			keyID:          "default",
			keyVersion:     2,
			previousKeyVer: 1,
			staged:         true,
			rotationReason: "rotate_on_renew",
		}); err != nil {
			t.Fatalf("promoteIssuedCertificate: %v", err)
		}

		mkAfter, _ := st.GetManagedKey(ctx, z, "default")
		if mkAfter.Data.CurrentVersion != 3 {
			t.Fatalf("CurrentVersion regressed from 3 to %d!", mkAfter.Data.CurrentVersion)
		}
		v2After, _ := st.GetManagedKeyVersion(ctx, z, "default", 2)
		if v2After.Data.Status != store.ManagedKeyStatusRetired {
			t.Fatalf("expected superseded staged v2 marked retired, got %s", v2After.Data.Status)
		}
		v3After, _ := st.GetManagedKeyVersion(ctx, z, "default", 3)
		if v3After.Data.Status != store.ManagedKeyStatusActive {
			t.Fatalf("expected v3 to remain active, got %s", v3After.Data.Status)
		}
		certRec, _ := st.GetZoneCertificate(ctx, z, "default")
		if certRec.Data.KeyVersion != 2 || certRec.Data.CurrentVersion != 1 {
			t.Fatalf("expected cert pointing to its signing key v2, got %+v", certRec.Data)
		}
	})

	// 4. [M6, M7 & Low #6] checkLocalCAA default dns-01 + meta.caaIdentities fallback,
	// ARI failure backoff (NextARICheckAt), client+directory caching (15m TTL),
	// active status preservation vs error when expired, and certLocks pruning.
	t.Run("M6_M7_Low6_CAAFallback_ARIBackoff_Cache_StatusAndLocks", func(t *testing.T) {
		st := openTestCertStore(t)
		z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})
		ctx := context.Background()
		now := time.Date(2026, 12, 31, 19, 0, 0, 0, time.UTC)
		ca := newCoordTestACME(t, st, z, func() time.Time { return now })
		ca.certLifetime = 10 * 24 * time.Hour

		var clientCreations atomic.Int32
		profileCAA := []string(nil) // intentionally empty to test meta.caaIdentities fallback!
		coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
			Store:        st,
			Now:          func() time.Time { return now },
			PollInterval: 5 * time.Millisecond,
			Config: func() config.ZoneCertificatesConfig {
				return config.ZoneCertificatesConfig{
					Enabled:                true,
					DefaultProfile:         "ca1",
					DefaultIncludeApex:     true,
					DefaultIncludeWildcard: false,
					RequireQuorum:          false,
					DelegationCheck:        config.DelegationCheckConfig{Mode: config.DelegationCheckDisabled},
					Profiles: map[string]config.ZoneCertProfileConfig{
						"ca1": {
							Directory:     ca.server.URL + "/directory",
							AcceptTerms:   true,
							CAAIdentities: profileCAA,
							// ChallengeType intentionally empty -> must default to "dns-01"!
						},
					},
				}
			},
			NewACMEClient: func(_ string, p config.ZoneCertProfileConfig) (*ZoneACMEClient, error) {
				clientCreations.Add(1)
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

		// Add CAA requiring test-ca.example with validationmethods=dns-01 (tests default "dns-01" + meta.caaIdentities fallback!).
		caaRData := encodeCAARDataForTest(0, "issue", "test-ca.example; validationmethods=dns-01")
		caaSet, _ := dns.NewRRset(z, dns.TypeCAA, 300, [][]byte{caaRData})
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items:  []store.EditItem{{Key: store.RRsetKey(z, z, dns.TypeCAA), Value: store.Value{RRset: &caaSet}}},
		}); err != nil {
			t.Fatal(err)
		}

		noWild := false
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			Profile:         "ca1",
			IncludeWildcard: &noWild,
		}); err != nil {
			t.Fatal(err)
		}

		if err := coord.ReconcileOne(ctx, z, "default"); err != nil {
			t.Fatalf("expected CAA allowed via default dns-01 + directory meta.caaIdentities, got %v", err)
		}
		// Client and directory must have been fetched only once and reused!
		if clientCreations.Load() != 1 || ca.dirCalls.Load() != 1 {
			t.Fatalf("expected 1 client creation and 1 directory fetch (cached), got clients=%d dirs=%d", clientCreations.Load(), ca.dirCalls.Load())
		}

		// [M6] Neither profile nor directory defines caaIdentities: non-deny CAA must NOT falsely block,
		// while universal deny `issue ";"` MUST still block!
		ca.mu.Lock()
		ca.dirOmitCAA = true
		ca.mu.Unlock()
		now = now.Add(16 * time.Minute) // expire 15m directory cache
		servedZone := st.Zones().Find(z, dns.TypeSOA)
		certRec, _ := st.GetZoneCertificate(ctx, z, "default")
		if err := coord.checkLocalCAA(ctx, servedZone, []string{"example.com"}, certRec.Data, "ca1", config.ZoneCertProfileConfig{Directory: ca.server.URL + "/directory"}, ""); err != nil {
			t.Fatalf("expected no false caa_blocked when neither profile nor directory advertises caaIdentities, got %v", err)
		}
		if ca.dirCalls.Load() != 2 {
			t.Fatalf("expected directory cache refresh after 16m, got %d dir calls", ca.dirCalls.Load())
		}

		// Universal deny `;` blocks even without caaIdentities.
		denySet, _ := dns.NewRRset(z, dns.TypeCAA, 300, [][]byte{encodeCAARDataForTest(0, "issue", ";")})
		curCAA, _ := st.Item(ctx, store.RRsetKey(z, z, dns.TypeCAA))
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items:  []store.EditItem{{Key: store.RRsetKey(z, z, dns.TypeCAA), Base: curCAA.Version, Value: store.Value{RRset: &denySet}}},
		}); err != nil {
			t.Fatal(err)
		}
		servedZone = st.Zones().Find(z, dns.TypeSOA)
		if err := coord.checkLocalCAA(ctx, servedZone, []string{"example.com"}, certRec.Data, "ca1", config.ZoneCertProfileConfig{Directory: ca.server.URL + "/directory"}, ""); err == nil {
			t.Fatal("expected universal deny CAA ';' to block even without caaIdentities")
		}
		// Remove CAA for subsequent ARI/status tests.
		curCAA, _ = st.Item(ctx, store.RRsetKey(z, z, dns.TypeCAA))
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items:  []store.EditItem{{Key: store.RRsetKey(z, z, dns.TypeCAA), Base: curCAA.Version}},
		}); err != nil {
			t.Fatal(err)
		}

		// [M7] ARI returns HTTP 403 with Retry-After: 14400 -> NextARICheckAt persisted,
		// preventing repeated /renewal-info calls on subsequent 5-minute reconciles!
		ca.mu.Lock()
		ca.ariStatus = http.StatusForbidden
		ca.ariRetryAfter = "14400"
		ca.mu.Unlock()
		ca.ariCalls.Store(0)

		if err := coord.ReconcileOne(ctx, z, "default"); err != nil {
			t.Fatalf("ReconcileOne with 403 ARI failed: %v", err)
		}
		if ca.ariCalls.Load() != 1 {
			t.Fatalf("expected 1 ARI attempt, got %d", ca.ariCalls.Load())
		}
		rec, _ := st.GetZoneCertificate(ctx, z, "default")
		if rec.Data.NextARICheckAt == nil || !rec.Data.NextARICheckAt.Equal(now.Add(4*time.Hour)) {
			t.Fatalf("expected NextARICheckAt = now+4h, got %+v", rec.Data.NextARICheckAt)
		}

		// 30 minutes later: ReconcileOne must NOT hit /renewal-info again!
		now = now.Add(30 * time.Minute)
		if err := coord.ReconcileOne(ctx, z, "default"); err != nil {
			t.Fatalf("ReconcileOne during ARI backoff failed: %v", err)
		}
		if ca.ariCalls.Load() != 1 {
			t.Fatalf("ARI backoff violated: expected still 1 ARI call, got %d", ca.ariCalls.Load())
		}

		// [Low #6] Renewal failure while cert is still valid preserves Status: active;
		// once cert expires, failure transitions Status to error!
		ca.mu.Lock()
		ca.failChallengeOnce = true
		ca.mu.Unlock()
		if err := coord.RenewNow(ctx, z, "default"); !errors.Is(err, ErrChallengeFailed) {
			t.Fatalf("expected ErrChallengeFailed, got %v", err)
		}
		rec, _ = st.GetZoneCertificate(ctx, z, "default")
		if rec.Data.Status != store.ZoneCertStatusActive || rec.Data.LastErrorCode != "challenge_failed" || rec.Data.NextAttemptAt == nil {
			t.Fatalf("valid cert renewal failure must preserve Status: active, got %+v", rec.Data)
		}

		// Advance clock past NotAfter (expired!) -> failure must transition Status to error.
		now = rec.Data.NotAfter.Add(time.Hour)
		ca.mu.Lock()
		ca.failChallengeOnce = true
		ca.mu.Unlock()
		if err := coord.RenewNow(ctx, z, "default"); !errors.Is(err, ErrChallengeFailed) {
			t.Fatalf("expected ErrChallengeFailed when expired, got %v", err)
		}
		rec, _ = st.GetZoneCertificate(ctx, z, "default")
		if rec.Data.Status != store.ZoneCertStatusError {
			t.Fatalf("expired cert failure must set Status: error, got %s", rec.Data.Status)
		}

		// [Low #6] Verify certLocks and acctLocks are pruned to empty when idle!
		coord.locksMu.Lock()
		certLockCount := len(coord.certLocks)
		acctLockCount := len(coord.acctLocks)
		coord.locksMu.Unlock()
		if certLockCount != 0 || acctLockCount != 0 {
			t.Fatalf("expected idle certLocks and acctLocks pruned to 0, got certLocks=%d acctLocks=%d", certLockCount, acctLockCount)
		}
	})
}

func encodeCAARDataForTest(flags uint8, tag, value string) []byte {
	tagLen := min(len(tag), 255)
	out := make([]byte, 0, 2+tagLen+len(value))
	out = append(out, flags, byte(tagLen))
	out = append(out, tag[:tagLen]...)
	out = append(out, value...)
	return out
}

func TestZoneCertCoordinatorTask164PerCertChallengeCleanup(t *testing.T) {
	// [Médio R1] Two certificates in the same zone (default + mail.example.com) both in
	// DeferredRetryError (phase == "challenge"): resuming/cleaning default must NOT delete
	// mail.example.com's deferred challenge TXTs (or another cert's TXT on the same FQDN),
	// and mail.example.com must complete issuance on resume without opening a second order.
	t.Run("R1_TwoDeferredCertsSameZoneIsolatedCleanup", func(t *testing.T) {
		st := openTestCertStore(t)
		z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})
		ctx := context.Background()
		now := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)

		// Add A record for mail.example.com so the record-scoped certificate is active.
		mailName := mustParseDNSName(t, "mail.example.com.")
		aSet, err := dns.NewRRset(mailName, dns.TypeA, 300, [][]byte{{192, 0, 2, 10}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items:  []store.EditItem{{Key: store.RRsetKey(z, mailName, dns.TypeA), Value: store.Value{RRset: &aSet}}},
		}); err != nil {
			t.Fatal(err)
		}

		ca := newCoordTestACME(t, st, z, func() time.Time { return now })
		ca.deferOnChallenge = 2 // both default and mail.example.com defer on RespondChallenge

		ariOff := false
		coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
			Store:             st,
			Now:               func() time.Time { return now },
			MaxInlinePollWait: 15 * time.Second,
			PollInterval:      5 * time.Millisecond,
			Config: func() config.ZoneCertificatesConfig {
				return config.ZoneCertificatesConfig{
					Enabled:                true,
					DefaultProfile:         "slowca",
					DefaultIncludeApex:     true,
					DefaultIncludeWildcard: false,
					RequireQuorum:          false,
					DelegationCheck:        config.DelegationCheckConfig{Mode: config.DelegationCheckDisabled},
					Profiles: map[string]config.ZoneCertProfileConfig{
						"slowca": {
							Directory:     ca.server.URL + "/directory",
							AcceptTerms:   true,
							CAAIdentities: []string{"test-ca.example"},
							ARIEnabled:    &ariOff,
						},
					},
				}
			},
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

		noWild := false
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			Profile:         "slowca",
			IncludeWildcard: &noWild,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := coord.Service().CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
			RecordName: "mail.example.com",
			Enabled:    true,
			Profile:    "slowca",
		}); err != nil {
			t.Fatal(err)
		}

		// 1. Both certificates enter DeferredRetryError during challenge phase.
		if err := coord.ReconcileOne(ctx, z, "default"); !errors.Is(err, ErrACMEDeferredRetry) {
			t.Fatalf("default ReconcileOne = %v, want ErrACMEDeferredRetry", err)
		}
		if err := coord.ReconcileOne(ctx, z, "mail.example.com"); !errors.Is(err, ErrACMEDeferredRetry) {
			t.Fatalf("mail.example.com ReconcileOne = %v, want ErrACMEDeferredRetry", err)
		}
		if ca.orderCalls.Load() != 2 {
			t.Fatalf("expected 2 ACME orders created (1 per cert), got %d", ca.orderCalls.Load())
		}

		selfID := st.ServerID().String()
		defChalName := mustParseDNSName(t, "_acme-challenge.example.com.")
		mailChalName := mustParseDNSName(t, "_acme-challenge.mail.example.com.")

		defTXT, err := st.Item(ctx, store.RRsetKey(z, defChalName, dns.TypeTXT))
		if err != nil || defTXT.Value.RRset == nil || defTXT.Value.Meta == nil {
			t.Fatalf("expected default challenge TXT present, got err=%v", err)
		}
		if !strings.Contains(defTXT.Value.Meta.Comment, selfID+":default:") {
			t.Fatalf("expected cert_id 'default' in marker comment, got %q", defTXT.Value.Meta.Comment)
		}
		mailTXTBefore, err := st.Item(ctx, store.RRsetKey(z, mailChalName, dns.TypeTXT))
		if err != nil || mailTXTBefore.Value.RRset == nil || mailTXTBefore.Value.Meta == nil {
			t.Fatalf("expected mail.example.com challenge TXT present, got err=%v", err)
		}
		if !strings.Contains(mailTXTBefore.Value.Meta.Comment, selfID+":mail.example.com:") {
			t.Fatalf("expected cert_id 'mail.example.com' in marker comment, got %q", mailTXTBefore.Value.Meta.Comment)
		}

		// Also place another cert's deferred TXT onto the exact same FQDN (_acme-challenge.example.com.)
		// to prove same-FQDN per-cert marker isolation.
		var defRecords [][]byte
		for rec := range defTXT.Value.RRset.Records() {
			defRecords = append(defRecords, bytes.Clone(rec.Data))
		}
		defRecords = append(defRecords, encodeTXTRData("shared-other-cert-tok"))
		sharedSet, err := dns.NewRRset(defChalName, dns.TypeTXT, 60, defRecords)
		if err != nil {
			t.Fatal(err)
		}
		sharedComment := appendChallengeMarker(defTXT.Value.Meta.Comment, selfID, "shared-other", []string{"shared-other-cert-tok"})
		if _, err := st.Commit(ctx, store.Edit{
			Source: store.SourceServer,
			Items: []store.EditItem{{
				Key:   store.RRsetKey(z, defChalName, dns.TypeTXT),
				Base:  defTXT.Version,
				Value: store.Value{RRset: &sharedSet, Meta: &store.RRsetMeta{Comment: sharedComment}},
			}},
		}); err != nil {
			t.Fatal(err)
		}

		// 2. Advance past Retry-After and resume ONLY default -> default completes and cleans up ONLY its own TXT!
		now = now.Add(31 * time.Second)
		if err := coord.ReconcileOne(ctx, z, "default"); err != nil {
			t.Fatalf("default resume failed: %v", err)
		}
		defRec, _ := st.GetZoneCertificate(ctx, z, "default")
		if defRec.Data.Status != store.ZoneCertStatusActive || defRec.Data.CurrentVersion != 1 || defRec.Data.PendingOrderURL != "" {
			t.Fatalf("default cert did not complete cleanly: %+v", defRec.Data)
		}

		// Verify mail.example.com's deferred TXT is STILL intact!
		mailTXTAfterDef, err := st.Item(ctx, store.RRsetKey(z, mailChalName, dns.TypeTXT))
		if err != nil || mailTXTAfterDef.Value.RRset == nil || mailTXTAfterDef.Value.RRset.Len() != 1 {
			t.Fatalf("default cleanup wiped mail.example.com deferred TXT! err=%v rrset=%v", err, mailTXTAfterDef.Value.RRset)
		}
		// Verify shared-other's TXT on _acme-challenge.example.com. is ALSO preserved while default's was removed!
		defTXTAfter, err := st.Item(ctx, store.RRsetKey(z, defChalName, dns.TypeTXT))
		if err != nil || defTXTAfter.Value.RRset == nil || defTXTAfter.Value.RRset.Len() != 1 {
			t.Fatalf("expected shared-other TXT preserved on _acme-challenge.example.com., err=%v", err)
		}
		var remVals []string
		for rec := range defTXTAfter.Value.RRset.Records() {
			remVals = append(remVals, decodeWireTXTForTest(rec.Data))
		}
		if !slices.Equal(remVals, []string{"shared-other-cert-tok"}) {
			t.Fatalf("unexpected remaining TXTs on _acme-challenge.example.com.: %v", remVals)
		}
		if defTXTAfter.Value.Meta == nil || strings.Contains(defTXTAfter.Value.Meta.Comment, selfID+":default:") || !strings.Contains(defTXTAfter.Value.Meta.Comment, selfID+":shared-other:") {
			t.Fatalf("unexpected marker comment after default cleanup: %+v", defTXTAfter.Value.Meta)
		}

		// 3. Resume mail.example.com -> completes issuance using its original order and cleans up its own TXT!
		if err := coord.ReconcileOne(ctx, z, "mail.example.com"); err != nil {
			t.Fatalf("mail.example.com resume failed: %v", err)
		}
		if ca.orderCalls.Load() != 2 {
			t.Fatalf("expected no extra ACME order on mail.example.com resume, got %d orders", ca.orderCalls.Load())
		}
		mailRec, _ := st.GetZoneCertificate(ctx, z, "mail.example.com")
		if mailRec.Data.Status != store.ZoneCertStatusActive || mailRec.Data.CurrentVersion != 1 || mailRec.Data.PendingOrderURL != "" {
			t.Fatalf("mail.example.com cert did not complete cleanly: %+v", mailRec.Data)
		}
		if _, err := st.Item(ctx, store.RRsetKey(z, mailChalName, dns.TypeTXT)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected mail.example.com challenge TXT cleaned up on completion, got err=%v", err)
		}
	})

	// [Baixo R2] CleanupOrphanChallenges on startup preserves TXTs belonging to unexpired
	// deferred orders in phase == "challenge" while removing expired, non-challenge-phase,
	// and legacy orphan TXTs for selfID (and always preserving other nodes & external TXTs).
	t.Run("R2_StartupCleanupPreservesActiveDeferredChallengeOrders", func(t *testing.T) {
		st := openTestCertStore(t)
		z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})
		ctx := context.Background()
		now := time.Date(2026, 12, 31, 21, 0, 0, 0, time.UTC)

		coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
			Store: st,
			Now:   func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		// Create certificates with distinct pending order states.
		futureExp := now.Add(1 * time.Hour)
		pastExp := now.Add(-1 * time.Minute)
		noWild := false
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			IncludeWildcard: &noWild,
		}); err != nil {
			t.Fatal(err)
		}
		for _, recName := range []string{"mail.example.com", "sub.example.com", "fin.example.com"} {
			if _, err := coord.Service().CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
				RecordName: recName,
				Enabled:    true,
			}); err != nil {
				t.Fatal(err)
			}
		}

		// Active deferred challenge orders (MUST be preserved on startup):
		coord.persistPendingOrder(ctx, z, "mail.example.com", "https://ca/order/mail", "challenge", &futureExp, 1)
		coord.persistPendingOrder(ctx, z, "sub.example.com", "https://ca/order/sub", "challenge", &futureExp, 1)
		// Expired deferred challenge order (MUST be cleaned up on startup):
		coord.persistPendingOrder(ctx, z, "default", "https://ca/order/expired", "challenge", &pastExp, 1)
		// Unexpired order already in "finalize" phase (any remaining challenge TXT is orphan -> MUST be cleaned up):
		coord.persistPendingOrder(ctx, z, "fin.example.com", "https://ca/order/fin", "finalize", &futureExp, 1)

		selfID := st.ServerID().String()
		otherNodeID := store.ServerID(uint64(st.ServerID()) ^ 0x55aa55aa).String()

		// 1. Standalone active deferred TXT at _acme-challenge.mail.example.com.
		mailChal := mustParseDNSName(t, "_acme-challenge.mail.example.com.")
		mailSet, err := dns.NewRRset(mailChal, dns.TypeTXT, 60, [][]byte{encodeTXTRData("tok-active-mail")})
		if err != nil {
			t.Fatal(err)
		}
		mailComment := appendChallengeMarker("", selfID, "mail.example.com", []string{"tok-active-mail"})

		// 2. Mixed RRset at _acme-challenge.example.com.:
		//    - external-user-txt (user)
		//    - tok-other-node (otherNodeID, default) -> preserve
		//    - tok-active-sub (selfID, sub.example.com) -> preserve (active deferred challenge)
		//    - tok-expired-default (selfID, default) -> clean (expired)
		//    - tok-finalize-orphan (selfID, fin.example.com) -> clean (phase != challenge)
		//    - tok-legacy-orphan (selfID, "") -> clean (legacy format without cert_id)
		apexChal := mustParseDNSName(t, "_acme-challenge.example.com.")
		apexSet, err := dns.NewRRset(apexChal, dns.TypeTXT, 60, [][]byte{
			encodeTXTRData("external-user-txt"),
			encodeTXTRData("tok-other-node"),
			encodeTXTRData("tok-active-sub"),
			encodeTXTRData("tok-expired-default"),
			encodeTXTRData("tok-finalize-orphan"),
			encodeTXTRData("tok-legacy-orphan"),
		})
		if err != nil {
			t.Fatal(err)
		}
		apexComment := "keep-me"
		apexComment = appendChallengeMarker(apexComment, otherNodeID, "default", []string{"tok-other-node"})
		apexComment = appendChallengeMarker(apexComment, selfID, "sub.example.com", []string{"tok-active-sub"})
		apexComment = appendChallengeMarker(apexComment, selfID, "default", []string{"tok-expired-default"})
		apexComment = appendChallengeMarker(apexComment, selfID, "fin.example.com", []string{"tok-finalize-orphan"})
		apexComment = appendChallengeMarker(apexComment, selfID, "", []string{"tok-legacy-orphan"})

		if _, err := st.Commit(ctx, store.Edit{
			Source: store.SourceServer,
			Items: []store.EditItem{
				{
					Key:   store.RRsetKey(z, mailChal, dns.TypeTXT),
					Value: store.Value{RRset: &mailSet, Meta: &store.RRsetMeta{Comment: mailComment}},
				},
				{
					Key:   store.RRsetKey(z, apexChal, dns.TypeTXT),
					Value: store.Value{RRset: &apexSet, Meta: &store.RRsetMeta{Comment: apexComment}},
				},
			},
		}); err != nil {
			t.Fatal(err)
		}

		// Simulate startup orphan cleanup.
		removed, err := coord.CleanupOrphanChallenges(ctx)
		if err != nil || removed != 3 {
			t.Fatalf("CleanupOrphanChallenges = (%d, %v), want (3, nil)", removed, err)
		}

		// Standalone active deferred TXT must remain untouched.
		mailAfter, err := st.Item(ctx, store.RRsetKey(z, mailChal, dns.TypeTXT))
		if err != nil || mailAfter.Value.RRset == nil || mailAfter.Value.RRset.Len() != 1 {
			t.Fatalf("active deferred TXT for mail.example.com was deleted on startup: err=%v", err)
		}
		if mailAfter.Value.Meta == nil || !strings.Contains(mailAfter.Value.Meta.Comment, selfID+":mail.example.com:") {
			t.Fatalf("active deferred marker for mail.example.com altered: %+v", mailAfter.Value.Meta)
		}

		// Mixed RRset must keep external + otherNode + active sub.example.com, and remove the 3 real orphans.
		apexAfter, err := st.Item(ctx, store.RRsetKey(z, apexChal, dns.TypeTXT))
		if err != nil || apexAfter.Value.RRset == nil || apexAfter.Value.RRset.Len() != 3 {
			t.Fatalf("expected 3 TXTs remaining on _acme-challenge.example.com., got err=%v rrset=%v", err, apexAfter.Value.RRset)
		}
		var vals []string
		for rec := range apexAfter.Value.RRset.Records() {
			vals = append(vals, decodeWireTXTForTest(rec.Data))
		}
		for _, want := range []string{"external-user-txt", "tok-other-node", "tok-active-sub"} {
			if !slices.Contains(vals, want) {
				t.Fatalf("missing preserved TXT %q in %v", want, vals)
			}
		}
		for _, unwanted := range []string{"tok-expired-default", "tok-finalize-orphan", "tok-legacy-orphan"} {
			if slices.Contains(vals, unwanted) {
				t.Fatalf("orphan TXT %q was not removed: %v", unwanted, vals)
			}
		}
		if apexAfter.Value.Meta == nil {
			t.Fatal("expected preserved metadata on _acme-challenge.example.com.")
		}
		gotComment := apexAfter.Value.Meta.Comment
		if !strings.HasPrefix(gotComment, "keep-me | ") ||
			!strings.Contains(gotComment, otherNodeID+":default:") ||
			!strings.Contains(gotComment, selfID+":sub.example.com:") ||
			strings.Contains(gotComment, selfID+":default:") ||
			strings.Contains(gotComment, selfID+":fin.example.com:") {
			t.Fatalf("unexpected marker comment after startup cleanup: %q", gotComment)
		}
	})
}

func TestZoneCertCoordinatorRecreateAfterDeleteKeepHistory(t *testing.T) {
	newCoordEnv := func(t *testing.T) (*store.Store, dns.Name, *ZoneCertCoordinator, *coordTestACME, time.Time) {
		t.Helper()
		st := openTestCertStore(t)
		z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})
		now := time.Date(2027, 1, 1, 4, 0, 0, 0, time.UTC)
		ca := newCoordTestACME(t, st, z, func() time.Time { return now })

		quorum := &stubQuorumProvider{
			quorum: usync.QuorumStatus{SelfID: st.ServerID(), SelfReady: true, ConnectedSynced: 0, TotalServers: 1, HasQuorum: true},
		}
		cfgFn := func() config.ZoneCertificatesConfig {
			return config.ZoneCertificatesConfig{
				Enabled:                true,
				DefaultProfile:         "testca",
				DefaultIncludeApex:     true,
				DefaultIncludeWildcard: false,
				RequireQuorum:          false,
				DelegationCheck: config.DelegationCheckConfig{
					Mode: config.DelegationCheckDisabled,
				},
				Profiles: map[string]config.ZoneCertProfileConfig{
					"testca": {
						Directory:           ca.server.URL + "/directory",
						AcceptTerms:         true,
						ChallengeType:       config.ACMEChallengeDNS01,
						AccountKeyAlgorithm: "ecdsa-p256",
						DefaultKeyAlgorithm: "ecdsa-p256",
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
			TXTPropagateTries:  1,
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
		return st, z, coord, ca, now
	}

	t.Run("ACME_ZoneCert_RecreateAfterKeepHistory", func(t *testing.T) {
		ctx := context.Background()
		st, z, coord, _, _ := newCoordEnv(t)
		noWild := false

		// 1. Configure and issue v1 via ACME.
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			IncludeWildcard: &noWild,
		}); err != nil {
			t.Fatalf("ConfigureZoneCertificate initial: %v", err)
		}
		if err := coord.ReconcileOne(ctx, z, store.DefaultZoneCertID); err != nil {
			t.Fatalf("ReconcileOne v1: %v", err)
		}

		cert1, err := st.GetZoneCertificate(ctx, z, store.DefaultZoneCertID)
		if err != nil {
			t.Fatalf("GetZoneCertificate v1: %v", err)
		}
		if cert1.Data.Status != store.ZoneCertStatusActive || cert1.Data.CurrentVersion != 1 || cert1.Data.NextVersion != 2 {
			t.Fatalf("unexpected v1 state: status=%s cur=%d next=%d err=%q", cert1.Data.Status, cert1.Data.CurrentVersion, cert1.Data.NextVersion, cert1.Data.LastError)
		}
		v1Before, err := st.GetZoneCertificateVersion(ctx, z, store.DefaultZoneCertID, 1)
		if err != nil {
			t.Fatalf("GetZoneCertificateVersion v1: %v", err)
		}

		// 2. Delete with keep_history=true: removes KindZoneCertificate, preserves v1.
		if err := coord.Service().DeleteZoneCertificate(ctx, z, store.DefaultZoneCertID, true, EditActor{Author: "admin"}); err != nil {
			t.Fatalf("DeleteZoneCertificate(keepHistory=true): %v", err)
		}
		if _, err := st.GetZoneCertificate(ctx, z, store.DefaultZoneCertID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound after delete, got %v", err)
		}

		// 3. Recreate same cert_id: NextVersion must initialize past preserved history (2).
		recreated, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			IncludeWildcard: &noWild,
		})
		if err != nil {
			t.Fatalf("ConfigureZoneCertificate recreate: %v", err)
		}
		if recreated.Data.CurrentVersion != 0 || recreated.Data.NextVersion != 2 {
			t.Fatalf("recreated cert versions = (cur=%d, next=%d), want (0, 2)", recreated.Data.CurrentVersion, recreated.Data.NextVersion)
		}

		// 4. Issue again via ACME: must promote cleanly as v2 while preserving v1 intact.
		if err := coord.ReconcileOne(ctx, z, store.DefaultZoneCertID); err != nil {
			t.Fatalf("ReconcileOne v2: %v", err)
		}
		cert2, err := st.GetZoneCertificate(ctx, z, store.DefaultZoneCertID)
		if err != nil {
			t.Fatalf("GetZoneCertificate v2: %v", err)
		}
		if cert2.Data.Status != store.ZoneCertStatusActive || cert2.Data.CurrentVersion != 2 || cert2.Data.NextVersion != 3 {
			t.Fatalf("unexpected v2 state: status=%s cur=%d next=%d err=%q", cert2.Data.Status, cert2.Data.CurrentVersion, cert2.Data.NextVersion, cert2.Data.LastError)
		}

		versions, err := st.ListZoneCertificateVersions(ctx, z, store.DefaultZoneCertID)
		if err != nil {
			t.Fatalf("ListZoneCertificateVersions: %v", err)
		}
		if len(versions) != 2 || versions[0].CertVersion != 1 || versions[1].CertVersion != 2 {
			t.Fatalf("expected versions [1, 2], got %d versions", len(versions))
		}
		if versions[0].Data.Serial != v1Before.Data.Serial || versions[0].Data.ETag != v1Before.Data.ETag || versions[0].Data.CertPEM != v1Before.Data.CertPEM {
			t.Fatalf("v1 was modified during recreate promotion: got serial=%s etag=%s, want serial=%s etag=%s",
				versions[0].Data.Serial, versions[0].Data.ETag, v1Before.Data.Serial, v1Before.Data.ETag)
		}
		if versions[1].Data.Serial == v1Before.Data.Serial {
			t.Fatalf("expected v2 to have a distinct serial from v1 (%s)", v1Before.Data.Serial)
		}
	})

	t.Run("ACME_RecordCert_RecreateAfterKeepHistory_AndStaleNextVersion", func(t *testing.T) {
		ctx := context.Background()
		st, z, coord, _, _ := newCoordEnv(t)

		// Add A record for app.example.com. so record-scoped ACME issuance is eligible.
		appName := mustParseDNSName(t, "app.example.com.")
		appA, err := dns.NewRRset(appName, dns.TypeA, 300, [][]byte{{192, 0, 2, 10}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Commit(ctx, store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items:  []store.EditItem{{Key: store.RRsetKey(z, appName, dns.TypeA), Value: store.Value{RRset: &appA}}},
		}); err != nil {
			t.Fatal(err)
		}

		// 1. Create record cert and issue v1.
		recCert, err := coord.Service().CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
			RecordName: "app.example.com",
			Enabled:    true,
		})
		if err != nil {
			t.Fatalf("CreateRecordCertificate initial: %v", err)
		}
		if err := coord.ReconcileOne(ctx, z, recCert.CertID); err != nil {
			t.Fatalf("ReconcileOne v1: %v", err)
		}
		v1Before, err := st.GetZoneCertificateVersion(ctx, z, recCert.CertID, 1)
		if err != nil {
			t.Fatalf("GetZoneCertificateVersion v1: %v", err)
		}

		// 2. Delete with keep_history=true and recreate with same cert_id.
		if err := coord.Service().DeleteZoneCertificate(ctx, z, recCert.CertID, true, EditActor{Author: "admin"}); err != nil {
			t.Fatalf("DeleteZoneCertificate(keepHistory=true): %v", err)
		}
		recreated, err := coord.Service().CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
			RecordName: "app.example.com",
			Enabled:    true,
		})
		if err != nil {
			t.Fatalf("CreateRecordCertificate recreate: %v", err)
		}
		if recreated.Data.NextVersion != 2 {
			t.Fatalf("recreated record cert NextVersion = %d, want 2", recreated.Data.NextVersion)
		}

		// 3. Simulate a pre-fix record with NextVersion=0 to verify promoteIssuedCertificate
		// defensively inspects ListZoneCertificateVersions as well.
		staleData := recreated.Data
		staleData.NextVersion = 0
		staleItem, err := store.ZoneCertificateEditItem(z, recreated.CertID, staleData, recreated.Version)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Commit(ctx, store.Edit{Source: store.SourceServer, Items: []store.EditItem{staleItem}}); err != nil {
			t.Fatal(err)
		}

		if err := coord.ReconcileOne(ctx, z, recreated.CertID); err != nil {
			t.Fatalf("ReconcileOne v2: %v", err)
		}
		cert2, err := st.GetZoneCertificate(ctx, z, recreated.CertID)
		if err != nil {
			t.Fatal(err)
		}
		if cert2.Data.Status != store.ZoneCertStatusActive || cert2.Data.CurrentVersion != 2 || cert2.Data.NextVersion != 3 {
			t.Fatalf("unexpected v2 state: status=%s cur=%d next=%d err=%q", cert2.Data.Status, cert2.Data.CurrentVersion, cert2.Data.NextVersion, cert2.Data.LastError)
		}
		v1After, err := st.GetZoneCertificateVersion(ctx, z, recreated.CertID, 1)
		if err != nil {
			t.Fatalf("v1 lost: %v", err)
		}
		if v1After.Data.ETag != v1Before.Data.ETag {
			t.Fatalf("v1 ETag changed: got %s, want %s", v1After.Data.ETag, v1Before.Data.ETag)
		}
	})

	t.Run("PrepareSigningKey_AdvancesPastRetainedKeyVersions", func(t *testing.T) {
		ctx := context.Background()
		st, z, coord, _, now := newCoordEnv(t)

		rotate := true
		noWild := false
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			IncludeWildcard: &noWild,
			KeyID:           "rot-hist-key",
			RotateOnRenew:   &rotate,
		}); err != nil {
			t.Fatalf("ConfigureZoneCertificate: %v", err)
		}

		// Inject a retained retired KindManagedKeyVersion v2 while ManagedKey still has NextVersion=2.
		orphanKey, err := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer orphanKey.Clear()
		orphanData, orphanPriv, err := buildManagedKeyVersionPayloads("rot-hist-key", 2, orphanKey, store.ManagedKeyStatusRetired, false, "retained_history", now)
		if err != nil {
			t.Fatal(err)
		}
		defer orphanPriv.Clear()
		orphanItem, err := store.ManagedKeyVersionEditItem(z, "rot-hist-key", 2, orphanData, &orphanPriv, store.Version{})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(orphanItem.Private.Reveal())
		if _, err := st.Commit(ctx, store.Edit{Source: store.SourceServer, Items: []store.EditItem{orphanItem}}); err != nil {
			t.Fatal(err)
		}

		// ACME issuance with RotateOnRenew=true must stage and promote key v3 instead of colliding on v2.
		if err := coord.ReconcileOne(ctx, z, store.DefaultZoneCertID); err != nil {
			t.Fatalf("ReconcileOne with retained key v2: %v", err)
		}
		certRec, err := st.GetZoneCertificate(ctx, z, store.DefaultZoneCertID)
		if err != nil {
			t.Fatal(err)
		}
		if certRec.Data.Status != store.ZoneCertStatusActive || certRec.Data.KeyVersion != 3 {
			t.Fatalf("expected active cert with KeyVersion=3, got status=%s keyVer=%d err=%q", certRec.Data.Status, certRec.Data.KeyVersion, certRec.Data.LastError)
		}
		mkRec, err := st.GetManagedKey(ctx, z, "rot-hist-key")
		if err != nil {
			t.Fatal(err)
		}
		if mkRec.Data.CurrentVersion != 3 || mkRec.Data.NextVersion != 4 {
			t.Fatalf("expected ManagedKey cur=3 next=4, got cur=%d next=%d", mkRec.Data.CurrentVersion, mkRec.Data.NextVersion)
		}
		kvers, err := st.ListManagedKeyVersions(ctx, z, "rot-hist-key")
		if err != nil || len(kvers) != 3 {
			t.Fatalf("expected 3 preserved key versions (v1, v2, v3), got %d err=%v", len(kvers), err)
		}
	})
}

type countingRoundTripper struct {
	base  http.RoundTripper
	calls *atomic.Int32
}

func (c countingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return c.base.RoundTrip(req)
}

func TestZoneCertCoordinatorDisabledAndManualGuards(t *testing.T) {
	ctx := context.Background()
	st := openTestCertStore(t)
	z := mustCreatePrimaryZone(t, st, "example.com.", store.ZoneData{})
	now := time.Date(2027, 1, 1, 6, 0, 0, 0, time.UTC)
	ca := newCoordTestACME(t, st, z, func() time.Time { return now })

	var (
		mu          sync.Mutex
		enabled     = true
		acceptTerms = true
		httpCalls   atomic.Int32
	)
	cfgFn := func() config.ZoneCertificatesConfig {
		mu.Lock()
		en := enabled
		at := acceptTerms
		mu.Unlock()
		return config.ZoneCertificatesConfig{
			Enabled:                en,
			DefaultProfile:         "testca",
			DefaultIncludeApex:     true,
			DefaultIncludeWildcard: false,
			RequireQuorum:          false,
			DelegationCheck: config.DelegationCheckConfig{
				Mode: config.DelegationCheckDisabled,
			},
			Profiles: map[string]config.ZoneCertProfileConfig{
				"testca": {
					Directory:           ca.server.URL + "/directory",
					AcceptTerms:         at,
					ChallengeType:       config.ACMEChallengeDNS01,
					AccountKeyAlgorithm: "ecdsa-p256",
					DefaultKeyAlgorithm: "ecdsa-p256",
				},
				"emptyca": {
					Directory:           ca.server.URL + "/directory",
					AcceptTerms:         at,
					ChallengeType:       config.ACMEChallengeDNS01,
					AccountKeyAlgorithm: "ecdsa-p256",
					DefaultKeyAlgorithm: "ecdsa-p256",
				},
			},
		}
	}

	baseClient := ca.server.Client()
	trackedClient := &http.Client{
		Transport: countingRoundTripper{
			base:  baseClient.Transport,
			calls: &httpCalls,
		},
	}

	coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
		Store:              st,
		Config:             cfgFn,
		Now:                func() time.Time { return now },
		PollInterval:       5 * time.Millisecond,
		TXTPropagateWait:   5 * time.Millisecond,
		TXTPropagateTries:  1,
		ReplicationTimeout: 50 * time.Millisecond,
		NewACMEClient: func(_ string, p config.ZoneCertProfileConfig) (*ZoneACMEClient, error) {
			return NewZoneACMEClient(ZoneACMEClientConfig{
				DirectoryURL:         p.Directory,
				HTTPClient:           trackedClient,
				AllowPrivateARIHosts: true,
				Now:                  func() time.Time { return now },
			})
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Setup: issue a real ACME default certificate so an active ACME version and stored
	// ACME account both exist (meaning unguarded Revoke/RollAccountKey/RenewNow would hit ACME).
	noWild := false
	if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
		Enabled:         true,
		Profile:         "testca",
		IncludeWildcard: &noWild,
	}); err != nil {
		t.Fatalf("ConfigureZoneCertificate: %v", err)
	}
	if err := coord.RenewNow(ctx, z, store.DefaultZoneCertID); err != nil {
		t.Fatalf("initial ACME issuance: %v", err)
	}
	if httpCalls.Load() == 0 {
		t.Fatal("expected initial ACME issuance to make HTTP calls to mock CA")
	}

	// Setup: create and upload a manual-mode record certificate.
	manualECKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manualPrivDER, err := x509.MarshalPKCS8PrivateKey(manualECKey)
	if err != nil {
		t.Fatal(err)
	}
	manualPrivPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: manualPrivDER})
	manualTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(999),
		Subject:      pkix.Name{CommonName: "manual.example.com"},
		DNSNames:     []string{"manual.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	manualDER, err := x509.CreateCertificate(rand.Reader, manualTmpl, manualTmpl, &manualECKey.PublicKey, manualECKey)
	if err != nil {
		t.Fatal(err)
	}
	manualCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: manualDER})

	if _, err := coord.Service().CreateRecordCertificate(ctx, z, CreateRecordCertRequest{
		RecordName: "manual.example.com",
		Mode:       store.ZoneCertModeManual,
		Enabled:    true,
	}); err != nil {
		t.Fatalf("CreateRecordCertificate(manual): %v", err)
	}
	if _, _, err := coord.Service().UploadManualCertificate(ctx, z, "manual.example.com", UploadManualCertRequest{
		CertPEM:       manualCertPEM,
		PrivateKeyPEM: manualPrivPEM,
	}); err != nil {
		t.Fatalf("UploadManualCertificate(manual): %v", err)
	}

	resetHTTP := func() { httpCalls.Store(0) }
	assertZeroHTTP := func(t *testing.T, op string) {
		t.Helper()
		if got := httpCalls.Load(); got != 0 {
			t.Fatalf("%s made %d HTTP calls to ACME server, want 0", op, got)
		}
	}

	t.Run("EnabledFalse", func(t *testing.T) {
		mu.Lock()
		enabled = false
		acceptTerms = true
		mu.Unlock()

		resetHTTP()
		if err := coord.Revoke(ctx, z, store.DefaultZoneCertID, RevokeZoneCertRequest{Reason: "superseded"}); !errors.Is(err, ErrACMEProfileNotActive) {
			t.Fatalf("Revoke with Enabled=false = %v, want ErrACMEProfileNotActive", err)
		}
		assertZeroHTTP(t, "Revoke(Enabled=false)")

		resetHTTP()
		if _, err := coord.RollAccountKey(ctx, "testca", "ecdsa-p384"); !errors.Is(err, ErrACMEProfileNotActive) {
			t.Fatalf("RollAccountKey with Enabled=false = %v, want ErrACMEProfileNotActive", err)
		}
		assertZeroHTTP(t, "RollAccountKey(Enabled=false)")

		resetHTTP()
		if err := coord.RenewNow(ctx, z, store.DefaultZoneCertID); !errors.Is(err, ErrACMEProfileNotActive) {
			t.Fatalf("RenewNow with Enabled=false = %v, want ErrACMEProfileNotActive", err)
		}
		assertZeroHTTP(t, "RenewNow(Enabled=false)")

		resetHTTP()
		if err := coord.ReconcileOne(ctx, z, store.DefaultZoneCertID); !errors.Is(err, ErrACMEProfileNotActive) {
			t.Fatalf("ReconcileOne with Enabled=false = %v, want ErrACMEProfileNotActive", err)
		}
		assertZeroHTTP(t, "ReconcileOne(Enabled=false)")
	})

	t.Run("AcceptTermsFalse", func(t *testing.T) {
		mu.Lock()
		enabled = true
		acceptTerms = false
		mu.Unlock()

		resetHTTP()
		if err := coord.Revoke(ctx, z, store.DefaultZoneCertID, RevokeZoneCertRequest{Reason: "superseded"}); !errors.Is(err, ErrACMEProfileNotActive) {
			t.Fatalf("Revoke with AcceptTerms=false = %v, want ErrACMEProfileNotActive", err)
		}
		assertZeroHTTP(t, "Revoke(AcceptTerms=false)")

		resetHTTP()
		if _, err := coord.RollAccountKey(ctx, "testca", "ecdsa-p384"); !errors.Is(err, ErrACMEProfileNotActive) {
			t.Fatalf("RollAccountKey with AcceptTerms=false = %v, want ErrACMEProfileNotActive", err)
		}
		assertZeroHTTP(t, "RollAccountKey(AcceptTerms=false)")

		resetHTTP()
		if err := coord.RenewNow(ctx, z, store.DefaultZoneCertID); !errors.Is(err, ErrACMEProfileNotActive) {
			t.Fatalf("RenewNow with AcceptTerms=false = %v, want ErrACMEProfileNotActive", err)
		}
		assertZeroHTTP(t, "RenewNow(AcceptTerms=false)")
	})

	t.Run("ManualCertificateMode", func(t *testing.T) {
		mu.Lock()
		enabled = true
		acceptTerms = true
		mu.Unlock()

		resetHTTP()
		if err := coord.Revoke(ctx, z, "manual.example.com", RevokeZoneCertRequest{Reason: "superseded"}); !errors.Is(err, ErrZoneCertDisabled) {
			t.Fatalf("Revoke on manual cert = %v, want ErrZoneCertDisabled", err)
		}
		assertZeroHTTP(t, "Revoke(mode=manual)")

		resetHTTP()
		if err := coord.RenewNow(ctx, z, "manual.example.com"); !errors.Is(err, ErrZoneCertDisabled) {
			t.Fatalf("RenewNow on manual cert = %v, want ErrZoneCertDisabled", err)
		}
		assertZeroHTTP(t, "RenewNow(mode=manual)")
	})

	t.Run("RollAccountKeyWithoutStoredAccount", func(t *testing.T) {
		mu.Lock()
		enabled = true
		acceptTerms = true
		mu.Unlock()

		resetHTTP()
		if _, err := coord.RollAccountKey(ctx, "emptyca", "ecdsa-p384"); !errors.Is(err, ErrNoACMEAccount) {
			t.Fatalf("RollAccountKey without account = %v, want ErrNoACMEAccount", err)
		}
		assertZeroHTTP(t, "RollAccountKey(no account)")
	})
}

type fakeProtocolAwareQuorum struct {
	stubQuorumProvider
	v5Peers             []store.ServerID
	minProtoRequested   int
	waitForVersionCalls int
	lastWaitVersion     store.Version
	waitLegacyCalls     int
}

func (f *fakeProtocolAwareQuorum) SyncedPeerIDsForProtocol(minProto int) []store.ServerID {
	f.minProtoRequested = minProto
	return f.v5Peers
}

func (f *fakeProtocolAwareQuorum) WaitPeerReplication(ctx context.Context, origin store.ServerID, seq uint64) error {
	f.waitLegacyCalls++
	return f.stubQuorumProvider.WaitPeerReplication(ctx, origin, seq)
}

func (f *fakeProtocolAwareQuorum) WaitPeerReplicationForVersion(ctx context.Context, origin store.ServerID, seq uint64, ver store.Version) error {
	f.waitForVersionCalls++
	f.lastWaitVersion = ver
	return f.stubQuorumProvider.WaitPeerReplication(ctx, origin, seq)
}

func TestTask174AuditFrontAAndBCoordinatorFixes(t *testing.T) {
	// 1. [MÉDIO-2] resolveAccountKeyAlgorithm decouples "auto" from PQCLeafSupported.
	t.Run("M2_ResolveAccountKeyAlgorithm", func(t *testing.T) {
		cases := []struct {
			name string
			alg  string
			cfg  config.ZoneCertProfileConfig
			want AsymmetricAlgorithm
		}{
			{
				name: "GTS_prod_auto_pqcLeafFalse",
				alg:  "auto",
				cfg:  config.ZoneCertProfileConfig{Directory: "https://dv.acme-v02.api.pki.goog/directory", PQCLeafSupported: false},
				want: AlgMLDSA65,
			},
			{
				name: "GTS_staging_empty_auto",
				alg:  "",
				cfg:  config.ZoneCertProfileConfig{Directory: "https://dv.acme-v02.test-api.pki.goog/directory", PQCLeafSupported: false},
				want: AlgMLDSA65,
			},
			{
				name: "LE_staging_auto",
				alg:  "auto",
				cfg:  config.ZoneCertProfileConfig{Directory: "https://acme-staging-v02.api.letsencrypt.org/directory"},
				want: AlgMLDSA44,
			},
			{
				name: "LE_prod_auto",
				alg:  "auto",
				cfg:  config.ZoneCertProfileConfig{Directory: "https://acme-v02.api.letsencrypt.org/directory"},
				want: AlgECDSAP384,
			},
			{
				name: "EJBCA_pqcLeafTrue_auto_uses_ecdsa_p384",
				alg:  "auto",
				cfg:  config.ZoneCertProfileConfig{Directory: "https://ejbca.internal/ejbca/acme/directory", PQCLeafSupported: true},
				want: AlgECDSAP384,
			},
			{
				name: "explicit_mldsa65_honored",
				alg:  "ml-dsa-65",
				cfg:  config.ZoneCertProfileConfig{Directory: "https://stepca.internal/acme/acme/directory", AccountKeyAlgorithm: "ml-dsa-65"},
				want: AlgMLDSA65,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := resolveAccountKeyAlgorithm(tc.alg, tc.cfg)
				if err != nil || got != tc.want {
					t.Fatalf("resolveAccountKeyAlgorithm(%q, %s) = (%q, %v), want (%q, nil)", tc.alg, tc.cfg.Directory, got, err, tc.want)
				}
			})
		}
	})

	// 2. [ALTO-2 + BAIXO-1] Multi-SAN order [zone, *.zone] where 1st RespondChallenge returns
	// Retry-After: 30 and 2nd returns Retry-After: 45 MUST trigger BOTH challenges, accumulate
	// max retryAfter (45s), preserve TXTs, keep Status=issuing, FailureCount=0, no error metric,
	// and complete issuance on resume!
	t.Run("A2_MultiSANDeferredChallengeTriggersAllAndPreservesStatus", func(t *testing.T) {
		st := openTestCertStore(t)
		z := mustCreatePrimaryZone(t, st, "multi.example.", store.ZoneData{})
		ctx := context.Background()
		now := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
		ca := newCoordTestACME(t, st, z, func() time.Time { return now })
		ca.deferOnChalHeaders = []string{"30", "45"}

		var metricMu sync.Mutex
		var metrics []string
		ariOff := false
		coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
			Store:             st,
			Now:               func() time.Time { return now },
			MaxInlinePollWait: 15 * time.Second,
			PollInterval:      5 * time.Millisecond,
			OnIssuance: func(_, result string) {
				metricMu.Lock()
				metrics = append(metrics, result)
				metricMu.Unlock()
			},
			Config: func() config.ZoneCertificatesConfig {
				return config.ZoneCertificatesConfig{
					Enabled:                true,
					DefaultProfile:         "testca",
					DefaultIncludeApex:     true,
					DefaultIncludeWildcard: true,
					RequireQuorum:          false,
					DelegationCheck:        config.DelegationCheckConfig{Mode: config.DelegationCheckDisabled},
					Profiles: map[string]config.ZoneCertProfileConfig{
						"testca": {
							Directory:     ca.server.URL + "/directory",
							AcceptTerms:   true,
							CAAIdentities: []string{"test-ca.example"},
							ARIEnabled:    &ariOff,
						},
					},
				}
			},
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
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled: true,
			Profile: "testca",
		}); err != nil {
			t.Fatal(err)
		}

		err = coord.ReconcileOne(ctx, z, store.DefaultZoneCertID)
		if !errors.Is(err, ErrACMEDeferredRetry) {
			t.Fatalf("expected ErrACMEDeferredRetry, got %v", err)
		}
		if ca.challengeCalls.Load() != 2 {
			t.Fatalf("expected BOTH challenges triggered before deferring, got %d calls", ca.challengeCalls.Load())
		}
		if ra, ok := ExtractRetryAfter(err); !ok || ra != 45*time.Second {
			t.Fatalf("expected max RetryAfter=45s, got (%s, %v)", ra, ok)
		}

		rec, err := st.GetZoneCertificate(ctx, z, store.DefaultZoneCertID)
		if err != nil {
			t.Fatal(err)
		}
		if rec.Data.PendingOrderPhase != "challenge" || rec.Data.Status != store.ZoneCertStatusIssuing ||
			rec.Data.FailureCount != 0 || rec.Data.LastErrorCode != "retry_after_deferred" {
			t.Fatalf("unexpected deferred cert state: %+v", rec.Data)
		}
		if rec.Data.NextAttemptAt == nil || !rec.Data.NextAttemptAt.Equal(now.Add(45*time.Second)) {
			t.Fatalf("NextAttemptAt = %v, want %v", rec.Data.NextAttemptAt, now.Add(45*time.Second))
		}
		metricMu.Lock()
		if slices.Contains(metrics, "error") {
			metricMu.Unlock()
			t.Fatalf("deferred retry must NOT emit result=error metric, got %v", metrics)
		}
		metricMu.Unlock()

		// Both challenge TXTs must be preserved while deferred.
		chalName := mustParseDNSName(t, "_acme-challenge.multi.example.")
		if it, err := st.Item(ctx, store.RRsetKey(z, chalName, dns.TypeTXT)); err != nil || it.Value.RRset == nil || it.Value.RRset.Len() != 2 {
			t.Fatalf("expected 2 preserved challenge TXTs during defer, got item=%+v err=%v", it, err)
		}

		// Resume after 46s -> completes issuance on same order #1 and cleans up TXTs!
		now = now.Add(46 * time.Second)
		if err := coord.ReconcileOne(ctx, z, store.DefaultZoneCertID); err != nil {
			t.Fatalf("resumed multi-SAN ReconcileOne failed: %v", err)
		}
		if ca.orderCalls.Load() != 1 {
			t.Fatalf("expected single order reused on resume, got %d", ca.orderCalls.Load())
		}
		rec, _ = st.GetZoneCertificate(ctx, z, store.DefaultZoneCertID)
		if rec.Data.Status != store.ZoneCertStatusActive || rec.Data.CurrentVersion != 1 || rec.Data.PendingOrderURL != "" {
			t.Fatalf("expected active v1 after resume, got %+v", rec.Data)
		}
		if _, err := st.Item(ctx, store.RRsetKey(z, chalName, dns.TypeTXT)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected challenge TXTs cleaned up after resume, got err=%v", err)
		}
	})

	// 3. [ALTO-3 + BAIXO-1] GetAuthorization returning Retry-After: 30 records PendingOrderPhase="pending"
	// with NO TXTs published; resume executes satisfyOrderAuthorizations and issues v1 without a 2nd order!
	t.Run("A3_GetAuthorizationDeferredPhasePendingAndResume", func(t *testing.T) {
		st := openTestCertStore(t)
		z := mustCreatePrimaryZone(t, st, "authzdefer.example.", store.ZoneData{})
		ctx := context.Background()
		now := time.Date(2027, 1, 1, 11, 0, 0, 0, time.UTC)
		ca := newCoordTestACME(t, st, z, func() time.Time { return now })
		ca.deferOnAuthz = 1

		ariOff := false
		coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
			Store:             st,
			Now:               func() time.Time { return now },
			MaxInlinePollWait: 15 * time.Second,
			PollInterval:      5 * time.Millisecond,
			Config: func() config.ZoneCertificatesConfig {
				return config.ZoneCertificatesConfig{
					Enabled:                true,
					DefaultProfile:         "testca",
					DefaultIncludeApex:     true,
					DefaultIncludeWildcard: false,
					RequireQuorum:          false,
					DelegationCheck:        config.DelegationCheckConfig{Mode: config.DelegationCheckDisabled},
					Profiles: map[string]config.ZoneCertProfileConfig{
						"testca": {
							Directory:     ca.server.URL + "/directory",
							AcceptTerms:   true,
							CAAIdentities: []string{"test-ca.example"},
							ARIEnabled:    &ariOff,
						},
					},
				}
			},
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
		noWild := false
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			Profile:         "testca",
			IncludeWildcard: &noWild,
		}); err != nil {
			t.Fatal(err)
		}

		err = coord.ReconcileOne(ctx, z, store.DefaultZoneCertID)
		if !errors.Is(err, ErrACMEDeferredRetry) {
			t.Fatalf("expected ErrACMEDeferredRetry on GetAuthorization, got %v", err)
		}
		rec, _ := st.GetZoneCertificate(ctx, z, store.DefaultZoneCertID)
		if rec.Data.PendingOrderPhase != "pending" || rec.Data.PendingOrderURL == "" ||
			rec.Data.Status != store.ZoneCertStatusIssuing || rec.Data.FailureCount != 0 ||
			rec.Data.LastErrorCode != "retry_after_deferred" {
			t.Fatalf("expected pending phase with issuing status and 0 failures, got %+v", rec.Data)
		}
		chalName := mustParseDNSName(t, "_acme-challenge.authzdefer.example.")
		if _, err := st.Item(ctx, store.RRsetKey(z, chalName, dns.TypeTXT)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected NO challenge TXT published before GetAuthorization defer, got err=%v", err)
		}
		if ca.challengeCalls.Load() != 0 {
			t.Fatalf("expected 0 challenge calls during GetAuthorization defer, got %d", ca.challengeCalls.Load())
		}

		// Resume after Retry-After: must run satisfyOrderAuthorizations on order #1 and issue v1!
		now = now.Add(31 * time.Second)
		if err := coord.ReconcileOne(ctx, z, store.DefaultZoneCertID); err != nil {
			t.Fatalf("resumed ReconcileOne after pending phase failed: %v", err)
		}
		if ca.orderCalls.Load() != 1 || ca.challengeCalls.Load() != 1 {
			t.Fatalf("expected 1 order and 1 challenge call on resume, got orders=%d chals=%d", ca.orderCalls.Load(), ca.challengeCalls.Load())
		}
		rec, _ = st.GetZoneCertificate(ctx, z, store.DefaultZoneCertID)
		if rec.Data.Status != store.ZoneCertStatusActive || rec.Data.CurrentVersion != 1 || rec.Data.PendingOrderURL != "" {
			t.Fatalf("expected active v1 after pending resume, got %+v", rec.Data)
		}
	})

	// 4. [MÉDIO-4] prepareSigningKey prioritizes mkRec.Data.Algorithm over certRec.Data.KeyAlgorithm
	// so RotateManagedKey upgrading ecdsa-p256 -> ecdsa-p384 is not silently downgraded on renew!
	t.Run("M4_PrepareSigningKeyPrioritizesManagedKeyAlgorithm", func(t *testing.T) {
		st := openTestCertStore(t)
		z := mustCreatePrimaryZone(t, st, "keyalg.example.", store.ZoneData{})
		ctx := context.Background()
		now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
		ca := newCoordTestACME(t, st, z, func() time.Time { return now })
		ariOff := false
		coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
			Store:        st,
			Now:          func() time.Time { return now },
			PollInterval: 5 * time.Millisecond,
			Config: func() config.ZoneCertificatesConfig {
				return config.ZoneCertificatesConfig{
					Enabled:                true,
					DefaultProfile:         "testca",
					DefaultIncludeApex:     true,
					DefaultIncludeWildcard: false,
					RequireQuorum:          false,
					DelegationCheck:        config.DelegationCheckConfig{Mode: config.DelegationCheckDisabled},
					Profiles: map[string]config.ZoneCertProfileConfig{
						"testca": {
							Directory:     ca.server.URL + "/directory",
							AcceptTerms:   true,
							CAAIdentities: []string{"test-ca.example"},
							ARIEnabled:    &ariOff,
						},
					},
				}
			},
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
		rotOn := true
		noWild := false
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			Profile:         "testca",
			KeyAlgorithm:    "ecdsa-p256",
			IncludeWildcard: &noWild,
			RotateOnRenew:   &rotOn,
		}); err != nil {
			t.Fatal(err)
		}
		if err := coord.ReconcileOne(ctx, z, store.DefaultZoneCertID); err != nil {
			t.Fatalf("initial issuance failed: %v", err)
		}
		// Operator upgrades managed key algorithm to ecdsa-p384.
		if _, _, err := coord.Service().RotateManagedKey(ctx, z, store.DefaultManagedKeyID, RotateManagedKeyRequest{
			Algorithm: "ecdsa-p384",
		}); err != nil {
			t.Fatalf("RotateManagedKey(ecdsa-p384): %v", err)
		}
		// RenewNow with rotate_on_renew=true must stage ecdsa-p384 (not downgrade to certRec's ecdsa-p256).
		if err := coord.RenewNow(ctx, z, store.DefaultZoneCertID); err != nil {
			t.Fatalf("RenewNow after key upgrade failed: %v", err)
		}
		rec, err := st.GetZoneCertificate(ctx, z, store.DefaultZoneCertID)
		if err != nil {
			t.Fatal(err)
		}
		if rec.Data.CurrentVersion != 2 || rec.Data.KeyAlgorithm != string(AlgECDSAP384) {
			t.Fatalf("expected v2 with ecdsa-p384 after managed key upgrade, got ver=%d alg=%q", rec.Data.CurrentVersion, rec.Data.KeyAlgorithm)
		}
	})

	// 5. [MÉDIO-5] resumePendingOrder detects order.Identifiers and order.Profile divergence,
	// cleans up stale pending order/TXTs, and opens a fresh order matching the current config!
	t.Run("M5_ResumePendingOrderValidatesIdentifiersAndProfile", func(t *testing.T) {
		st := openTestCertStore(t)
		z := mustCreatePrimaryZone(t, st, "mismatch.example.", store.ZoneData{})
		ctx := context.Background()
		now := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
		ca := newCoordTestACME(t, st, z, func() time.Time { return now })
		ca.deferOnChallenge = 1

		ariOff := false
		coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
			Store:             st,
			Now:               func() time.Time { return now },
			MaxInlinePollWait: 15 * time.Second,
			PollInterval:      5 * time.Millisecond,
			Config: func() config.ZoneCertificatesConfig {
				return config.ZoneCertificatesConfig{
					Enabled:                true,
					DefaultProfile:         "testca",
					DefaultIncludeApex:     true,
					DefaultIncludeWildcard: false,
					RequireQuorum:          false,
					DelegationCheck:        config.DelegationCheckConfig{Mode: config.DelegationCheckDisabled},
					Profiles: map[string]config.ZoneCertProfileConfig{
						"testca": {
							Directory:     ca.server.URL + "/directory",
							AcceptTerms:   true,
							CAAIdentities: []string{"test-ca.example"},
							ARIEnabled:    &ariOff,
						},
					},
				}
			},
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

		// Subcase A: Identifiers diverge while deferred.
		noWild := false
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			Profile:         "testca",
			ACMEProfile:     "classic",
			IncludeWildcard: &noWild,
		}); err != nil {
			t.Fatal(err)
		}
		if err := coord.ReconcileOne(ctx, z, store.DefaultZoneCertID); !errors.Is(err, ErrACMEDeferredRetry) {
			t.Fatalf("expected deferred retry on order #1, got %v", err)
		}
		// Add wildcard SAN before resuming -> order #1 only had [mismatch.example], must open order #2!
		yesWild := true
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			Profile:         "testca",
			ACMEProfile:     "classic",
			IncludeWildcard: &yesWild,
		}); err != nil {
			t.Fatal(err)
		}
		now = now.Add(31 * time.Second)
		if err := coord.ReconcileOne(ctx, z, store.DefaultZoneCertID); err != nil {
			t.Fatalf("ReconcileOne after SAN change failed: %v", err)
		}
		if ca.orderCalls.Load() != 2 {
			t.Fatalf("expected fresh order #2 after SAN mismatch, got %d orders", ca.orderCalls.Load())
		}
		rec, _ := st.GetZoneCertificate(ctx, z, store.DefaultZoneCertID)
		if !slices.Contains(rec.Data.SANs, "*.mismatch.example") {
			t.Fatalf("expected issued cert to include *.mismatch.example, got %v", rec.Data.SANs)
		}

		// Subcase B: ACME Profile diverges while deferred.
		ca.mu.Lock()
		ca.deferOnChallenge = 1
		ca.mu.Unlock()
		if err := coord.RenewNow(ctx, z, store.DefaultZoneCertID); !errors.Is(err, ErrACMEDeferredRetry) {
			t.Fatalf("expected deferred retry on order #3, got %v", err)
		}
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			Enabled:         true,
			Profile:         "testca",
			ACMEProfile:     "shortlived",
			IncludeWildcard: &yesWild,
		}); err != nil {
			t.Fatal(err)
		}
		now = now.Add(31 * time.Second)
		if err := coord.ReconcileOne(ctx, z, store.DefaultZoneCertID); err != nil {
			t.Fatalf("ReconcileOne after ACME profile change failed: %v", err)
		}
		if ca.orderCalls.Load() != 4 {
			t.Fatalf("expected fresh order #4 after ACME profile mismatch, got %d orders", ca.orderCalls.Load())
		}
		v2, err := st.GetZoneCertificateVersion(ctx, z, store.DefaultZoneCertID, 2)
		if err != nil || v2.Data.ACMEProfile != "shortlived" {
			t.Fatalf("expected v2 with acme_profile=shortlived, got %+v err=%v", v2.Data, err)
		}
	})

	// 6. [Frente B — Médio #1 & #2] ElectionStatusFor uses SyncedPeerIDsForProtocol(5)
	// excluding v4 peers while QuorumInfo still counts them, and challenge TXT publication
	// uses WaitPeerReplicationForVersion with non-zero store.Version!
	t.Run("FrontB_ProtocolAwareElectionAndReplicationWait", func(t *testing.T) {
		st := openTestCertStore(t)
		z := mustCreatePrimaryZone(t, st, "v5proto.example.", store.ZoneData{})
		ctx := context.Background()
		now := time.Date(2027, 1, 1, 14, 0, 0, 0, time.UTC)
		ca := newCoordTestACME(t, st, z, func() time.Time { return now })

		selfID := store.ServerID(100)
		v5Peer := store.ServerID(200)
		v4Peer := store.ServerID(300)

		// Find a certID where v4Peer WOULD win election if included in allPeers,
		// while selfID wins when v4Peer is excluded (only selfID + v5Peer participate).
		var targetCertID string
		for i := 0; i < 500; i++ {
			cand := "rec-" + big.NewInt(int64(i)).String()
			winAll := ElectZoneCertServer(z, cand, selfID, []store.ServerID{v5Peer, v4Peer})
			winV5 := ElectZoneCertServer(z, cand, selfID, []store.ServerID{v5Peer})
			if winAll == v4Peer && winV5 == selfID {
				targetCertID = cand
				break
			}
		}
		if targetCertID == "" {
			t.Fatal("failed to find certID where v4 peer would win over self")
		}

		pq := &fakeProtocolAwareQuorum{
			stubQuorumProvider: stubQuorumProvider{
				quorum: usync.QuorumStatus{
					SelfID:          selfID,
					SelfReady:       true,
					ConnectedSynced: 2, // includes v4Peer + v5Peer
					TotalServers:    3,
					HasQuorum:       true,
				},
				syncedPeers: []store.ServerID{v5Peer, v4Peer},
			},
			v5Peers: []store.ServerID{v5Peer}, // v4Peer excluded at minProto=5
		}

		ariOff := false
		coord, err := NewZoneCertCoordinator(ZoneCertCoordinatorConfig{
			Store:        st,
			Quorum:       pq,
			Now:          func() time.Time { return now },
			PollInterval: 5 * time.Millisecond,
			Config: func() config.ZoneCertificatesConfig {
				return config.ZoneCertificatesConfig{
					Enabled:                true,
					DefaultProfile:         "testca",
					DefaultIncludeApex:     true,
					DefaultIncludeWildcard: false,
					RequireQuorum:          true,
					DelegationCheck:        config.DelegationCheckConfig{Mode: config.DelegationCheckDisabled},
					Profiles: map[string]config.ZoneCertProfileConfig{
						"testca": {
							Directory:     ca.server.URL + "/directory",
							AcceptTerms:   true,
							CAAIdentities: []string{"test-ca.example"},
							ARIEnabled:    &ariOff,
						},
					},
				}
			},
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

		// Verify ElectionStatusFor queries SyncedPeerIDsForProtocol(5), excludes v4Peer from election,
		// AND preserves HasQuorum/ConnectedSynced from QuorumInfo().
		el := coord.ElectionStatusFor(z, targetCertID)
		wantProto := store.KindMinProtocolVersion(store.KindZoneCertificate)
		if pq.minProtoRequested != wantProto {
			t.Fatalf("SyncedPeerIDsForProtocol called with %d, want %d", pq.minProtoRequested, wantProto)
		}
		if !el.IsElected || el.LeaderID != selfID || !el.HasQuorum || el.Quorum.ConnectedSynced != 2 {
			t.Fatalf("unexpected protocol-aware ElectionStatus: %+v", el)
		}

		// Issue certificate and verify challenge TXT publication calls WaitPeerReplicationForVersion
		// (not legacy WaitPeerReplication) with a non-zero store.Version!
		noWild := false
		if _, err := coord.Service().ConfigureZoneCertificate(ctx, z, ConfigureZoneCertRequest{
			CertID:          targetCertID,
			Enabled:         true,
			Profile:         "testca",
			IncludeWildcard: &noWild,
		}); err != nil {
			t.Fatal(err)
		}
		if err := coord.ReconcileOne(ctx, z, targetCertID); err != nil {
			t.Fatalf("ReconcileOne with protocol-aware quorum failed: %v", err)
		}
		if pq.waitForVersionCalls != 1 || pq.waitLegacyCalls != 0 || pq.lastWaitVersion.IsZero() {
			t.Fatalf("expected WaitPeerReplicationForVersion called once with non-zero version; got verCalls=%d legacyCalls=%d ver=%+v",
				pq.waitForVersionCalls, pq.waitLegacyCalls, pq.lastWaitVersion)
		}
	})
}

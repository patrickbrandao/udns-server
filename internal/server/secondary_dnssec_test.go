package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 5155 NSEC3 SHA-1 hashing in tests
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// queryDO sends a TCP or UDP DNS query with EDNS0 DO=doFlag to responder r directly.
func queryResponder(t *testing.T, r *Responder, qname string, qtype dns.Type, doFlag bool, tr Transport) (Reply, dns.Message) {
	t.Helper()
	var buf [4096]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: 0x2222, Opcode: dns.OpcodeQuery})
	if err := b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize, DO: doFlag}); err != nil {
		t.Fatal(err)
	}
	if err := b.AddQuestion(dns.Question{Name: mustNameF15(t, qname), Type: qtype, Class: dns.ClassIN}); err != nil {
		t.Fatal(err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	outBuf := make([]byte, dns.MaxMessageLen)
	if tr == UDP {
		outBuf = make([]byte, MaxUDPSize)
	}
	rep := r.Respond(outBuf, Query{
		Message:   wire,
		Source:    netip.MustParseAddr("127.0.0.1"),
		Transport: tr,
	})
	var msg dns.Message
	if err := msg.Unpack(rep.Message); err != nil {
		t.Fatalf("Unpack reply for %s %s: %v", qname, qtype, err)
	}
	return rep, msg
}

func makeStaticSigner(t *testing.T, key *dnssec.PrivateKey, denial dnssec.Denial, dnskeyTTL uint32, at time.Time) store.Signer {
	t.Helper()
	return func(_ context.Context, z store.ZoneToSign) (*dns.Zone, error) {
		apexSets, err := dnssec.ApexSets(z.Zone.Name(), dnskeyTTL, denial, key.Public())
		if err != nil {
			return nil, err
		}
		withApex := z.Zone.WithApexSets(apexSets...)
		signing, err := dnssec.Start(withApex, dnssec.Config{Denial: denial, Keys: []*dnssec.PrivateKey{key}}, nil)
		if err != nil {
			return nil, err
		}
		if err := signing.Sign(at, signing.Missing()); err != nil {
			return nil, err
		}
		signed, err := signing.FinishAt(at)
		if err != nil {
			return nil, err
		}
		return signed.Zone().With(signed), nil
	}
}

func seedDNSSECKeyOnPrimary(t *testing.T, st *store.Store, z dns.Name, key *dnssec.PrivateKey, denial dnssec.Denial) {
	t.Helper()
	d, err := st.DNSSEC(store.ZoneKey(z))
	if err != nil {
		t.Fatalf("DNSSEC(%s): %v", z, err)
	}
	stDenial := store.DenialNSEC3
	if denial == dnssec.NSEC {
		stDenial = store.DenialNSEC
	}
	if _, err := st.ChangeDNSSEC(context.Background(), store.DNSSECChange{
		Zone:   store.ZoneKey(z),
		Base:   d.Version,
		Author: "admin",
		Source: store.SourceAPI,
		Action: store.EnableDNSSEC,
		Denial: stDenial,
		NewKey: store.NewDNSSECKey{
			Algorithm: key.Public().Algorithm(),
			PublicKey: key.Public().AppendData(nil),
			Private:   store.Private(key.Secret()),
		},
	}); err != nil {
		t.Fatalf("ChangeDNSSEC(%s): %v", z, err)
	}
}

func TestSecondaryDNSSECEndToEndNSECAndNSEC3(t *testing.T) {
	key := testKey(t, 11)
	now := signedAt

	for _, denial := range []dnssec.Denial{dnssec.NSEC, dnssec.NSEC3} {
		t.Run(denial.String(), func(t *testing.T) {
			ctx := context.Background()
			primary := startF15Node(t, nil, nil)
			if _, err := primary.store.SetSigner(ctx, makeStaticSigner(t, key, denial, 86400, now)); err != nil {
				t.Fatalf("SetSigner: %v", err)
			}

			zStr := "sec-" + strings.ToLower(denial.String()) + ".example."
			z := mustNameF15(t, zStr)

			// Distinct TTLs at apex: SOA=3600, NS=7200, A=300, TXT=600, DNSKEY=86400!
			soa, _ := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1." + zStr + " admin." + zStr + " 1 3600 600 86400 300"}, z)
			ns, _ := dns.ParseRRset(z, dns.TypeNS, 7200, []string{"ns1." + zStr}, z)
			apexA, _ := dns.ParseRRset(z, dns.TypeA, 300, []string{"192.0.2.1"}, z)
			apexTXT, _ := dns.ParseRRset(z, dns.TypeTXT, 600, []string{`"apex-txt"`}, z)
			ns1A, _ := dns.ParseRRset(mustNameF15(t, "ns1."+zStr), dns.TypeA, 300, []string{"192.0.2.53"}, z)
			wwwA, _ := dns.ParseRRset(mustNameF15(t, "www."+zStr), dns.TypeA, 300, []string{"192.0.2.10"}, z)
			mailA, _ := dns.ParseRRset(mustNameF15(t, "mail."+zStr), dns.TypeA, 300, []string{"192.0.2.25"}, z)
			wwwMX, _ := dns.ParseRRset(mustNameF15(t, "www."+zStr), dns.TypeMX, 300, []string{"10 mail." + zStr}, z)
			entLeaf, _ := dns.ParseRRset(mustNameF15(t, "a.b.c."+zStr), dns.TypeA, 300, []string{"192.0.2.30"}, z)
			wildTXT, _ := dns.ParseRRset(mustNameF15(t, "*.wild."+zStr), dns.TypeTXT, 300, []string{`"wildcard-hit"`}, z)
			aliasCNAME, _ := dns.ParseRRset(mustNameF15(t, "alias."+zStr), dns.TypeCNAME, 300, []string{"www." + zStr}, z)
			subNS, _ := dns.ParseRRset(mustNameF15(t, "sub."+zStr), dns.TypeNS, 3600, []string{"ns.sub." + zStr}, z)
			subGlue, _ := dns.ParseRRset(mustNameF15(t, "ns.sub."+zStr), dns.TypeA, 3600, []string{"198.51.100.1"}, z)
			subDS, _ := dns.ParseRRset(mustNameF15(t, "sub."+zStr), dns.TypeDS, 3600, []string{"12345 13 2 " + strings.Repeat("aa", 32)}, z)
			wideNS, _ := dns.ParseRRset(mustNameF15(t, "wide."+zStr), dns.TypeNS, 3600, []string{"ns.external.net."}, z)

			zd := store.ZoneData{
				Kind: store.ZoneKindPrimary,
				Transfer: &store.ZoneTransferConfig{
					AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}, Transports: []string{"tcp"}}},
				},
			}
			if _, err := primary.store.Commit(ctx, store.Edit{
				Author: "admin", Source: store.SourceAPI,
				Items: []store.EditItem{
					{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(zd)}},
					{Key: store.RRsetKey(z, z, dns.TypeSOA), Value: store.Value{RRset: &soa}},
					{Key: store.RRsetKey(z, z, dns.TypeNS), Value: store.Value{RRset: &ns}},
					{Key: store.RRsetKey(z, z, dns.TypeA), Value: store.Value{RRset: &apexA}},
					{Key: store.RRsetKey(z, z, dns.TypeTXT), Value: store.Value{RRset: &apexTXT}},
					{Key: store.RRsetKey(z, ns1A.Name, dns.TypeA), Value: store.Value{RRset: &ns1A}},
					{Key: store.RRsetKey(z, wwwA.Name, dns.TypeA), Value: store.Value{RRset: &wwwA}},
					{Key: store.RRsetKey(z, mailA.Name, dns.TypeA), Value: store.Value{RRset: &mailA}},
					{Key: store.RRsetKey(z, wwwMX.Name, dns.TypeMX), Value: store.Value{RRset: &wwwMX}},
					{Key: store.RRsetKey(z, entLeaf.Name, dns.TypeA), Value: store.Value{RRset: &entLeaf}},
					{Key: store.RRsetKey(z, wildTXT.Name, dns.TypeTXT), Value: store.Value{RRset: &wildTXT}},
					{Key: store.RRsetKey(z, aliasCNAME.Name, dns.TypeCNAME), Value: store.Value{RRset: &aliasCNAME}},
					{Key: store.RRsetKey(z, subNS.Name, dns.TypeNS), Value: store.Value{RRset: &subNS}},
					{Key: store.RRsetKey(z, subGlue.Name, dns.TypeA), Value: store.Value{RRset: &subGlue}},
					{Key: store.RRsetKey(z, subDS.Name, dns.TypeDS), Value: store.Value{RRset: &subDS}},
					{Key: store.RRsetKey(z, wideNS.Name, dns.TypeNS), Value: store.Value{RRset: &wideNS}},
				},
			}); err != nil {
				t.Fatalf("commit primary zone: %v", err)
			}
			seedDNSSECKeyOnPrimary(t, primary.store, z, key, denial)

			// Start Secondary with explicit dir so we can close and reopen to verify SQLite persistence across restarts!
			secDir := t.TempDir()
			secStore, err := store.Open(ctx, secDir)
			if err != nil {
				t.Fatal(err)
			}
			secTM := NewTransferManager(TransferOptions{
				Store:         secStore,
				MaxConcurrent: 8,
				Timeout:       5 * time.Second,
				MaxZoneSize:   16 << 20,
			})
			secResp := NewResponderWithOptions(ResponderOptions{Source: secStore, Transfers: secTM})
			secLn, err := listenEphemeralRetry(ctx, Options{
				Address:          "127.0.0.1:0",
				Handler:          secResp.Respond,
				TCPStreamHandler: secTM.HandleTCPTransfer,
			})
			if err != nil {
				_ = secStore.Close()
				t.Fatal(err)
			}
			secClosed := false
			t.Cleanup(func() {
				secTM.Close()
				_ = secLn.Shutdown(context.Background())
				if !secClosed {
					_ = secStore.Close()
				}
			})

			secZD := store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					Primaries:     []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp"}},
					AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}, Transports: []string{"tcp"}}},
				},
			}
			if _, err := secStore.Commit(ctx, store.Edit{
				Author: "admin", Source: store.SourceAPI,
				Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
			}); err != nil {
				t.Fatalf("create secondary zone: %v", err)
			}
			if err := secTM.ResyncNow(ctx, z); err != nil {
				t.Fatalf("ResyncNow(%s): %v", z, err)
			}

			v := validate.Validator{Zone: z, Now: now, Keys: [][]byte{key.Public().AppendData(nil)}}

			verifyAllQueries := func(label string, r *Responder, st *store.Store) {
				t.Helper()
				cases := []struct {
					qname string
					qtype dns.Type
					want  validate.Kind
				}{
					{zStr, dns.TypeSOA, validate.Positive},
					{zStr, dns.TypeNS, validate.Positive},
					{zStr, dns.TypeA, validate.Positive},
					{zStr, dns.TypeTXT, validate.Positive},
					{zStr, dns.TypeDNSKEY, validate.Positive},
					{"www." + zStr, dns.TypeA, validate.Positive},
					{"www." + zStr, dns.TypeMX, validate.Positive},
					{"alias." + zStr, dns.TypeA, validate.Positive},
					{"www." + zStr, dns.TypeAAAA, validate.NoData},
					{"b.c." + zStr, dns.TypeA, validate.NoData},
					{"missing." + zStr, dns.TypeA, validate.NoName},
					{"x.b.c." + zStr, dns.TypeA, validate.NoName},
					{"foo.wild." + zStr, dns.TypeTXT, validate.Positive},
					{"foo.wild." + zStr, dns.TypeA, validate.NoData},
					{"www.sub." + zStr, dns.TypeA, validate.SignedDelegation},
					{"sub." + zStr, dns.TypeDS, validate.Positive},
					{"www.wide." + zStr, dns.TypeA, validate.UnsignedDelegation},
					{"wide." + zStr, dns.TypeDS, validate.NoData},
					{"www." + zStr, dns.TypeANY, validate.Positive},
					{"www." + zStr, dns.TypeNSEC, func() validate.Kind {
						if denial == dnssec.NSEC {
							return validate.Positive
						}
						return validate.NoData
					}()},
				}
				for _, tc := range cases {
					_, msg := queryResponder(t, r, tc.qname, tc.qtype, true, TCP)
					kind, err := v.Message(&msg)
					if err != nil || kind != tc.want {
						t.Errorf("[%s] %s %s: validate=(%q, %v), want %q", label, tc.qname, tc.qtype, kind, err, tc.want)
					}
				}
				// Direct QTYPE=RRSIG must return RRSIG records in Answer (both DO=0 and DO=1).
				for _, doFlag := range []bool{false, true} {
					_, msg := queryResponder(t, r, "www."+zStr, dns.TypeRRSIG, doFlag, TCP)
					gotRRSIG := 0
					for rec := range msg.Records(dns.SectionAnswer) {
						if rec.Type == dns.TypeRRSIG {
							gotRRSIG++
						}
					}
					if msg.Header.RCode != dns.RCodeNoError || gotRRSIG == 0 {
						t.Errorf("[%s] www RRSIG (DO=%v): rcode=%s rrsig=%d", label, doFlag, msg.Header.RCode, gotRRSIG)
					}
				}
				// Without DO=1, normal A query must NOT include RRSIG.
				_, noDOMsg := queryResponder(t, r, "www."+zStr, dns.TypeA, false, UDP)
				for rec := range noDOMsg.Records(dns.SectionAnswer) {
					if rec.Type == dns.TypeRRSIG {
						t.Errorf("[%s] www A without DO leaked RRSIG", label)
					}
				}
				// RFC 5155 §7.2.8: querying an NSEC3 owner hash MUST return NXDOMAIN (validate.NoName), never NODATA!
				if denial == dnssec.NSEC3 {
					served := st.Zones().Find(z, dns.TypeSOA)
					pz, ok := served.Attached().(*dnssec.PresignedZone)
					if !ok || pz == nil {
						t.Fatalf("[%s] expected *dnssec.PresignedZone, got %T", label, served.Attached())
					}
					hashOwner := pz.LinkName(served.NumSets()).String()
					for _, qt := range []dns.Type{dns.TypeA, dns.TypeNSEC3} {
						_, msg := queryResponder(t, r, hashOwner, qt, true, TCP)
						kind, err := v.Message(&msg)
						if err != nil || kind != validate.NoName || msg.Header.RCode != dns.RCodeNXDomain {
							t.Errorf("[%s] RFC 5155 §7.2.8 %s %s: rcode=%s validate=(%q, %v), want NXDOMAIN/NoName",
								label, hashOwner, qt, msg.Header.RCode, kind, err)
						}
					}
				}
			}

			// 1. Validate live Secondary right after AXFR.
			verifyAllQueries("secondary-live", secResp, secStore)

			// 2. Re-export AXFR from Secondary -> Tertiary, verifying all records + distinct original RRSIG TTLs!
			tertiary := startF15Node(t, nil, nil)
			tertZD := store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(secLn.Addrs()[0].Port()), Transport: "tcp"}},
				},
			}
			if _, err := tertiary.store.Commit(ctx, store.Edit{
				Author: "admin", Source: store.SourceAPI,
				Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(tertZD)}}},
			}); err != nil {
				t.Fatalf("create tertiary zone: %v", err)
			}
			if err := tertiary.tm.ResyncNow(ctx, z); err != nil {
				t.Fatalf("tertiary ResyncNow: %v", err)
			}

			// Verify full AXFR record stream from Secondary passes validate.Validator.Records AND preserves distinct apex RRSIG TTLs!
			secServed := secStore.Zones().Find(z, dns.TypeSOA)
			soaRec, _, _ := zoneSOARecord(secServed)
			axfrRecs := buildAXFRRecords(secServed, soaRec)
			// Strip closing SOA before validate.Records.
			if err := v.Records(axfrRecs[:len(axfrRecs)-1]); err != nil {
				t.Fatalf("validate.Records on Secondary outbound AXFR failed: %v", err)
			}
			apexSigTTLs := map[dns.Type]uint32{}
			for _, rec := range axfrRecs {
				if rec.Type == dns.TypeRRSIG && rec.Name.Equal(z) {
					cov := dns.Type(binary.BigEndian.Uint16(rec.Data[:2]))
					apexSigTTLs[cov] = rec.TTL
				}
			}
			for cov, wantTTL := range map[dns.Type]uint32{
				dns.TypeSOA:    3600,
				dns.TypeNS:     7200,
				dns.TypeA:      300,
				dns.TypeTXT:    600,
				dns.TypeDNSKEY: 86400,
			} {
				if got, ok := apexSigTTLs[cov]; !ok || got != wantTTL {
					t.Errorf("Secondary outbound AXFR apex RRSIG(%s) TTL = (%d, %v), want %d", cov, got, ok, wantTTL)
				}
			}
			if denial == dnssec.NSEC3 {
				if got, ok := apexSigTTLs[dns.TypeNSEC3PARAM]; !ok || got != 0 {
					t.Errorf("Secondary outbound AXFR apex RRSIG(NSEC3PARAM) TTL = (%d, %v), want 0", got, ok)
				}
			}
			verifyAllQueries("tertiary", tertiary.responder, tertiary.store)

			// 3. Restart Secondary (close & reopen SQLite on disk) and verify 100% DNSSEC responses survive restart!
			secTM.Close()
			_ = secLn.Shutdown(ctx)
			if err := secStore.Close(); err != nil {
				t.Fatalf("close secondary store: %v", err)
			}
			secClosed = true

			reopened, err := store.Open(ctx, secDir)
			if err != nil {
				t.Fatalf("reopen secondary store: %v", err)
			}
			defer func() { _ = reopened.Close() }()
			reopenedResp := NewResponderWithOptions(ResponderOptions{Source: reopened})
			verifyAllQueries("secondary-after-restart", reopenedResp, reopened)
		})
	}
}

func TestSecondaryDNSSECNSEC3HashMatchesApexWildcard(t *testing.T) {
	ctx := context.Background()
	key := testKey(t, 12)
	now := signedAt

	primary := startF15Node(t, nil, nil)
	if _, err := primary.store.SetSigner(ctx, makeStaticSigner(t, key, dnssec.NSEC3, 3600, now)); err != nil {
		t.Fatal(err)
	}
	z := mustNameF15(t, "wild3.example.")
	wildTXT, _ := dns.ParseRRset(mustNameF15(t, "*.wild3.example."), dns.TypeTXT, 300, []string{`"apex-wild"`}, z)
	createPrimaryZoneF15(t, primary.store, "wild3.example.", []store.EditItem{
		{Key: store.RRsetKey(z, wildTXT.Name, dns.TypeTXT), Value: store.Value{RRset: &wildTXT}},
	}, &store.ZoneTransferConfig{
		AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}, Transports: []string{"tcp"}}},
	})
	seedDNSSECKeyOnPrimary(t, primary.store, z, key, dnssec.NSEC3)

	secondary := startF15Node(t, nil, nil)
	secZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp"}},
		},
	}
	if _, err := secondary.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := secondary.tm.ResyncNow(ctx, z); err != nil {
		t.Fatal(err)
	}

	served := secondary.store.Zones().Find(z, dns.TypeSOA)
	pz, ok := served.Attached().(*dnssec.PresignedZone)
	if !ok || pz == nil {
		t.Fatalf("expected *dnssec.PresignedZone, got %T", served.Attached())
	}
	hashOwner := pz.LinkName(served.NumSets()).String()

	v := validate.Validator{Zone: z, Now: now, Keys: [][]byte{key.Public().AppendData(nil)}}
	// RFC 5155 §7.2.8: <hash>.wild3.example. TXT MUST expand *.wild3.example.!
	_, msgTXT := queryResponder(t, secondary.responder, hashOwner, dns.TypeTXT, true, TCP)
	if kind, err := v.Message(&msgTXT); err != nil || kind != validate.Positive {
		t.Fatalf("RFC 5155 §7.2.8 wildcard TXT on NSEC3 hash %s: (%q, %v)", hashOwner, kind, err)
	}
	// <hash>.wild3.example. A MUST return wildcard NoData (proven via *.wild3.example.)!
	_, msgA := queryResponder(t, secondary.responder, hashOwner, dns.TypeA, true, TCP)
	if kind, err := v.Message(&msgA); err != nil || kind != validate.NoData {
		t.Fatalf("RFC 5155 §7.2.8 wildcard A NoData on NSEC3 hash %s: (%q, %v)", hashOwner, kind, err)
	}
}

func TestSecondaryDNSSECNSEC3OptOutSaltAndIterations(t *testing.T) {
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubRaw := make([]byte, 64)
	priv.X.FillBytes(pubRaw[:32])
	priv.Y.FillBytes(pubRaw[32:])
	dnskeyRData := append([]byte{1, 1, 3, 13}, pubRaw...) // flags=257 (KSK/CSK), proto=3, alg=13 (P-256)
	var tagSum uint64
	for i := 0; i+1 < len(dnskeyRData); i += 2 {
		tagSum += uint64(binary.BigEndian.Uint16(dnskeyRData[i:]))
	}
	keyTag := uint16((tagSum + tagSum/65536) % 65536)

	now := signedAt
	z := mustNameF15(t, "optout.example.")
	salt := []byte{0xca, 0xfe, 0xba, 0xbe}
	const iters = 5

	b32 := base32.NewEncoding("0123456789abcdefghijklmnopqrstuv").WithPadding(base32.NoPadding)
	hashOf := func(n dns.Name) [sha1.Size]byte {
		h := sha1.Sum(append(n.Lower().AppendWire(nil), salt...)) //nolint:gosec // RFC 5155
		for range iters {
			h = sha1.Sum(append(h[:], salt...)) //nolint:gosec // RFC 5155
		}
		return h
	}
	signRRset := func(s dns.RRset) dns.RRset {
		var head [18]byte
		binary.BigEndian.PutUint16(head[0:2], uint16(s.Type))
		head[2] = 13 // ECDSAP256SHA256
		labels := s.Name.NumLabels()
		if s.Name.IsWildcard() {
			labels--
		}
		head[3] = byte(labels & 0xff)
		binary.BigEndian.PutUint32(head[4:8], s.TTL)
		binary.BigEndian.PutUint32(head[8:12], uint32(now.Add(dnssec.Validity).Unix()&0xffffffff))
		binary.BigEndian.PutUint32(head[12:16], uint32(now.Add(-dnssec.Backdate).Unix()&0xffffffff))
		binary.BigEndian.PutUint16(head[16:18], keyTag)
		payload := z.Lower().AppendWire(append([]byte(nil), head[:]...))
		payload = s.AppendCanonical(payload)
		digest := sha256.Sum256(payload)
		rInt, sInt, serr := ecdsa.Sign(rand.Reader, priv, digest[:])
		if serr != nil {
			t.Fatal(serr)
		}
		sig := make([]byte, 64)
		rInt.FillBytes(sig[:32])
		sInt.FillBytes(sig[32:])
		rd := append(append(head[:], z.Lower().AppendWire(nil)...), sig...)
		rrs, err := dns.NewRRset(s.Name, dns.TypeRRSIG, s.TTL, [][]byte{rd})
		if err != nil {
			t.Fatal(err)
		}
		return rrs
	}

	soa, _ := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1.optout.example. admin.optout.example. 1 3600 600 86400 300"}, z)
	ns, _ := dns.ParseRRset(z, dns.TypeNS, 7200, []string{"ns1.optout.example."}, z)
	dk, _ := dns.NewRRset(z, dns.TypeDNSKEY, 86400, [][]byte{dnskeyRData})
	paramRD := append([]byte{1, 0, 0, byte(iters), byte(len(salt) & 0xff)}, salt...)
	param, _ := dns.NewRRset(z, dns.TypeNSEC3PARAM, 0, [][]byte{paramRD})
	www, _ := dns.ParseRRset(mustNameF15(t, "www.optout.example."), dns.TypeA, 300, []string{"192.0.2.1"}, z)
	wild, _ := dns.ParseRRset(mustNameF15(t, "*.wild.optout.example."), dns.TypeTXT, 300, []string{`"optout-wild"`}, z)
	subNS, _ := dns.ParseRRset(mustNameF15(t, "sub.optout.example."), dns.TypeNS, 3600, []string{"ns.sub.other."}, z)
	subDS, _ := dns.ParseRRset(mustNameF15(t, "sub.optout.example."), dns.TypeDS, 3600, []string{"12345 13 2 " + strings.Repeat("bb", 32)}, z)
	// Opted-out unsigned delegation directly under apex (NO NSEC3!)
	unsecNS, _ := dns.ParseRRset(mustNameF15(t, "unsec.optout.example."), dns.TypeNS, 3600, []string{"ns.unsec.other."}, z)
	// Opted-out unsigned delegation under opted-out ENT ent.optout.example. (NO NSEC3 for deep.ent OR ent!)
	deepNS, _ := dns.ParseRRset(mustNameF15(t, "deep.ent.optout.example."), dns.TypeNS, 3600, []string{"ns.deep.other."}, z)

	// Build Opt-Out NSEC3 chain (flags=1) covering ONLY signed names + signed delegation + wild ENT (omitting unsec, ent, deep.ent!).
	type n3Entry struct {
		h     [sha1.Size]byte
		types []dns.Type
	}
	entries := []n3Entry{
		{hashOf(z), []dns.Type{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY, dns.TypeNSEC3PARAM}},
		{hashOf(www.Name), []dns.Type{dns.TypeA, dns.TypeRRSIG}},
		{hashOf(mustNameF15(t, "wild.optout.example.")), nil},
		{hashOf(wild.Name), []dns.Type{dns.TypeTXT, dns.TypeRRSIG}},
		{hashOf(subNS.Name), []dns.Type{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG}},
	}
	slices.SortFunc(entries, func(a, b n3Entry) int { return bytes.Compare(a.h[:], b.h[:]) })

	sets := []dns.RRset{
		soa, signRRset(soa),
		ns, signRRset(ns),
		dk, signRRset(dk),
		param, signRRset(param),
		www, signRRset(www),
		wild, signRRset(wild),
		subNS, subDS, signRRset(subDS),
		unsecNS,
		deepNS,
	}
	var firstNSEC3Owner string
	for i, e := range entries {
		next := entries[(i+1)%len(entries)].h
		owner, _ := z.Child(b32.EncodeToString(e.h[:]))
		if i == 0 {
			firstNSEC3Owner = owner.String()
		}
		rd := make([]byte, 0, 64)
		rd = append(rd, 1, 1) // hashAlg=SHA1, flags=1 (Opt-Out!)
		rd = binary.BigEndian.AppendUint16(rd, iters)
		rd = append(rd, byte(len(salt)&0xff))
		rd = append(rd, salt...)
		rd = append(rd, sha1.Size)
		rd = append(rd, next[:]...)
		rd = dns.AppendTypeBitmaps(rd, e.types)
		n3, err := dns.NewRRset(owner, dns.TypeNSEC3, 300, [][]byte{rd})
		if err != nil {
			t.Fatal(err)
		}
		sets = append(sets, n3, signRRset(n3))
	}

	secDir := t.TempDir()
	secStore, err := store.Open(ctx, secDir)
	if err != nil {
		t.Fatal(err)
	}
	secZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{Address: "192.0.2.10", Port: 53, Transport: "tcp"}},
		},
	}
	if _, err := secStore.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := secStore.SaveSecondaryZone(ctx, store.SecondaryState{
		Zone: z, Serial: 1, State: "active", ExpireAt: time.Now().UTC().Add(24 * time.Hour),
	}, sets); err != nil {
		t.Fatal(err)
	}

	v := validate.Validator{Zone: z, Now: now, Keys: [][]byte{dnskeyRData}}
	checkAll := func(tag string, r *Responder) {
		t.Helper()
		for _, tc := range []struct {
			qname string
			qtype dns.Type
			want  validate.Kind
		}{
			{"www.optout.example.", dns.TypeA, validate.Positive},
			{"www.sub.optout.example.", dns.TypeA, validate.SignedDelegation},
			{"sub.optout.example.", dns.TypeDS, validate.Positive},
			// Opt-Out unsigned delegation directly under apex (Referral + DS NODATA):
			{"www.unsec.optout.example.", dns.TypeA, validate.UnsignedDelegation},
			{"unsec.optout.example.", dns.TypeDS, validate.NoData},
			// Opt-Out unsigned delegation under opted-out ENT (ent.optout.example. has NO NSEC3!):
			{"www.deep.ent.optout.example.", dns.TypeA, validate.UnsignedDelegation},
			{"deep.ent.optout.example.", dns.TypeDS, validate.NoData},
			// NXDOMAIN below opted-out ENT (must walk up past ent.optout.example. to optout.example.!):
			{"other.ent.optout.example.", dns.TypeA, validate.NoName},
			// Regular NXDOMAIN, Wildcard, and RFC 5155 §7.2.8 NSEC3 hash query:
			{"nope.optout.example.", dns.TypeA, validate.NoName},
			{"foo.wild.optout.example.", dns.TypeTXT, validate.Positive},
			{firstNSEC3Owner, dns.TypeA, validate.NoName},
		} {
			_, msg := queryResponder(t, r, tc.qname, tc.qtype, true, TCP)
			kind, err := v.Message(&msg)
			if err != nil || kind != tc.want {
				t.Errorf("[%s] %s %s: validate=(%q, %v), want %q", tag, tc.qname, tc.qtype, kind, err, tc.want)
			}
		}
	}

	checkAll("live", NewResponderWithOptions(ResponderOptions{Source: secStore}))
	if err := secStore.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(ctx, secDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	checkAll("after-restart", NewResponderWithOptions(ResponderOptions{Source: reopened}))
}

func TestSecondaryDNSSECZONEMDEnforce(t *testing.T) {
	key := testKey(t, 14)
	now := signedAt

	for _, denial := range []dnssec.Denial{dnssec.NSEC, dnssec.NSEC3} {
		t.Run(denial.String(), func(t *testing.T) {
			ctx := context.Background()
			primary := startF15Node(t, nil, nil)
			if _, err := primary.store.SetSigner(ctx, makeStaticSigner(t, key, denial, 3600, now)); err != nil {
				t.Fatal(err)
			}
			zStr := "zmd-" + strings.ToLower(denial.String()) + ".example."
			z := mustNameF15(t, zStr)
			wwwA, _ := dns.ParseRRset(mustNameF15(t, "www."+zStr), dns.TypeA, 300, []string{"192.0.2.77"}, z)
			// Placeholder ZONEMD (scheme=1, SHA-384) — FinishAt recomputes and signs it over the full signed zone!
			placeholderZMD := make([]byte, 6+48)
			placeholderZMD[4] = dns.ZONEMDSchemeSimple
			placeholderZMD[5] = dns.ZONEMDHashSHA384
			zmdSet, _ := dns.NewRRset(z, dns.TypeZONEMD, 3600, [][]byte{placeholderZMD})

			createPrimaryZoneF15(t, primary.store, zStr, []store.EditItem{
				{Key: store.RRsetKey(z, wwwA.Name, dns.TypeA), Value: store.Value{RRset: &wwwA}},
				{Key: store.RRsetKey(z, z, dns.TypeZONEMD), Value: store.Value{RRset: &zmdSet}},
			}, &store.ZoneTransferConfig{
				AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"127.0.0.0/8"}, Transports: []string{"tcp"}}},
			})
			seedDNSSECKeyOnPrimary(t, primary.store, z, key, denial)

			secondary := startF15Node(t, nil, nil)
			secZD := store.ZoneData{
				Kind: store.ZoneKindSecondary,
				Transfer: &store.ZoneTransferConfig{
					Primaries:        []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: int(primary.addr.Port()), Transport: "tcp"}},
					ZoneMDValidation: "enforce",
				},
			}
			if _, err := secondary.store.Commit(ctx, store.Edit{
				Author: "admin", Source: store.SourceAPI,
				Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
			}); err != nil {
				t.Fatal(err)
			}
			if err := secondary.tm.ResyncNow(ctx, z); err != nil {
				t.Fatalf("ResyncNow with signed ZONEMD enforce failed: %v", err)
			}
			st, found, err := secondary.store.SecondaryState(ctx, z)
			if err != nil || !found || st.ZoneMDStatus != "valid" {
				t.Fatalf("SecondaryState = (%+v, %v, %v), want zonemd_status=valid", st, found, err)
			}

			v := validate.Validator{Zone: z, Now: now, Keys: [][]byte{key.Public().AppendData(nil)}}
			_, msg := queryResponder(t, secondary.responder, "www."+zStr, dns.TypeA, true, TCP)
			if kind, err := v.Message(&msg); err != nil || kind != validate.Positive {
				t.Fatalf("signed ZONEMD secondary query validation failed: (%q, %v)", kind, err)
			}

			// Tampering with an RRSIG inside transferred sets MUST fail ZONEMD enforce!
			curSets, err := secondary.store.SecondaryRRsets(ctx, z)
			if err != nil {
				t.Fatal(err)
			}
			tampered := slices.Clone(curSets)
			for i, s := range tampered {
				if s.Type == dns.TypeRRSIG && s.Name.Equal(wwwA.Name) {
					var recs [][]byte
					for r := range s.Records() {
						d := bytes.Clone(r.Data)
						d[len(d)-1] ^= 0xff
						recs = append(recs, d)
					}
					tampered[i], _ = dns.NewRRset(s.Name, s.Type, s.TTL, recs)
					break
				}
			}
			ziSec, _ := secondary.store.ZoneInfo(store.ZoneKey(z))
			soaObj, _ := zoneSOA(secondary.store.Zones().Find(z, dns.TypeSOA))
			if err := secondary.tm.promoteSecondarySnapshot(ctx, ziSec, st, tampered, soaObj, 0, false, "tcp", "axfr"); err == nil {
				t.Fatal("expected ZONEMD enforce to reject tampered RRSIG")
			}
		})
	}
}

func TestSecondaryDNSSECIXFRPreservesPerCoveredTypeRRSIGTTLs(t *testing.T) {
	ctx := context.Background()
	key := testKey(t, 15)
	now := signedAt
	z := mustNameF15(t, "ixfr-sec.example.")

	buildSignedSnapshot := func(serial uint32, aIP string) (*dnssec.Zone, []dns.RRset, dns.Record) {
		soa, _ := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1.ixfr-sec.example. admin.ixfr-sec.example. " + itoa32(serial) + " 3600 600 86400 300"}, z)
		ns, _ := dns.ParseRRset(z, dns.TypeNS, 7200, []string{"ns1.ixfr-sec.example."}, z)
		apexA, _ := dns.ParseRRset(z, dns.TypeA, 300, []string{aIP}, z)
		dkSets, err := dnssec.ApexSets(z, 86400, dnssec.NSEC, key.Public())
		if err != nil {
			t.Fatal(err)
		}
		base, _ := dns.NewZone(z, append([]dns.RRset{soa, ns, apexA}, dkSets...))
		signing, err := dnssec.Start(base, dnssec.Config{Denial: dnssec.NSEC, Keys: []*dnssec.PrivateKey{key}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := signing.Sign(now, signing.Missing()); err != nil {
			t.Fatal(err)
		}
		sz, err := signing.FinishAt(now)
		if err != nil {
			t.Fatal(err)
		}
		fullZ := sz.Zone().With(sz)
		soaRec, _, _ := zoneSOARecord(fullZ)
		axfr := buildAXFRRecords(fullZ, soaRec)
		sets, err := groupRecordsToRRsets(axfr[:len(axfr)-1], 16<<20)
		if err != nil {
			t.Fatal(err)
		}
		return sz, sets, soaRec
	}

	_, sets1, soa1 := buildSignedSnapshot(10, "192.0.2.1")
	_, sets2, soa2 := buildSignedSnapshot(11, "192.0.2.2")

	// Extract only the changed records between serial 10 and 11 (SOA, RRSIG(SOA), apex A, RRSIG(A))
	// leaving NS/RRSIG(NS) (7200s) and DNSKEY/RRSIG(DNSKEY) (86400s) untouched in the IXFR diff!
	findRecs := func(sets []dns.RRset, typ, covered dns.Type) []dns.Record {
		var out []dns.Record
		for _, s := range sets {
			if s.Type != typ {
				continue
			}
			for r := range s.Records() {
				if typ == dns.TypeRRSIG && dns.Type(binary.BigEndian.Uint16(r.Data[:2])) != covered {
					continue
				}
				out = append(out, r)
			}
		}
		return out
	}
	var ixfrStream []dns.Record
	ixfrStream = append(ixfrStream, soa2)
	ixfrStream = append(ixfrStream, soa1)
	ixfrStream = append(ixfrStream, findRecs(sets1, dns.TypeRRSIG, dns.TypeSOA)...)
	ixfrStream = append(ixfrStream, findRecs(sets1, dns.TypeA, 0)...)
	ixfrStream = append(ixfrStream, findRecs(sets1, dns.TypeRRSIG, dns.TypeA)...)
	ixfrStream = append(ixfrStream, soa2)
	ixfrStream = append(ixfrStream, findRecs(sets2, dns.TypeRRSIG, dns.TypeSOA)...)
	ixfrStream = append(ixfrStream, findRecs(sets2, dns.TypeA, 0)...)
	ixfrStream = append(ixfrStream, findRecs(sets2, dns.TypeRRSIG, dns.TypeA)...)
	ixfrStream = append(ixfrStream, soa2)

	// Serve SOA (serial 11) + signed IXFR stream over a mock TCP primary.
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				reqWire, rerr := readFramedDNS(c)
				if rerr != nil && !errors.Is(rerr, io.EOF) {
					return
				}
				var req dns.Message
				if req.Unpack(reqWire) != nil || !req.HasQuestion {
					return
				}
				var recs []dns.Record
				if req.Question.Type == dns.TypeSOA {
					recs = []dns.Record{soa2}
				} else {
					recs = ixfrStream
				}
				buf := make([]byte, dns.MaxMessageLen)
				var b dns.Builder
				b.Reset(buf, dns.Header{ID: req.Header.ID, Response: true, Opcode: dns.OpcodeQuery, Authoritative: true})
				_ = b.AddQuestion(req.Question)
				for _, r := range recs {
					_ = b.AddRecord(dns.SectionAnswer, r)
				}
				if w, werr := b.Finish(); werr == nil {
					_ = writeFramedDNS(c, w)
				}
			}(conn)
		}
	}()

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener addr %T", ln.Addr())
	}
	secStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = secStore.Close() })
	secTM := NewTransferManager(TransferOptions{
		Store:         secStore,
		MaxConcurrent: 8,
		Timeout:       5 * time.Second,
		MaxZoneSize:   16 << 20,
	})
	t.Cleanup(secTM.Close)
	secResp := NewResponderWithOptions(ResponderOptions{
		Source:    secStore,
		Transfers: secTM,
	})
	secZD := store.ZoneData{
		Kind: store.ZoneKindSecondary,
		Transfer: &store.ZoneTransferConfig{
			Primaries: []store.PrimaryEndpoint{{Address: "127.0.0.1", Port: tcpAddr.Port, Transport: "tcp"}},
		},
	}
	if _, err := secStore.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(secZD)}}},
	}); err != nil {
		t.Fatal(err)
	}
	// Seed serial 10 on Secondary, then sync via IXFR to serial 11!
	if err := secStore.SaveSecondaryZone(ctx, store.SecondaryState{
		Zone: z, Serial: 10, State: "active", ExpireAt: time.Now().UTC().Add(24 * time.Hour),
	}, sets1); err != nil {
		t.Fatal(err)
	}
	ziSec, _ := secStore.ZoneInfo(store.ZoneKey(z))
	if err := secTM.syncSecondaryZone(ctx, ziSec, false); err != nil {
		t.Fatalf("signed IXFR sync failed: %v", err)
	}

	// Verify distinct per-covered-type RRSIG TTLs survived IXFR intact!
	afterSets, err := secStore.SecondaryRRsets(ctx, z)
	if err != nil {
		t.Fatal(err)
	}
	gotSigTTLs := map[dns.Type]uint32{}
	for _, s := range afterSets {
		if s.Type == dns.TypeRRSIG && s.Name.Equal(z) {
			for r := range s.Records() {
				gotSigTTLs[dns.Type(binary.BigEndian.Uint16(r.Data[:2]))] = s.TTL
			}
		}
	}
	for cov, want := range map[dns.Type]uint32{
		dns.TypeSOA:    3600,
		dns.TypeNS:     7200,
		dns.TypeA:      300,
		dns.TypeDNSKEY: 86400,
	} {
		if got := gotSigTTLs[cov]; got != want {
			t.Errorf("post-IXFR apex RRSIG(%s) TTL = %d, want %d", cov, got, want)
		}
	}

	// Validate live responses from Secondary after IXFR!
	v := validate.Validator{Zone: z, Now: now, Keys: [][]byte{key.Public().AppendData(nil)}}
	for _, qt := range []dns.Type{dns.TypeSOA, dns.TypeNS, dns.TypeA, dns.TypeDNSKEY} {
		_, msg := queryResponder(t, secResp, z.String(), qt, true, TCP)
		if kind, err := v.Message(&msg); err != nil || kind != validate.Positive {
			t.Errorf("post-IXFR %s: validate=(%q, %v)", qt, kind, err)
		}
	}
	// Verify the updated A record is 192.0.2.2!
	_, aMsg := queryResponder(t, secResp, z.String(), dns.TypeA, true, TCP)
	gotIP := false
	for rec := range aMsg.Records(dns.SectionAnswer) {
		if rec.Type == dns.TypeA && string(dns.AppendData(nil, dns.TypeA, rec.Data)) == "192.0.2.2" {
			gotIP = true
		}
	}
	if !gotIP {
		t.Fatal("post-IXFR A record was not updated to 192.0.2.2")
	}

	// Also verify max_zone_size accounts for PresignedZone memory footprint.
	built := dnssec.BuildPresigned(z, afterSets)
	baseBytes := built.EstimatedBytes()
	totalBytes := dnssec.ZoneMemoryBytes(built)
	if totalBytes <= baseBytes {
		t.Fatalf("expected totalBytes (%d) > baseBytes (%d)", totalBytes, baseBytes)
	}
	origMax := secTM.maxZoneSize
	secTM.maxZoneSize = baseBytes + (totalBytes-baseBytes)/2
	defer func() { secTM.maxZoneSize = origMax }()
	soa2Obj, _ := dns.ReadSOA(soa2.Data)
	if err := secTM.promoteSecondarySnapshot(ctx, ziSec, store.SecondaryState{Zone: z}, afterSets, soa2Obj, 0, false, "tcp", "axfr"); err == nil {
		t.Fatalf("expected max_zone_size (%d) to reject presigned zone (%d bytes)", secTM.maxZoneSize, totalBytes)
	}
}

func itoa32(v uint32) string {
	var buf [16]byte
	i := len(buf)
	if v == 0 {
		return "0"
	}
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

type countingProofZone struct {
	proofZone
	findCalls int
	findNames []dns.Name
}

func (c *countingProofZone) FindProof(name dns.Name) (pos int, matches bool, ok bool) {
	c.findCalls++
	c.findNames = append(c.findNames, name)
	return c.proofZone.FindProof(name)
}

func (c *countingProofZone) reset() {
	c.findCalls = 0
	c.findNames = c.findNames[:0]
}

type presignedTestFixture struct {
	zone       dns.Name
	dnskeyData []byte
	now        time.Time
	built      *dns.Zone
	pz         *dnssec.PresignedZone
}

// buildCustomNSEC3Secondary builds a signed secondary zone with custom NSEC3 iterations, salt,
// flags (Opt-Out), arbitrary extra RRsets, and an explicit list of hashed owner names.
func buildCustomNSEC3Secondary(
	t *testing.T,
	zStr string,
	iters int,
	salt []byte,
	flags byte,
	extraSigned []dns.RRset,
	extraUnsigned []dns.RRset,
	hashedOwners []struct {
		name  dns.Name
		types []dns.Type
	},
) presignedTestFixture {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubRaw := make([]byte, 64)
	priv.X.FillBytes(pubRaw[:32])
	priv.Y.FillBytes(pubRaw[32:])
	dnskeyRData := append([]byte{1, 1, 3, 13}, pubRaw...)
	var tagSum uint64
	for i := 0; i+1 < len(dnskeyRData); i += 2 {
		tagSum += uint64(binary.BigEndian.Uint16(dnskeyRData[i:]))
	}
	keyTag := uint16((tagSum + tagSum/65536) % 65536)

	now := signedAt
	z := mustNameF15(t, zStr)
	b32 := base32.NewEncoding("0123456789abcdefghijklmnopqrstuv").WithPadding(base32.NoPadding)
	hashOf := func(n dns.Name) [sha1.Size]byte {
		h := sha1.Sum(append(n.Lower().AppendWire(nil), salt...)) //nolint:gosec // RFC 5155 NSEC3 SHA-1
		for range iters {
			h = sha1.Sum(append(h[:], salt...)) //nolint:gosec // RFC 5155 NSEC3 SHA-1
		}
		return h
	}
	signRRset := func(s dns.RRset) dns.RRset {
		var head [18]byte
		binary.BigEndian.PutUint16(head[0:2], uint16(s.Type))
		head[2] = 13
		labels := s.Name.NumLabels()
		if s.Name.IsWildcard() {
			labels--
		}
		head[3] = byte(labels & 0xff)
		binary.BigEndian.PutUint32(head[4:8], s.TTL)
		binary.BigEndian.PutUint32(head[8:12], uint32(now.Add(dnssec.Validity).Unix()&0xffffffff))
		binary.BigEndian.PutUint32(head[12:16], uint32(now.Add(-dnssec.Backdate).Unix()&0xffffffff))
		binary.BigEndian.PutUint16(head[16:18], keyTag)
		payload := z.Lower().AppendWire(append([]byte(nil), head[:]...))
		payload = s.AppendCanonical(payload)
		digest := sha256.Sum256(payload)
		rInt, sInt, serr := ecdsa.Sign(rand.Reader, priv, digest[:])
		if serr != nil {
			t.Fatal(serr)
		}
		sig := make([]byte, 64)
		rInt.FillBytes(sig[:32])
		sInt.FillBytes(sig[32:])
		rd := append(append(head[:], z.Lower().AppendWire(nil)...), sig...)
		rrs, err := dns.NewRRset(s.Name, dns.TypeRRSIG, s.TTL, [][]byte{rd})
		if err != nil {
			t.Fatal(err)
		}
		return rrs
	}

	soa, _ := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1." + zStr + " admin." + zStr + " 1 3600 600 86400 300"}, z)
	ns, _ := dns.ParseRRset(z, dns.TypeNS, 7200, []string{"ns1." + zStr}, z)
	dk, _ := dns.NewRRset(z, dns.TypeDNSKEY, 86400, [][]byte{dnskeyRData})
	paramRD := append([]byte{1, 0, byte((iters >> 8) & 0xff), byte(iters & 0xff), byte(len(salt) & 0xff)}, salt...)
	param, _ := dns.NewRRset(z, dns.TypeNSEC3PARAM, 0, [][]byte{paramRD})

	sets := []dns.RRset{
		soa, signRRset(soa),
		ns, signRRset(ns),
		dk, signRRset(dk),
		param, signRRset(param),
	}
	for _, s := range extraSigned {
		sets = append(sets, s, signRRset(s))
	}
	sets = append(sets, extraUnsigned...)

	type n3Entry struct {
		h     [sha1.Size]byte
		types []dns.Type
	}
	entries := make([]n3Entry, 0, len(hashedOwners))
	for _, ho := range hashedOwners {
		entries = append(entries, n3Entry{h: hashOf(ho.name), types: ho.types})
	}
	slices.SortFunc(entries, func(a, b n3Entry) int { return bytes.Compare(a.h[:], b.h[:]) })
	for i, e := range entries {
		next := entries[(i+1)%len(entries)].h
		owner, err := z.Child(b32.EncodeToString(e.h[:]))
		if err != nil {
			t.Fatal(err)
		}
		rd := make([]byte, 0, 64)
		rd = append(rd, 1, flags)
		rd = binary.BigEndian.AppendUint16(rd, uint16(iters&0xffff))
		rd = append(rd, byte(len(salt)&0xff))
		rd = append(rd, salt...)
		rd = append(rd, sha1.Size)
		rd = append(rd, next[:]...)
		rd = dns.AppendTypeBitmaps(rd, e.types)
		n3, err := dns.NewRRset(owner, dns.TypeNSEC3, 300, [][]byte{rd})
		if err != nil {
			t.Fatal(err)
		}
		sets = append(sets, n3, signRRset(n3))
	}

	built := dnssec.BuildPresigned(z, sets)
	pz, ok := built.Attached().(*dnssec.PresignedZone)
	if !ok || pz == nil {
		t.Fatalf("expected *dnssec.PresignedZone, got %T", built.Attached())
	}
	return presignedTestFixture{
		zone:       z,
		dnskeyData: dnskeyRData,
		now:        now,
		built:      built,
		pz:         pz,
	}
}

func repeatedLabels(label string, count int, suffix string) string {
	var b strings.Builder
	b.Grow(count*(len(label)+1) + len(suffix))
	for range count {
		b.WriteString(label)
		b.WriteByte('.')
	}
	b.WriteString(suffix)
	return b.String()
}

func TestSecondaryDNSSECNSEC3OptOutClosestEncloserBinarySearch(t *testing.T) {
	if dnssec.MaxPresignedNSEC3Iterations != 150 {
		t.Fatalf("MaxPresignedNSEC3Iterations = %d, want 150 (DEC-P07)", dnssec.MaxPresignedNSEC3Iterations)
	}
	const zStr = "o.e."
	z := mustNameF15(t, zStr)
	salt := []byte{0x0a, 0x1b, 0x2c, 0x3d}
	const iters = dnssec.MaxPresignedNSEC3Iterations

	www, _ := dns.ParseRRset(mustNameF15(t, "www."+zStr), dns.TypeA, 300, []string{"192.0.2.1"}, z)
	// Shallow 1-label opted-out delegation directly under apex (fast path).
	shallowDelegName := mustNameF15(t, "u."+zStr)
	shallowNS, _ := dns.ParseRRset(shallowDelegName, dns.TypeNS, 3600, []string{"ns.external.test."}, z)
	// Deep 64-label opted-out delegation (closest provable encloser = apex).
	deleg64Str := repeatedLabels("a", 64, zStr)
	deleg64Name := mustNameF15(t, deleg64Str)
	deleg64NS, _ := dns.ParseRRset(deleg64Name, dns.TypeNS, 3600, []string{"ns.external.test."}, z)
	// Deep 120-label opted-out delegation (closest provable encloser = apex).
	deleg120Str := repeatedLabels("b", 120, zStr)
	deleg120Name := mustNameF15(t, deleg120Str)
	deleg120NS, _ := dns.ParseRRset(deleg120Name, dns.TypeNS, 3600, []string{"ns.external.test."}, z)
	// Deep 120-label opted-out delegation with an intermediate provable ancestor at depth 20
	// (so binary search must move both lo up and hi down!).
	midAnchorStr := "s." + repeatedLabels("c", 20, zStr)
	midAnchorA, _ := dns.ParseRRset(mustNameF15(t, midAnchorStr), dns.TypeA, 300, []string{"192.0.2.20"}, z)
	delegMid120Str := repeatedLabels("c", 120, zStr)
	delegMid120Name := mustNameF15(t, delegMid120Str)
	delegMid120NS, _ := dns.ParseRRset(delegMid120Name, dns.TypeNS, 3600, []string{"ns.external.test."}, z)

	hashedOwners := []struct {
		name  dns.Name
		types []dns.Type
	}{
		{z, []dns.Type{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY, dns.TypeNSEC3PARAM}},
		{www.Name, []dns.Type{dns.TypeA, dns.TypeRRSIG}},
		{midAnchorA.Name, []dns.Type{dns.TypeA, dns.TypeRRSIG}},
	}
	// RFC 5155 §7.1: every ENT above signed midAnchorA (depths 1..20 of "c") has an NSEC3 record.
	for depth := 1; depth <= 20; depth++ {
		hashedOwners = append(hashedOwners, struct {
			name  dns.Name
			types []dns.Type
		}{mustNameF15(t, repeatedLabels("c", depth, zStr)), nil})
	}

	fix := buildCustomNSEC3Secondary(
		t, zStr, iters, salt, 1,
		[]dns.RRset{www, midAnchorA},
		[]dns.RRset{shallowNS, deleg64NS, deleg120NS, delegMid120NS},
		hashedOwners,
	)
	if !fix.pz.HasOptOut() {
		t.Fatal("expected PresignedZone.HasOptOut() == true")
	}

	counter := &countingProofZone{proofZone: fix.pz}
	wrappedZone := fix.built.With(counter)
	countedResp := NewResponderWithOptions(ResponderOptions{
		Source: f17StaticSource{z: dns.NewZones([]*dns.Zone{wrappedZone})},
	})
	// Also test directly against the real unwrapped *dnssec.PresignedZone.
	realResp := NewResponderWithOptions(ResponderOptions{
		Source: f17StaticSource{z: dns.NewZones([]*dns.Zone{fix.built})},
	})

	v := validate.Validator{Zone: fix.zone, Now: fix.now, Keys: [][]byte{fix.dnskeyData}}

	cases := []struct {
		name     string
		qname    string
		qtype    dns.Type
		wantKind validate.Kind
		maxCalls int
	}{
		// Fast path (1-level opted-out delegation directly below apex): 2 calls (name + cached apex), 0 re-hash!
		{"shallow-referral", "w.u." + zStr, dns.TypeA, validate.UnsignedDelegation, 2},
		{"shallow-ds-nodata", "u." + zStr, dns.TypeDS, validate.NoData, 2},
		{"normal-nxdomain", "nope." + zStr, dns.TypeA, validate.NoName, 3},
		// 64-label opted-out delegation/ENT (closest provable encloser = apex): <= 10 FindProof calls!
		{"depth64-referral", "w." + deleg64Str, dns.TypeA, validate.UnsignedDelegation, 10},
		{"depth64-ds-nodata", deleg64Str, dns.TypeDS, validate.NoData, 10},
		{"depth64-nxdomain", "x." + repeatedLabels("a", 63, zStr), dns.TypeA, validate.NoName, 10},
		// 120-label opted-out delegation/ENT (closest provable encloser = apex): <= 10 FindProof calls!
		{"depth120-referral", "w." + deleg120Str, dns.TypeA, validate.UnsignedDelegation, 10},
		{"depth120-referral-upper", strings.ToUpper("w." + deleg120Str), dns.TypeA, validate.UnsignedDelegation, 10},
		{"depth120-ds-nodata", deleg120Str, dns.TypeDS, validate.NoData, 10},
		{"depth120-nxdomain", "x." + repeatedLabels("b", 119, zStr), dns.TypeA, validate.NoName, 10},
		// 120-label opted-out delegation/ENT with provable encloser at depth 20: <= 10 FindProof calls!
		{"depth120-mid20-referral", "w." + delegMid120Str, dns.TypeA, validate.UnsignedDelegation, 10},
		{"depth120-mid20-ds-nodata", delegMid120Str, dns.TypeDS, validate.NoData, 10},
		{"depth120-mid20-nxdomain", "x." + repeatedLabels("c", 119, zStr), dns.TypeA, validate.NoName, 10},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			counter.reset()
			_, msg := queryResponder(t, countedResp, tc.qname, tc.qtype, true, TCP)
			if counter.findCalls == 0 || counter.findCalls > tc.maxCalls {
				t.Fatalf("%s (%s %s): FindProof calls = %d, want in [1, %d] (names=%v)",
					tc.name, tc.qname, tc.qtype, counter.findCalls, tc.maxCalls, counter.findNames)
			}
			kind, err := v.Message(&msg)
			if err != nil || kind != tc.wantKind {
				t.Fatalf("%s counted validate=(%q, %v), want %q", tc.name, kind, err, tc.wantKind)
			}

			// Verify identical validation directly against real *dnssec.PresignedZone (iterations=150).
			_, realMsg := queryResponder(t, realResp, tc.qname, tc.qtype, true, TCP)
			realKind, realErr := v.Message(&realMsg)
			if realErr != nil || realKind != tc.wantKind {
				t.Fatalf("%s real PresignedZone validate=(%q, %v), want %q", tc.name, realKind, realErr, tc.wantKind)
			}
		})
	}
}

func TestSecondaryDNSSECNSEC3NonOptOutIncompleteChainShortCircuit(t *testing.T) {
	const zStr = "noopt.e."
	z := mustNameF15(t, zStr)
	salt := []byte{0xde, 0xad}
	const iters = dnssec.MaxPresignedNSEC3Iterations

	www, _ := dns.ParseRRset(mustNameF15(t, "www."+zStr), dns.TypeA, 300, []string{"192.0.2.1"}, z)
	deleg64Str := repeatedLabels("d", 64, zStr)
	deleg64NS, _ := dns.ParseRRset(mustNameF15(t, deleg64Str), dns.TypeNS, 3600, []string{"ns.external.test."}, z)

	// Non-Opt-Out (flags=0) chain intentionally missing NSEC3 links for deleg64 and its 63 ENT ancestors.
	fix := buildCustomNSEC3Secondary(
		t, zStr, iters, salt, 0,
		[]dns.RRset{www},
		[]dns.RRset{deleg64NS},
		[]struct {
			name  dns.Name
			types []dns.Type
		}{
			{z, []dns.Type{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY, dns.TypeNSEC3PARAM}},
			{www.Name, []dns.Type{dns.TypeA, dns.TypeRRSIG}},
		},
	)
	if fix.pz.HasOptOut() {
		t.Fatal("expected PresignedZone.HasOptOut() == false for flags=0 chain")
	}

	counter := &countingProofZone{proofZone: fix.pz}
	resp := NewResponderWithOptions(ResponderOptions{
		Source: f17StaticSource{z: dns.NewZones([]*dns.Zone{fix.built.With(counter)})},
	})

	for _, tc := range []struct {
		name     string
		qname    string
		qtype    dns.Type
		maxCalls int
	}{
		{"referral", "w." + deleg64Str, dns.TypeA, 2},
		{"ds-nodata", deleg64Str, dns.TypeDS, 2},
		{"nxdomain", "x." + repeatedLabels("d", 63, zStr), dns.TypeA, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counter.reset()
			rep, _ := queryResponder(t, resp, tc.qname, tc.qtype, true, TCP)
			if len(rep.Message) == 0 {
				t.Fatalf("%s: empty reply", tc.name)
			}
			if counter.findCalls == 0 || counter.findCalls > tc.maxCalls {
				t.Fatalf("%s: non-Opt-Out incomplete chain made %d FindProof calls, want <= %d (names=%v)",
					tc.name, counter.findCalls, tc.maxCalls, counter.findNames)
			}
		})
	}

	// Also verify Opt-Out chain missing the apex NSEC3 link short-circuits cleanly without binary search.
	const brokenStr = "noapex.e."
	bz := mustNameF15(t, brokenStr)
	bWWW, _ := dns.ParseRRset(mustNameF15(t, "www."+brokenStr), dns.TypeA, 300, []string{"192.0.2.2"}, bz)
	bShallowNS, _ := dns.ParseRRset(mustNameF15(t, "u."+brokenStr), dns.TypeNS, 3600, []string{"ns.external.test."}, bz)
	bDeepStr := repeatedLabels("e", 64, brokenStr)
	bDeepNS, _ := dns.ParseRRset(mustNameF15(t, bDeepStr), dns.TypeNS, 3600, []string{"ns.external.test."}, bz)
	fixNoApex := buildCustomNSEC3Secondary(
		t, brokenStr, 0, nil, 1,
		[]dns.RRset{bWWW},
		[]dns.RRset{bShallowNS, bDeepNS},
		[]struct {
			name  dns.Name
			types []dns.Type
		}{
			// Apex intentionally omitted!
			{bWWW.Name, []dns.Type{dns.TypeA, dns.TypeRRSIG}},
		},
	)
	if !fixNoApex.pz.HasOptOut() {
		t.Fatal("expected broken Opt-Out fixture HasOptOut() == true")
	}
	bCounter := &countingProofZone{proofZone: fixNoApex.pz}
	bResp := NewResponderWithOptions(ResponderOptions{
		Source: f17StaticSource{z: dns.NewZones([]*dns.Zone{fixNoApex.built.With(bCounter)})},
	})
	for _, tc := range []struct {
		name     string
		qname    string
		qtype    dns.Type
		maxCalls int
	}{
		{"apex-nodata-missing-apex", brokenStr, dns.TypeAAAA, 1},
		{"shallow-referral-missing-apex", "w.u." + brokenStr, dns.TypeA, 2},
		{"deep64-referral-missing-apex", "w." + bDeepStr, dns.TypeA, 3},
		{"deep64-nxdomain-missing-apex", "x." + repeatedLabels("e", 63, brokenStr), dns.TypeA, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bCounter.reset()
			rep, _ := queryResponder(t, bResp, tc.qname, tc.qtype, true, TCP)
			if len(rep.Message) == 0 {
				t.Fatalf("%s: empty reply", tc.name)
			}
			if bCounter.findCalls == 0 || bCounter.findCalls > tc.maxCalls {
				t.Fatalf("%s: missing-apex Opt-Out chain made %d FindProof calls, want <= %d (names=%v)",
					tc.name, bCounter.findCalls, tc.maxCalls, bCounter.findNames)
			}
		})
	}
}
